//! S/MIME on bytes: messages sealed and opened again, and messages built by
//! hand the way other programs write them — BER, opaque signed-data, triple DES, AES-GCM, SHA-1 —
//! against a throwaway certificate authority made in `email_crypto::testing::smime`.

use crate::read;
use cms::content_info::{CmsVersion, ContentInfo};
use cms::enveloped_data::{
    EncryptedContentInfo, EnvelopedData, KeyTransRecipientInfo, RecipientIdentifier, RecipientInfo,
    RecipientInfos,
};
use cms::signed_data::{
    CertificateSet, EncapsulatedContentInfo, SignedData, SignerIdentifier, SignerInfo, SignerInfos,
};
use der::asn1::SetOfVec;
use der::{Any, Decode, Encode};
use email_crypto::smime::{self, Certificate, Identity, Keys, Options};
use email_crypto::smime::{
    BadSignature, CertificateProblem, Encryption, UnreadableReason, Verification,
};
use email_crypto::testing::smime::*;
use email_crypto::{Coverage, ErrorKind, Limit, Limits};
use spki::AlgorithmIdentifierOwned;
use std::time::SystemTime;

const ALICE: &str = "alice@example.test";
const BOB: &str = "bob@example.test";

fn alice() -> Identity {
    identity(pki(), &Person::new("Alice", &[ALICE], 10, 1001))
}

fn bob() -> Identity {
    identity(pki(), &Person::new("Bob", &[BOB], 11, 1002))
}

fn anchors() -> Vec<Certificate> {
    vec![pki().root.cert.clone()]
}

/// Keys for opening as `me`, trusting the test root and holding no other certificates.
fn opened_by(raw: &[u8], me: &[Identity], anchors: &[Certificate]) -> smime::Opened {
    read::open_smime(raw, &Keys::new(me, &[], anchors, now())).expect("an S/MIME message")
}

/// What a test asks of the three sending functions.
#[derive(Clone, Copy)]
enum Op {
    Sign,
    Encrypt,
    SignAndEncrypt,
}

fn sealed(op: Op, signer: Option<&Identity>, to: &[Certificate], raw: &[u8]) -> Vec<u8> {
    let options = Options::default().with_boundary_prefix("example");
    match (op, signer) {
        (Op::Sign, Some(signer)) => smime::sign(raw, signer, now(), &options, &mut rng(7)),
        (Op::Encrypt, _) => smime::encrypt(raw, to, now(), &options, &mut rng(7)),
        (Op::SignAndEncrypt, Some(signer)) => {
            smime::sign_and_encrypt(raw, signer, to, now(), &options, &mut rng(7))
        }
        (_, None) => panic!("a test asked to sign with no signer"),
    }
    .unwrap()
}

fn signed_by_alice() -> Vec<u8> {
    sealed(Op::Sign, Some(&alice()), &[], &message(ALICE, BOB, DATE))
}

fn text_of(opened: &smime::Opened) -> String {
    crate::read::parse(&opened.message)
        .unwrap()
        .text
        .unwrap_or_default()
        .replace("\r\n", "\n")
}

#[test]
fn a_signed_message_is_good_for_its_sender_through_a_trusted_chain() {
    let raw = signed_by_alice();
    let text = String::from_utf8_lossy(&raw);
    assert!(text.contains("multipart/signed"), "{text}");
    assert!(text.contains("micalg=sha-256"), "{text}");
    let opened = opened_by(&raw, &[], &anchors());
    assert_eq!(
        opened.verification,
        Verification::Good {
            signer: alice().cert().clone().fingerprint(),
            coverage: Coverage::Whole,
            claimed_signing_time: Some(now()),
        }
    );
    assert_eq!(opened.encryption, Encryption::NotEncrypted);
    let signer = opened.signer.clone().unwrap();
    assert_eq!(signer.cert, alice().cert().clone());
    // The issuers the message carried, for the chain a store keeps beside the certificate.
    assert!(signer.chain.contains(&pki().intermediate.cert));
    assert_eq!(text_of(&opened), "Meet at noon.  \nBring the map. \n");
}

#[test]
fn a_signature_survives_line_ends_turned_to_lf() {
    let lf: Vec<u8> = signed_by_alice()
        .into_iter()
        .filter(|b| *b != b'\r')
        .collect();
    let opened = opened_by(&lf, &[], &anchors());
    assert!(
        matches!(opened.verification, Verification::Good { .. }),
        "{:?}",
        opened.verification
    );
}

/// A changed word, and a space taken off the end of a line: both are changes, and the signature
/// says so.
#[test]
fn a_changed_body_is_bad_and_says_it_was_altered() {
    let signed = String::from_utf8(signed_by_alice()).unwrap();
    for (from, to) in [
        ("Meet at noon.", "Meet at dawn."),
        ("Meet at noon.  \r\n", "Meet at noon.\r\n"),
    ] {
        let raw = signed.replacen(from, to, 1);
        let opened = opened_by(raw.as_bytes(), &[], &anchors());
        assert_eq!(
            opened.verification,
            Verification::Bad {
                why: BadSignature::Altered,
                coverage: Coverage::Whole
            },
            "{to:?}"
        );
    }
}

/// A good signature by a certificate with one thing wrong with it names that thing.
#[test]
fn a_signature_by_an_invalid_certificate_names_what_is_wrong() {
    let mut expired = Person::new("Old Alice", &[ALICE], 12, 1001);
    expired.valid = (at(2024, 1, 1), at(2025, 1, 1));
    let mut server = Person::new("Server", &[ALICE], 15, 1001);
    server.purposes = Some(vec![SERVER_AUTH]);
    let server = identity(pki(), &server);
    // A certificate not for mail is not one to encrypt to either.
    assert!(!server.cert().can_encrypt());
    let cases = [
        (
            alice(),
            "mallory@example.test",
            CertificateProblem::NotFrom {
                from: "mallory@example.test".to_owned(),
            },
        ),
        (
            identity(pki(), &expired),
            ALICE,
            CertificateProblem::Expired {
                not_after: at(2025, 1, 1),
            },
        ),
        (server, ALICE, CertificateProblem::NotForEmail),
    ];
    for (signer, from, problem) in cases {
        let raw = sealed(Op::Sign, Some(&signer), &[], &message(from, BOB, DATE));
        let opened = opened_by(&raw, &[], &anchors());
        assert_eq!(
            opened.verification,
            Verification::InvalidCertificate {
                signer: signer.cert().fingerprint(),
                problems: vec![problem],
                coverage: Coverage::Whole,
                claimed_signing_time: Some(now()),
            }
        );
    }
}

/// Carol's identity, her certificate issued by `issuer` and sent with the certificates of
/// `chain`, and what opening her signed message says when `trusted` are the trust anchors.
fn verdict_for_carol(
    issuer: &Authority,
    chain: Vec<Certificate>,
    trusted: &[Certificate],
) -> (Identity, Verification) {
    let carol = identity_under(issuer, chain, &Person::new("Carol", &[ALICE], 32, 1001));
    let raw = sealed(Op::Sign, Some(&carol), &[], &message(ALICE, BOB, DATE));
    let opened = opened_by(&raw, &[], trusted);
    (carol, opened.verification)
}

fn untrusted(signer: &Identity) -> Verification {
    Verification::InvalidCertificate {
        signer: signer.cert().fingerprint(),
        problems: vec![CertificateProblem::Untrusted],
        coverage: Coverage::Whole,
        claimed_signing_time: Some(now()),
    }
}

/// RFC 5280 section 4.2.1.9: a CA with a path length constraint of n may be followed by at most
/// n certification authorities before the end certificate.
#[test]
fn a_chain_past_a_path_length_constraint_is_untrusted_and_one_within_it_is_good() {
    let root = &pki().root;
    // The root, then "Top" with the constraint, then "Low", a CA, then Carol.
    for (path_len, within) in [
        (Some(0), false),
        (Some(1), true),
        (Some(5), true),
        (None, true),
    ] {
        let top = sub_authority(root, "Top CA", 30, 300, path_len);
        let low = sub_authority(&top, "Low CA", 31, 301, None);
        let chain = vec![low.cert.clone(), top.cert.clone(), root.cert.clone()];
        let (carol, verification) = verdict_for_carol(&low, chain, &anchors());
        if within {
            assert!(
                matches!(verification, Verification::Good { .. }),
                "path length {path_len:?}: {verification:?}"
            );
        } else {
            assert_eq!(verification, untrusted(&carol), "path length {path_len:?}");
        }
    }
}

/// The constraint counts every CA below the one that states it, and a trusted anchor's own
/// constraint counts the whole path.
#[test]
fn a_path_length_constraint_counts_the_certificates_below_it_and_binds_the_anchor_too() {
    let root = &pki().root;
    // A constraint of 1 on the upper CA, with two CAs below it: one too many.
    let top = sub_authority(root, "Top CA", 30, 300, Some(1));
    let mid = sub_authority(&top, "Mid CA", 31, 301, None);
    let low = sub_authority(&mid, "Low CA", 33, 303, None);
    let chain = vec![
        low.cert.clone(),
        mid.cert.clone(),
        top.cert.clone(),
        root.cert.clone(),
    ];
    let (carol, verification) = verdict_for_carol(&low, chain, &anchors());
    assert_eq!(verification, untrusted(&carol));

    // The same CAs with the constraint at 2 are fine.
    let top = sub_authority(root, "Top CA", 30, 300, Some(2));
    let mid = sub_authority(&top, "Mid CA", 31, 301, None);
    let low = sub_authority(&mid, "Low CA", 33, 303, None);
    let chain = vec![
        low.cert.clone(),
        mid.cert.clone(),
        top.cert.clone(),
        root.cert.clone(),
    ];
    let (_, verification) = verdict_for_carol(&low, chain, &anchors());
    assert!(
        matches!(verification, Verification::Good { .. }),
        "{verification:?}"
    );

    // A CA trusted as the anchor that allows no CA below it, with one below it.
    let limited = sub_authority(root, "Limited", 40, 400, Some(0));
    let under = sub_authority(&limited, "Under Limited", 41, 401, None);
    let chain = vec![under.cert.clone(), limited.cert.clone()];
    let (carol, verification) =
        verdict_for_carol(&under, chain, std::slice::from_ref(&limited.cert));
    assert_eq!(verification, untrusted(&carol));
}

/// RFC 5280 section 6.1.4: an issuer must be a CA. An end-entity certificate under the root
/// signs Carol's certificate, and Carol sends it as her chain.
#[test]
fn a_certificate_that_is_no_certification_authority_issues_nothing() {
    let root = &pki().root;
    let fake = end_entity_authority(root, "Mallory", 50, 500);
    let chain = vec![fake.cert.clone(), root.cert.clone()];
    let (carol, verification) = verdict_for_carol(&fake, chain, &anchors());
    assert_eq!(verification, untrusted(&carol));
}

#[test]
fn a_chain_to_nothing_trusted_is_untrusted_until_the_user_trusts_a_certificate_in_it() {
    let stranger = identity(stranger_pki(), &Person::new("Carol", &[ALICE], 13, 1003));
    let raw = sealed(Op::Sign, Some(&stranger), &[], &message(ALICE, BOB, DATE));
    let opened = opened_by(&raw, &[], &anchors());
    assert_eq!(
        opened.verification,
        Verification::InvalidCertificate {
            signer: stranger.cert().fingerprint(),
            problems: vec![CertificateProblem::Untrusted],
            coverage: Coverage::Whole,
            claimed_signing_time: Some(now()),
        }
    );
    // The user trusts that root: the chain now ends somewhere.
    let opened = opened_by(&raw, &[], &[stranger_pki().root.cert.clone()]);
    assert!(
        matches!(opened.verification, Verification::Good { .. }),
        "{:?}",
        opened.verification
    );
    // Or trusts the certificate itself, which vouches for itself and nothing else.
    let opened = opened_by(&raw, &[], std::slice::from_ref(stranger.cert()));
    assert!(
        matches!(opened.verification, Verification::Good { .. }),
        "{:?}",
        opened.verification
    );
    let other = identity(stranger_pki(), &Person::new("Dan", &[ALICE], 14, 1004));
    let raw = sealed(Op::Sign, Some(&other), &[], &message(ALICE, BOB, DATE));
    let opened = opened_by(&raw, &[], std::slice::from_ref(stranger.cert()));
    assert!(
        matches!(&opened.verification, Verification::InvalidCertificate { problems, .. } if problems == &[CertificateProblem::Untrusted]),
        "a trusted end-entity certificate vouches for no one else: {:?}",
        opened.verification
    );
}

#[test]
fn an_address_only_in_the_subject_counts_when_there_is_no_alternative_name() {
    // RFC 8550 §3: the subject's emailAddress is read only in the absence of rfc822Names.
    let cert = alice().cert().clone();
    assert_eq!(cert.emails(), vec![ALICE]);
    assert!(cert.is_for("Alice@Example.Test"));
    assert!(!cert.is_for("xalice@example.test"));
}

#[test]
fn an_encrypted_message_opens_for_each_recipient_and_for_the_sender() {
    let raw = sealed(
        Op::Encrypt,
        None,
        &[bob().cert().clone(), alice().cert().clone()],
        &message(ALICE, BOB, DATE),
    );
    let text = String::from_utf8_lossy(&raw);
    assert!(text.contains("smime-type=enveloped-data"), "{text}");
    assert!(
        !text.contains("Meet at noon"),
        "the body is not in the clear"
    );
    assert!(
        text.contains("Subject: The plan"),
        "the header stays outside"
    );
    for me in [bob(), alice()] {
        let opened = opened_by(&raw, std::slice::from_ref(&me), &anchors());
        assert_eq!(opened.encryption, Encryption::Decrypted);
        assert_eq!(opened.verification, Verification::NoSignature);
        assert_eq!(text_of(&opened), "Meet at noon.  \nBring the map. \n");
    }
    let named = read::smime_recipients(&raw).unwrap();
    assert_eq!(named.len(), 2);
    assert!(named.iter().any(|id| id.identifies(&bob().cert().clone())));
    assert!(
        named
            .iter()
            .any(|id| id.identifies(&alice().cert().clone()))
    );
    assert!(read::smime_recipients(&message(ALICE, BOB, DATE)).is_none());
}

#[test]
fn signed_then_encrypted_opens_to_a_good_signature() {
    let raw = sealed(
        Op::SignAndEncrypt,
        Some(&alice()),
        &[bob().cert().clone(), alice().cert().clone()],
        &message(ALICE, BOB, DATE),
    );
    let opened = opened_by(&raw, &[bob()], &anchors());
    assert_eq!(opened.encryption, Encryption::Decrypted);
    assert_eq!(
        opened.verification,
        Verification::Good {
            signer: alice().cert().clone().fingerprint(),
            coverage: Coverage::Whole,
            claimed_signing_time: Some(now()),
        }
    );
    assert_eq!(text_of(&opened), "Meet at noon.  \nBring the map. \n");
}

#[test]
fn a_message_encrypted_to_someone_else_names_who_it_is_for() {
    let raw = sealed(
        Op::Encrypt,
        None,
        &[bob().cert().clone()],
        &message(ALICE, BOB, DATE),
    );
    let opened = opened_by(&raw, &[alice()], &anchors());
    let Encryption::CannotDecrypt { to } = &opened.encryption else {
        panic!("{:?}", opened.encryption);
    };
    assert_eq!(to.len(), 1);
    let named = to[0].to_string();
    assert!(named.contains(&bob().cert().clone().serial()), "{to:?}");
    assert!(named.contains("Example Test Mail CA"), "{to:?}");
    assert_eq!(opened.message, raw, "nothing is shown that was not there");
}

#[test]
fn an_enveloped_message_written_as_streaming_ber_opens() {
    let raw = sealed(
        Op::SignAndEncrypt,
        Some(&alice()),
        &[bob().cert().clone()],
        &message(ALICE, BOB, DATE),
    );
    let der = cms_of(&raw);
    let ber = as_streaming_ber(&der);
    assert_ne!(ber, der);
    assert!(
        ContentInfo::from_der(&ber).is_err(),
        "the der crate alone refuses it"
    );
    let head = format!("From: {ALICE}\r\nTo: {BOB}\r\nSubject: The plan\r\nDate: {DATE}\r\n");
    let raw = pkcs7_message(&head, "enveloped-data", &ber);
    let opened = opened_by(&raw, &[bob()], &anchors());
    assert_eq!(opened.encryption, Encryption::Decrypted);
    assert!(
        matches!(opened.verification, Verification::Good { .. }),
        "{:?}",
        opened.verification
    );
    assert_eq!(read::smime_recipients(&raw).unwrap().len(), 1);
}

/// A BER structure of more elements than `max_nodes` allows is a limit error from `recipients`,
/// `open` and the PKCS#12 reader, not an S/MIME message that is not there.
#[test]
fn a_ber_structure_past_the_node_limit_is_a_limit_error() {
    let nodes = ErrorKind::LimitExceeded(Limit::Nodes);
    let few = Limits::default().with_max_nodes(10);
    let head = format!("From: {ALICE}\r\nTo: {BOB}\r\nSubject: The plan\r\nDate: {DATE}\r\n");

    let raw = sealed(
        Op::SignAndEncrypt,
        Some(&alice()),
        &[bob().cert().clone()],
        &message(ALICE, BOB, DATE),
    );
    let enveloped = pkcs7_message(&head, "enveloped-data", &as_streaming_ber(&cms_of(&raw)));
    assert_eq!(read::smime_recipients(&enveloped).unwrap().len(), 1);
    assert_eq!(
        read::smime_recipients_with(&enveloped, &few)
            .unwrap_err()
            .kind(),
        nodes
    );
    let me = [bob()];
    let keys = Keys::new(&me, &[], &[], now());
    assert_eq!(
        read::open_smime_with(&enveloped, &keys, &few)
            .unwrap_err()
            .kind(),
        nodes
    );

    let der = signed_data(&alice(), INNER, true, false, now());
    let signed = pkcs7_message(&head, "signed-data", &as_streaming_ber(&der));
    let keys = Keys::new(&[], &[], &[], now());
    assert!(read::open_smime_with(&signed, &keys, &Limits::default()).is_ok());
    assert_eq!(
        read::open_smime_with(&signed, &keys, &few)
            .unwrap_err()
            .kind(),
        nodes
    );

    let file = alice().to_pkcs12("pw", &mut rng(4)).unwrap();
    let streaming = as_streaming_ber(&file);
    assert_eq!(
        Identity::from_pkcs12(&streaming, "pw", &few)
            .unwrap_err()
            .kind(),
        nodes
    );
}

/// SignedData over `content` by `signer`, encapsulating the content when `encapsulate` says, with
/// `digest` and signed attributes stating `signed_at`.
fn signed_data(
    signer: &Identity,
    content: &[u8],
    encapsulate: bool,
    sha1: bool,
    signed_at: SystemTime,
) -> Vec<u8> {
    use sha2::Digest;
    let (digest_oid, hash): (&str, Vec<u8>) = if sha1 {
        ("1.3.14.3.2.26", sha1::Sha1::digest(content).to_vec())
    } else {
        (
            "2.16.840.1.101.3.4.2.1",
            sha2::Sha256::digest(content).to_vec(),
        )
    };
    let signing_time = x509_cert::time::Time::UtcTime(
        der::asn1::UtcTime::from_unix_duration(std::time::Duration::from_secs(
            signed_at
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_secs(),
        ))
        .unwrap(),
    );
    let attrs = SetOfVec::try_from(vec![
        attribute(
            "1.2.840.113549.1.9.3",
            &const_oid::ObjectIdentifier::new_unwrap("1.2.840.113549.1.7.1"),
        ),
        attribute("1.2.840.113549.1.9.5", &signing_time),
        attribute("1.2.840.113549.1.9.4", &octets(&hash)),
    ])
    .unwrap();
    let to_sign = attrs.to_der().unwrap();
    use pkcs8::DecodePrivateKey;
    let key = rsa::RsaPrivateKey::from_pkcs8_der(&signer.key().to_pkcs8_der().unwrap())
        .expect("an RSA identity");
    let signature = if sha1 {
        key.sign(
            rsa::Pkcs1v15Sign::new::<sha1::Sha1>(),
            &sha1::Sha1::digest(&to_sign),
        )
    } else {
        key.sign(
            rsa::Pkcs1v15Sign::new::<sha2::Sha256>(),
            &sha2::Sha256::digest(&to_sign),
        )
    }
    .unwrap();
    let digest_alg = AlgorithmIdentifierOwned {
        oid: const_oid::ObjectIdentifier::new_unwrap(digest_oid),
        parameters: None,
    };
    let parsed = x509_cert::Certificate::from_der(signer.cert().as_der()).unwrap();
    let data = SignedData {
        version: CmsVersion::V1,
        digest_algorithms: SetOfVec::try_from(vec![digest_alg.clone()]).unwrap(),
        encap_content_info: EncapsulatedContentInfo {
            econtent_type: const_oid::ObjectIdentifier::new_unwrap("1.2.840.113549.1.7.1"),
            econtent: encapsulate
                .then(|| Any::from_der(&octets(content).to_der().unwrap()).unwrap()),
        },
        certificates: Some(
            CertificateSet::try_from(
                std::iter::once(parsed)
                    .chain(
                        signer
                            .chain()
                            .iter()
                            .map(|c| x509_cert::Certificate::from_der(c.as_der()).unwrap()),
                    )
                    .map(cms::cert::CertificateChoices::Certificate)
                    .collect::<Vec<_>>(),
            )
            .unwrap(),
        ),
        crls: None,
        signer_infos: SignerInfos::try_from(vec![SignerInfo {
            version: CmsVersion::V1,
            sid: SignerIdentifier::IssuerAndSerialNumber(issuer_and_serial(signer.cert())),
            digest_alg,
            signed_attrs: Some(attrs),
            signature_algorithm: AlgorithmIdentifierOwned {
                oid: const_oid::ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.1"),
                parameters: None,
            },
            signature: octets(&signature),
            unsigned_attrs: None,
        }])
        .unwrap(),
    };
    ContentInfo {
        content_type: const_oid::ObjectIdentifier::new_unwrap("1.2.840.113549.1.7.2"),
        content: Any::from_der(&data.to_der().unwrap()).unwrap(),
    }
    .to_der()
    .unwrap()
}

const INNER: &[u8] = b"Content-Type: text/plain; charset=utf-8\r\n\r\nInside the envelope.\r\n";

fn head() -> String {
    format!("From: Alice <{ALICE}>\r\nTo: {BOB}\r\nSubject: Opaque\r\nDate: {DATE}\r\n")
}

#[test]
fn an_opaque_signed_data_message_is_read_and_checked() {
    let der = signed_data(&alice(), INNER, true, false, now());
    let raw = pkcs7_message(&head(), "signed-data", &der);
    let opened = opened_by(&raw, &[], &anchors());
    assert_eq!(
        opened.verification,
        Verification::Good {
            signer: alice().cert().clone().fingerprint(),
            coverage: Coverage::Whole,
            claimed_signing_time: Some(now()),
        }
    );
    assert_eq!(text_of(&opened), "Inside the envelope.\n");
    assert!(
        String::from_utf8_lossy(&opened.message).contains("Subject: Opaque"),
        "the outer header is kept"
    );
}

fn weak_sha1(opened: &smime::Opened) -> bool {
    matches!(
        &opened.verification,
        Verification::Bad {
            why: BadSignature::Weak { algorithm },
            coverage: Coverage::Whole,
        } if algorithm.to_string() == "SHA-1" && algorithm.as_dotted() == "1.3.14.3.2.26"
    )
}

#[test]
fn sha1_is_refused_by_the_callers_clock_not_the_signing_time_the_signer_states() {
    let anchors = anchors();
    let open = |der: &[u8], allow: bool| {
        read::open_smime(
            &pkcs7_message(&head(), "signed-data", der),
            &Keys::new(&[], &[], &anchors, now()).with_allow_deprecated(allow),
        )
        .unwrap()
    };
    let recent = signed_data(&alice(), INNER, true, true, now());
    assert!(
        weak_sha1(&open(&recent, false)),
        "{:?}",
        open(&recent, false)
    );
    // A forger states a signing time before the cutoff: it changes nothing, since the cutoff is
    // compared with `Keys::now`.
    let backdated = signed_data(&alice(), INNER, true, true, at(2019, 6, 1));
    assert!(weak_sha1(&open(&backdated, false)));
    // A caller opening an archive says so, and the signature is then read.
    let opened = open(&backdated, true);
    assert!(
        matches!(opened.verification, Verification::Good { claimed_signing_time: Some(t), .. } if t == at(2019, 6, 1)),
        "{:?}",
        opened.verification
    );
}

#[test]
fn a_backdated_signing_time_does_not_make_an_expired_certificate_good() {
    let mut expired = Person::new("Old Alice", &[ALICE], 12, 1001);
    expired.valid = (at(2024, 1, 1), at(2025, 1, 1));
    let old = identity(pki(), &expired);
    // The signer states a time inside the certificate's validity; the caller's clock is later.
    let der = signed_data(&old, INNER, true, false, at(2024, 6, 1));
    let opened = opened_by(
        &pkcs7_message(&head(), "signed-data", &der),
        &[],
        &anchors(),
    );
    assert!(
        matches!(
            &opened.verification,
            Verification::InvalidCertificate { problems, claimed_signing_time: Some(t), .. }
                if problems == &[CertificateProblem::Expired { not_after: at(2025, 1, 1) }]
                    && *t == at(2024, 6, 1)
        ),
        "{:?}",
        opened.verification
    );
}

#[test]
fn a_signer_neither_carried_nor_held_is_unknown() {
    let mut der = signed_data(&alice(), INNER, true, false, now());
    // The same SignedData with its certificates taken out.
    let info = ContentInfo::from_der(&der).unwrap();
    let mut data = SignedData::from_der(&info.content.to_der().unwrap()).unwrap();
    data.certificates = None;
    der = ContentInfo {
        content_type: info.content_type,
        content: Any::from_der(&data.to_der().unwrap()).unwrap(),
    }
    .to_der()
    .unwrap();
    let raw = pkcs7_message(&head(), "signed-data", &der);
    let opened = opened_by(&raw, &[], &anchors());
    assert_eq!(
        opened.verification,
        Verification::UnknownSigner {
            coverage: Coverage::Whole
        }
    );
    // Held from an earlier message, it is found.
    let held = read::open_smime(
        &raw,
        &Keys::new(
            &[],
            &[alice().cert().clone(), pki().intermediate.cert.clone()],
            &anchors(),
            now(),
        ),
    )
    .unwrap();
    assert!(
        matches!(held.verification, Verification::Good { .. }),
        "{:?}",
        held.verification
    );
}

#[test]
fn a_signed_part_beside_unsigned_text_covers_only_part() {
    let signed = signed_by_alice();
    let (head_end, body_at) = {
        let text = String::from_utf8_lossy(&signed);
        let at = text.find("\r\n\r\n").unwrap();
        (at, at + 4)
    };
    let outer: String = String::from_utf8_lossy(&signed[..head_end])
        .lines()
        .filter(|l| !l.starts_with("Content-Type") && !l.starts_with(' ') && !l.starts_with("MIME"))
        .map(|l| format!("{l}\r\n"))
        .collect();
    let content_type = String::from_utf8_lossy(&signed[..head_end])
        .split("Content-Type: ")
        .nth(1)
        .unwrap()
        .to_owned();
    let mut raw = format!(
        "{outer}MIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=\"outer\"\r\n\r\n\
         --outer\r\nContent-Type: {content_type}\r\n\r\n"
    )
    .into_bytes();
    raw.extend_from_slice(&signed[body_at..]);
    raw.extend_from_slice(
        b"\r\n--outer\r\nContent-Type: text/plain\r\n\r\nA footer the list added.\r\n--outer--\r\n",
    );
    let opened = opened_by(&raw, &[], &anchors());
    assert_eq!(
        opened.verification,
        Verification::Good {
            signer: alice().cert().clone().fingerprint(),
            coverage: Coverage::Part,
            claimed_signing_time: Some(now()),
        }
    );
}

/// EnvelopedData to `to` with the content encrypted in triple DES, built by hand the way an old
/// program wrote it.
fn triple_des_envelope(to: &Certificate, content: &[u8]) -> Vec<u8> {
    use cbc::cipher::{BlockEncryptMut, KeyIvInit, block_padding::Pkcs7};
    let mut rng = rng(99);
    let (key, iv) = ([0x11u8; 24], [0x22u8; 8]);
    let ciphertext = cbc::Encryptor::<des::TdesEde3>::new_from_slices(&key, &iv)
        .unwrap()
        .encrypt_padded_vec_mut::<Pkcs7>(content);
    let public = rsa::RsaPublicKey::from_public_key_der_for_test(to);
    let wrapped = public
        .encrypt(&mut rng, rsa::Pkcs1v15Encrypt, &key)
        .unwrap();
    let data = EnvelopedData {
        version: CmsVersion::V0,
        originator_info: None,
        recip_infos: RecipientInfos(
            SetOfVec::try_from(vec![RecipientInfo::Ktri(KeyTransRecipientInfo {
                version: CmsVersion::V0,
                rid: RecipientIdentifier::IssuerAndSerialNumber(issuer_and_serial(to)),
                key_enc_alg: AlgorithmIdentifierOwned {
                    oid: const_oid::ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.1"),
                    parameters: None,
                },
                enc_key: octets(&wrapped),
            })])
            .unwrap(),
        ),
        encrypted_content: EncryptedContentInfo {
            content_type: const_oid::ObjectIdentifier::new_unwrap("1.2.840.113549.1.7.1"),
            content_enc_alg: AlgorithmIdentifierOwned {
                oid: const_oid::ObjectIdentifier::new_unwrap("1.2.840.113549.3.7"),
                parameters: Some(Any::from_der(&octets(&iv).to_der().unwrap()).unwrap()),
            },
            encrypted_content: Some(octets(&ciphertext)),
        },
        unprotected_attrs: None,
    };
    ContentInfo {
        content_type: const_oid::ObjectIdentifier::new_unwrap("1.2.840.113549.1.7.3"),
        content: Any::from_der(&data.to_der().unwrap()).unwrap(),
    }
    .to_der()
    .unwrap()
}

trait FromCert {
    fn from_public_key_der_for_test(cert: &Certificate) -> Self;
}

impl FromCert for rsa::RsaPublicKey {
    fn from_public_key_der_for_test(cert: &Certificate) -> Self {
        use spki::DecodePublicKey;
        let parsed = x509_cert::Certificate::from_der(cert.as_der()).unwrap();
        let spki = parsed
            .tbs_certificate
            .subject_public_key_info
            .to_der()
            .unwrap();
        rsa::RsaPublicKey::from_public_key_der(&spki).unwrap()
    }
}

#[test]
fn triple_des_is_refused_by_the_callers_clock_not_the_date_the_sender_writes() {
    let der = triple_des_envelope(&bob().cert().clone(), INNER);
    // A `Date` of 2014 does not make it old mail.
    let old_head = format!(
        "From: {ALICE}\r\nTo: {BOB}\r\nSubject: Old\r\nDate: Mon, 3 Mar 2014 09:00:00 +0000\r\n"
    );
    let raw = pkcs7_message(&old_head, "enveloped-data", &der);
    let opened = opened_by(&raw, &[bob()], &[]);
    let Encryption::Unreadable { why } = &opened.encryption else {
        panic!("{:?}", opened.encryption);
    };
    assert_eq!(why, &UnreadableReason::TripleDes);
    assert!(why.to_string().contains("triple DES"), "{why}");

    // A caller opening an archive says so.
    let identities = [bob()];
    let opened = read::open_smime(
        &raw,
        &Keys::new(&identities, &[], &[], now()).with_allow_deprecated(true),
    )
    .unwrap();
    assert_eq!(opened.encryption, Encryption::Decrypted);
    assert_eq!(text_of(&opened), "Inside the envelope.\n");
}

/// AuthEnvelopedData with AES-128-GCM (RFC 5083, RFC 5084), built by hand.
fn auth_envelope(to: &Certificate, content: &[u8], tamper: bool) -> Vec<u8> {
    use aes_gcm::aead::{Aead, KeyInit};
    let key = [0x33u8; 16];
    let nonce = [0x44u8; 12];
    let mut sealed = aes_gcm::Aes128Gcm::new_from_slice(&key)
        .unwrap()
        .encrypt(aes_gcm::Nonce::from_slice(&nonce), content)
        .unwrap();
    if tamper {
        sealed[0] ^= 1;
    }
    let (ciphertext, tag) = sealed.split_at(sealed.len() - 16);
    let public = rsa::RsaPublicKey::from_public_key_der_for_test(to);
    let wrapped = public
        .encrypt(&mut rng(5), rsa::Pkcs1v15Encrypt, &key)
        .unwrap();
    #[derive(der::Sequence)]
    struct Gcm {
        nonce: der::asn1::OctetString,
        icv_len: u8,
    }
    #[derive(der::Sequence)]
    struct AuthEnveloped {
        version: CmsVersion,
        recip_infos: RecipientInfos,
        auth_encrypted_content_info: EncryptedContentInfo,
        mac: der::asn1::OctetString,
    }
    let params = Gcm {
        nonce: octets(&nonce),
        icv_len: 16,
    };
    let data = AuthEnveloped {
        version: CmsVersion::V0,
        recip_infos: RecipientInfos(
            SetOfVec::try_from(vec![RecipientInfo::Ktri(KeyTransRecipientInfo {
                version: CmsVersion::V0,
                rid: RecipientIdentifier::IssuerAndSerialNumber(issuer_and_serial(to)),
                key_enc_alg: AlgorithmIdentifierOwned {
                    oid: const_oid::ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.1"),
                    parameters: None,
                },
                enc_key: octets(&wrapped),
            })])
            .unwrap(),
        ),
        auth_encrypted_content_info: EncryptedContentInfo {
            content_type: const_oid::ObjectIdentifier::new_unwrap("1.2.840.113549.1.7.1"),
            content_enc_alg: AlgorithmIdentifierOwned {
                oid: const_oid::ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.1.6"),
                parameters: Some(Any::from_der(&params.to_der().unwrap()).unwrap()),
            },
            encrypted_content: Some(octets(ciphertext)),
        },
        mac: octets(tag),
    };
    ContentInfo {
        content_type: const_oid::ObjectIdentifier::new_unwrap("1.2.840.113549.1.9.16.1.23"),
        content: Any::from_der(&data.to_der().unwrap()).unwrap(),
    }
    .to_der()
    .unwrap()
}

#[test]
fn auth_enveloped_aes_gcm_opens_and_a_tampered_one_does_not() {
    let raw = pkcs7_message(
        &head(),
        "authEnveloped-data",
        &auth_envelope(&bob().cert().clone(), INNER, false),
    );
    let opened = opened_by(&raw, &[bob()], &[]);
    assert_eq!(opened.encryption, Encryption::DecryptedAuthenticated);
    assert_eq!(text_of(&opened), "Inside the envelope.\n");
    assert_eq!(read::smime_recipients(&raw).unwrap().len(), 1);

    let raw = pkcs7_message(
        &head(),
        "authEnveloped-data",
        &auth_envelope(&bob().cert().clone(), INNER, true),
    );
    let opened = opened_by(&raw, &[bob()], &[]);
    let Encryption::Unreadable { why } = &opened.encryption else {
        panic!("{:?}", opened.encryption);
    };
    // One reason for every failure after the key is unwrapped: see `UnreadableReason::Damaged`.
    assert_eq!(why, &UnreadableReason::Damaged);
    assert!(why.to_string().contains("tampered with"), "{why}");
}

#[test]
fn an_identity_round_trips_through_pkcs12_and_a_wrong_password_is_named() {
    let me = alice();
    let file = me.to_pkcs12("correct horse", &mut rng(3)).unwrap();
    let back = Identity::from_pkcs12(&file, "correct horse", &Limits::default()).unwrap();
    assert_eq!(back, me);
    assert_eq!(
        back.chain()[0],
        pki().intermediate.cert,
        "nearest issuer first"
    );
    assert_eq!(
        Identity::from_pkcs12(&file, "wrong", &Limits::default())
            .unwrap_err()
            .kind(),
        ErrorKind::WrongPassword
    );
    assert!(Identity::from_pkcs12(b"not a pfx", "x", &Limits::default()).is_err());
    // What the keyring keeps reads back as the same key.
    let pem = me.key().to_pkcs8_pem().unwrap();
    assert!(pem.starts_with("-----BEGIN PRIVATE KEY-----"));
    assert_eq!(
        smime::PrivateKey::from_pkcs8_pem(&pem, &Limits::default()).unwrap(),
        *me.key()
    );
    assert!(!format!("{:?}", me.key()).contains(&pem[30..60]));
}

#[test]
fn a_key_that_is_not_the_certificates_is_refused() {
    let refused = Identity::new(bob().key().clone(), alice().cert().clone(), Vec::new());
    assert_eq!(refused.unwrap_err().kind(), ErrorKind::KeyCertMismatch);
}

#[test]
fn certificates_read_from_pem_and_der_alike() {
    let pem = format!(
        "{}{}",
        alice().cert().clone().to_pem().unwrap(),
        pki().root.cert.to_pem().unwrap()
    );
    let read = smime::read_certs(pem.as_bytes(), &Limits::default()).unwrap();
    assert_eq!(read, vec![alice().cert().clone(), pki().root.cert.clone()]);
    assert_eq!(
        smime::read_certs(alice().cert().clone().as_der(), &Limits::default()).unwrap(),
        vec![alice().cert().clone()]
    );
}

#[test]
fn a_plain_message_carries_no_smime() {
    assert!(
        read::open_smime(&message(ALICE, BOB, DATE), &Keys::new(&[], &[], &[], now())).is_none()
    );
}

// What the audit of 2026-12-12 found: each test is the attack input and what must happen to it.

/// The message `signed_data` makes from `content`, signed by Alice, under the outer header `head`.
fn opaque_signed(head: &str, content: &[u8]) -> Vec<u8> {
    pkcs7_message(
        head,
        "signed-data",
        &signed_data(&alice(), content, true, false, now()),
    )
}

/// A signed part that says it is from somebody the certificate does not name, under an outer
/// header that is Alice's: the outer sender and recipients stay, and what the content claimed is
/// reported beside them.
#[test]
fn a_from_inside_the_signed_part_that_the_certificate_does_not_name_does_not_replace_the_outer() {
    let content = b"From: Mallory <mallory@evil.test>\r\nTo: victim@example.test\r\n\
                    Subject: Inner subject\r\nContent-Type: text/plain; charset=utf-8\r\n\r\n\
                    Inside.\r\n";
    let opened = opened_by(&opaque_signed(&head(), content), &[], &anchors());
    assert!(
        matches!(opened.verification, Verification::Good { .. }),
        "{:?}",
        opened.verification
    );
    let shown = String::from_utf8_lossy(&opened.message).into_owned();
    assert!(shown.contains(&format!("From: Alice <{ALICE}>")), "{shown}");
    assert!(!shown.contains("mallory@evil.test"), "{shown}");
    assert!(!shown.contains("victim@example.test"), "{shown}");
    let read = read::parse(&opened.message).unwrap();
    assert_eq!(read.to, [BOB]);
    // What names nobody is the signer's to change.
    assert_eq!(read.subject, "Inner subject");
    assert!(
        opened
            .protected_headers
            .iter()
            .any(|(name, value)| name == "From" && value.contains("mallory@evil.test")),
        "{:?}",
        opened.protected_headers
    );
}

/// The same signed part from the address the certificate does name: now its headers are shown.
#[test]
fn a_from_inside_the_signed_part_that_the_certificate_names_replaces_the_outer() {
    let content = format!(
        "From: Alice Inner <{ALICE}>\r\nTo: carol@example.test\r\nSubject: Inner subject\r\n\
         Content-Type: text/plain; charset=utf-8\r\n\r\nInside.\r\n"
    );
    let opened = opened_by(&opaque_signed(&head(), content.as_bytes()), &[], &anchors());
    let shown = String::from_utf8_lossy(&opened.message).into_owned();
    assert!(shown.contains("From: Alice Inner"), "{shown}");
    assert_eq!(
        read::parse(&opened.message).unwrap().to,
        ["carol@example.test"]
    );
    // Two mailboxes in the content's From, one of them the signer: not one the signer is.
    let content = format!(
        "From: Alice <{ALICE}>, Mallory <mallory@evil.test>\r\nTo: carol@example.test\r\n\
         Content-Type: text/plain\r\n\r\nInside.\r\n"
    );
    let opened = opened_by(&opaque_signed(&head(), content.as_bytes()), &[], &anchors());
    let shown = String::from_utf8_lossy(&opened.message).into_owned();
    assert!(!shown.contains("mallory@evil.test"), "{shown}");
    assert_eq!(read::parse(&opened.message).unwrap().to, [BOB]);
}

/// Under a good signature only the author's own fields replace the outer ones: trace and policy
/// fields inside (`Authentication-Results`, `List-Unsubscribe`) do not, `Date` and `References`
/// do.
#[test]
fn only_the_authors_fields_replace_the_outer_ones_under_a_good_signature() {
    let outer = format!(
        "{}Authentication-Results: outer.test; dkim=pass\r\n\
         List-Unsubscribe: <mailto:outer@example.test>\r\nReferences: <outer-ref@example.test>\r\n",
        head()
    );
    let content = format!(
        "From: Alice <{ALICE}>\r\nDate: Fri, 25 Sep 2026 10:00:00 +0000\r\n\
         References: <inner-ref@example.test>\r\n\
         Authentication-Results: inner.test; dkim=pass\r\n\
         List-Unsubscribe: <mailto:inner@example.test>\r\n\
         Content-Type: text/plain; charset=utf-8\r\n\r\nInside.\r\n"
    );
    let opened = opened_by(&opaque_signed(&outer, content.as_bytes()), &[], &anchors());
    assert!(
        matches!(opened.verification, Verification::Good { .. }),
        "{:?}",
        opened.verification
    );
    let shown = String::from_utf8_lossy(&opened.message).into_owned();
    assert!(
        shown.contains("outer.test") && !shown.contains("inner.test"),
        "{shown}"
    );
    assert!(
        shown.contains("mailto:outer@example.test") && !shown.contains("mailto:inner@example.test"),
        "{shown}"
    );
    assert!(
        shown.contains("inner-ref@example.test") && !shown.contains("outer-ref@example.test"),
        "{shown}"
    );
    assert!(shown.contains("25 Sep 2026 10:00:00"), "{shown}");
    assert!(
        opened
            .protected_headers
            .iter()
            .any(|(name, _)| name == "Authentication-Results")
    );
}

/// H2: CBC with no tag re-wrapped as authenticated-enveloped data was labelled authenticated.
#[test]
fn cbc_inside_authenticated_enveloped_data_is_refused() {
    use cbc::cipher::{BlockEncryptMut, KeyIvInit, block_padding::Pkcs7};
    let key = [0x33u8; 16];
    let iv = [0x55u8; 16];
    let ciphertext = cbc::Encryptor::<aes::Aes128>::new_from_slices(&key, &iv)
        .unwrap()
        .encrypt_padded_vec_mut::<Pkcs7>(INNER);
    let wrapped = rsa::RsaPublicKey::from_public_key_der_for_test(bob().cert())
        .encrypt(&mut rng(5), rsa::Pkcs1v15Encrypt, &key)
        .unwrap();
    #[derive(der::Sequence)]
    struct AuthEnveloped {
        version: CmsVersion,
        recip_infos: RecipientInfos,
        auth_encrypted_content_info: EncryptedContentInfo,
        mac: der::asn1::OctetString,
    }
    let data = AuthEnveloped {
        version: CmsVersion::V0,
        recip_infos: RecipientInfos(
            SetOfVec::try_from(vec![RecipientInfo::Ktri(KeyTransRecipientInfo {
                version: CmsVersion::V0,
                rid: RecipientIdentifier::IssuerAndSerialNumber(issuer_and_serial(bob().cert())),
                key_enc_alg: AlgorithmIdentifierOwned {
                    oid: const_oid::ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.1"),
                    parameters: None,
                },
                enc_key: octets(&wrapped),
            })])
            .unwrap(),
        ),
        auth_encrypted_content_info: EncryptedContentInfo {
            content_type: const_oid::ObjectIdentifier::new_unwrap("1.2.840.113549.1.7.1"),
            content_enc_alg: AlgorithmIdentifierOwned {
                // aes128-CBC.
                oid: const_oid::ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.1.2"),
                parameters: Some(Any::from_der(&octets(&iv).to_der().unwrap()).unwrap()),
            },
            encrypted_content: Some(octets(&ciphertext)),
        },
        mac: octets(&[0u8; 16]),
    };
    let der = ContentInfo {
        content_type: const_oid::ObjectIdentifier::new_unwrap("1.2.840.113549.1.9.16.1.23"),
        content: Any::from_der(&data.to_der().unwrap()).unwrap(),
    }
    .to_der()
    .unwrap();
    let raw = pkcs7_message(&head(), "authEnveloped-data", &der);
    let opened = opened_by(&raw, &[bob()], &[]);
    assert_eq!(
        opened.encryption,
        Encryption::Unreadable {
            why: UnreadableReason::CbcInAuthenticatedData
        }
    );
}

/// M2: whatever fails after the content key is looked for — the key transport, its size, the
/// padding of the content — is one reason, so the reason is no oracle.
#[test]
fn every_failure_to_decrypt_is_one_reason() {
    use cbc::cipher::{BlockEncryptMut, KeyIvInit, block_padding::Pkcs7};
    let iv = [0x22u8; 16];
    let envelope = |wrapped: &[u8], ciphertext: &[u8]| {
        let data = EnvelopedData {
            version: CmsVersion::V0,
            originator_info: None,
            recip_infos: RecipientInfos(
                SetOfVec::try_from(vec![RecipientInfo::Ktri(KeyTransRecipientInfo {
                    version: CmsVersion::V0,
                    rid: RecipientIdentifier::IssuerAndSerialNumber(issuer_and_serial(
                        bob().cert(),
                    )),
                    key_enc_alg: AlgorithmIdentifierOwned {
                        oid: const_oid::ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.1"),
                        parameters: None,
                    },
                    enc_key: octets(wrapped),
                })])
                .unwrap(),
            ),
            encrypted_content: EncryptedContentInfo {
                content_type: const_oid::ObjectIdentifier::new_unwrap("1.2.840.113549.1.7.1"),
                content_enc_alg: AlgorithmIdentifierOwned {
                    oid: const_oid::ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.1.2"),
                    parameters: Some(Any::from_der(&octets(&iv).to_der().unwrap()).unwrap()),
                },
                encrypted_content: Some(octets(ciphertext)),
            },
            unprotected_attrs: None,
        };
        let der = ContentInfo {
            content_type: const_oid::ObjectIdentifier::new_unwrap("1.2.840.113549.1.7.3"),
            content: Any::from_der(&data.to_der().unwrap()).unwrap(),
        }
        .to_der()
        .unwrap();
        opened_by(
            &pkcs7_message(&head(), "enveloped-data", &der),
            &[bob()],
            &[],
        )
        .encryption
    };
    let public = rsa::RsaPublicKey::from_public_key_der_for_test(bob().cert());
    let wrap = |key: &[u8]| {
        public
            .encrypt(&mut rng(6), rsa::Pkcs1v15Encrypt, key)
            .unwrap()
    };
    let key = [0x11u8; 16];
    let good = cbc::Encryptor::<aes::Aes128>::new_from_slices(&key, &iv)
        .unwrap()
        .encrypt_padded_vec_mut::<Pkcs7>(INNER);
    // The key transport does not decrypt; the key is the wrong size; the padding does not decode.
    let cases = || {
        [
            envelope(&[7u8; 256], &good),
            envelope(&wrap(&[1u8; 7]), &good),
            envelope(&wrap(&key), &good[..good.len() - 1]),
        ]
    };
    for case in cases() {
        assert_eq!(
            case,
            Encryption::Unreadable {
                why: UnreadableReason::Damaged
            }
        );
    }
    // The stand-in for a key that does not unwrap is the same each time (implicit rejection), so
    // the same bad message fails the same way twice.
    assert_eq!(cases(), cases());
    assert_eq!(envelope(&wrap(&key), &good), Encryption::Decrypted);
}

/// `der` (a ContentInfo holding SignedData) with `signers` SignerInfos in all, the extra ones
/// carrying a damaged signature, and `certs` more certificates carried.
fn crowded(der: &[u8], signers: usize, certs: usize) -> Vec<u8> {
    use cms::cert::CertificateChoices;
    let info = ContentInfo::from_der(der).unwrap();
    let mut data: SignedData = info.content.decode_as().unwrap();
    let first = data.signer_infos.0.as_slice()[0].clone();
    let infos: Vec<SignerInfo> = std::iter::once(first.clone())
        .chain((1..signers).map(|i| SignerInfo {
            signature: octets(format!("damaged {i}").as_bytes()),
            ..first.clone()
        }))
        .collect();
    data.signer_infos = SignerInfos::try_from(infos).unwrap();
    let mut carried: Vec<CertificateChoices> = data.certificates.take().unwrap().0.into_vec();
    let CertificateChoices::Certificate(template) = carried[0].clone() else {
        panic!("a certificate");
    };
    carried.extend((0..certs).map(|i| {
        let mut other = template.clone();
        other.tbs_certificate.serial_number =
            x509_cert::serial_number::SerialNumber::from(10_000 + i as u32);
        CertificateChoices::Certificate(other)
    }));
    data.certificates = Some(CertificateSet::try_from(carried).unwrap());
    ContentInfo {
        content_type: const_oid::ObjectIdentifier::new_unwrap("1.2.840.113549.1.7.2"),
        content: Any::from_der(&data.to_der().unwrap()).unwrap(),
    }
    .to_der()
    .unwrap()
}

/// H3: what a message can make this crate do is bounded by what [`Limits`] says it may carry.
#[test]
fn many_signers_and_many_certificates_are_refused_before_the_work() {
    let one = signed_data(&alice(), INNER, true, false, now());
    let keys = Keys::new(&[], &[], &[], now());
    let open = |der: &[u8], limits: &Limits| {
        read::open_smime_with(&pkcs7_message(&head(), "signed-data", der), &keys, limits)
    };
    let limits = Limits::default();
    let refused = open(&crowded(&one, limits.max_signatures() + 1, 0), &limits).unwrap_err();
    assert_eq!(refused.kind(), ErrorKind::LimitExceeded(Limit::Signatures));
    // One over the bound is enough: a CertificateSet is sorted when built, in time quadratic
    // in its size, so a test of thousands spends minutes building its own input.
    let refused = open(&crowded(&one, 1, limits.max_items() + 1), &limits).unwrap_err();
    assert_eq!(refused.kind(), ErrorKind::LimitExceeded(Limit::Items));
    // The caller's own bound.
    let one_signer = Limits::default().with_max_signatures(1);
    let refused = open(&crowded(&one, 2, 0), &one_signer).unwrap_err();
    assert_eq!(refused.kind(), ErrorKind::LimitExceeded(Limit::Signatures));
    // At the bound it reads, and the good signer is the verdict beside the damaged ones: a
    // message is as good as its best signer.
    let anchors = anchors();
    let keys = Keys::new(&[], &[], &anchors, now());
    let at_bound = pkcs7_message(
        &head(),
        "signed-data",
        &crowded(&one, limits.max_signatures(), 0),
    );
    let opened = read::open_smime_with(&at_bound, &keys, &limits)
        .unwrap()
        .unwrap();
    assert!(
        matches!(opened.verification, Verification::Good { .. }),
        "{:?}",
        opened.verification
    );
    assert_eq!(opened.signer.unwrap().cert, alice().cert().clone());
}

/// M3: a signer whose RSA key is larger than the implementation reads is not a forger.
#[test]
fn an_rsa_key_past_the_allowed_size_is_unsupported_not_forged() {
    use x509_cert::builder::{Builder, CertificateBuilder, Profile};
    let modulus: Vec<u8> = std::iter::once(0xC1)
        .chain(std::iter::repeat_n(0x5B, 575))
        .collect();
    let public = rsa::pkcs1::RsaPublicKey {
        modulus: der::asn1::UintRef::new(&modulus).unwrap(),
        public_exponent: der::asn1::UintRef::new(&[1, 0, 1]).unwrap(),
    }
    .to_der()
    .unwrap();
    let spki = spki::SubjectPublicKeyInfoOwned {
        algorithm: AlgorithmIdentifierOwned {
            oid: const_oid::ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.1"),
            parameters: Some(Any::null()),
        },
        subject_public_key: der::asn1::BitString::from_bytes(&public).unwrap(),
    };
    let issuer = &pki().intermediate;
    let big = CertificateBuilder::new(
        Profile::Leaf {
            issuer: issuer.name.clone(),
            enable_key_agreement: false,
            enable_key_encipherment: true,
        },
        x509_cert::serial_number::SerialNumber::from(900u32),
        x509_cert::time::Validity::from_now(std::time::Duration::from_secs(86_400)).unwrap(),
        std::str::FromStr::from_str("CN=Big").unwrap(),
        spki,
        &issuer.key,
    )
    .unwrap()
    .build::<p256::ecdsa::DerSignature>()
    .unwrap();
    let big_der = big.to_der().unwrap();
    // Read as a certificate, it is too large, not unreadable.
    assert_eq!(
        Certificate::from_der(&big_der, &Limits::default())
            .unwrap_err()
            .kind(),
        ErrorKind::LimitExceeded(Limit::RsaBits)
    );

    let content = ContentInfo::from_der(&signed_data(&alice(), INNER, true, false, now())).unwrap();
    let mut data: SignedData = content.content.decode_as().unwrap();
    let mut infos = data.signer_infos.0.as_slice()[0].clone();
    infos.sid = SignerIdentifier::IssuerAndSerialNumber(cms::cert::IssuerAndSerialNumber {
        issuer: big.tbs_certificate.issuer.clone(),
        serial_number: big.tbs_certificate.serial_number.clone(),
    });
    data.signer_infos = SignerInfos::try_from(vec![infos]).unwrap();
    data.certificates = Some(
        CertificateSet::try_from(vec![cms::cert::CertificateChoices::Certificate(big)]).unwrap(),
    );
    let der = ContentInfo {
        content_type: const_oid::ObjectIdentifier::new_unwrap("1.2.840.113549.1.7.2"),
        content: Any::from_der(&data.to_der().unwrap()).unwrap(),
    }
    .to_der()
    .unwrap();
    let opened = opened_by(
        &pkcs7_message(&head(), "signed-data", &der),
        &[],
        &anchors(),
    );
    assert!(
        matches!(
            opened.verification,
            Verification::Bad {
                why: BadSignature::Unsupported { .. },
                ..
            }
        ),
        "{:?}",
        opened.verification
    );
}

/// M4: a `multipart/signed` has two parts; with a third, readers that take the first two and
/// readers that take the last two would verify different bytes.
#[test]
fn a_multipart_signed_with_three_parts_is_refused() {
    let raw = String::from_utf8(signed_by_alice()).unwrap();
    let boundary = raw
        .split("boundary=\"")
        .nth(1)
        .and_then(|rest| rest.split('"').next())
        .unwrap()
        .to_owned();
    let closing = format!("--{boundary}--");
    let three = raw.replacen(
        &closing,
        &format!("--{boundary}\r\nContent-Type: text/plain\r\n\r\nA third part.\r\n{closing}"),
        1,
    );
    assert_ne!(three, raw);
    let refused = read::open_smime_with(
        three.as_bytes(),
        &Keys::new(&[], &[], &[], now()),
        &Limits::default(),
    )
    .unwrap_err();
    assert_eq!(
        refused.kind(),
        ErrorKind::Malformed(email_crypto::Format::Smime)
    );
}

/// M6: two `From` fields are two answers to who sent it; `mail-parser` takes the last, others the
/// first.
#[test]
fn a_message_with_two_from_fields_is_refused() {
    let raw = signed_by_alice();
    let two = [&b"From: Mallory <mallory@evil.test>\r\n"[..], &raw[..]].concat();
    let refused = read::open_smime_with(
        &two,
        &Keys::new(&[], &[], &anchors(), now()),
        &Limits::default(),
    )
    .unwrap_err();
    assert_eq!(
        refused.kind(),
        ErrorKind::Malformed(email_crypto::Format::Smime)
    );
    // Not one that carries no S/MIME.
    let plain = b"From: a@example.test\r\nFrom: b@example.test\r\n\r\nhi\r\n";
    assert!(
        read::open_smime_with(plain, &Keys::new(&[], &[], &[], now()), &Limits::default())
            .unwrap()
            .is_none()
    );
}

/// A `From` with several mailboxes is as good as its least named: the certificate names all of
/// them or the signature is not for the sender.
#[test]
fn a_certificate_must_name_every_mailbox_of_the_from() {
    let both = format!("From: Alice <{ALICE}>, Bob <{BOB}>\r\nTo: x@example.test\r\n");
    let opened = opened_by(&opaque_signed(&both, INNER), &[], &anchors());
    let Verification::InvalidCertificate { problems, .. } = &opened.verification else {
        panic!("{:?}", opened.verification);
    };
    assert_eq!(
        problems,
        &[CertificateProblem::NotFrom {
            from: BOB.to_owned()
        }]
    );
}

/// M1: an intermediate this crate cannot fully judge, or one that is not for mail, vouches for
/// nothing.
#[test]
fn an_intermediate_with_a_critical_extension_or_the_wrong_purpose_is_untrusted() {
    let root = &pki().root;
    // (label, critical name constraints, extended key usage, is it believed)
    let cases = [
        ("Critical", true, None, false),
        ("Server", false, Some(vec![SERVER_AUTH]), false),
        ("Mail", false, Some(vec![EMAIL_PROTECTION]), true),
        ("Plain", false, None, true),
    ];
    for (at, (label, critical, purposes, believed)) in cases.into_iter().enumerate() {
        let ca = limited_authority(
            root,
            label,
            40 + at as u32,
            400 + at as u64,
            critical,
            purposes,
        );
        let chain = vec![ca.cert.clone(), root.cert.clone()];
        let (carol, verification) = verdict_for_carol(&ca, chain, &anchors());
        if believed {
            assert!(
                matches!(verification, Verification::Good { .. }),
                "{label}: {verification:?}"
            );
        } else {
            assert_eq!(verification, untrusted(&carol), "{label}");
        }
    }
}

/// M1: a certificate that states its signature algorithm one way in the signed part and another
/// outside it is not an issuer's work.
#[test]
fn a_certificate_whose_two_signature_algorithms_differ_is_not_believed() {
    let mut mutated = x509_cert::Certificate::from_der(pki().intermediate.cert.as_der()).unwrap();
    mutated.signature_algorithm = AlgorithmIdentifierOwned {
        oid: const_oid::ObjectIdentifier::new_unwrap("1.2.840.10045.4.3.3"),
        parameters: None,
    };
    let mutated = Certificate::try_from(mutated.to_der().unwrap().as_slice()).unwrap();
    let alice = alice();
    let carol = Identity::new(
        alice.key().clone(),
        alice.cert().clone(),
        vec![mutated, pki().root.cert.clone()],
    )
    .unwrap();
    let raw = sealed(Op::Sign, Some(&carol), &[], &message(ALICE, BOB, DATE));
    let opened = opened_by(&raw, &[], &anchors());
    assert_eq!(opened.verification, untrusted(&carol));
}
