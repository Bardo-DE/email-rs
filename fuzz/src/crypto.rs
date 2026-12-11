//! `email-crypto`: S/MIME and OpenPGP messages, key and certificate files, PKCS#12, and mark
//! certificates.
//!
//! The keys these targets open messages with are fixed and made once: the same two people the
//! crate's own tests use, so a message `seeds` sealed to one of them opens, and a mutation of it
//! reaches the checks behind decryption and verification.

use email_crypto::mail_parser::MessageParser;
use email_crypto::openpgp::autocrypt::Header;
use email_crypto::openpgp::{self, PublicKey, SecretKey, Transferable, Unlocking};
use email_crypto::rand::SeedableRng;
use email_crypto::rand::rngs::StdRng;
use email_crypto::smime::{self, Certificate, Identity, PrivateKey};
use email_crypto::testing::bimi as mark_fixtures;
use email_crypto::testing::smime::{Person, identity, now, pki};
use email_crypto::vmc::{self, MarkProblem};
use email_crypto::{Error, ErrorKind, Format, Limit, Limits};
use std::sync::OnceLock;
use std::time::Duration;

/// The people the fixtures are made for: the addresses the crate's own tests use.
pub(crate) const ALICE: &str = "alice@example.test";
pub(crate) const BOB: &str = "bob@example.test";

/// The password of the PKCS#12 files `seeds` writes, and the one `crypto_keys` tries.
pub(crate) const PASSWORD: &str = "fuzz";

/// The keys and certificates every target opens messages with.
pub(crate) struct Fixtures {
    pub(crate) smime_identities: Vec<Identity>,
    pub(crate) smime_certs: Vec<Certificate>,
    pub(crate) smime_anchors: Vec<Certificate>,
    pub(crate) pgp_alice: SecretKey,
    pub(crate) pgp_bob: SecretKey,
    pub(crate) mark_authority: mark_fixtures::Authority,
}

/// Made once: two RSA keys and two OpenPGP keys take longer than a fuzz iteration.
pub(crate) fn fixtures() -> &'static Fixtures {
    static BUILT: OnceLock<Fixtures> = OnceLock::new();
    BUILT.get_or_init(|| {
        let pgp = |address: &str, seed: u64| {
            openpgp::generate(
                &format!("Fuzz <{address}>"),
                now(),
                &mut StdRng::seed_from_u64(seed),
            )
            .expect("an OpenPGP key")
        };
        Fixtures {
            smime_identities: vec![
                identity(pki(), &Person::new("Alice", &[ALICE], 10, 1001)),
                identity(pki(), &Person::new("Bob", &[BOB], 11, 1002)),
            ],
            smime_certs: vec![pki().intermediate.cert.clone()],
            smime_anchors: vec![pki().root.cert.clone()],
            pgp_alice: pgp(ALICE, 1),
            pgp_bob: pgp(BOB, 2),
            mark_authority: mark_fixtures::authority("Example", 10),
        }
    })
}

/// The default limits (with a key derivation bound that keeps one PKCS#12 file from taking
/// seconds of a fuzzing run: a file that asks for more is a `KdfIterations` refusal, which is
/// asserted), and small ones.
fn limits() -> [Limits; 2] {
    [
        Limits::default().with_max_kdf_iterations(500_000),
        Limits::default()
            .with_max_input(2048)
            .with_max_output(4096)
            .with_max_parts(4)
            .with_max_items(2)
            .with_rsa_bits(2048, 2048)
            .with_max_nodes(64)
            .with_max_kdf_iterations(1_000),
    ]
}

/// Panics unless `error` is a refusal the docs of the function name: of one of `formats`, or a
/// limit among `limits`.
#[track_caller]
fn assert_documented(error: &Error, formats: &[Format], limits: &[Limit]) {
    let documented = match error.kind() {
        ErrorKind::Malformed(format) | ErrorKind::Unsupported(format) => formats.contains(&format),
        ErrorKind::LimitExceeded(limit) => limits.contains(&limit),
        _ => false,
    };
    assert!(
        documented,
        "an error the docs do not name: {error:?}: {error}"
    );
}

/// Panics unless an input past `max_input` was refused as exactly that, and a limit that names
/// the input was only given for one.
#[track_caller]
fn assert_input_limit(error: &Error, oversize: bool) {
    if oversize {
        assert_eq!(
            error.kind(),
            ErrorKind::LimitExceeded(Limit::Input),
            "an input past max_input"
        );
    }
}

/// What opening or listing the recipients of a message must be when the message is past
/// `max_input`: refused, as that.
#[track_caller]
fn assert_not_oversize<T>(read: &Result<T, Error>, oversize: bool) {
    if read.is_ok() {
        assert!(!oversize, "a message past max_input was read");
    }
}

/// S/MIME messages through `recipients` and `open`, with the default limits and small ones, and
/// with the deprecated algorithms refused and allowed.
///
/// Asserts that a message past `max_input` is refused as that, that every refusal is one the
/// docs name (a limit of `Input`, `Parts`, `Nodes` or `Output`, or malformed S/MIME), that
/// decrypted content is within `max_output`, and that every verdict prints.
pub fn crypto_smime(data: &[u8]) {
    let Some(message) = MessageParser::new().parse(data) else {
        return;
    };
    let root = message.root();
    let fixtures = fixtures();
    for limits in limits() {
        let oversize = root.raw().len() > limits.max_input();
        let read = smime::recipients(root, &limits);
        assert_not_oversize(&read, oversize);
        match &read {
            Ok(ids) => ids.iter().flatten().for_each(|id| {
                std::hint::black_box((id.to_string(), id.identifies(&fixtures.smime_certs[0])));
            }),
            Err(error) => {
                assert_documented(
                    error,
                    &[Format::Smime],
                    &[Limit::Input, Limit::Parts, Limit::Nodes],
                );
                assert_input_limit(error, oversize);
            }
        }
        for deprecated in [false, true] {
            let keys = smime::Keys::new(
                &fixtures.smime_identities,
                &fixtures.smime_certs,
                &fixtures.smime_anchors,
                now(),
            )
            .with_allow_deprecated(deprecated);
            let opened = smime::open(root, &keys, &limits);
            assert_not_oversize(&opened, oversize);
            match opened {
                Ok(Some(opened)) => {
                    if matches!(
                        opened.encryption,
                        smime::Encryption::Decrypted | smime::Encryption::DecryptedAuthenticated
                    ) {
                        // The decrypted content, under the outer header.
                        assert!(
                            opened.message.len() <= limits.max_output().saturating_add(data.len()),
                            "{} bytes decrypted, max_output {}",
                            opened.message.len(),
                            limits.max_output()
                        );
                    }
                    assert!(!opened.verification.to_string().is_empty());
                    assert!(!opened.encryption.to_string().is_empty());
                }
                Ok(None) => {}
                Err(error) => {
                    assert_documented(
                        &error,
                        &[Format::Smime],
                        &[Limit::Input, Limit::Parts, Limit::Nodes, Limit::Output],
                    );
                    assert_input_limit(&error, oversize);
                }
            }
        }
    }
}

/// OpenPGP messages through `recipients`, `open` and the Autocrypt header reader, with the
/// default limits and small ones; the Autocrypt key a message carries is also tried as a
/// signer's key.
///
/// Asserts that a message past `max_input` is refused as that, that every refusal is one the
/// docs name (a limit of `Input`, `Parts`, `Output` or `RsaBits`, or malformed OpenPGP), that
/// decrypted content is within `max_output`, that every verdict prints, and what an Autocrypt
/// header is: for the `From` address, with the address in lower case.
pub fn crypto_openpgp(data: &[u8]) {
    let Some(message) = MessageParser::new().parse(data) else {
        return;
    };
    let root = message.root();
    let from = message
        .from()
        .and_then(|from| from.first())
        .and_then(|mailbox| mailbox.address())
        .unwrap_or(ALICE);
    for limits in limits() {
        let oversize = root.raw().len() > limits.max_input();
        let header = Header::from_message(root.headers(), from, &limits);
        if let Some(header) = &header {
            assert!(
                header.addr.eq_ignore_ascii_case(from.trim()),
                "{:?} is not for {from:?}",
                header.addr
            );
            assert!(
                !header.addr.bytes().any(|b| b.is_ascii_uppercase()),
                "{:?} is not lower case",
                header.addr
            );
            // What was read passed the address check writing does: it writes back.
            assert!(
                header.to_field().is_ok(),
                "{:?} does not write",
                header.addr
            );
            assert!(
                header.to_gossip_field().is_ok(),
                "{:?} does not write as gossip",
                header.addr
            );
        }
        let read = openpgp::recipients(root, &limits);
        assert_not_oversize(&read, oversize);
        if let Err(error) = &read {
            assert_documented(error, &[Format::OpenPgp], &[Limit::Input, Limit::Parts]);
            assert_input_limit(error, oversize);
        }
        let extra = header.map(|header| header.key);
        for keys in openpgp_keys(extra) {
            let opened = openpgp::open(root, &keys, &limits);
            assert_not_oversize(&opened, oversize);
            match opened {
                Ok(Some(opened)) => {
                    if matches!(opened.encryption, openpgp::Encryption::Decrypted) {
                        assert!(
                            opened.message.len() <= limits.max_output().saturating_add(data.len()),
                            "{} bytes decrypted, max_output {}",
                            opened.message.len(),
                            limits.max_output()
                        );
                    }
                    assert!(!opened.verification.to_string().is_empty());
                    assert!(!opened.encryption.to_string().is_empty());
                }
                Ok(None) => {}
                Err(error) => {
                    assert_documented(
                        &error,
                        &[Format::OpenPgp],
                        &[Limit::Input, Limit::Parts, Limit::Output, Limit::RsaBits],
                    );
                    assert_input_limit(&error, oversize);
                }
            }
        }
    }
}

/// The keys to open with: both fixtures' (the message's own Autocrypt key as well, to verify
/// with), and none at all (every encrypted message `CannotDecrypt`).
fn openpgp_keys(extra: Option<PublicKey>) -> [openpgp::Keys; 2] {
    let fixtures = fixtures();
    let public = [fixtures.pgp_alice.public(), fixtures.pgp_bob.public()]
        .into_iter()
        .chain(extra)
        .collect();
    let secret = vec![
        Unlocking::new(fixtures.pgp_alice.clone(), ""),
        Unlocking::new(fixtures.pgp_bob.clone(), ""),
    ];
    [
        openpgp::Keys::new(public, secret, now()),
        openpgp::Keys::new(Vec::new(), Vec::new(), now()),
    ]
}

/// Key, certificate, PKCS#12 and mark certificate files: `openpgp::read_keys`,
/// `smime::read_certs`, `PrivateKey::from_pkcs8_*`, `Identity::from_pkcs12` and `vmc::verify` on
/// the same bytes, with the default limits and small ones.
///
/// Asserts that a file past `max_input` is refused as that, that every refusal is one the docs
/// of the function name, that what is read is within `max_items`, that a certificate holds the
/// bytes it was read from, that a public key and a certificate read back from what they write,
/// and that a mark certificate check fails only as a `MarkCertificate` and returns at most
/// `MAX_SVG` bytes.
pub fn crypto_keys(data: &[u8]) {
    for (at, limits) in limits().into_iter().enumerate() {
        // The round trips cost a second parse each: the first limits are enough for them.
        let deep = at == 0;
        let oversize = data.len() > limits.max_input();
        check_openpgp_keys(data, &limits, oversize, deep);
        check_certificates(data, &limits, oversize, deep);
        check_private_keys(data, &limits, oversize, deep);
        check_pkcs12(data, &limits, oversize);
    }
    check_mark_certificate(data);
}

fn check_openpgp_keys(data: &[u8], limits: &Limits, oversize: bool, deep: bool) {
    let read = openpgp::read_keys(data, limits);
    assert_not_oversize(&read, oversize);
    let keys = match read {
        Ok(keys) => keys,
        Err(error) => {
            assert_documented(
                &error,
                &[Format::OpenPgp],
                &[Limit::Input, Limit::Items, Limit::RsaBits],
            );
            assert_input_limit(&error, oversize);
            return;
        }
    };
    assert!(
        !keys.is_empty() && keys.len() <= limits.max_items(),
        "{} keys, max_items {}",
        keys.len(),
        limits.max_items()
    );
    for key in &keys {
        match key {
            Transferable::Public(public) => touch_public_key(public, deep),
            Transferable::Secret(secret) => {
                std::hint::black_box(secret.is_locked());
                touch_public_key(&secret.public(), deep);
            }
            _ => {}
        }
    }
    if let Ok(first) = PublicKey::from_bytes(data, limits) {
        assert!(keys.iter().any(|key| match key {
            Transferable::Public(public) => public.fingerprint() == first.fingerprint(),
            Transferable::Secret(secret) => secret.fingerprint() == first.fingerprint(),
            _ => true,
        }));
    }
}

fn touch_public_key(key: &PublicKey, deep: bool) {
    assert!(!key.key_ids().is_empty());
    std::hint::black_box((
        key.user_ids(),
        key.emails(),
        key.created_at(),
        key.expires_at(),
    ));
    std::hint::black_box((key.is_revoked(), key.can_encrypt_at(now())));
    // "The transferable public key, binary: what a key store keeps": what it writes reads back
    // as the same key. Inferred from that sentence.
    if let (true, Ok(bytes)) = (deep, key.to_bytes()) {
        let again = PublicKey::from_bytes(&bytes, &Limits::default())
            .expect("a key that was written reads back");
        assert_eq!(again.fingerprint(), key.fingerprint());
    }
}

fn check_certificates(data: &[u8], limits: &Limits, oversize: bool, deep: bool) {
    let read = smime::read_certs(data, limits);
    assert_not_oversize(&read, oversize);
    match read {
        Ok(certs) => {
            assert!(!certs.is_empty(), "no certificate and no error");
            assert!(
                certs.len() <= limits.max_items().max(1),
                "{} certificates, max_items {}",
                certs.len(),
                limits.max_items()
            );
            certs.iter().for_each(|cert| touch_certificate(cert, deep));
        }
        Err(error) => {
            assert_documented(
                &error,
                &[Format::Smime],
                &[Limit::Input, Limit::Items, Limit::RsaBits],
            );
            assert_input_limit(&error, oversize);
        }
    }
    match Certificate::from_der(data, limits) {
        // "with the exact bytes it was read from"
        Ok(cert) => assert_eq!(
            cert.as_der(),
            data,
            "a certificate is not the bytes it came from"
        ),
        Err(error) => {
            assert_documented(&error, &[Format::Smime], &[Limit::Input, Limit::RsaBits]);
            assert_input_limit(&error, oversize);
        }
    }
}

fn touch_certificate(cert: &Certificate, deep: bool) {
    std::hint::black_box((cert.subject(), cert.issuer(), cert.serial(), cert.emails()));
    std::hint::black_box((cert.not_before(), cert.not_after(), cert.can_encrypt()));
    std::hint::black_box(cert.is_for("alice@example.test"));
    assert!(!cert.fingerprint().to_string().is_empty());
    // The doc example of `read_certs`: a certificate written as PEM reads back as itself.
    if let (true, Ok(pem)) = (deep, cert.to_pem()) {
        let again = smime::read_certs(pem.as_bytes(), &Limits::default())
            .expect("a certificate that was written reads back");
        assert_eq!(again, std::slice::from_ref(cert));
    }
}

fn check_private_keys(data: &[u8], limits: &Limits, oversize: bool, deep: bool) {
    let text = String::from_utf8_lossy(data);
    // `from_pkcs8_pem` takes the text, which is `data` only when it is UTF-8: only then is a
    // size refusal about the same length.
    let same_length = std::str::from_utf8(data).is_ok();
    let reads = [
        (PrivateKey::from_pkcs8_der(data, limits), true),
        (PrivateKey::from_pkcs8_pem(&text, limits), same_length),
    ];
    for (read, sized) in reads {
        match read {
            Ok(key) => {
                assert!(!oversize, "a key past max_input was read");
                let algorithm = key.algorithm().to_string();
                if let (true, Ok(der)) = (deep, key.to_pkcs8_der()) {
                    let again = PrivateKey::from_pkcs8_der(&der, &Limits::default())
                        .expect("a key that was written reads back");
                    assert_eq!(again.algorithm().to_string(), algorithm);
                }
            }
            Err(error) => {
                assert_documented(&error, &[Format::Smime], &[Limit::Input, Limit::RsaBits]);
                if sized {
                    assert_input_limit(&error, oversize);
                }
            }
        }
    }
}

fn check_pkcs12(data: &[u8], limits: &Limits, oversize: bool) {
    for password in [PASSWORD, ""] {
        let read = Identity::from_pkcs12(data, password, limits);
        assert_not_oversize(&read, oversize);
        match read {
            Ok(identity) => {
                assert!(
                    identity.chain().len() <= limits.max_items(),
                    "{} certificates in a chain, max_items {}",
                    identity.chain().len(),
                    limits.max_items()
                );
                std::hint::black_box((identity.cert().subject(), identity.key().algorithm()));
            }
            Err(error) => {
                let documented = match error.kind() {
                    ErrorKind::WrongPassword | ErrorKind::KeyCertMismatch => true,
                    ErrorKind::Malformed(format) | ErrorKind::Unsupported(format) => {
                        matches!(format, Format::Pkcs12 | Format::Smime)
                    }
                    ErrorKind::LimitExceeded(limit) => [
                        Limit::Input,
                        Limit::Items,
                        Limit::Nodes,
                        Limit::KdfIterations,
                        Limit::RsaBits,
                    ]
                    .contains(&limit),
                    _ => false,
                };
                assert!(
                    documented,
                    "an error the docs do not name: {error:?}: {error}"
                );
                assert_input_limit(&error, oversize);
            }
        }
    }
}

fn check_mark_certificate(data: &[u8]) {
    let fixtures = fixtures();
    let carried = smime::read_certs(data, &Limits::default()).unwrap_or_default();
    // The certificates the file itself carries are also trust anchors, so a file that vouches
    // for itself reaches the checks that come after the chain; and the instant is the first
    // one's first day, so its dates do not stop it earlier.
    let anchors: Vec<Certificate> = std::iter::once(fixtures.mark_authority.root.clone())
        .chain(carried.iter().cloned())
        .collect();
    let at = carried.first().map_or_else(mark_fixtures::now, |leaf| {
        let from = leaf.not_before();
        from.checked_add(Duration::from_secs(86_400))
            .unwrap_or(from)
    });
    for domain in ["brand.example", "example.test"] {
        match vmc::verify(data, domain, &anchors, at) {
            Ok(svg) => assert!(svg.len() <= vmc::MAX_SVG, "{} bytes of SVG", svg.len()),
            Err(error) => {
                assert!(
                    matches!(error.kind(), ErrorKind::MarkCertificate(_)),
                    "{error:?}: {error}"
                );
                if data.len() > vmc::MAX_PEM {
                    assert_eq!(
                        error.kind(),
                        ErrorKind::MarkCertificate(MarkProblem::Unreadable)
                    );
                }
            }
        }
    }
    if let Some(svg) = vmc::svg_bytes(data) {
        assert!(svg.len() <= vmc::MAX_SVG);
    }
    std::hint::black_box(vmc::same_logo(data, data));
}
