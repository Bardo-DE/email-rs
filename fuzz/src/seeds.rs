//! Valid inputs for the crypto targets, made with the fixtures' own keys.
//!
//! A fuzzer that starts from garbage rarely gets a signature to check or a message to decrypt:
//! these are the well-formed messages, keys, certificates and files that the corpus's hostile
//! ones are bent from. They cannot be written by hand, so `fuzz/tests/corpus.rs` has an ignored
//! test that writes them into `fuzz/corpus`; the files are then committed like the rest.

use crate::crypto::{ALICE, BOB, PASSWORD, fixtures};
use email_crypto::openpgp::autocrypt::{Header, PreferEncrypt};
use email_crypto::openpgp::{self, Unlocking};
use email_crypto::rand::SeedableRng;
use email_crypto::rand::rngs::StdRng;
use email_crypto::smime;
use email_crypto::testing::bimi::{LOGO, Mark, pem};
use email_crypto::testing::smime::{DATE, message, now};

/// One seed: the target it is for, its file name, and its bytes.
pub struct Seed {
    pub target: &'static str,
    pub name: &'static str,
    pub bytes: Vec<u8>,
}

fn seed(target: &'static str, name: &'static str, bytes: impl Into<Vec<u8>>) -> Seed {
    Seed {
        target,
        name,
        bytes: bytes.into(),
    }
}

/// Every seed, in the order they are written.
///
/// # Panics
///
/// When a fixture cannot be sealed, which is a bug in the crate under test.
#[must_use]
pub fn all() -> Vec<Seed> {
    let fixtures = fixtures();
    let rng = |seed: u64| StdRng::seed_from_u64(seed);
    let now = now();
    let raw = message(ALICE, BOB, DATE);
    let options = smime::Options::default();
    let [alice, bob] = &fixtures.smime_identities[..] else {
        unreachable!("two identities");
    };

    let pgp_options = openpgp::Options::default();
    let signer = Unlocking::new(fixtures.pgp_alice.clone(), "");
    let to_bob = [fixtures.pgp_bob.public()];
    let autocrypt = Header::new(ALICE, PreferEncrypt::Mutual, fixtures.pgp_alice.public())
        .to_field()
        .expect("an Autocrypt field");

    vec![
        seed(
            "crypto_smime",
            "valid-smime-signed.eml",
            smime::sign(&raw, alice, now, &options, &mut rng(7)).expect("signed"),
        ),
        seed(
            "crypto_smime",
            "valid-smime-encrypted.eml",
            smime::encrypt(&raw, &[bob.cert().clone()], now, &options, &mut rng(8))
                .expect("encrypted"),
        ),
        seed(
            "crypto_smime",
            "valid-smime-signed-and-encrypted.eml",
            smime::sign_and_encrypt(
                &raw,
                alice,
                &[bob.cert().clone()],
                now,
                &options,
                &mut rng(9),
            )
            .expect("signed and encrypted"),
        ),
        seed(
            "crypto_openpgp",
            "valid-pgp-signed.eml",
            openpgp::sign(&raw, &signer, now, &pgp_options, &mut rng(10)).expect("signed"),
        ),
        seed(
            "crypto_openpgp",
            "valid-pgp-encrypted.eml",
            openpgp::encrypt(&raw, &to_bob, now, &pgp_options, &mut rng(11)).expect("encrypted"),
        ),
        seed(
            "crypto_openpgp",
            "valid-pgp-signed-and-encrypted.eml",
            openpgp::sign_and_encrypt(&raw, &signer, &to_bob, now, &pgp_options, &mut rng(12))
                .expect("signed and encrypted"),
        ),
        seed(
            "crypto_openpgp",
            "valid-autocrypt-header.eml",
            [autocrypt.as_slice(), raw.as_slice()].concat(),
        ),
        seed(
            "crypto_keys",
            "valid-pgp-public.asc",
            fixtures
                .pgp_alice
                .public()
                .to_armored_string()
                .expect("armored"),
        ),
        seed(
            "crypto_keys",
            "valid-pgp-secret.asc",
            fixtures
                .pgp_alice
                .to_armored_string()
                .expect("armored")
                .as_bytes(),
        ),
        seed(
            "crypto_keys",
            "valid-pgp-public.bin",
            fixtures.pgp_alice.public().to_bytes().expect("serialized"),
        ),
        seed(
            "crypto_keys",
            "valid-cert.pem",
            alice.cert().to_pem().expect("PEM"),
        ),
        seed("crypto_keys", "valid-cert.der", alice.cert().as_der()),
        seed(
            "crypto_keys",
            "valid-pkcs8.pem",
            alice.key().to_pkcs8_pem().expect("PEM").as_bytes(),
        ),
        seed(
            "crypto_keys",
            "valid-pkcs8.der",
            alice.key().to_pkcs8_der().expect("DER").to_vec(),
        ),
        seed(
            "crypto_keys",
            "valid-pkcs12.p12",
            alice.to_pkcs12(PASSWORD, &mut rng(13)).expect("PKCS#12"),
        ),
        seed(
            "crypto_keys",
            "valid-mark-certificate.pem",
            pem(
                &fixtures.mark_authority,
                &Mark::new(&["brand.example"], LOGO.as_bytes()),
            ),
        ),
    ]
}
