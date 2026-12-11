//! Web Key Directory (draft-koch-openpgp-webkey-service): where an address's domain publishes
//! the address's key, over HTTPS.
//!
//! Two places to look. The advanced method asks a host of its own,
//! `openpgpkey.<domain>`, under `/.well-known/openpgpkey/<domain>/hu/<hash>`; the direct method
//! asks the domain itself under `/.well-known/openpgpkey/hu/<hash>`. `<hash>` is the z-base-32
//! encoding of the SHA-1 of the address's local part, lower-cased. The fetching is
//! the caller's; this is only where to fetch from, and what the answer means.

use super::keys::{PublicKey, Transferable, read_keys};
use crate::{Error, Limits};
use sha1::{Digest, Sha1};
use std::str::FromStr;
use std::time::SystemTime;

/// The two URLs to try for one address, advanced method first.
///
/// Made from an address with [`FromStr`]; read with the methods. The hash in them is the
/// z-base-32 encoding of the SHA-1 of the lower-cased local part (draft-koch-openpgp-webkey-service
/// section 3.1); the crate fetches nothing.
///
/// # Examples
///
/// ```
/// # #[cfg(feature = "openpgp")]
/// # fn main() -> email_crypto::Result<()> {
/// use email_crypto::openpgp::wkd::Urls;
///
/// let urls: Urls = "Joe.Doe@Example.ORG".parse()?;
/// assert_eq!(urls.advanced_host(), "openpgpkey.example.org");
/// assert_eq!(
///     urls.direct(),
///     "https://example.org/.well-known/openpgpkey/hu/iy9q119eutrkn8s1mk4r39qejnbu3n5q?l=Joe.Doe"
/// );
/// # Ok(())
/// # }
/// # #[cfg(not(feature = "openpgp"))]
/// # fn main() {}
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct Urls {
    advanced: String,
    direct: String,
    advanced_host: String,
    direct_host: String,
}

impl Urls {
    /// `https://openpgpkey.<domain>/.well-known/openpgpkey/<domain>/hu/<hash>?l=<local>`
    #[must_use]
    pub fn advanced(&self) -> &str {
        &self.advanced
    }

    /// `https://<domain>/.well-known/openpgpkey/hu/<hash>?l=<local>`
    #[must_use]
    pub fn direct(&self) -> &str {
        &self.direct
    }

    /// The host the advanced method asks: `openpgpkey.<domain>`.
    #[must_use]
    pub fn advanced_host(&self) -> &str {
        &self.advanced_host
    }

    /// The host the direct method asks: the domain.
    #[must_use]
    pub fn direct_host(&self) -> &str {
        &self.direct_host
    }
}

impl FromStr for Urls {
    type Err = Error;

    /// Where `address`'s key would be published. An error for something that is not an address.
    ///
    /// The domain is lower-cased, and must be plain DNS labels (RFC 1035 section 2.3.1) with at
    /// least two of them — an address naming an IP literal or carrying characters a host name
    /// cannot is not one to go asking the web about.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::Malformed`](crate::ErrorKind::Malformed) with
    /// [`Format::OpenPgp`](crate::Format) when `address` has no `@`, an empty local part, or a
    /// domain that is not at least two plain DNS labels.
    fn from_str(address: &str) -> Result<Urls, Error> {
        let (local, domain) = address
            .trim()
            .rsplit_once('@')
            .ok_or_else(|| Error::openpgp("an address has an @"))?;
        let domain = domain.to_ascii_lowercase();
        if local.is_empty() || !is_domain(&domain) || !domain.contains('.') {
            return Err(Error::openpgp(
                "an address needs a local part and a domain of at least two DNS labels",
            ));
        }
        let hash = zbase32(&Sha1::digest(local.to_lowercase().as_bytes()));
        let query = percent(local);
        Ok(Urls {
            advanced: format!(
                "https://openpgpkey.{domain}/.well-known/openpgpkey/{domain}/hu/{hash}?l={query}"
            ),
            direct: format!("https://{domain}/.well-known/openpgpkey/hu/{hash}?l={query}"),
            advanced_host: format!("openpgpkey.{domain}"),
            direct_host: domain,
        })
    }
}

/// Whether `name` is a DNS host name by the letters-digits-hyphen rule (RFC 1123 section 2.1):
/// at most 253 bytes in all, labels of 1 to 63 letters, digits and hyphens, none starting or
/// ending with a hyphen, and a last label that is not all digits (RFC 3696 section 2), which
/// is what keeps an IPv4 address out.
fn is_domain(name: &str) -> bool {
    if name.is_empty() || name.len() > 253 {
        return false;
    }
    let label = |label: &str| {
        (1..=63).contains(&label.len())
            && label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
            && !label.starts_with('-')
            && !label.ends_with('-')
    };
    name.split('.').all(label)
        && name
            .rsplit('.')
            .next()
            .is_some_and(|tld| !tld.bytes().all(|b| b.is_ascii_digit()))
}

/// The key a Web Key Directory answered with, for `address`, at `now`.
///
/// The answer is binary and may hold several keys; only one with a user id for `address` is
/// the address's (the draft's §3.1 says the reader must check). `None` when none is. A user id
/// the key's own newest certification no longer stands for does not count: one that was revoked
/// (a certification revocation as new as the certification), or whose certification expired
/// by `now`. Within `limits`: the answer comes from a stranger's web server.
///
/// The address is compared as it is written: a domain in an internationalized form
/// (non-ASCII) is not matched, nor looked up by [`Urls`], which takes only plain DNS labels. The
/// caller converts it to its ASCII form (RFC 5891) first, if it wants one looked up.
///
/// The answer is read with [`read_keys`], so a key whose self-signatures do not bind it, an answer
/// past `limits`, and bytes that hold no key all give `None`, as does a key none of whose user
/// ids names `address`. A secret key in the answer is taken as its public half.
///
/// # Examples
///
/// ```
/// # #[cfg(feature = "openpgp")]
/// # fn main() -> email_crypto::Result<()> {
/// use email_crypto::openpgp::{self, wkd};
/// use email_crypto::rand::rngs::OsRng;
/// use email_crypto::Limits;
/// use std::time::SystemTime;
///
/// let key = openpgp::generate("Ada <ada@example.org>", SystemTime::now(), &mut OsRng)?;
/// let body = key.public().to_bytes()?;
/// let now = SystemTime::now();
/// let found = wkd::key_for_address(&body, "ADA@example.org", now, &Limits::default());
/// assert_eq!(found.map(|key| key.fingerprint()), Some(key.fingerprint()));
/// assert!(wkd::key_for_address(&body, "eve@example.org", now, &Limits::default()).is_none());
/// # Ok(())
/// # }
/// # #[cfg(not(feature = "openpgp"))]
/// # fn main() {}
/// ```
#[must_use]
pub fn key_for_address(
    body: &[u8],
    address: &str,
    now: SystemTime,
    limits: &Limits,
) -> Option<PublicKey> {
    let address = address.trim().to_ascii_lowercase();
    read_keys(body, limits)
        .ok()?
        .into_iter()
        .map(|key| match key {
            Transferable::Public(key) => *key,
            // A directory serving secret keys is badly broken; the public half is all that is
            // taken from it.
            Transferable::Secret(secret) => secret.public(),
        })
        .find(|key| key.emails_at(now).contains(&address))
}

/// z-base-32 (Zooko's human-oriented base-32), as the draft uses it: no padding.
fn zbase32(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 32] = b"ybndrfg8ejkmcpqxot1uwisza345h769";
    // Group `n` is the five bits that start at bit `5n` of the bytes, the last one padded with
    // zeros: read from the two bytes that hold it.
    (0..(bytes.len() * 8).div_ceil(5))
        .filter_map(|group| {
            let bit = group * 5;
            let at = bit / 8;
            let window = (u16::from(*bytes.get(at)?) << 8)
                | bytes.get(at + 1).map_or(0, |&byte| u16::from(byte));
            let index = (window >> (11 - bit % 8)) & 31;
            ALPHABET.get(usize::from(index)).map(|&b| char::from(b))
        })
        .collect()
}

/// RFC 3986's unreserved set stays as it is; every other byte is escaped.
const UNRESERVED: &percent_encoding::AsciiSet = &percent_encoding::NON_ALPHANUMERIC
    .remove(b'-')
    .remove(b'.')
    .remove(b'_')
    .remove(b'~');

/// The local part as a query value: every byte outside RFC 3986's unreserved set escaped.
fn percent(text: &str) -> String {
    percent_encoding::utf8_percent_encode(text, UNRESERVED).to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_drafts_example_address_hashes_to_the_drafts_example() {
        // draft-koch-openpgp-webkey-service §3.1: "Joe.Doe@Example.ORG" is looked up by the
        // hash of "joe.doe", which is "iy9q119eutrkn8s1mk4r39qejnbu3n5q".
        let found: Urls = "Joe.Doe@Example.ORG".parse().unwrap();
        assert_eq!(
            found.advanced(),
            "https://openpgpkey.example.org/.well-known/openpgpkey/example.org/hu/\
             iy9q119eutrkn8s1mk4r39qejnbu3n5q?l=Joe.Doe"
        );
        assert_eq!(
            found.direct(),
            "https://example.org/.well-known/openpgpkey/hu/iy9q119eutrkn8s1mk4r39qejnbu3n5q?l=Joe.Doe"
        );
        assert_eq!(found.advanced_host(), "openpgpkey.example.org");
        assert_eq!(found.direct_host(), "example.org");
    }

    #[test]
    fn z_base_32_matches_known_encodings() {
        // Vectors from the z-base-32 description: a single zero byte and a single 0xF0.
        assert_eq!(zbase32(&[0x00]), "yy");
        assert_eq!(zbase32(&[0xF0, 0xBF, 0xC7]), "6n9hq");
        assert_eq!(zbase32(&[]), "");
    }

    #[test]
    fn what_is_not_an_address_asks_no_one() {
        for bad in [
            "nobody",
            "@example.org",
            "a@",
            "a@localhost",
            "a@[127.0.0.1]",
            "a@ex ample.org",
            "a@127.0.0.1",
            "a@-bad.example.org",
            "a@bad-.example.org",
            "a@exa_mple.org",
            "a@example..org",
            "a@example.org.",
        ] {
            assert!(bad.parse::<Urls>().is_err(), "{bad}");
        }
    }

    #[test]
    fn a_domain_is_checked_by_its_labels_and_its_length() {
        let label = "a".repeat(63);
        assert!(is_domain(&format!("{label}.example")));
        assert!(!is_domain(&format!("{}.example", "a".repeat(64))));
        let long = format!("{label}.{label}.{label}.{label}.example");
        assert!(long.len() > 253 && !is_domain(&long));
        let at_the_limit = format!("{label}.{label}.{label}.{}", "b".repeat(61));
        assert_eq!(at_the_limit.len(), 253);
        assert!(is_domain(&at_the_limit));
        assert!(!is_domain(&format!("{at_the_limit}c")));
    }

    #[test]
    fn a_local_part_is_escaped_in_the_query() {
        let found: Urls = "a+b@example.org".parse().unwrap();
        assert!(found.direct().ends_with("?l=a%2Bb"), "{}", found.direct());
    }
}
