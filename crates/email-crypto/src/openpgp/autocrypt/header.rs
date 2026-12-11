//! The header itself: read from a message, written into one.

use super::PreferEncrypt;
use crate::entity::unfolded;
use crate::openpgp::keys::{PublicKey, Transferable, read_keys};
use crate::wire::{self, CRLF};
use crate::{Limits, Result};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use mail_parser::{HeaderName, Headers};

/// One usable Autocrypt or Autocrypt-Gossip header.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Header {
    /// The address the key is for: the `addr` attribute. Lower-cased when read from a message.
    pub addr: String,
    /// The `prefer-encrypt` attribute.
    pub prefer_encrypt: PreferEncrypt,
    /// The `keydata` attribute: the key.
    pub key: PublicKey,
}

impl Header {
    /// A header for `addr` carrying `key`.
    #[must_use]
    pub fn new(addr: impl Into<String>, prefer_encrypt: PreferEncrypt, key: PublicKey) -> Header {
        Header {
            addr: addr.into().trim().to_owned(),
            prefer_encrypt,
            key,
        }
    }

    /// The one usable `Autocrypt:` header among a message's `headers`, if the message from `from`
    /// has exactly one.
    ///
    /// `headers` are those of the message the caller parsed (`MessageRef::headers`); each field
    /// is read from the bytes it was written in, so the forms the caller's parser gave the
    /// header names do not matter. Ignored, as the spec says, when there are several, when its
    /// `addr` is not the `From` address, and on a `multipart/report` — a bounce or a receipt
    /// carries the original's headers and speaks for nobody.
    ///
    /// Each header is read within `limits`: [`Limits::max_input`] bytes of key in it, and
    /// [`Limits::max_items`] keys in it. A header past them is not usable. The size of the
    /// message is the caller's to check.
    #[must_use]
    pub fn from_message(headers: Headers<'_>, from: &str, limits: &Limits) -> Option<Header> {
        let report = headers
            .value(HeaderName::ContentType)
            .and_then(|value| value.as_content_type())
            .is_some_and(|kind| {
                kind.ctype().eq_ignore_ascii_case(wire::MULTIPART)
                    && kind
                        .subtype()
                        .is_some_and(|subtype| subtype.eq_ignore_ascii_case(wire::REPORT))
            });
        if report {
            return None;
        }
        let found: Vec<Header> = headers
            .all(HeaderName::Autocrypt)
            .filter_map(|header| attributes(&unfolded(header.raw_value()), limits))
            .collect();
        let [only] = <[Header; 1]>::try_from(found).ok()?;
        only.addr.eq_ignore_ascii_case(from.trim()).then_some(only)
    }

    /// The header field `Autocrypt: addr=…; [prefer-encrypt=mutual;] keydata=…`, folded, ending
    /// CRLF: what a message from `addr` carries on the outside.
    pub fn to_field(&self) -> Result<Vec<u8>> {
        self.field(HeaderName::Autocrypt.as_str())
    }

    /// The same as an `Autocrypt-Gossip:` field, for inside an encrypted part.
    pub fn to_gossip_field(&self) -> Result<Vec<u8>> {
        self.field(wire::AUTOCRYPT_GOSSIP)
    }

    /// The key data is folded into 76-column lines so the field stays inside RFC 5322's line
    /// limit whatever the key's size.
    fn field(&self, name: &str) -> Result<Vec<u8>> {
        let preference = if self.prefer_encrypt == PreferEncrypt::Mutual {
            format!("prefer-encrypt={}; ", self.prefer_encrypt)
        } else {
            String::new()
        };
        let encoded = STANDARD.encode(self.key.to_bytes()?);
        // Base64 is ASCII, so any byte boundary is a character boundary.
        let keydata: String = encoded
            .as_bytes()
            .chunks(76)
            .map(|chunk| format!("{CRLF} {}", String::from_utf8_lossy(chunk)))
            .collect();
        Ok(format!(
            "{name}: addr={}; {preference}keydata={keydata}{CRLF}",
            self.addr.trim()
        )
        .into_bytes())
    }
}

/// Every usable `Autocrypt-Gossip:` header among `headers` — the decrypted part's.
pub(crate) fn gossip_of(headers: Headers<'_>, limits: &Limits) -> Vec<Header> {
    headers
        .all(wire::AUTOCRYPT_GOSSIP)
        .filter_map(|header| attributes(&unfolded(header.raw_value()), limits))
        .collect()
}

fn attributes(text: &str, limits: &Limits) -> Option<Header> {
    /// The attributes read so far; the last of a repeated one wins.
    struct Attributes<'a> {
        addr: Option<String>,
        prefer_encrypt: PreferEncrypt,
        keydata: Option<&'a str>,
    }
    let Attributes {
        addr,
        prefer_encrypt,
        keydata,
    } = text
        .split(';')
        .map(str::trim)
        .filter(|pair| !pair.is_empty())
        .try_fold(
            Attributes {
                addr: None,
                prefer_encrypt: PreferEncrypt::NoPreference,
                keydata: None,
            },
            |read, pair| {
                let (name, value) = pair.split_once('=')?;
                let (name, value) = (name.trim(), value.trim());
                match name.to_ascii_lowercase().as_str() {
                    "addr" => Some(Attributes {
                        addr: Some(value.to_ascii_lowercase()),
                        ..read
                    }),
                    // Only `mutual` says anything; a value this reader does not know changes
                    // nothing.
                    "prefer-encrypt" => Some(match value.parse() {
                        Ok(PreferEncrypt::Mutual) => Attributes {
                            prefer_encrypt: PreferEncrypt::Mutual,
                            ..read
                        },
                        _ => read,
                    }),
                    "keydata" => Some(Attributes {
                        keydata: Some(value),
                        ..read
                    }),
                    other if other.starts_with('_') => Some(read),
                    _ => None,
                }
            },
        )?;
    let compact: String = keydata?.chars().filter(|c| !c.is_whitespace()).collect();
    let bytes = STANDARD.decode(compact).ok()?;
    let key = match read_keys(&bytes, limits).ok()?.into_iter().next()? {
        Transferable::Public(key) => *key,
        // A secret key in a header is a sender's accident; taking only its public half is the
        // most that should be done with it.
        Transferable::Secret(secret) => secret.public(),
    };
    Some(Header {
        addr: addr.filter(|a| a.contains('@'))?,
        prefer_encrypt,
        key,
    })
}
