//! What a correspondent's Autocrypt header says about encrypting to them.

use crate::{Error, Result};

/// What an Autocrypt header's `prefer-encrypt` attribute says (Autocrypt Level 1, "The
/// Autocrypt Header").
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
#[cfg_attr(
    feature = "serde",
    derive(serde::Serialize, serde::Deserialize),
    serde(rename_all = "snake_case")
)]
#[non_exhaustive]
pub enum PreferEncrypt {
    /// No `prefer-encrypt` attribute, or one with a value the specification does not define.
    #[default]
    NoPreference,
    /// `prefer-encrypt=mutual`: encrypt by default when both sides said so.
    Mutual,
}

impl PreferEncrypt {
    /// The attribute's value as Autocrypt writes it: `nopreference` or `mutual`.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            PreferEncrypt::NoPreference => "nopreference",
            PreferEncrypt::Mutual => "mutual",
        }
    }
}

impl std::fmt::Display for PreferEncrypt {
    /// [`PreferEncrypt::as_str`].
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

impl std::str::FromStr for PreferEncrypt {
    type Err = Error;

    /// What [`PreferEncrypt::as_str`] writes, in any letter case. An error for any other value:
    /// a header reader treats that as no preference stated.
    fn from_str(text: &str) -> Result<PreferEncrypt> {
        [PreferEncrypt::NoPreference, PreferEncrypt::Mutual]
            .into_iter()
            .find(|known| known.as_str().eq_ignore_ascii_case(text))
            .ok_or_else(|| Error::openpgp("not an Autocrypt prefer-encrypt value"))
    }
}
