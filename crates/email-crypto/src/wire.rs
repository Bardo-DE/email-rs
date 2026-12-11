//! The fixed text of the formats' wire encodings, in one place: media types and their
//! parameters, armor lines, the line ending, and the MIME skeletons a sealed message is written
//! from. Header field names are `mail_parser::HeaderName`s where it has them; the one it lacks is
//! here.
//!
//! Every constant is the exact text the messages carry: a signature covers these bytes, so a
//! change here is a change of what is signed.

// Each format uses its own part of this, and neither is always on.
#![cfg_attr(
    not(all(feature = "openpgp", feature = "smime")),
    allow(
        dead_code,
        reason = "each format uses its own part of the text, and either may be off"
    )
)]

/// The line ending of Internet message text (RFC 5322 section 2.1).
pub(crate) const CRLF: &str = "\r\n";

/// The `MIME-Version` field a MIME message carries (RFC 2045 section 4), with its line ending.
pub(crate) const MIME_VERSION_FIELD: &str = "MIME-Version: 1.0\r\n";

/// `Autocrypt-Gossip` (Autocrypt Level 1, "Key Gossip"); not a name `mail-parser` knows.
pub(crate) const AUTOCRYPT_GOSSIP: &str = "Autocrypt-Gossip";

/// The header fields a protected header may replace the outer one of, under a good signature
/// (RFC 9788 section 4.1): what the author wrote and a reader may be shown instead. Every other
/// field is trace or policy added on the way (`Received`, `Authentication-Results`, `List-*`,
/// `Resent-*`, `DKIM-Signature`, `ARC-*`, `BIMI-*`, `X-*`, ...) and an inner copy of it is only
/// reported, never shown in its place. `Subject` is here too, and also replaces without one.
pub(crate) const REPLACEABLE_FIELDS: [&str; 7] = [
    "Subject",
    "Date",
    "Message-ID",
    "In-Reply-To",
    "References",
    "Keywords",
    "Comments",
];

/// The `protocol` parameter of `multipart/signed` and `multipart/encrypted` (RFC 1847 sections
/// 2.1 and 2.2).
pub(crate) const PROTOCOL: &str = "protocol";

/// The top-level type `multipart` (RFC 2046 section 5.1).
pub(crate) const MULTIPART: &str = "multipart";
/// The subtype `multipart/signed` (RFC 1847 section 2.1).
pub(crate) const SIGNED: &str = "signed";
/// The subtype `multipart/encrypted` (RFC 1847 section 2.2).
pub(crate) const ENCRYPTED: &str = "encrypted";
/// The subtype `multipart/report` (RFC 6522 section 3).
pub(crate) const REPORT: &str = "report";
/// The top-level type `application` (RFC 2046 section 4.5).
pub(crate) const APPLICATION: &str = "application";
/// The top-level type `text` (RFC 2046 section 4.1).
pub(crate) const TEXT: &str = "text";
/// The subtype `text/plain`, which a part with no `Content-Type` is (RFC 2045 section 5.2).
pub(crate) const PLAIN: &str = "plain";

/// The `protocol` of PGP/MIME `multipart/encrypted` (RFC 3156 section 4).
pub(crate) const PGP_ENCRYPTED: &str = "application/pgp-encrypted";
/// The `protocol` of PGP/MIME `multipart/signed` (RFC 3156 section 5).
pub(crate) const PGP_SIGNATURE: &str = "application/pgp-signature";
/// The `micalg` of the PGP/MIME signatures this crate writes: SHA-256 (RFC 3156 section 5).
pub(crate) const PGP_MICALG: &str = "pgp-sha256";

/// The `protocol` of S/MIME `multipart/signed` (RFC 8551 section 3.5.3).
pub(crate) const PKCS7_SIGNATURE: &str = "application/pkcs7-signature";
/// The older spelling of [`PKCS7_SIGNATURE`] that mail programs still write (RFC 8551 section
/// 3.2.1).
pub(crate) const X_PKCS7_SIGNATURE: &str = "application/x-pkcs7-signature";
/// The subtype of `application` holding a CMS object as a whole part (RFC 8551 section 3.2.1).
pub(crate) const PKCS7_MIME: &str = "pkcs7-mime";
/// The older spelling of [`PKCS7_MIME`] (RFC 8551 section 3.2.1).
pub(crate) const X_PKCS7_MIME: &str = "x-pkcs7-mime";

/// Where an armored OpenPGP message begins (RFC 9580 section 6.2).
pub(crate) const PGP_BEGIN_MESSAGE: &[u8] = b"-----BEGIN PGP MESSAGE-----";
/// Where a cleartext-signed message begins (RFC 9580 section 7).
pub(crate) const PGP_BEGIN_SIGNED_MESSAGE: &[u8] = b"-----BEGIN PGP SIGNED MESSAGE-----";
/// What every armor header line begins with, whatever it armors (RFC 9580 section 6.2).
pub(crate) const PGP_BEGIN: &[u8] = b"-----BEGIN PGP ";
/// [`PGP_BEGIN`] without its last space: enough to tell armored input from binary.
pub(crate) const PGP_ARMOR_MARK: &[u8] = b"-----BEGIN PGP";
/// What every armor tail line begins with (RFC 9580 section 6.2).
pub(crate) const PGP_END: &[u8] = b"-----END PGP ";

/// The content type PGP/MIME protected headers ride on when the message had none, and the
/// parameter that marks a content type as carrying them (RFC 9788 section 4.1), each with its
/// line ending.
pub(crate) const PROTECTED_CONTENT_TYPE: &str =
    "Content-Type: text/plain; charset=utf-8; protected-headers=\"v1\"\r\n";
/// See [`PROTECTED_CONTENT_TYPE`]; appended to a `Content-Type` field without its line ending.
pub(crate) const PROTECTED_HEADERS_PARAMETER: &str = "; protected-headers=\"v1\"\r\n";

/// The head of a plain-text entity written from text that is not 7-bit (RFC 2045 section 5).
pub(crate) const PLAIN_TEXT_HEAD: &str =
    "Content-Type: text/plain; charset=utf-8\r\nContent-Transfer-Encoding: 8bit\r\n\r\n";

/// The head of a PGP/MIME `multipart/signed` message, through the boundary line that opens its
/// first part (RFC 3156 section 5).
pub(crate) fn pgp_signed_opening(boundary: &str) -> String {
    format!(
        "{MIME_VERSION_FIELD}Content-Type: multipart/signed; micalg={PGP_MICALG};\r\n \
         protocol=\"{PGP_SIGNATURE}\"; boundary=\"{boundary}\"\r\n\r\n\
         This is an OpenPGP/MIME signed message (RFC 4880 and 3156)\r\n--{boundary}\r\n"
    )
}

/// What opens the signature part of a PGP/MIME `multipart/signed`, after the signed entity.
pub(crate) fn pgp_signature_head(boundary: &str) -> String {
    format!(
        "\r\n--{boundary}\r\nContent-Type: {PGP_SIGNATURE}; name=\"signature.asc\"\r\n\
         Content-Description: OpenPGP digital signature\r\n\
         Content-Disposition: attachment; filename=\"signature.asc\"\r\n\r\n"
    )
}

/// The head of a PGP/MIME `multipart/encrypted` message, through the head of the part that holds
/// the encrypted data (RFC 3156 section 4).
pub(crate) fn pgp_encrypted_opening(boundary: &str) -> String {
    format!(
        "{MIME_VERSION_FIELD}Content-Type: multipart/encrypted;\r\n \
         protocol=\"{PGP_ENCRYPTED}\"; boundary=\"{boundary}\"\r\n\r\n\
         This is an OpenPGP/MIME encrypted message (RFC 4880 and 3156)\r\n\
         --{boundary}\r\nContent-Type: {PGP_ENCRYPTED}\r\n\
         Content-Description: PGP/MIME version identification\r\n\r\nVersion: 1\r\n\r\n\
         --{boundary}\r\nContent-Type: application/octet-stream; name=\"encrypted.asc\"\r\n\
         Content-Description: OpenPGP encrypted message\r\n\
         Content-Disposition: inline; filename=\"encrypted.asc\"\r\n\r\n"
    )
}

/// The line that ends a multipart body: the closing delimiter (RFC 2046 section 5.1.1).
pub(crate) fn pgp_closing(boundary: &str) -> String {
    format!("\r\n--{boundary}--\r\n")
}

/// The head of an S/MIME `multipart/signed` entity, through the boundary line that opens its
/// first part (RFC 8551 section 3.5.3).
pub(crate) fn smime_signed_opening(micalg: &str, boundary: &str) -> String {
    format!(
        "Content-Type: multipart/signed; protocol=\"{PKCS7_SIGNATURE}\";\r\n \
         micalg={micalg}; boundary=\"{boundary}\"\r\n\r\n\
         This is an S/MIME signed message\r\n--{boundary}\r\n"
    )
}

/// What opens the signature part of an S/MIME `multipart/signed`, after the signed entity.
pub(crate) fn smime_signature_head(boundary: &str) -> String {
    format!(
        "\r\n--{boundary}\r\nContent-Type: {PKCS7_SIGNATURE}; name=\"smime.p7s\"\r\n\
         Content-Transfer-Encoding: base64\r\n\
         Content-Disposition: attachment; filename=\"smime.p7s\"\r\n\
         Content-Description: S/MIME Cryptographic Signature\r\n\r\n"
    )
}

/// The line that ends an S/MIME `multipart/signed` entity.
pub(crate) fn smime_closing(boundary: &str) -> String {
    format!("--{boundary}--\r\n")
}

/// The head of an S/MIME enveloped-data entity (RFC 8551 section 3.2.1).
pub(crate) const SMIME_ENVELOPED_HEAD: &str = "Content-Type: application/pkcs7-mime; \
     smime-type=enveloped-data;\r\n \
     name=\"smime.p7m\"\r\nContent-Transfer-Encoding: base64\r\n\
     Content-Disposition: attachment; filename=\"smime.p7m\"\r\n\
     Content-Description: S/MIME Encrypted Message\r\n\r\n";
