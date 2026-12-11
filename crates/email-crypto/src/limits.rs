use crate::{Error, Limit, Result};

/// How much of an untrusted input this crate reads before refusing it.
///
/// The defaults are generous for real mail and cheap to hold against a hostile sender. The
/// functions that read a message, a key or a certificate,
/// [`openpgp::open`](crate::openpgp::open) and [`smime::read_certs`](crate::smime::read_certs)
/// among them, take one; the trait impls (`TryFrom`, `FromStr`) use [`Limits::default`]. The
/// fields are private: a program builds one from [`Limits::default`] with the `with_*` methods
/// and reads a bound back with the getter of the same name.
///
/// Nesting depth is not here: it is fixed (MIME 16 levels, BER 48, certificate chains 8).
///
/// What each bound covers, its default and what happens when it is hit are tabled in the crate
/// documentation under "Untrusted input".
///
/// # Examples
///
/// ```
/// use email_crypto::Limits;
///
/// // Mail of up to 8 MiB, with no more than 200 MIME parts.
/// let limits = Limits::default()
///     .with_max_input(8 * 1024 * 1024)
///     .with_max_parts(200);
/// assert_eq!(limits.max_parts(), 200);
/// assert_eq!(limits.max_items(), Limits::default().max_items());
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Limits {
    max_input: usize,
    max_output: usize,
    max_parts: usize,
    max_items: usize,
    rsa_bits: (usize, usize),
    max_nodes: usize,
    max_kdf_iterations: u32,
    max_signatures: usize,
}

impl Default for Limits {
    fn default() -> Limits {
        Limits {
            max_input: 64 * 1024 * 1024,
            max_output: 64 * 1024 * 1024,
            max_parts: 1000,
            max_items: 100,
            rsa_bits: (2048, 4096),
            max_nodes: 100_000,
            max_kdf_iterations: 10_000_000,
            max_signatures: 16,
        }
    }
}

impl Limits {
    /// The most bytes of one message, key file or certificate file read. Default 64 MiB.
    #[must_use]
    pub fn max_input(&self) -> usize {
        self.max_input
    }

    /// The most bytes of plaintext a message may decrypt or decompress to. An OpenPGP message
    /// may be compressed a thousandfold, and an input within [`max_input`](Limits::max_input)
    /// would otherwise inflate to terabytes. Default 64 MiB.
    #[must_use]
    pub fn max_output(&self) -> usize {
        self.max_output
    }

    /// The most MIME parts one message may have, counted through every multipart in it. Default
    /// 1000.
    #[must_use]
    pub fn max_parts(&self) -> usize {
        self.max_parts
    }

    /// The most keys in one key file, certificates in one PEM bundle or carried by one
    /// signature, or bags in one PKCS#12 file. Default 100.
    #[must_use]
    pub fn max_items(&self) -> usize {
        self.max_items
    }

    /// The smallest and largest RSA modulus, in bits, a certificate, private key or OpenPGP key
    /// may carry: for an OpenPGP key, the primary key and every subkey, whether it is read or
    /// handed to [`openpgp::open`](crate::openpgp::open) to verify or decrypt with. Default 2048
    /// to 4096: the RSA implementation underneath refuses keys over 4096 bits, so a larger bound
    /// would only turn a valid signer into a forged one.
    #[must_use]
    pub fn rsa_bits(&self) -> (usize, usize) {
        self.rsa_bits
    }

    /// The most ASN.1 elements read from one BER structure when it is rewritten as DER. A
    /// structure with more is refused with [`Limit::Nodes`](crate::Limit::Nodes). Default
    /// 100,000.
    #[must_use]
    pub fn max_nodes(&self) -> usize {
        self.max_nodes
    }

    /// The most key-derivation iterations a PKCS#12 file may ask for, summed over everything in
    /// the file: the file chooses the work, so without a cap it chooses how long a password
    /// check burns. Default 10,000,000.
    #[must_use]
    pub fn max_kdf_iterations(&self) -> u32 {
        self.max_kdf_iterations
    }

    /// The most signatures (S/MIME SignerInfos, OpenPGP signature packets) one message is
    /// checked for: each costs a hash of the content and a signature check, so the message
    /// would otherwise choose how long it takes. Default 16.
    #[must_use]
    pub fn max_signatures(&self) -> usize {
        self.max_signatures
    }

    /// With [`max_input`](Limits::max_input) set.
    #[must_use]
    pub fn with_max_input(mut self, bytes: usize) -> Limits {
        self.max_input = bytes;
        self
    }

    /// With [`max_output`](Limits::max_output) set.
    #[must_use]
    pub fn with_max_output(mut self, bytes: usize) -> Limits {
        self.max_output = bytes;
        self
    }

    /// With [`max_parts`](Limits::max_parts) set.
    #[must_use]
    pub fn with_max_parts(mut self, parts: usize) -> Limits {
        self.max_parts = parts;
        self
    }

    /// With [`max_items`](Limits::max_items) set.
    #[must_use]
    pub fn with_max_items(mut self, items: usize) -> Limits {
        self.max_items = items;
        self
    }

    /// With [`rsa_bits`](Limits::rsa_bits) set to `smallest` and `largest`.
    #[must_use]
    pub fn with_rsa_bits(mut self, smallest: usize, largest: usize) -> Limits {
        self.rsa_bits = (smallest, largest);
        self
    }

    /// With [`max_nodes`](Limits::max_nodes) set.
    #[must_use]
    pub fn with_max_nodes(mut self, nodes: usize) -> Limits {
        self.max_nodes = nodes;
        self
    }

    /// With [`max_kdf_iterations`](Limits::max_kdf_iterations) set.
    #[must_use]
    pub fn with_max_kdf_iterations(mut self, iterations: u32) -> Limits {
        self.max_kdf_iterations = iterations;
        self
    }

    /// With [`max_signatures`](Limits::max_signatures) set.
    #[must_use]
    pub fn with_max_signatures(mut self, signatures: usize) -> Limits {
        self.max_signatures = signatures;
        self
    }

    /// Refuse an input of `len` bytes that is past [`max_input`](Limits::max_input).
    pub(crate) fn check_input(&self, len: usize) -> Result<()> {
        if len > self.max_input {
            return Err(Error::limit(Limit::Input));
        }
        Ok(())
    }

    /// Everything `reader` yields, or `None` when it yields more than
    /// [`max_output`](Limits::max_output) bytes: it stops reading one byte past the limit, so a
    /// stream that would inflate without end costs no more than one that ends at the limit.
    #[cfg(feature = "openpgp")]
    pub(crate) fn read_output(
        &self,
        reader: impl std::io::Read,
    ) -> std::io::Result<Option<Vec<u8>>> {
        use std::io::Read as _;
        let cap = u64::try_from(self.max_output).unwrap_or(u64::MAX);
        // `read_to_end` fills a buffer it is given: the reader's API takes `&mut`.
        let mut out = Vec::new();
        reader.take(cap.saturating_add(1)).read_to_end(&mut out)?;
        Ok((out.len() <= self.max_output).then_some(out))
    }

    /// Refuse plaintext of `len` bytes that is past [`max_output`](Limits::max_output).
    #[cfg(feature = "smime")]
    pub(crate) fn check_output(&self, len: usize) -> Result<()> {
        if len > self.max_output {
            return Err(Error::limit(Limit::Output));
        }
        Ok(())
    }

    /// Refuse a count of items past [`max_items`](Limits::max_items).
    #[cfg(any(feature = "openpgp", feature = "smime"))]
    pub(crate) fn check_items(&self, count: usize) -> Result<()> {
        if count > self.max_items {
            return Err(Error::limit(Limit::Items));
        }
        Ok(())
    }

    /// Refuse a count of signatures past [`max_signatures`](Limits::max_signatures).
    #[cfg(any(feature = "openpgp", feature = "smime"))]
    pub(crate) fn check_signatures(&self, count: usize) -> Result<()> {
        if count > self.max_signatures {
            return Err(Error::limit(Limit::Signatures));
        }
        Ok(())
    }

    /// Refuse an RSA modulus of `bits` outside [`rsa_bits`](Limits::rsa_bits).
    #[cfg(any(feature = "openpgp", feature = "smime"))]
    pub(crate) fn check_rsa_bits(&self, bits: usize) -> Result<()> {
        if bits < self.rsa_bits.0 || bits > self.rsa_bits.1 {
            return Err(Error::limit(Limit::RsaBits));
        }
        Ok(())
    }
}
