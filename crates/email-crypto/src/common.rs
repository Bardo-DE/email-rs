//! What OpenPGP and S/MIME share and only they need: the random number generator both take.

/// What both formats need of a random number generator: the OS generator in an application, a
/// seeded one in a test.
///
/// Every `rand` 0.8 `RngCore + CryptoRng` is one (0.8 is the version rPGP and RustCrypto build
/// on). The trait is sealed: it names the bound once, and is not for implementing.
pub trait Rng: rand::RngCore + rand::CryptoRng + sealed::Sealed {}
impl<T: rand::RngCore + rand::CryptoRng> Rng for T {}

mod sealed {
    pub trait Sealed {}
    impl<T: rand::RngCore + rand::CryptoRng> Sealed for T {}
}

/// `N` random bytes from `rng`. The generator's API fills a buffer it is handed, so the one
/// buffer is here, at the edge.
pub(crate) fn random_bytes<const N: usize>(rng: &mut impl Rng) -> [u8; N] {
    let mut bytes = [0u8; N];
    rng.fill_bytes(&mut bytes);
    bytes
}

/// `items` in order, each once: one equal to an earlier item is left out.
pub(crate) fn distinct<T: PartialEq>(items: impl IntoIterator<Item = T>) -> Vec<T> {
    items.into_iter().fold(Vec::new(), |mut kept, item| {
        if !kept.contains(&item) {
            kept.push(item);
        }
        kept
    })
}

/// `items`, each as it displays, with a comma between, written to `f`.
pub(crate) fn comma_separated<T: std::fmt::Display>(
    f: &mut std::fmt::Formatter<'_>,
    items: &[T],
) -> std::fmt::Result {
    items.iter().enumerate().try_for_each(|(at, item)| {
        if at > 0 {
            f.write_str(", ")?;
        }
        write!(f, "{item}")
    })
}
