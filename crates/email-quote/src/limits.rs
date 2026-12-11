/// How much of an untrusted input this crate reads before it gives up and finds no quote.
///
/// Finding a quote is best-effort and `None` is always a safe answer (nothing is folded), so
/// there is no error to return: an input past a limit has no tail. The fields are read with
/// getters and set, builder style, with the `with_*` methods:
///
/// ```
/// use email_quote::Limits;
///
/// let limits = Limits::default().with_max_input(1024 * 1024);
/// assert_eq!(limits.max_input(), 1024 * 1024);
/// assert_eq!(limits.max_depth(), 256);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Limits {
    max_input: usize,
    max_depth: usize,
}

impl Default for Limits {
    fn default() -> Limits {
        Limits {
            max_input: 4 * 1024 * 1024,
            max_depth: 256,
        }
    }
}

impl Limits {
    /// The most bytes of text or markup read. Default 4 MiB.
    ///
    /// A reply a person reads is some tens of kilobytes, and a long thread quoted in full a few
    /// hundred; 4 MiB is past all of them. The markup reader keeps a node for every tag and text
    /// run (about 100 bytes each, and a node is at least three bytes of input), so this bounds
    /// its memory at about 140 MB however hostile the input; the text reader keeps nothing per
    /// line.
    #[must_use]
    pub fn max_input(&self) -> usize {
        self.max_input
    }

    /// The deepest element nesting the markup reader follows. Default 256. The reader recurses
    /// with it.
    #[must_use]
    pub fn max_depth(&self) -> usize {
        self.max_depth
    }

    /// Set [`max_input`](Limits::max_input).
    #[must_use]
    pub fn with_max_input(mut self, bytes: usize) -> Limits {
        self.max_input = bytes;
        self
    }

    /// Set [`max_depth`](Limits::max_depth).
    #[must_use]
    pub fn with_max_depth(mut self, depth: usize) -> Limits {
        self.max_depth = depth;
        self
    }
}
