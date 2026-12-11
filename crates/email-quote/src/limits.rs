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
/// // More depth than the ceiling is held to it.
/// assert_eq!(limits.with_max_depth(usize::MAX).max_depth(), 512);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Limits {
    max_input: usize,
    max_depth: usize,
}

/// The most element nesting [`Limits::with_max_depth`] allows: the markup reader recurses with
/// the depth it follows, and this keeps that recursion far from the end of any stack.
const MAX_DEPTH_CEILING: usize = 512;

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
    /// run (about 100 bytes each, and a node can be as little as one byte of input: a `<` that
    /// opens nothing is a text run), so this bounds its memory at about 120 bytes for each byte
    /// of input, some 500 MB at the default however hostile the input, and far less for markup a
    /// person wrote; the text reader keeps nothing per line.
    #[must_use]
    pub fn max_input(&self) -> usize {
        self.max_input
    }

    /// The deepest element nesting the markup reader follows. Default 256, and never more than
    /// 512 (see [`with_max_depth`](Limits::with_max_depth)). The reader recurses with it.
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

    /// Set [`max_depth`](Limits::max_depth). A depth past 512 is held to 512, so that the
    /// recursion cannot overflow the stack whatever the caller asks.
    #[must_use]
    pub fn with_max_depth(mut self, depth: usize) -> Limits {
        self.max_depth = depth.min(MAX_DEPTH_CEILING);
        self
    }
}

#[cfg(test)]
mod tests {
    use super::Limits;

    #[test]
    fn the_depth_is_held_to_its_ceiling() {
        assert_eq!(
            Limits::default().with_max_depth(usize::MAX).max_depth(),
            512
        );
        assert_eq!(Limits::default().with_max_depth(512).max_depth(), 512);
        assert_eq!(Limits::default().with_max_depth(513).max_depth(), 512);
        assert_eq!(Limits::default().with_max_depth(7).max_depth(), 7);
        assert_eq!(Limits::default().with_max_depth(0).max_depth(), 0);
    }

    /// Markup nested to the ceiling is read, past it there is no tail, and it does not overflow.
    #[test]
    fn markup_at_the_ceiling_is_read_without_overflowing_the_stack() {
        let limits = Limits::default().with_max_depth(usize::MAX);
        let nested = |depth: usize| {
            format!(
                "<p>Yes.</p>{}<blockquote>Ten?</blockquote>{}",
                "<div>".repeat(depth),
                "</div>".repeat(depth)
            )
        };
        assert!(crate::html_tail(&nested(500), &limits).is_some());
        assert_eq!(crate::html_tail(&nested(100_000), &limits), None);
    }
}
