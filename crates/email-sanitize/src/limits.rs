use crate::{Error, Limit, Result};

/// How much of an untrusted input this crate reads, and writes, before refusing it.
///
/// The defaults are generous for real mail and cheap to hold against a hostile sender. The
/// fields are read with getters and set, builder style, with the `with_*` methods:
///
/// ```
/// use email_sanitize::Limits;
///
/// let limits = Limits::default().with_max_input(1024 * 1024).with_max_depth(64);
/// assert_eq!(limits.max_input(), 1024 * 1024);
/// assert_eq!(limits.max_depth(), 64);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Limits {
    max_input: usize,
    max_output: usize,
    max_depth: usize,
    max_css_depth: usize,
}

impl Default for Limits {
    fn default() -> Limits {
        Limits {
            max_input: 16 * 1024 * 1024,
            max_output: 32 * 1024 * 1024,
            max_depth: 256,
            max_css_depth: 64,
        }
    }
}

impl Limits {
    /// The most bytes of markup one call reads. Default 16 MiB.
    #[must_use]
    pub fn max_input(&self) -> usize {
        self.max_input
    }

    /// The most bytes of markup one call returns, counted on each of the two cleaning passes'
    /// serialized result. Default 32 MiB, twice [`max_input`](Limits::max_input).
    ///
    /// Cleaning does not copy: a parser repairs misnested formatting elements by cloning them
    /// (`<a><div></a>` repeated is nine times larger when it is written back), so what comes out
    /// can be many times what went in. This bounds what is returned and what the second pass
    /// reads. It cannot bound what the first pass builds before it is written: that is bounded by
    /// `max_input`, [`max_depth`](Limits::max_depth) and the element budget (no more elements
    /// than four for each byte of the markup, and 256), which the parse is held to before ammonia runs.
    #[must_use]
    pub fn max_output(&self) -> usize {
        self.max_output
    }

    /// The deepest element nesting one call accepts. Default 256.
    ///
    /// Read from the tree html5ever's own tree builder builds, the one ammonia cleans, so it is
    /// the real depth, repairs and implied elements (a table's `tbody`) included, and not an
    /// estimate from the tags. The markup is parsed once before ammonia sees it, in chunks, and
    /// refused as soon as a chunk takes the tree past this (with [`Limit::Elements`](crate::Limit::Elements)
    /// bounding what a parser's repair can build in the meantime: more elements than four for
    /// each byte of the markup). It is read again on the markup each cleaning pass wrote. The markup returned
    /// is never deeper than this.
    #[must_use]
    pub fn max_depth(&self) -> usize {
        self.max_depth
    }

    /// The deepest nesting of brackets and functions one run of CSS may have before the
    /// declaration or rule holding it is dropped. Default 64. The CSS scrub is the only
    /// recursive walk in this crate; this keeps its stack small.
    #[must_use]
    pub fn max_css_depth(&self) -> usize {
        self.max_css_depth
    }

    /// Set [`max_input`](Limits::max_input).
    #[must_use]
    pub fn with_max_input(mut self, bytes: usize) -> Limits {
        self.max_input = bytes;
        self
    }

    /// Set [`max_output`](Limits::max_output).
    #[must_use]
    pub fn with_max_output(mut self, bytes: usize) -> Limits {
        self.max_output = bytes;
        self
    }

    /// Set [`max_depth`](Limits::max_depth).
    #[must_use]
    pub fn with_max_depth(mut self, depth: usize) -> Limits {
        self.max_depth = depth;
        self
    }

    /// Set [`max_css_depth`](Limits::max_css_depth).
    #[must_use]
    pub fn with_max_css_depth(mut self, depth: usize) -> Limits {
        self.max_css_depth = depth;
        self
    }

    /// Refuse markup of `len` bytes past [`max_input`](Limits::max_input).
    pub(crate) fn check_input(&self, len: usize) -> Result<()> {
        if len > self.max_input {
            return Err(Error::limit(Limit::Input));
        }
        Ok(())
    }

    /// Refuse a result of `len` bytes past [`max_output`](Limits::max_output).
    pub(crate) fn check_output(&self, len: usize) -> Result<()> {
        if len > self.max_output {
            return Err(Error::limit(Limit::Output));
        }
        Ok(())
    }
}
