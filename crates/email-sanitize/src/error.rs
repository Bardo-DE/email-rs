//! Why markup could not be sanitized.
//!
//! Every error is a fact about the input or the configuration, never the network: asking again
//! re-runs the same failure. Branch on [`Error::kind`]; the text is for people and may change.

use std::fmt;

/// The result of an operation in this crate.
pub type Result<T, E = Error> = std::result::Result<T, E>;

/// Markup was refused, or a sanitizer could not be built.
///
/// Never a panic: every byte reaching this crate came from a stranger. It has no source: the
/// text says all there is to say.
#[derive(Debug, Clone, PartialEq, Eq, Hash, thiserror::Error)]
#[error("{kind}")]
pub struct Error {
    kind: ErrorKind,
}

impl Error {
    /// Why it failed.
    #[must_use]
    pub fn kind(&self) -> &ErrorKind {
        &self.kind
    }

    pub(crate) fn new(kind: ErrorKind) -> Error {
        Error { kind }
    }

    pub(crate) fn limit(limit: Limit) -> Error {
        Error::new(ErrorKind::LimitExceeded(limit))
    }

    pub(crate) fn config(config: Config) -> Error {
        Error::new(ErrorKind::Config(config))
    }
}

impl From<ErrorKind> for Error {
    fn from(kind: ErrorKind) -> Error {
        Error::new(kind)
    }
}

/// What went wrong, for a caller that decides what to do about it.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum ErrorKind {
    /// The markup is larger or deeper than a [`Limits`](crate::Limits) allows. Show the message
    /// as text instead.
    LimitExceeded(Limit),
    /// A [`Builder`](crate::Builder) setting that cannot be honoured.
    Config(Config),
    /// [`Sanitizer::sanitize`](crate::Sanitizer::sanitize) was called from inside a style hook
    /// of a sanitize call on the same thread. The call is refused rather than let it corrupt
    /// the outer call's counts.
    Reentrant,
}

impl fmt::Display for ErrorKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ErrorKind::LimitExceeded(limit) => write!(f, "the markup is past a limit: {limit}"),
            ErrorKind::Config(config) => write!(f, "invalid configuration: {config}"),
            ErrorKind::Reentrant => f.write_str("sanitize was called from inside a style hook"),
        }
    }
}

/// Which [`Builder`](crate::Builder) setting could not be honoured. A label, not an error: it
/// travels in [`ErrorKind::Config`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Config {
    /// [`Builder::reserved_prefix`](crate::Builder::reserved_prefix) is not ASCII letters,
    /// digits, `-` and `_`, starting with a letter or digit and ending in `-` or `_`.
    ReservedPrefix,
    /// [`Builder::style_attribute`](crate::Builder::style_attribute) with
    /// [`Css::Scrubbed`](crate::Css::Scrubbed): every `style` is scrubbed there, and a hook
    /// would have nothing to decide.
    StyleHookWithScrubbedCss,
    /// [`Builder::style_attribute`](crate::Builder::style_attribute) named a tag that cannot
    /// carry a `style` attribute: one that is not a lower-case element name (ASCII letters,
    /// digits and `-`), or one whose content the sanitizer removes with it (`script`, `style`,
    /// `svg`, `iframe`, `title`...).
    StyleAttributeTag(&'static str),
    /// [`Builder::style_attribute`](crate::Builder::style_attribute) named the same tag twice,
    /// in one call or two: one tag has one hook, and the second would be a hook that never runs.
    StyleAttributeTwice(&'static str),
}

impl fmt::Display for Config {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Config::ReservedPrefix => f.write_str(
                "a reserved prefix is ASCII letters, digits, '-' and '_', ending in '-' or '_'",
            ),
            Config::StyleHookWithScrubbedCss => {
                f.write_str("a style hook only applies where CSS is removed")
            }
            Config::StyleAttributeTag(tag) => write!(
                f,
                "`{tag}` cannot carry a style attribute: it is not a lower-case element name, \
                 or its content is removed with it"
            ),
            Config::StyleAttributeTwice(tag) => {
                write!(f, "`{tag}` is given a style hook twice: a tag has one")
            }
        }
    }
}

/// Which of a [`Limits`](crate::Limits)'s bounds an input went past. A label, not an error: it
/// travels in [`ErrorKind::LimitExceeded`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Limit {
    /// [`Limits::max_input`](crate::Limits::max_input).
    Input,
    /// [`Limits::max_output`](crate::Limits::max_output).
    Output,
    /// [`Limits::max_depth`](crate::Limits::max_depth).
    Depth,
    /// The number of elements the parser built for the markup: more than the markup has bytes
    /// (and a small allowance), which only a parser's repair of misnested formatting elements
    /// makes of so short a message. Not a [`Limits`](crate::Limits) field: the budget is the
    /// length of the markup read.
    Elements,
}

impl fmt::Display for Limit {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Limit::Input => "input size",
            Limit::Output => "output size",
            Limit::Depth => "element nesting",
            Limit::Elements => "element count",
        })
    }
}
