use crate::Error;

/// What the TXT strings at one name came to: no record, several, one that is broken, or one
/// that is usable.
///
/// The four are different facts and a caller treats them differently, so they are not folded
/// into an `Option`: a name with several records is not a name with none, and a record that
/// does not parse is not a missing one. See [`enforced`](crate::enforced) for what DMARC's four
/// states mean for a logo.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Selection<T> {
    /// No string at the name opens with the record's version tag.
    Absent,
    /// More than one string does (or the name has more than
    /// [`Limits::max_records`](crate::Limits::max_records) strings): which one the domain meant
    /// cannot be known, and a receiver uses none. The candidates are counted before any is
    /// parsed, so a record that does not parse cannot make another look like the only one.
    Ambiguous,
    /// The one candidate is not a usable record.
    Invalid(Error),
    /// The one candidate, read.
    Record(T),
}

impl<T> Selection<T> {
    /// The record, when there is a usable one: what is left of the other three states when
    /// they are all "no record".
    #[must_use]
    pub fn record(&self) -> Option<&T> {
        match self {
            Selection::Record(record) => Some(record),
            Selection::Absent | Selection::Ambiguous | Selection::Invalid(_) => None,
        }
    }

    /// The record, by value; see [`Selection::record`].
    #[must_use]
    pub fn into_record(self) -> Option<T> {
        match self {
            Selection::Record(record) => Some(record),
            Selection::Absent | Selection::Ambiguous | Selection::Invalid(_) => None,
        }
    }
}
