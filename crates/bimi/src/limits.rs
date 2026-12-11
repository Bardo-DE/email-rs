/// How much of an untrusted TXT answer this crate reads before it stops or refuses.
///
/// The defaults are generous for real records and cheap to hold against a hostile name server.
/// Start from [`Limits::default`] and change a bound with its `with_` method:
///
/// ```
/// use bimi::Limits;
///
/// let limits = Limits::default().with_max_records(8);
/// assert_eq!(limits.max_records(), 8);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Limits {
    max_record_len: usize,
    max_records: usize,
    max_url_len: usize,
}

impl Default for Limits {
    fn default() -> Limits {
        Limits {
            max_record_len: 4096,
            max_records: 64,
            max_url_len: 2048,
        }
    }
}

impl Limits {
    /// The longest TXT string read, in bytes. A BIMI or DMARC record is a short tag list; a DNS
    /// TXT answer is at most 64 KiB, and a record past this is refused unread. Default 4096.
    #[must_use]
    pub fn max_record_len(&self) -> usize {
        self.max_record_len
    }

    /// Set [`Limits::max_record_len`].
    #[must_use]
    pub fn with_max_record_len(mut self, max_record_len: usize) -> Limits {
        self.max_record_len = max_record_len;
        self
    }

    /// The most TXT strings [`BimiRecord::select`](crate::BimiRecord::select) and
    /// [`DmarcRecord::select`](crate::DmarcRecord::select) look at. A name with more is
    /// [`Selection::Ambiguous`](crate::Selection::Ambiguous): the draft has several records mean
    /// none. Default 64.
    #[must_use]
    pub fn max_records(&self) -> usize {
        self.max_records
    }

    /// Set [`Limits::max_records`].
    #[must_use]
    pub fn with_max_records(mut self, max_records: usize) -> Limits {
        self.max_records = max_records;
        self
    }

    /// The longest `l=` or `a=` URL accepted, in bytes. A longer one is refused as
    /// [`ErrorKind::TooLong`](crate::ErrorKind::TooLong). Default 2048.
    #[must_use]
    pub fn max_url_len(&self) -> usize {
        self.max_url_len
    }

    /// Set [`Limits::max_url_len`].
    #[must_use]
    pub fn with_max_url_len(mut self, max_url_len: usize) -> Limits {
        self.max_url_len = max_url_len;
        self
    }
}
