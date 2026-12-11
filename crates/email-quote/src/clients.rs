//! What mail clients write round a quote or a forwarded message: `clients.toml`, written into
//! this crate by `build.rs`, and the one reader of the forwarded message's lines.

use crate::attribution;

// `QUOTE_CLASSES` (round the message a reply quotes), `ATTRIBUTION_CLASSES` (on the line that
// introduces a quote), `OUTLOOK_IDS` (on the header over the quoted message, which it follows as
// siblings rather than inside), `FORWARD_CLASSES` (round a forwarded message), `FORWARD_TITLES`
// (between the dashes over a forwarded message) and `FORWARD_LINES` (whole lines that introduce
// one): the lists in `clients.toml`.
include!(concat!(env!("OUT_DIR"), "/clients.rs"));

/// Whether `line` is the line over a forwarded message: a title between dashes, or one of the
/// whole lines, in the words of `clients.toml`. A forwarded message is what the mail is about,
/// not a quote of an earlier one.
pub(crate) fn is_forward_line(line: &str) -> bool {
    let line = attribution::normalised(line).to_lowercase();
    FORWARD_LINES.contains(&line.as_str())
        || (line.starts_with("--") && FORWARD_TITLES.contains(&line.trim_matches('-').trim()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_lines_over_a_forwarded_message_are_recognised() {
        for line in [
            "---------- Forwarded message ---------",
            "-------- Forwarded Message --------",
            "---------- Weitergeleitete Nachricht ---------",
            "---------- Message transféré ---------",
            "  Begin forwarded message:  ",
        ] {
            assert!(is_forward_line(line), "{line:?}");
        }
        for line in [
            "-----Original Message-----",
            "Forwarded message",
            "I will forward this message",
            "",
        ] {
            assert!(!is_forward_line(line), "{line:?}");
        }
    }
}
