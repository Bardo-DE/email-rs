# Changelog

All notable changes to `email-quote` are recorded here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the crate follows
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.1.0]

The first release.

### Added

- `text_tail` and `html_tail`: where the quoted tail of a reply starts, in plain text and HTML.
- Attribution lines ("On Monday, Ada wrote:") in the languages of its word list, and the quote containers and dividers of common mail clients, kept as data.
- `Limits` on input; linear scans; no I/O, no panics on any input.

[Unreleased]: https://github.com/Bardo-DE/email-rs/compare/email-quote-v0.1.0...HEAD
[0.1.0]: https://github.com/Bardo-DE/email-rs/releases/tag/email-quote-v0.1.0
