# Changelog

All notable changes to `email-quote` are recorded here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the crate follows
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.1.1] - 2026-12-12

### Changed

- Each dependency requirement is the oldest version that works, not the newest when 0.1.0 was written, so the crate can be built next to whatever a program has already locked or pinned. A floor is higher only for a security fix it names or for what the crate's other dependencies already require; CI builds with every floor.

## [0.1.0]

The first release.

### Added

- `text_tail` and `html_tail`: where the quoted tail of a reply starts, in plain text and HTML.
- Attribution lines ("On Monday, Ada wrote:") in the languages of its word list, and the quote containers and dividers of common mail clients, kept as data.
- Nothing is folded that could be the writer's own text: Outlook's divider is a tail only with the header block of the quoted message under it and every line after the block marked with `>`, and Outlook's HTML reply header only when everything after it is a quote element (`<blockquote>` or a quote class), since Outlook marks the message it quotes in no way of its own; a forwarded message (Gmail, Thunderbird, Apple Mail) has no tail; a line of its own above an introduction is never folded with it; markup that renders nothing before a quote does not count as something written.
- `Language` is read through getters (`name`, `phrases`, `dividers`, `headers`, `example`).
- `Limits` on input; linear scans; no I/O, no panics on any input; the nesting depth is held to 512.

[Unreleased]: https://github.com/Bardo-DE/email-rs/compare/email-quote-v0.1.1...HEAD
[0.1.1]: https://github.com/Bardo-DE/email-rs/compare/email-quote-v0.1.0...email-quote-v0.1.1
[0.1.0]: https://github.com/Bardo-DE/email-rs/releases/tag/email-quote-v0.1.0
