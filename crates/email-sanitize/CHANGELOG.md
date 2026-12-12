# Changelog

All notable changes to `email-sanitize` are recorded here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the crate follows
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.1.1] - 2026-12-12

### Changed

- Each dependency requirement is the oldest version that works, not the newest when 0.1.0 was written, so the crate can be built next to whatever a program has already locked or pinned. A floor is higher only for a security fix it names or for what the crate's other dependencies already require; CI builds with every floor.

## [0.1.0]

The first release.

### Added

- An allowlist HTML sanitizer for email on ammonia, with remote images blocked by default and every remote fetch reported.
- A CSS scrub for `style` attributes and `<style>` elements that drops everything that fetches, runs or escapes its frame.
- A bound on the real parse: the markup is parsed by html5ever's own tree builder into a counting sink, in chunks, and refused (`Limit::Depth`, `Limit::Elements`) as soon as the tree is deeper than `max_depth` or has more elements than four for each byte of the markup (and 256), so markup that makes the parser repair its way into a quadratic tree is refused before ammonia builds it.
- `<style>` text ends where the HTML tokenizer ends it (`</style` and a delimiter), so a `</stylex>` in a sheet cannot leave the rest of it unscrubbed.
- `blocked_remote()` and `remote_fetches()` count only the URLs of elements and attributes that stay in the output, and `remote_fetches()` is deduplicated in linear time.
- `noscript` is removed with its content.
- `Builder::style_attribute` named twice for one tag is `Config::StyleAttributeTwice` at `build()`.
- `ammonia` is held to `>=4.2.6, <4.3` and `html5ever` to `>=0.40.1, <0.41`, one parser generation.
- `Limits` on input, output, depth and CSS nesting; no I/O, no panics on any input.

[Unreleased]: https://github.com/Bardo-DE/email-rs/compare/email-sanitize-v0.1.1...HEAD
[0.1.1]: https://github.com/Bardo-DE/email-rs/compare/email-sanitize-v0.1.0...email-sanitize-v0.1.1
[0.1.0]: https://github.com/Bardo-DE/email-rs/releases/tag/email-sanitize-v0.1.0
