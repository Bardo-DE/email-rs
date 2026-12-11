# Changelog

All notable changes to `email-sanitize` are recorded here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the crate follows
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.1.0]

The first release.

### Added

- An allowlist HTML sanitizer for email on ammonia, with remote images blocked by default and every remote fetch reported.
- A CSS scrub for `style` attributes and `<style>` elements that drops everything that fetches, runs or escapes its frame.
- A linear pre-parse depth check that refuses markup html5ever would repair in quadratic time.
- `Limits` on input, output, depth and CSS nesting; no I/O, no panics on any input.

[Unreleased]: https://github.com/Bardo-DE/email-rs/compare/email-sanitize-v0.1.0...HEAD
[0.1.0]: https://github.com/Bardo-DE/email-rs/releases/tag/email-sanitize-v0.1.0
