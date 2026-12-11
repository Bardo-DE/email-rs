//! Throwaway keys and certificates, for the tests of this crate and of the crates that call it.
//!
//! Certificate authorities, signers and mark certificates made from seeded generators, so a test
//! has an identity to seal and verify with. Nothing here is for a program: it is behind the
//! `testing` feature, hidden from the documentation, and outside this crate's semver promise, so
//! any item may change in any release.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    missing_docs,
    reason = "test fixtures: a failing one should stop the test that asked for it"
)]

pub mod bimi;
pub mod smime;
