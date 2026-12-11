//! The corpus, replayed on stable: every file of `fuzz/corpus/<target>/` through the target of
//! that name, then through the same file cut at each eighth of its length and with one byte
//! flipped, so the replay also runs inputs the corpus does not hold.
//!
//! `cargo test --manifest-path fuzz/Cargo.toml` runs it. A crash a fuzzer found becomes a
//! regression by putting its input in the target's directory (see `fuzz/README.md`).

use email_rs_fuzz::{TARGETS, seeds};
use std::fs;
use std::path::{Path, PathBuf};

fn corpus() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("corpus")
}

/// The files of `dir`, by name; none when it does not exist.
fn files(dir: &Path) -> Vec<PathBuf> {
    let mut files: Vec<PathBuf> = fs::read_dir(dir)
        .into_iter()
        .flatten()
        .flatten()
        .map(|entry| entry.path())
        .filter(|path| path.is_file())
        .collect();
    files.sort();
    files
}

/// `data`, cut at each eighth of its length, and with the middle byte and the first one flipped.
fn mutations(data: &[u8]) -> Vec<Vec<u8>> {
    let cuts = (1..8).map(|k| data.get(..data.len() * k / 8).unwrap_or_default().to_vec());
    let flips = [data.len() / 2, 0].into_iter().filter_map(|at| {
        let mut flipped = data.to_vec();
        *flipped.get_mut(at)? ^= 0xff;
        Some(flipped)
    });
    cuts.chain(flips).collect()
}

#[test]
fn every_corpus_file_runs_clean() {
    let mut replayed = 0;
    for (name, target) in TARGETS {
        for path in files(&corpus().join(name)) {
            let data = fs::read(&path).expect("a readable corpus file");
            // A failure names the file, not just the assertion.
            let run = |input: &[u8], how: &str| {
                std::panic::catch_unwind(|| target(input)).unwrap_or_else(|panic| {
                    eprintln!("{name}: {} {how} failed", path.display());
                    std::panic::resume_unwind(panic)
                });
            };
            run(&data, "as it is");
            for (at, mutated) in mutations(&data).iter().enumerate() {
                run(mutated, &format!("mutated ({at})"));
            }
            replayed += 1;
        }
    }
    assert!(
        replayed > 0,
        "no corpus file found in {}",
        corpus().display()
    );
}

#[test]
fn every_target_has_a_corpus_directory() {
    for (name, _) in TARGETS {
        assert!(
            corpus().join(name).is_dir(),
            "fuzz/corpus/{name} is missing"
        );
    }
}

#[test]
fn every_fuzz_target_file_names_a_target() {
    let bins = Path::new(env!("CARGO_MANIFEST_DIR")).join("fuzz_targets");
    let mut named: Vec<String> = files(&bins)
        .iter()
        .filter_map(|path| path.file_stem()?.to_str().map(str::to_owned))
        .collect();
    let mut targets: Vec<String> = TARGETS.iter().map(|(name, _)| (*name).to_owned()).collect();
    named.sort();
    targets.sort();
    assert_eq!(named, targets, "fuzz_targets/ and TARGETS disagree");
}

/// Writes the valid messages, keys and files the crypto targets are bent from into the corpus:
/// they need the fixtures' keys, so they cannot be written by hand. Run once, then commit them:
///
/// `cargo test --manifest-path fuzz/Cargo.toml --test corpus -- --ignored write_valid_seeds`
#[test]
#[ignore = "writes into fuzz/corpus; run it by hand"]
fn write_valid_seeds() {
    for seed in seeds::all() {
        let dir = corpus().join(seed.target);
        fs::create_dir_all(&dir).expect("a corpus directory");
        fs::write(dir.join(seed.name), &seed.bytes).expect("a seed file");
    }
}

/// What the valid seeds are for: each opens, verifies or reads as what it is, so the corpus
/// starts the fuzzer inside the code and not at its door.
#[test]
fn the_valid_seeds_run_clean() {
    for seed in seeds::all() {
        let (_, target) = TARGETS
            .iter()
            .find(|(name, _)| *name == seed.target)
            .expect("a seed for a target");
        target(&seed.bytes);
    }
}
