//! Reads `attribution.toml` and `clients.toml` and writes them out as tables, so the crate parses
//! nothing and depends on nothing when it runs. The data is checked here: a phrase that is not
//! lower case, or that two languages both claim, fails the build and not a match at run time.

use std::collections::HashSet;
use std::path::{Path, PathBuf};

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    let manifest = PathBuf::from(std::env::var("CARGO_MANIFEST_DIR").expect("cargo sets it"));
    let out = PathBuf::from(std::env::var("OUT_DIR").expect("cargo sets OUT_DIR"));
    std::fs::write(out.join("languages.rs"), languages(&manifest)).expect("OUT_DIR is writable");
    std::fs::write(out.join("clients.rs"), clients(&manifest)).expect("OUT_DIR is writable");
}

fn read(manifest: &Path, file: &str) -> toml::Table {
    let path = manifest.join(file);
    println!("cargo:rerun-if-changed={}", path.display());
    let text = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{file}: {e}"));
    toml::from_str(&text).unwrap_or_else(|e| panic!("{file} does not parse: {e}"))
}

/// The strings in `value[key]`, each non-empty and without surrounding space. `required` says
/// whether the key must be there.
fn strings(value: &toml::Value, key: &str, context: &str, required: bool) -> Vec<String> {
    let Some(array) = value.get(key) else {
        assert!(!required, "{context}: no `{key}`");
        return Vec::new();
    };
    array
        .as_array()
        .unwrap_or_else(|| panic!("{context}: `{key}` is an array"))
        .iter()
        .map(|item| {
            let text = item
                .as_str()
                .unwrap_or_else(|| panic!("{context}: `{key}` holds strings"));
            assert!(
                !text.is_empty() && text.trim() == text,
                "{context}: {text:?} in `{key}` is empty or has space round it"
            );
            text.to_owned()
        })
        .collect()
}

fn string(value: &toml::Value, key: &str, context: &str) -> String {
    value
        .get(key)
        .and_then(toml::Value::as_str)
        .unwrap_or_else(|| panic!("{context}: `{key}` is a string"))
        .to_owned()
}

/// Panic unless every one of `items` is lower case and none is in `seen` already.
fn lower_and_new(items: &[String], seen: &mut HashSet<String>, what: &str, context: &str) {
    for item in items {
        assert!(
            *item == item.to_lowercase(),
            "{context}: {what} {item:?} is not lower case"
        );
        assert!(
            seen.insert(item.clone()),
            "{context}: {what} {item:?} is listed twice"
        );
    }
}

fn languages(manifest: &Path) -> String {
    let table = read(manifest, "attribution.toml");
    let languages = table
        .get("language")
        .and_then(toml::Value::as_array)
        .expect("attribution.toml has [[language]] entries");
    let (mut names, mut phrases_seen, mut dividers_seen) =
        (HashSet::new(), HashSet::new(), HashSet::new());
    let mut out = String::from("static LANGUAGES: &[Language] = &[\n");
    for language in languages {
        let name = string(language, "name", "a [[language]]");
        assert!(names.insert(name.clone()), "{name}: listed twice");
        let phrases = strings(language, "phrases", &name, true);
        assert!(!phrases.is_empty(), "{name}: no phrases");
        lower_and_new(&phrases, &mut phrases_seen, "phrase", &name);
        let dividers = strings(language, "dividers", &name, false);
        lower_and_new(&dividers, &mut dividers_seen, "divider", &name);
        let example = string(language, "example", &name);
        assert!(
            phrases
                .iter()
                .any(|phrase| example.to_lowercase().contains(phrase.as_str())),
            "{name}: its example holds none of its phrases"
        );
        // `{:?}` of a string is a Rust string literal.
        out.push_str(&format!(
            "    Language {{ name: {name:?}, phrases: &{phrases:?}, dividers: &{dividers:?}, \
             example: {example:?} }},\n"
        ));
    }
    out.push_str("];\n");
    out
}

fn clients(manifest: &Path) -> String {
    let table = read(manifest, "clients.toml");
    let value = toml::Value::Table(table);
    let mut out = String::new();
    for (key, constant) in [
        ("quote_classes", "QUOTE_CLASSES"),
        ("attribution_classes", "ATTRIBUTION_CLASSES"),
        ("outlook_ids", "OUTLOOK_IDS"),
    ] {
        let items = strings(&value, key, "clients.toml", true);
        let mut seen = HashSet::new();
        for item in &items {
            assert!(
                !item.contains(char::is_whitespace) && !item.contains(['"', '\'', '<', '>']),
                "clients.toml: {item:?} in `{key}` is not a class or an id"
            );
            assert!(
                seen.insert(item),
                "clients.toml: {item:?} in `{key}` is listed twice"
            );
        }
        out.push_str(&format!("static {constant}: &[&str] = &{items:?};\n"));
    }
    out
}
