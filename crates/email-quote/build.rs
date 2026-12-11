//! Reads `attribution.toml` and `clients.toml` and writes them out as tables, so the crate parses
//! nothing and depends on nothing when it runs. The data is checked here: a key the readers do
//! not know, a phrase that is not lower case, ends in a colon, has any space but one between
//! words, or that two languages both claim, fails the build and not a match at run time.

use std::collections::HashSet;
use std::path::{Path, PathBuf};

/// The colons that end a phrase's line: ASCII, and the full-width one CJK clients write.
const COLONS: [char; 2] = [':', '：'];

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

/// Panic unless every key of the table `value` is one of `allowed`: a misspelt key is data that
/// would be read as nothing.
fn only_keys(value: &toml::Value, allowed: &[&str], context: &str) {
    let table = value
        .as_table()
        .unwrap_or_else(|| panic!("{context}: is a table"));
    for key in table.keys() {
        assert!(
            allowed.contains(&key.as_str()),
            "{context}: unknown key `{key}`"
        );
    }
}

/// Panic unless `text` is written the way the matcher reads it: words with one ASCII space
/// between them, and no whitespace of any other kind.
fn plain_words(text: &str, what: &str, context: &str) {
    assert!(
        !text.contains("  ") && !text.contains(|c: char| c.is_whitespace() && c != ' '),
        "{context}: {what} {text:?} has a space other than one between words"
    );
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
    let value = toml::Value::Table(read(manifest, "attribution.toml"));
    only_keys(&value, &["language"], "attribution.toml");
    let languages = value
        .get("language")
        .and_then(toml::Value::as_array)
        .expect("attribution.toml has [[language]] entries");
    let (mut names, mut phrases_seen, mut dividers_seen) =
        (HashSet::new(), HashSet::new(), HashSet::new());
    let mut out = String::from("static LANGUAGES: &[Language] = &[\n");
    for language in languages {
        only_keys(
            language,
            &["name", "phrases", "dividers", "headers", "example"],
            "a [[language]]",
        );
        let name = string(language, "name", "a [[language]]");
        assert!(names.insert(name.clone()), "{name}: listed twice");
        let phrases = strings(language, "phrases", &name, true);
        assert!(!phrases.is_empty(), "{name}: no phrases");
        lower_and_new(&phrases, &mut phrases_seen, "phrase", &name);
        for phrase in &phrases {
            plain_words(phrase, "phrase", &name);
            assert!(
                !phrase.ends_with(COLONS),
                "{name}: phrase {phrase:?} ends in a colon, which the matcher requires after it"
            );
        }
        let dividers = strings(language, "dividers", &name, false);
        lower_and_new(&dividers, &mut dividers_seen, "divider", &name);
        for divider in &dividers {
            plain_words(divider, "divider", &name);
            assert!(
                !divider.starts_with('-') && !divider.ends_with('-'),
                "{name}: divider {divider:?} starts or ends with a dash, which is the divider's own"
            );
        }
        // A header's name is the same in two languages ("de"), so only one language's are
        // compared with each other.
        let headers = strings(language, "headers", &name, false);
        lower_and_new(&headers, &mut HashSet::new(), "header", &name);
        for header in &headers {
            plain_words(header, "header", &name);
            assert!(
                !header.contains(COLONS),
                "{name}: header {header:?} holds a colon, which ends the name"
            );
        }
        assert!(
            headers.is_empty() == dividers.is_empty(),
            "{name}: a divider needs the headers that follow it, and headers a divider"
        );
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
             headers: &{headers:?}, example: {example:?} }},\n"
        ));
    }
    out.push_str("];\n");
    out
}

fn clients(manifest: &Path) -> String {
    let table = read(manifest, "clients.toml");
    let value = toml::Value::Table(table);
    only_keys(
        &value,
        &[
            "quote_classes",
            "attribution_classes",
            "outlook_ids",
            "forward_classes",
            "forward_titles",
            "forward_lines",
        ],
        "clients.toml",
    );
    let mut out = String::new();
    for (key, constant) in [
        ("quote_classes", "QUOTE_CLASSES"),
        ("attribution_classes", "ATTRIBUTION_CLASSES"),
        ("outlook_ids", "OUTLOOK_IDS"),
        ("forward_classes", "FORWARD_CLASSES"),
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
        out.push_str(&format!(
            "pub(crate) static {constant}: &[&str] = &{items:?};\n"
        ));
    }
    for (key, constant) in [
        ("forward_titles", "FORWARD_TITLES"),
        ("forward_lines", "FORWARD_LINES"),
    ] {
        let items = strings(&value, key, "clients.toml", true);
        let mut seen = HashSet::new();
        lower_and_new(&items, &mut seen, key, "clients.toml");
        for item in &items {
            plain_words(item, key, "clients.toml");
            assert!(
                !item.starts_with('-') && !item.ends_with('-'),
                "clients.toml: {item:?} in `{key}` starts or ends with a dash"
            );
        }
        out.push_str(&format!(
            "pub(crate) static {constant}: &[&str] = &{items:?};\n"
        ));
    }
    out
}
