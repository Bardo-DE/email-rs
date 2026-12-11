//! What a stranger's markup may cost: size, nesting, and the CSS inside it.

use email_sanitize::{Css, ErrorKind, Limit, Limits, RemoteImages, Sanitizer};

fn sanitizer(css: Css) -> Sanitizer {
    Sanitizer::builder().css(css).build().expect("a sanitizer")
}

fn limit_of(result: email_sanitize::Result<email_sanitize::Sanitized>) -> Option<Limit> {
    match result.err()?.kind() {
        ErrorKind::LimitExceeded(limit) => Some(*limit),
        _ => None,
    }
}

/// Markup that looks deep but that the parser builds flat is not refused: a `<table>` inside a
/// table closes the one before it, and a formatting element reopened in each paragraph is the same
/// entry every round, so the parser keeps at most three of them (the "Noah's Ark" clause).
#[test]
fn markup_the_parser_builds_flat_is_sanitized() {
    let sanitizer = sanitizer(Css::Removed);
    for html in [
        "<table>".repeat(100_000),
        "<font><p></font>".repeat(20_000),
        "<i><p></i>".repeat(20_000),
    ] {
        assert!(sanitizer.sanitize(&html).is_ok(), "{}", &html[..12]);
    }
}

/// A hundred thousand nested elements is refused before a tree is built of them, as an error
/// and not a stack overflow, in every way of nesting and with every kind of end tag.
#[test]
fn markup_nested_past_the_limit_is_refused_not_built() {
    let sanitizer = sanitizer(Css::Removed);
    let shapes = [
        "<div>".repeat(100_000),
        format!("{}x{}", "<div>".repeat(100_000), "</div>".repeat(100_000)),
        // End tags no parser would honour must not keep the count down.
        "<div></span>".repeat(100_000),
        "<div></p></b>".repeat(100_000),
        "<b><i>".repeat(60_000),
        "<table><td>".repeat(100_000),
    ];
    for html in &shapes {
        assert_eq!(
            limit_of(sanitizer.sanitize(html)),
            Some(Limit::Depth),
            "{}",
            &html[..12]
        );
    }
}

#[test]
fn markup_inside_the_limit_is_sanitized() {
    let sanitizer = sanitizer(Css::Removed);
    let html = format!("{}x{}", "<div>".repeat(200), "</div>".repeat(200));
    let safe = sanitizer.sanitize(&html).expect("200 levels is within 256");
    assert!(safe.as_str().contains('x'));
    // Siblings, however many, are not depth.
    let flat = "<p>a</p>".repeat(50_000);
    assert!(sanitizer.sanitize(&flat).is_ok());
}

#[test]
fn markup_past_the_input_limit_is_refused() {
    let limits = Limits::default().with_max_input(1000);
    let sanitizer = Sanitizer::builder()
        .limits(limits)
        .build()
        .expect("a sanitizer");
    assert!(sanitizer.sanitize(&"a".repeat(1000)).is_ok());
    assert_eq!(
        limit_of(sanitizer.sanitize(&"a".repeat(1001))),
        Some(Limit::Input)
    );
}

#[test]
fn the_depth_limit_is_the_callers_to_set() {
    let limits = Limits::default().with_max_depth(4);
    let sanitizer = Sanitizer::builder()
        .limits(limits)
        .build()
        .expect("a sanitizer");
    let ok = "<div><div><div><div>x</div></div></div></div>";
    let too_deep = "<div><div><div><div><div>x</div></div></div></div></div>";
    let pad = "<!-- ".to_owned() + &"-".repeat(200) + " -->";
    assert!(sanitizer.sanitize(&format!("{pad}{ok}")).is_ok());
    assert!(sanitizer.sanitize(ok).is_ok());
    assert_eq!(
        limit_of(sanitizer.sanitize(&format!("{pad}{too_deep}"))),
        Some(Limit::Depth)
    );
}

/// A style attribute or a sheet of brackets nested a hundred thousand deep is cut down to
/// nothing, and the rest of the message is still sanitized.
#[test]
fn css_nested_past_the_limit_is_dropped_and_the_stack_survives() {
    let sanitizer = Sanitizer::builder()
        .css(Css::Scrubbed)
        .remote_images(RemoteImages::Blocked)
        .build()
        .expect("a sanitizer");
    let open = "(".repeat(100_000);
    let close = ")".repeat(100_000);
    let attribute = format!("<p style=\"color:red;width:calc{open}{close};margin:0\">hi</p>");
    let safe = sanitizer.sanitize(&attribute).expect("sanitized");
    assert!(
        !safe.as_str().contains("(("),
        "{}",
        &safe.as_str()[..200.min(safe.as_str().len())]
    );
    assert!(safe.as_str().contains("hi"));
    assert!(safe.as_str().contains("color:red"));
    let sheet = format!("<style>a{{width:{open}{close}}} p{{margin:0}}</style><p>hi</p>");
    let safe = sanitizer.sanitize(&sheet).expect("sanitized");
    assert!(!safe.as_str().contains("(("));
    assert!(safe.as_str().contains("p{margin:0}"));
    // Never closed.
    let unclosed = format!("<style>a{{width:{open}</style><p>hi</p>");
    let safe = sanitizer.sanitize(&unclosed).expect("sanitized");
    assert!(!safe.as_str().contains("(("));
}

/// A parser repairs misnested formatting elements by cloning them, nesting each round one level
/// deeper (`<a><div></a>`), at a cost quadratic in the rounds. The parse is counted before
/// ammonia sees it and stopped within a few kilobytes of it, so these are refused as nesting, fast.
#[test]
fn misnested_formatting_elements_are_refused_before_they_are_parsed() {
    let sanitizer = sanitizer(Css::Removed);
    for html in [
        "<a><div></a>".repeat(20_000),
        "<b><div></b>".repeat(20_000),
        "<a><div></a>".repeat(200_000),
    ] {
        assert_eq!(
            limit_of(sanitizer.sanitize(&html)),
            Some(Limit::Depth),
            "{}",
            &html[..12]
        );
    }
}

/// Ordinary sloppy mail closes its formatting out of order and is still read.
#[test]
fn common_misnesting_is_still_sanitized() {
    let sanitizer = sanitizer(Css::Removed);
    for html in [
        "<b><p>x</b></p>".repeat(1000),
        "<p><b>x</p>".repeat(1000),
        "<b><i>x</b></i>".repeat(1000),
        "<a href=\"https://a.test\"><div>x</a></div>".repeat(100),
    ] {
        assert!(sanitizer.sanitize(&html).is_ok(), "{}", &html[..12]);
    }
}

#[test]
fn a_result_past_the_output_limit_is_refused() {
    let html = "<p>x</p>".repeat(100);
    let tight = Sanitizer::builder()
        .limits(Limits::default().with_max_output(100))
        .build()
        .expect("a sanitizer");
    assert_eq!(limit_of(tight.sanitize(&html)), Some(Limit::Output));
    let roomy = Sanitizer::builder()
        .limits(Limits::default().with_max_output(html.len()))
        .build()
        .expect("a sanitizer");
    assert!(roomy.sanitize(&html).is_ok());
}

/// The depth of what was built is read from what was written, so a tree the tags do not say is
/// deep is refused when the limit is the caller's own and small.
#[test]
fn the_depth_of_the_built_tree_is_held_to_the_limit() {
    let pad = "<!-- ".to_owned() + &"-".repeat(400) + " -->";
    let sanitizer = Sanitizer::builder()
        .limits(Limits::default().with_max_depth(8))
        .build()
        .expect("a sanitizer");
    // Misnested: the tags nest two deep at most, the tree built from 12 repeats goes deeper.
    let html = format!("{pad}{}", "<a><div></a>".repeat(12));
    assert_eq!(limit_of(sanitizer.sanitize(&html)), Some(Limit::Depth));
    // Nested properly, 8 deep is allowed and 9 is not.
    let eight = format!("{pad}{}x{}", "<div>".repeat(8), "</div>".repeat(8));
    assert!(sanitizer.sanitize(&eight).is_ok());
    let nine = format!("{pad}{}x{}", "<div>".repeat(9), "</div>".repeat(9));
    assert_eq!(limit_of(sanitizer.sanitize(&nine)), Some(Limit::Depth));
}

#[test]
fn limits_are_set_and_read_by_the_caller() {
    let limits = Limits::default()
        .with_max_input(1)
        .with_max_output(2)
        .with_max_depth(3)
        .with_max_css_depth(4);
    assert_eq!(
        (
            limits.max_input(),
            limits.max_output(),
            limits.max_depth(),
            limits.max_css_depth()
        ),
        (1, 2, 3, 4)
    );
    assert_ne!(limits, Limits::default());
    assert_eq!(Limits::default().max_input(), 16 * 1024 * 1024);
    // A label has text, and is not an error of its own.
    assert_eq!(Limit::Output.to_string(), "output size");
}

/// The scrub on its own takes its depth from the limits it is given.
#[test]
fn the_scrub_functions_take_limits() {
    let deep = "color:red;width:calc(((1px)));margin:0";
    let shallow = Limits::default().with_max_css_depth(2);
    assert_eq!(
        email_sanitize::scrub_declarations(deep, &shallow),
        "color:red;margin:0"
    );
    assert_eq!(
        email_sanitize::scrub_declarations(deep, &Limits::default()),
        deep
    );
    assert_eq!(
        email_sanitize::scrub_stylesheet("a{b:(((c)))} i{j:k}", &shallow),
        "a{} i{j:k}"
    );
}

/// What the parser takes as void opens nothing, whether the standard still lists it or not: a
/// mail of old `<basefont>` and `<bgsound>` tags is as flat to html5ever as one of `<br>`.
#[test]
fn void_elements_old_and_new_hold_nothing() {
    let pad = "<!-- ".to_owned() + &"-".repeat(400) + " -->";
    let sanitizer = Sanitizer::builder()
        .limits(Limits::default().with_max_depth(8))
        .build()
        .expect("a sanitizer");
    for tag in [
        "br", "img", "wbr", "basefont", "bgsound", "param", "keygen", "frame",
    ] {
        let html = format!("{pad}<div>{}x</div>", format!("<{tag}>").repeat(50));
        assert!(sanitizer.sanitize(&html).is_ok(), "{tag}");
    }
}

fn refused_for_size_or_depth(result: email_sanitize::Result<email_sanitize::Sanitized>) -> bool {
    matches!(limit_of(result), Some(Limit::Depth | Limit::Elements))
}

/// A formatting element that is never closed is rebuilt in front of the text after each end tag
/// that pops it from the stack. With a different attribute each time none are alike, so none
/// are dropped as copies, and the parser builds a quadratic number of elements for a linear
/// message. The tags a sender wrote do not say so; the parse is counted instead.
#[test]
fn formatting_elements_with_unique_attributes_are_refused_before_ammonia_builds_them() {
    let sanitizer = sanitizer(Css::Removed);
    let html: String = (0..20_000)
        .map(|n| format!("<div><b i={n}></div>"))
        .collect();
    let started = std::time::Instant::now();
    assert!(refused_for_size_or_depth(sanitizer.sanitize(&html)));
    assert!(
        started.elapsed() < std::time::Duration::from_secs(2),
        "took {:?}",
        started.elapsed()
    );
    // The same with the other formatting elements.
    for tag in ["i", "font", "strong", "u", "em"] {
        let html: String = (0..5_000)
            .map(|n| format!("<div><{tag} k={n}></div>"))
            .collect();
        assert!(
            refused_for_size_or_depth(sanitizer.sanitize(&html)),
            "{tag}"
        );
    }
}

/// End tags the parser ignores (no such element in scope) close nothing, whatever the tag.
#[test]
fn end_tags_the_parser_ignores_do_not_hide_depth() {
    let sanitizer = sanitizer(Css::Removed);
    for html in [
        "<div><object></div>".repeat(100_000),
        "<div><marquee></div>".repeat(100_000),
        "<div><applet></div>".repeat(100_000),
        "<table><td>".repeat(100_000),
        "<td><table>".repeat(100_000),
        "<template><div>".repeat(100_000),
    ] {
        assert_eq!(
            limit_of(sanitizer.sanitize(&html)),
            Some(Limit::Depth),
            "{}",
            &html[..24]
        );
    }
}

/// Mail that is large, or deep and legal, is read: the bounds are on what a parser's repair can
/// build, not on size.
#[test]
fn large_and_deep_legal_mail_is_accepted() {
    for css in [Css::Removed, Css::Scrubbed] {
        let sanitizer = sanitizer(css);
        assert!(sanitizer.sanitize(&"<p>a</p>".repeat(50_000)).is_ok());
        let deep = format!("{}x{}", "<div>".repeat(200), "</div>".repeat(200));
        assert!(sanitizer.sanitize(&deep).is_ok());
        let table = format!(
            "<table>{}</table>",
            "<tr><td><b>a</b></td><td><i>b</i> <a href=\"https://a.test\">c</a></td></tr>"
                .repeat(20_000)
        );
        assert!(sanitizer.sanitize(&table).is_ok());
        // Unclosed formatting in every paragraph is rebuilt in each, a few elements for each.
        let sloppy = "<p><b><i>x</p>".repeat(20_000);
        assert!(sanitizer.sanitize(&sloppy).is_ok());
    }
}

/// A template's contents are a tree of their own, and a message that nests deeply inside one is
/// refused like any other.
#[test]
fn nesting_inside_a_template_counts() {
    let sanitizer = sanitizer(Css::Removed);
    let html = format!("<template>{}</template>", "<div>".repeat(1000));
    assert_eq!(limit_of(sanitizer.sanitize(&html)), Some(Limit::Depth));
}

/// An `annotation-xml` with an HTML encoding is an integration point: markup in it nests as HTML,
/// and a div in it does not break out of the math. The parse that is counted must build that
/// tree, or the depth bound is on a tree other than the one ammonia cleans.
#[test]
fn nesting_through_annotation_xml_is_refused_before_ammonia_runs() {
    let unit = format!(
        r#"<math><annotation-xml encoding="text/html">{}<div>"#,
        "<section>".repeat(128)
    );
    let html = unit.repeat(128);
    for css in [Css::Removed, Css::Scrubbed] {
        assert_eq!(limit_of(sanitizer(css).sanitize(&html)), Some(Limit::Depth));
    }
}

/// A sloppy newsletter (ten formatting elements left open, then thousands of short blocks that
/// rebuild them) is read; the bound is on what an attack builds, not on bad markup.
#[test]
fn a_sloppy_newsletter_is_accepted() {
    let open: String = [
        "b", "i", "u", "em", "strong", "font", "small", "big", "s", "strike",
    ]
    .iter()
    .map(|tag| format!("<{tag}>"))
    .collect();
    let blocks = format!("<p>{open}{}", "</p><p>x".repeat(2000));
    let divs = format!("{open}{}", "<div>x</div>".repeat(2000));
    for css in [Css::Removed, Css::Scrubbed] {
        let sanitizer = sanitizer(css);
        assert!(sanitizer.sanitize(&blocks).is_ok());
        assert!(sanitizer.sanitize(&divs).is_ok());
    }
}

#[test]
fn the_element_limit_has_a_label_of_its_own() {
    assert_eq!(Limit::Elements.to_string(), "element count");
}
