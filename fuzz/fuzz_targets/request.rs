//! One request, and optionally its response, through the Core Rule Set at
//! paranoia level 4, in detection-only mode so every phase runs on every input.
//!
//! The input is text: a request line (`METHOD URI`), header lines
//! (`Name: value`), a blank line, then the body. A line `<<<` starts the
//! response, in the same shape with the status code as its first line.
//! `PARAPET_FUZZ_CRS` names the CRS `rules` directory; `crs-setup.conf.example`
//! is read from its parent.
#![no_main]

use std::path::Path;
use std::sync::LazyLock;

use libfuzzer_sys::fuzz_target;
use parapet::transaction::EngineMode;
use parapet::{DirDataLoader, RuleSet, Transaction};

static CRS: LazyLock<RuleSet> = LazyLock::new(load_crs);

fn load_crs() -> RuleSet {
    let dir = std::env::var("PARAPET_FUZZ_CRS")
        .expect("PARAPET_FUZZ_CRS must name the CRS rules directory");
    let dir = Path::new(&dir);
    let mut files: Vec<_> = std::fs::read_dir(dir)
        .expect("the CRS rules directory is readable")
        .map(|entry| entry.expect("the CRS rules directory lists").path())
        .filter(|path| path.extension().is_some_and(|ext| ext == "conf"))
        .collect();
    files.sort();
    let setup = dir
        .parent()
        .expect("the CRS rules directory has a parent")
        .join("crs-setup.conf.example");

    let mut directives = Vec::new();
    for path in std::iter::once(setup).chain(files) {
        let source = std::fs::read_to_string(&path).expect("a CRS file is readable");
        directives
            .extend(parapet::parse(&source, &path.display().to_string()).expect("the CRS parses"));
    }
    let rules = RuleSet::compile(&directives, &DirDataLoader::new(dir)).expect("the CRS compiles");
    assert!(
        rules.rule_count() > 500,
        "the CRS rules directory holds the CRS"
    );
    rules
}

/// Splits a message into its head and its body at the first blank line.
fn head_and_body(message: &[u8]) -> (String, &[u8]) {
    match message.windows(2).position(|w| w == b"\n\n") {
        Some(at) => (
            String::from_utf8_lossy(&message[..at]).into_owned(),
            &message[at + 2..],
        ),
        None => (String::from_utf8_lossy(message).into_owned(), &[]),
    }
}

fn headers(lines: std::str::Lines<'_>) -> Vec<(&str, &str)> {
    lines
        .filter_map(|line| line.split_once(':'))
        .map(|(name, value)| (name, value.trim_start()))
        .collect()
}

fuzz_target!(|data: &[u8]| {
    let (request, response) = match data.windows(5).position(|w| w == b"\n<<<\n") {
        Some(at) => (&data[..at], Some(&data[at + 5..])),
        None => (data, None),
    };

    let mut tx = Transaction::new(&CRS, EngineMode::DetectionOnly);
    tx.set_tx("blocking_paranoia_level", "4");
    tx.set_tx("detection_paranoia_level", "4");

    let (head, body) = head_and_body(request);
    let mut lines = head.lines();
    let (method, uri) = lines
        .next()
        .and_then(|line| line.split_once(' '))
        .unwrap_or(("GET", "/"));
    let request_headers = headers(lines);
    tx.process_uri(method, uri, "HTTP/1.1");
    for (name, value) in &request_headers {
        tx.add_request_header(name, value);
    }
    tx.process_request_headers();
    if !body.is_empty() {
        let content_type = request_headers
            .iter()
            .find(|(name, _)| name.eq_ignore_ascii_case("content-type"))
            .map(|(_, value)| *value);
        tx.set_request_body(body, content_type);
    }
    tx.process_request_body();

    if let Some(response) = response {
        let (head, body) = head_and_body(response);
        let mut lines = head.lines();
        let status = lines
            .next()
            .and_then(|line| line.trim().parse().ok())
            .unwrap_or(200);
        tx.set_response_status(status);
        for (name, value) in headers(lines) {
            tx.add_response_header(name, value);
        }
        tx.process_response_headers();
        tx.set_response_body(body);
        tx.process_response_body();
    }
    tx.process_logging();
});
