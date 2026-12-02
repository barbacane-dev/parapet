//! Arbitrary SecLang through the parser and the compiler, then one request
//! through whatever compiled, in blocking mode.
#![no_main]

use libfuzzer_sys::fuzz_target;
use parapet::transaction::EngineMode;
use parapet::{NoDataLoader, RuleSet, Transaction};

fuzz_target!(|data: &[u8]| {
    let Ok(source) = std::str::from_utf8(data) else {
        return;
    };
    let (directives, _) = parapet::parse_all(source, "fuzz.conf");
    let (rules, _) = RuleSet::compile_all(&directives, &NoDataLoader);

    let mut tx = Transaction::new(&rules, EngineMode::Blocking);
    tx.process_uri(
        "POST",
        "/search?q=1%27%20OR%20%271%27=%271&id=7",
        "HTTP/1.1",
    );
    tx.add_request_header("Host", "example.test");
    tx.add_request_header("Content-Type", "application/x-www-form-urlencoded");
    tx.process_request_headers();
    tx.set_request_body(
        b"comment=<script>alert(1)</script>&n=1",
        Some("application/x-www-form-urlencoded"),
    );
    tx.process_request_body();
    tx.set_response_status(200);
    tx.add_response_header("Content-Type", "text/html");
    tx.process_response_headers();
    tx.set_response_body(b"<html>root:x:0:0:root:/root:/bin/bash</html>");
    tx.process_response_body();
    tx.process_logging();
});
