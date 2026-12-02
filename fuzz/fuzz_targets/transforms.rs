//! Every transformation on arbitrary bytes. The first byte picks the
//! transformation, the rest is its input.
#![no_main]

use libfuzzer_sys::fuzz_target;
use parapet::action::Transformation;

/// Every name `Transformation::parse` accepts, one per transformation.
const NAMES: [&str; 20] = [
    "none",
    "base64Decode",
    "cmdLine",
    "compressWhitespace",
    "cssDecode",
    "escapeSeqDecode",
    "hexEncode",
    "htmlEntityDecode",
    "jsDecode",
    "length",
    "lowercase",
    "normalizePath",
    "normalizePathWin",
    "removeCommentsChar",
    "removeNulls",
    "removeWhitespace",
    "replaceComments",
    "sha1",
    "urlDecodeUni",
    "utf8toUnicode",
];

fuzz_target!(|data: &[u8]| {
    let Some((&selector, input)) = data.split_first() else {
        return;
    };
    let name = NAMES[usize::from(selector) % NAMES.len()];
    let transformation = Transformation::parse(name).expect("every listed name parses");
    let _ = transformation.apply(input);
});
