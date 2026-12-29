//! Checks and helpers shared by the CLI and live tests.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::OnceLock;

use serde_json::Value;

/// A path in the test data.
#[allow(dead_code, reason = "not every test crate that includes this module uses it")]
pub fn testdata(p: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../testdata").join(p)
}

/// Copy the directory `from` to `to`, made as needed.
#[allow(dead_code, reason = "not every test crate that includes this module uses it")]
pub fn copy_tree(from: &Path, to: &Path) {
    fs::create_dir_all(to).unwrap();
    for entry in fs::read_dir(from).unwrap() {
        let entry = entry.unwrap();
        let target = to.join(entry.file_name());
        if entry.file_type().unwrap().is_dir() {
            copy_tree(&entry.path(), &target);
        } else {
            fs::copy(entry.path(), target).unwrap();
        }
    }
}

/// Check a report against OASIS's schema for SARIF 2.1.0, kept in the test data.
pub fn check_sarif(report: &Value) {
    static VALIDATOR: OnceLock<jsonschema::Validator> = OnceLock::new();
    let validator = VALIDATOR.get_or_init(|| {
        let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../testdata/sarif/sarif-schema-2.1.0.json");
        let schema: Value = serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
        jsonschema::options().should_validate_formats(true).build(&schema).unwrap()
    });
    let errors: Vec<String> = validator.iter_errors(report).map(|e| format!("{}: {e}", e.instance_path())).collect();
    assert!(errors.is_empty(), "not valid SARIF 2.1.0:\n{}", errors.join("\n"));
    // Each result's rule index is its rule's, which the schema can't say.
    for run in report["runs"].as_array().unwrap() {
        let rules = &run["tool"]["driver"]["rules"];
        for result in run["results"].as_array().unwrap() {
            let index = result["ruleIndex"].as_u64().unwrap();
            assert_eq!(rules[usize::try_from(index).unwrap()]["id"], result["ruleId"], "{result:#}");
        }
    }
}

/// The exit status a shell reports for a process that writes to a pipe whose reader has
/// gone: what SIGPIPE's default action gives on this platform. Only `sh` and its
/// builtins: an inner shell echoes until `true` exits, and the outer one reports how it
/// ended.
#[allow(dead_code, reason = "not every test crate that includes this module uses it")]
pub fn broken_pipe_status() -> i32 {
    let script = "(/bin/sh -c 'while :; do echo y; done'; echo $? >&2) | true";
    let out = Command::new("/bin/sh").args(["-c", script]).output().unwrap();
    let status = String::from_utf8(out.stderr).unwrap();
    status.trim().parse().unwrap_or_else(|e| panic!("{e}: {status:?}"))
}
