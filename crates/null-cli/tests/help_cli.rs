//! Snapshot tests for `--help` output: the docs (README/cli.md) mirror
//! help text by hand, so pin the real thing. Regenerate snapshots with
//! `NULL_UPDATE_HELP_SNAPSHOTS=1 cargo test -p null-cli --test help_cli`
//! and review the diff like any other fixture.

use std::path::PathBuf;
use std::process::{Command, Stdio};

fn bin() -> PathBuf {
    env!("CARGO_BIN_EXE_null").into()
}

fn snapshots_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/help_snapshots")
}

fn check(name: &str, args: &[&str]) {
    let out = Command::new(bin())
        .args(args)
        .stdin(Stdio::null())
        .output()
        .expect("spawn null binary");
    assert!(
        out.status.success(),
        "{args:?} exited {}: {}",
        out.status,
        String::from_utf8_lossy(&out.stderr)
    );
    let actual = String::from_utf8(out.stdout).unwrap();
    let path = snapshots_dir().join(format!("{name}.txt"));
    if std::env::var_os("NULL_UPDATE_HELP_SNAPSHOTS").is_some() {
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(&path, &actual).unwrap();
        return;
    }
    let expected = std::fs::read_to_string(&path).unwrap_or_else(|e| {
        panic!("missing snapshot {path:?} ({e}); regenerate with NULL_UPDATE_HELP_SNAPSHOTS=1")
    });
    assert_eq!(
        actual, expected,
        "help snapshot {name} drifted; regenerate with NULL_UPDATE_HELP_SNAPSHOTS=1 and review"
    );
}

#[test]
fn help_snapshots() {
    check("root", &["--help"]);
    check("update", &["update", "--help"]);
    check("update_fetch", &["update", "fetch", "--help"]);
    check("group", &["group", "--help"]);
}
