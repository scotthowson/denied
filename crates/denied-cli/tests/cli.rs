use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::{Command, Output};

fn denied(args: &[&str], path: &Path) -> Output {
    Command::new(env!("CARGO_BIN_EXE_denied"))
        .args(args)
        .arg(path)
        .output()
        .expect("run denied")
}

fn stdout(output: &Output) -> String {
    String::from_utf8_lossy(&output.stdout).into_owned()
}

/// Root ignores mode bits, so these scenarios cannot be staged as root.
fn running_as_root(probe_dir: &Path) -> bool {
    let probe = probe_dir.join("probe");
    fs::write(&probe, "x").unwrap();
    fs::set_permissions(&probe, fs::Permissions::from_mode(0o000)).unwrap();
    fs::read(&probe).is_ok()
}

#[test]
fn readable_file_is_allowed() {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("ok.txt");
    fs::write(&file, "hi").unwrap();

    let out = denied(&[], &file);
    assert_eq!(out.status.code(), Some(0), "{}", stdout(&out));
    assert!(stdout(&out).contains("Access is allowed"));
}

#[test]
fn mode_000_file_is_the_root_cause() {
    let dir = tempfile::tempdir().unwrap();
    if running_as_root(dir.path()) {
        return;
    }
    let file = dir.path().join("secret.txt");
    fs::write(&file, "hi").unwrap();
    fs::set_permissions(&file, fs::Permissions::from_mode(0o000)).unwrap();

    let out = denied(&[], &file);
    let text = stdout(&out);
    assert_eq!(out.status.code(), Some(1), "{text}");
    assert!(text.contains("Root cause:"), "{text}");
    assert!(text.contains("chmod u+r"), "{text}");
}

#[test]
fn unsearchable_parent_directory_is_the_root_cause() {
    let dir = tempfile::tempdir().unwrap();
    if running_as_root(dir.path()) {
        return;
    }
    let locked = dir.path().join("locked");
    fs::create_dir(&locked).unwrap();
    let file = locked.join("inner.txt");
    fs::write(&file, "hi").unwrap();
    fs::set_permissions(&locked, fs::Permissions::from_mode(0o600)).unwrap();

    let out = denied(&[], &file);
    let text = stdout(&out);
    fs::set_permissions(&locked, fs::Permissions::from_mode(0o700)).unwrap();

    assert_eq!(out.status.code(), Some(1), "{text}");
    assert!(text.contains("cannot pass through"), "{text}");
}

#[test]
fn write_to_read_only_file_is_denied() {
    let dir = tempfile::tempdir().unwrap();
    if running_as_root(dir.path()) {
        return;
    }
    let file = dir.path().join("ro.txt");
    fs::write(&file, "hi").unwrap();
    fs::set_permissions(&file, fs::Permissions::from_mode(0o444)).unwrap();

    assert_eq!(denied(&[], &file).status.code(), Some(0));
    assert_eq!(denied(&["--access", "rw"], &file).status.code(), Some(1));
}

#[test]
fn unknown_user_is_an_error() {
    let out = denied(&["--user", "no-such-user-xyzzy"], Path::new("/"));
    assert_eq!(out.status.code(), Some(2));
}
