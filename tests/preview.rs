//! `pit preview`: a sample prompt with the settings applied.

mod common;

use std::process::Stdio;

use common::*;

#[test]
fn lists_samples_and_rejects_unknown_ones() {
    let sb = Sandbox::new();
    let run = |args: &[&str]| {
        let mut cmd = std::process::Command::new(BIN);
        sb.apply(&mut cmd).env("LC_ALL", "C").args(args).stdin(Stdio::null());
        cmd.output().unwrap()
    };
    let out = run(&["preview"]);
    let list = String::from_utf8_lossy(&out.stdout);
    for name in ["key", "retry", "new", "card", "ssh", "confirm"] {
        assert!(list.contains(name), "{list}");
    }
    let out = run(&["preview", "nope"]);
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("no sample"));
    let out = run(&["preview", "key", "card"]);
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("usage"));
}

#[test]
fn every_sample_shows_with_the_settings() {
    // What `show = "identity -card -attempts"` leaves of each.
    for (name, shown) in [
        ("key", "First Last"),
        ("retry", "Bad Passphrase"),
        ("new", "your new key"),
        ("card", "First Last"),
        ("ssh", "(last@laptop)"),
        ("confirm", "Delete key"),
    ] {
        let sb = Sandbox::new();
        sb.config("show = \"identity -card -attempts\"\necho = \"dots\"");
        let pty = Pty::new(14, 72);
        let mut cmd = pty.command(BIN);
        sb.apply(&mut cmd).env("LC_ALL", "C").args(["preview", name]);
        let mut child = cmd.spawn().unwrap();
        let screen = pty.wait_text(shown);
        // No key line, card number or fingerprint.
        for hidden in ["3AA5C34371567BD2", "12345678", "SHA256:"] {
            assert!(!screen.contents().contains(hidden), "{name}: {}", screen.contents());
        }
        pty.send("\x1b");
        pty.wait_text("cancelled");
        assert!(child.wait().unwrap().success());
    }
}

#[test]
fn what_is_typed_is_entered_and_not_shown() {
    let sb = Sandbox::new();
    let pty = Pty::new(14, 72);
    let mut cmd = pty.command(BIN);
    sb.apply(&mut cmd).env("LC_ALL", "C").args(["preview", "key"]);
    let mut child = cmd.spawn().unwrap();
    pty.wait_text("Passphrase:");
    pty.send("hunter2\r");
    let screen = pty.wait_text("entered");
    assert!(!screen.contents().contains("hunter2"), "{}", screen.contents());
    assert!(child.wait().unwrap().success());
}

/// In gnupg's German, where its translation is installed: the preview is in
/// the language gpg-agent's prompts would be.
#[test]
fn speaks_the_users_language() {
    if !std::path::Path::new("/usr/share/locale/de/LC_MESSAGES/gnupg2.mo").exists() {
        eprintln!("no German gnupg2 catalog; skipped");
        return;
    }
    let sb = Sandbox::new();
    let pty = Pty::new(14, 72);
    let mut cmd = pty.command(BIN);
    sb.apply(&mut cmd).env_remove("LANGUAGE").env("LC_ALL", "de_DE.UTF-8").args(["preview", "card"]);
    let mut child = cmd.spawn().unwrap();
    pty.wait_text("Bitte entsperren Sie die Karte");
    pty.send("\x1b");
    pty.wait_text("cancelled");
    assert!(child.wait().unwrap().success());
}
