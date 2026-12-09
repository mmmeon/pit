//! `pit preview`: a sample prompt with the settings applied.

mod common;

use std::process::Stdio;

use common::*;

#[test]
fn lists_samples_and_rejects_unknown_ones() {
    let sb = Sandbox::new();
    let run = |args: &[&str]| {
        let mut cmd = std::process::Command::new(BIN);
        sb.apply(&mut cmd).args(args).stdin(Stdio::null());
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
    for name in ["key", "retry", "new", "card", "ssh", "confirm"] {
        let sb = Sandbox::new();
        sb.config("show = \"identity\"\necho = \"dots\"");
        let pty = Pty::new(14, 72);
        let mut cmd = pty.command(BIN);
        sb.apply(&mut cmd).args(["preview", name]);
        let mut child = cmd.spawn().unwrap();
        let screen = pty.wait("the prompt", |s| { let c = s.contents(); c.contains("First Last") || c.contains("last@laptop") });
        // Only what `show` leaves: no key line.
        assert!(!screen.contents().contains("EDDSA"), "{}", screen.contents());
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
    sb.apply(&mut cmd).args(["preview", "key"]);
    let mut child = cmd.spawn().unwrap();
    pty.wait_text("Passphrase:");
    pty.send("hunter2\r");
    let screen = pty.wait_text("entered");
    assert!(!screen.contents().contains("hunter2"), "{}", screen.contents());
    assert!(child.wait().unwrap().success());
}
