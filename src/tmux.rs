//! Finding the tmux client and running the prompt in a popup on it.

use std::env;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use crate::config::Hook;
use crate::sys;
use crate::ui::{self, Layout, Outcome, Request, Secret, Style};

/// How long the popup gets to come up before we fall back.
const POPUP_TIMEOUT: Duration = Duration::from_secs(5);

fn tmux(args: &[&str]) -> Option<String> {
    let out = Command::new("tmux")
        .args(args)
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()
        .ok()?;
    out.status.success().then(|| String::from_utf8_lossy(&out.stdout).into_owned())
}

/// A line in `format` for each pane of every session.
fn panes(format: &str) -> Option<String> {
    tmux(&["list-panes", "-a", "-F", format])
}

pub struct Client {
    pub tty: String,
    pub width: usize,
}

/// Whether `tty` belongs to tmux: one of its panes, or a terminal a client
/// is attached from.
pub fn owns_tty(tty: &str) -> bool {
    let panes = panes("#{pane_tty}");
    let clients = tmux(&["list-clients", "-F", "#{client_tty}"]);
    [panes, clients].into_iter().flatten().any(|out| out.lines().any(|l| l == tty))
}

/// The most recently active tmux client.
///
/// That's the client you just typed the gpg/ssh/git command into, so the
/// popup lands on the window you're looking at. A pane's tty doesn't say
/// which client is looking at it, and several can be.
pub fn find_client() -> Option<Client> {
    clients().into_iter().max_by_key(|(activity, _)| *activity).map(|(_, c)| c)
}

/// The client attached from `tty`, if it's still there and ours to ask on.
pub fn client(tty: &str) -> Option<Client> {
    clients().into_iter().map(|(_, c)| c).find(|c| c.tty == tty)
}

/// The attached clients that are ours to ask on, with their last activity
/// time.
fn clients() -> Vec<(u64, Client)> {
    let format = "#{client_activity}\t#{client_tty}\t#{client_width}\t#{client_uid}\t#{client_readonly}";
    tmux(&["list-clients", "-F", format]).map_or_else(Vec::new, |out| our_clients(&out, sys::uid()))
}

/// The clients in a `list-clients` listing that are `uid`'s and can type.
/// In a shared session another user's client could see the prompt and
/// answer it, a confirmation included; a read-only one can't answer at all.
/// Without a uid (tmux before 3.3), whose it is can't be told: none is.
fn our_clients(out: &str, uid: u32) -> Vec<(u64, Client)> {
    out.lines()
        .filter_map(|l| {
            let mut f = l.split('\t');
            let activity: u64 = f.next()?.parse().ok()?;
            let tty = f.next()?.to_string();
            let width = f.next()?.parse().ok()?;
            let theirs: u32 = f.next()?.parse().ok()?;
            let readonly = f.next()? == "1";
            (theirs == uid && !readonly).then_some((activity, Client { tty, width }))
        })
        .collect()
}

/// Each pane's process, with the pane as `session:window.pane`.
pub fn pane_pids() -> Vec<(u32, String)> {
    let Some(out) = panes("#{pane_pid}\t#{session_name}:#{window_index}.#{pane_index}") else {
        return Vec::new();
    };
    out.lines()
        .filter_map(|l| {
            let (pid, pane) = l.split_once('\t')?;
            Some((pid.parse().ok()?, ui::clean(pane, false)))
        })
        .collect()
}

/// The tty of the pane `client` is showing.
pub fn active_pane_tty(client: &Client) -> Option<String> {
    let out = tmux(&["list-clients", "-F", "#{client_tty}\t#{pane_tty}"])?;
    out.lines().find_map(|l| l.split_once('\t').filter(|(c, _)| *c == client.tty).map(|(_, p)| p.to_string()))
}

/// The pane on `tty`, as `session:window.pane`.
pub fn pane_on(tty: &str) -> Option<String> {
    let out = panes("#{pane_tty}\t#{session_name}:#{window_index}.#{pane_index}")?;
    out.lines().find_map(|l| l.split_once('\t').filter(|(t, _)| *t == tty).map(|(_, p)| ui::clean(p, false)))
}

/// Whether the pane on `tty` shows its terminal as is: no full-screen
/// program on the alternate screen, and not in copy mode.
pub fn pane_idle(tty: &str) -> bool {
    let Some(out) = panes("#{pane_tty}\t#{alternate_on}\t#{pane_in_mode}") else {
        return false;
    };
    out.lines().any(|l| l.split_once('\t').is_some_and(|(t, modes)| t == tty && modes == "0\t0"))
}

/// Keeps tmux from expanding `#` in text we pass as a format.
fn literal(s: &str) -> String {
    s.replace('#', "##")
}

/// Tells every other client where the prompt went, so whoever's looking
/// at another terminal knows gpg is waiting.
fn notify_others(client: &Client, title: &str) {
    let msg = literal(&format!("pinentry: {title} - prompt open on {}", client.tty));
    for (_, other) in clients().iter().filter(|(_, c)| c.tty != client.tty) {
        let _ = tmux(&["display-message", "-c", &other.tty, &msg]);
    }
}

fn shell_quote(s: &[u8]) -> String {
    format!("'{}'", String::from_utf8_lossy(s).replace('\'', r"'\''"))
}

/// Asks in a popup on `client`, running the `hook` command while it's up.
/// None means the popup couldn't be shown.
/// With `notify`, other clients are told where the prompt went.
pub fn prompt(client: &Client, req: &Request, lay: &Layout, hook: Option<&str>, notify: bool) -> io::Result<Option<Outcome>> {
    // In memory and ours alone: the request names the key and the command.
    let dir = sys::mkdtemp(&sys::runtime_dir()?)?;
    let outcome = popup(client, req, lay, hook, notify, &dir);
    let _ = fs::remove_dir_all(&dir);
    outcome
}

fn popup(client: &Client, req: &Request, lay: &Layout, hook_cmd: Option<&str>, notify: bool, dir: &Path) -> io::Result<Option<Outcome>> {
    OpenOptions::new().write(true).create_new(true).mode(0o600).open(dir.join("req"))?.write_all(req.encode().as_bytes())?;
    sys::mkfifo(&dir.join("resp"))?;
    sys::mkfifo(&dir.join("ctl"))?;
    // Read-write so the opens don't block. The popup gives up once ctl has
    // no writers left: when we return, or if this process dies.
    let rw = || OpenOptions::new().read(true).write(true).clone();
    let mut resp = rw().open(dir.join("resp"))?;
    let ctl = rw().open(dir.join("ctl"))?;
    sys::set_nonblocking(resp.as_raw_fd(), true)?;

    let (x, y, w) = match req.style {
        Style::Bar => ("0", "S", client.width),
        Style::Box | Style::Line => ("C", "C", lay.width + 4),
    };
    let exe = env::current_exe()?;
    let cmd = [exe.as_os_str().as_bytes(), b"--ui", dir.as_os_str().as_bytes()].map(shell_quote);
    let mut popup = Command::new("tmux")
        .args(["display-popup", "-E", "-c", &client.tty, "-x", x, "-y", y])
        .args(["-w", &w.to_string(), "-h", &(lay.rows + 2).to_string(), "-T", &literal(&lay.title)])
        .arg(cmd.join(" "))
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()?;

    // The popup answers "READY" once it's up, then one Outcome line.
    let start = Instant::now();
    let mut buf = Secret::new();
    let mut ready = false;
    let mut hook = None;
    let outcome = loop {
        let exited = !matches!(popup.try_wait(), Ok(None));
        let readable = match sys::poll(&[resp.as_raw_fd()], Some(Duration::from_millis(100))) {
            Ok(r) => r[0] != 0,
            Err(e) => {
                let _ = popup.kill();
                break Err(e);
            }
        };
        if exited || readable {
            let mut chunk = [0; 256];
            while let Ok(n @ 1..) = resp.read(&mut chunk) {
                buf.extend(&chunk[..n]);
            }
            chunk.fill(0);
        }
        if let Some(i) = buf.0.iter().position(|&b| b == b'\n') {
            let line = Secret::from(buf.0.drain(..=i).collect::<Vec<u8>>());
            if line.0 != b"READY\n" {
                break Ok(Some(Outcome::decode(&line.0)));
            }
            if !ready {
                // Only once it's really up, and without the origin: anyone
                // looking at the screen can read a status line, and command
                // lines can hold secrets.
                if notify {
                    notify_others(client, &req.title);
                }
                hook = Some(Hook::open(hook_cmd, req, &format!("popup {}", client.tty)));
            }
            ready = true;
            continue;
        }
        if exited {
            // Closed from tmux before answering: treat it as cancel. Never
            // came up at all (e.g. the client already has a popup): fall back.
            break Ok(ready.then_some(Outcome::Cancel));
        }
        if !ready && start.elapsed() > POPUP_TIMEOUT {
            let _ = popup.kill();
            break Ok(None);
        }
    };
    drop(ctl);
    let _ = popup.wait();
    drop(hook);
    outcome
}

/// Runs inside the popup: show the prompt and send back the answer.
pub fn ui_main(dir: &Path) -> io::Result<()> {
    sys::ignore_interrupts();
    popup_main(dir)
}

fn popup_main(dir: &Path) -> io::Result<()> {
    let opened = open_request(dir);
    // Everything's open, or never will be: either way the files aren't
    // needed. Cleaning up here means the directory goes away even if the
    // wrapper is killed, before we were up or after.
    let _ = fs::remove_dir_all(dir);
    let (mut resp, ctl, req) = opened?;
    sys::set_nonblocking(resp.as_raw_fd(), false)?;
    resp.write_all(b"READY\n")?;

    let tty = OpenOptions::new().read(true).write(true).open("/dev/tty")?;
    let outcome = ui::run(&tty, &req, Some(&ctl), false, None)?;
    resp.write_all(&outcome.encode().0)
}

/// The wrapper's fifos and request in `dir`: (resp, ctl, request).
fn open_request(dir: &Path) -> io::Result<(File, File, Request)> {
    // Non-blocking opens fail instead of hanging if the wrapper is gone.
    let open = |write: bool| {
        OpenOptions::new()
            .read(!write)
            .write(write)
            .custom_flags(libc::O_NONBLOCK)
            .clone()
    };
    let resp = open(true).open(dir.join("resp"))?;
    let ctl = open(false).open(dir.join("ctl"))?;
    let req = fs::read_to_string(dir.join("req"))?;
    let req = Request::decode(&req).ok_or(io::ErrorKind::InvalidData)?;
    Ok((resp, ctl, req))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shell_quote_cases() {
        assert_eq!(shell_quote(b"plain"), "'plain'");
        assert_eq!(shell_quote(b"with space"), "'with space'");
        assert_eq!(shell_quote(b"it's"), r"'it'\''s'");
        assert_eq!(shell_quote(b"$(x) `y` \"z\""), "'$(x) `y` \"z\"'");
        assert_eq!(shell_quote(b""), "''");
    }

    #[test]
    fn popup_cleans_up_even_without_its_wrapper() {
        // The wrapper killed before the popup opened its fifos: nobody else
        // will remove them.
        let base = env::temp_dir().join(format!("pit-tmux-test-{}", std::process::id()));
        fs::create_dir_all(&base).unwrap();
        let dir = sys::mkdtemp(&base).unwrap();
        fs::write(dir.join("req"), Request::default().encode()).unwrap();
        sys::mkfifo(&dir.join("resp")).unwrap();
        sys::mkfifo(&dir.join("ctl")).unwrap();
        assert!(popup_main(&dir).is_err());
        assert!(!dir.exists(), "{} left behind", dir.display());
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn only_our_own_writable_clients() {
        let out = "5\t/dev/pts/1\t80\t1000\t0\n\
                   9\t/dev/pts/2\t90\t1001\t0\n\
                   8\t/dev/pts/3\t100\t1000\t1\n\
                   7\t/dev/pts/4\t110\t\t\n\
                   6\t/dev/pts/5\t120\t1000\t0\n";
        let ttys: Vec<_> = our_clients(out, 1000).into_iter().map(|(a, c)| (a, c.tty, c.width)).collect();
        assert_eq!(ttys, [(5, "/dev/pts/1".into(), 80), (6, "/dev/pts/5".into(), 120)]);
        assert!(our_clients(out, 1002).is_empty());
    }

    #[test]
    fn shell_quote_survives_sh() {
        for s in ["it's", "a'b'c", "$HOME", "x\\y", "tab\there", "'"] {
            let out = Command::new("sh").arg("-c").arg(format!("printf %s {}", shell_quote(s.as_bytes()))).output().unwrap();
            assert_eq!(String::from_utf8(out.stdout).unwrap(), s);
        }
    }
}
