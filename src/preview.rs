//! `pit preview`: sample prompts as gpg-agent sends them, built from
//! gnupg's own messages in the user's language, shown with the settings.

use std::env;
use std::fs::OpenOptions;
use std::io;
use std::os::fd::AsRawFd;

use crate::assuan::{self, State};
use crate::config::Config;
use crate::l10n::{self, Tr, strip_flags};
use crate::sys;
use crate::tmux;
use crate::ui::{self, Kind, Outcome, Style};

/// gpg's key description (gpg_format_keydesc): the intro, the user ID, the
/// key's size, algorithm and ID, its creation date, " (main key ID ...)"
/// for a subkey, and a note.
const KEY_DESC: &str = "%s\n\"%.*s\"\n%u-bit %s key, ID %s,\ncreated %s%s.\n%s";
const UNLOCK_INTRO: &str = "Please enter the passphrase to unlock the OpenPGP secret key:";
const DELETE_INTRO: &str = "Do you really want to permanently delete the OpenPGP secret key:";
const PASSPHRASE: &str = "Passphrase:";
const PIN: &str = "PIN:";
const BAD_PASSPHRASE: &str = "Bad Passphrase";
const TRY: &str = "SETERROR %s (try %d of %d)";
const NEW_KEY: &str = "Please enter the passphrase to%0Aprotect your new key";
const REPEAT: &str = "Repeat:";
const MISMATCH: &str = "does not match - try again";
pub const UNLOCK_CARD: &str = "||Please unlock the card";
/// scdaemon's: a prefix, the card's number, its holder, the signature
/// counter, and a suffix.
pub const CARD_DETAILS: &str = "%sNumber\u{1f}: %s%%0AHolder\u{1f}: %s%%0ACounter\u{1f}: %lu%s";
pub const ATTEMPTS: &str = "Remaining attempts: %d";
/// gpg-agent's: %F is the fingerprint, %c the key's comment.
const SSH: &str = "Please enter the passphrase for the ssh key%%0A  %F%%0A  (%c)";
const DELETE_KEY: &str = "Delete key";
const NO: &str = "No";
const LABEL_OK: &str = "|pinentry-label|_OK";
const LABEL_CANCEL: &str = "|pinentry-label|_Cancel";
const LABEL_PIN: &str = "|pinentry-label|PIN:";

/// Every msgid the samples use, checked against gnupg's catalogs.
#[cfg(test)]
pub const MSGIDS: &[&str] = &[
    KEY_DESC, UNLOCK_INTRO, DELETE_INTRO, PASSPHRASE, PIN, BAD_PASSPHRASE, TRY, NEW_KEY, REPEAT, MISMATCH, UNLOCK_CARD,
    CARD_DETAILS, ATTEMPTS, SSH, DELETE_KEY, NO, LABEL_OK, LABEL_CANCEL, LABEL_PIN,
];

const USER_ID: &str = "First Last (work) <last@example.org>";

/// What gpg-agent sends to set a prompt up (then GETPIN or CONFIRM), and
/// the user ID pit would find to name in it.
struct Sample {
    lines: Vec<String>,
    found: Option<&'static str>,
}

/// Makes a sample in the language it's given.
type Make = fn(Tr) -> Sample;

/// Prompts `pit preview` can show: name, what it is, its kind, and how
/// it's made.
const SAMPLES: &[(&str, &str, Kind, Make)] = &[
    ("key", "unlocking a key", Kind::Pin, |t| sample(t, vec![setdesc(&key_desc(t, UNLOCK_INTRO)), set("SETPROMPT", t(PASSPHRASE))], None)),
    ("retry", "a wrong passphrase, asked again", Kind::Pin, |t| {
        let error = l10n::format(t, TRY, &[&t(BAD_PASSPHRASE), "2", "3"]);
        sample(t, vec![setdesc(&key_desc(t, UNLOCK_INTRO)), set("SETPROMPT", t(PASSPHRASE)), error], None)
    }),
    ("new", "choosing a passphrase, typed twice", Kind::Pin, |t| {
        let lines = vec![format!("SETDESC {}", t(NEW_KEY)), set("SETPROMPT", t(PASSPHRASE)), set("SETREPEAT", t(REPEAT)), set("SETREPEATERROR", t(MISMATCH))];
        sample(t, lines, None)
    }),
    // pit finds the card's key, which gpg-agent doesn't name.
    ("card", "a card's PIN", Kind::Pin, |t| {
        sample(t, vec![format!("SETDESC {}", card_desc(t, "0006 12345678", "First Last", "12", "2")), set("SETPROMPT", t(PIN))], Some(USER_ID))
    }),
    ("ssh", "an ssh key", Kind::Pin, |t| {
        let desc = agent_desc(&t(SSH), "SHA256:3yYhPjqQm0JgVKzq2s6s8LgEw3x4n5B9o0Xq7tZc1uA", "last@laptop");
        sample(t, vec![format!("SETDESC {desc}"), set("SETPROMPT", t(PASSPHRASE))], None)
    }),
    ("confirm", "deleting a key, to confirm", Kind::Confirm, |t| {
        sample(t, vec![setdesc(&key_desc(t, DELETE_INTRO)), set("SETOK", t(DELETE_KEY)), set("SETCANCEL", t(NO))], None)
    }),
];

/// `lines` after the defaults gpg-agent sets first.
fn sample(t: Tr, lines: Vec<String>, found: Option<&'static str>) -> Sample {
    let label = |id| strip_flags(&t(id)).to_string();
    let mut all = vec![
        format!("OPTION default-ok={}", label(LABEL_OK)),
        format!("OPTION default-cancel={}", label(LABEL_CANCEL)),
        format!("OPTION default-prompt={}", label(LABEL_PIN)),
    ];
    all.extend(lines);
    Sample { lines: all, found }
}

fn set(cmd: &str, arg: String) -> String {
    format!("{cmd} {arg}")
}

fn setdesc(text: &str) -> String {
    format!("SETDESC {}", assuan::escape(text.as_bytes()))
}

/// gpg's description of the sample key, after `intro`.
fn key_desc(t: Tr, intro: &'static str) -> String {
    l10n::format(t, KEY_DESC, &[&t(intro), USER_ID, "255", "EdDSA", "3AA5C34371567BD2", "2024-03-01", "", ""])
}

/// A card PIN prompt's description as scdaemon puts it together and
/// gpg-agent passes it on, escaped: the card's `number`, its `holder`, its
/// signature `counter` and the `attempts` left.
pub fn card_desc(t: Tr, number: &str, holder: &str, counter: &str, attempts: &str) -> String {
    let unlock = t(UNLOCK_CARD);
    let details = l10n::format(t, CARD_DETAILS, &["", number, holder, counter, ""]);
    let attempts = l10n::format(t, ATTEMPTS, &[attempts]);
    format!("{}%0A%0A{details}%0A%0A{attempts}", strip_flags(&unlock))
}

/// gpg-agent's own description, `desc` with %F the fingerprint `fpr` and
/// %c the key's `comment`, and %% a %. Anything else stays.
fn agent_desc(desc: &str, fpr: &str, comment: &str) -> String {
    let mut out = String::new();
    let mut rest = desc;
    while let Some(i) = rest.find('%') {
        out.push_str(&rest[..i]);
        rest = &rest[i..];
        let (with, n) = match rest.as_bytes().get(1) {
            Some(b'%') => ("%", 2),
            Some(b'F') => (fpr, 2),
            Some(b'c') => (comment, 2),
            _ => ("%", 1),
        };
        out.push_str(with);
        rest = &rest[n..];
    }
    out.push_str(rest);
    out
}

/// The sample's prompt as pit would show it with `cfg`.
fn request(make: Make, kind: Kind, t: Tr, cfg: &Config) -> io::Result<ui::Request> {
    let sample = make(t);
    let mut st = State::default();
    for line in &sample.lines {
        let (cmd, arg) = line.split_once(' ').unwrap_or((line, ""));
        assuan::handle(&mut st, cmd, arg, &mut Vec::new())?.map_err(|(_, m)| io::Error::other(m))?;
    }
    Ok(st.describe(kind, cfg, |_| sample.found.map(String::from)))
}

/// `pit preview [NAME]`: shows one sample prompt with the settings applied,
/// as a popup of the configured style in tmux and in place elsewhere.
/// Nothing typed is kept or shown, and no key or card is looked up.
pub fn preview(name: Option<&str>) -> io::Result<()> {
    let Some(name) = name else {
        println!("usage: pit preview NAME\n");
        for (name, what, ..) in SAMPLES {
            println!("  {name:8} {what}");
        }
        return Ok(());
    };
    let Some((_, _, kind, make)) = SAMPLES.iter().find(|s| s.0 == name) else {
        let names: Vec<_> = SAMPLES.iter().map(|s| s.0).collect();
        return Err(io::Error::other(format!("no sample {name:?}; try one of: {}", names.join(", "))));
    };
    let cfg = Config::load();
    let catalogs = l10n::Catalogs::installed();
    let mut req = request(*make, *kind, &|id| catalogs.get(id), &cfg)?;
    if cfg.show.origin {
        req.origin = "git commit".into();
    }
    // A popup if there's a tmux client to show it on, else, or if it can't
    // be set up, here. Nobody else is told: nothing is waiting.
    let client = env::var_os("TMUX").and_then(|_| tmux::find_client());
    let popup = client.and_then(|client| {
        req.style = cfg.style;
        let lay = ui::layout(&req, client.width.saturating_sub(4));
        req.width = lay.width;
        tmux::prompt(&client, &req, &lay, None, false).ok().flatten()
    });
    let outcome = match popup {
        Some(o) => o,
        None => {
            let tty = OpenOptions::new().read(true).write(true).open("/dev/tty")?;
            req.style = Style::Bar;
            req.width = sys::winsize(tty.as_raw_fd()).map_or(78, |(cols, _)| cols).saturating_sub(2);
            let out = ui::run(&tty, &req, None, true, None)?;
            // The prompt clears itself when done.
            println!();
            out
        }
    };
    println!("{}", match outcome {
        Outcome::Pin { repeated: true, .. } => "entered, twice",
        Outcome::Pin { .. } => "entered",
        Outcome::Ok => "ok",
        Outcome::NotOk => "not ok",
        Outcome::Timeout => "timed out",
        _ => "cancelled",
    });
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Show;
    use crate::l10n::saved;

    #[test]
    fn fills_the_agents_description() {
        assert_eq!(agent_desc(SSH, "SHA256:x", "me@host"), "Please enter the passphrase for the ssh key%0A  SHA256:x%0A  (me@host)");
        assert_eq!(agent_desc("100%% %q %", "f", "c"), "100% %q %");
    }

    /// In English, each sample is laid out as gnupg writes it.
    #[test]
    fn samples_are_as_gnupg_writes_them() {
        let en = |id: &'static str| id.to_string();
        let cfg = Config::default();
        let desc = |name: &str| {
            let (_, _, kind, make) = SAMPLES.iter().find(|s| s.0 == name).unwrap();
            request(*make, *kind, &en, &cfg).unwrap()
        };
        let key = desc("key");
        assert_eq!(key.desc, format!("{UNLOCK_INTRO}\n\"{USER_ID}\"\n255-bit EdDSA key, ID 3AA5C34371567BD2,\ncreated 2024-03-01."));
        assert_eq!((key.prompt.as_str(), key.ok.as_str(), key.cancel.as_str()), ("Passphrase:", "_OK", "_Cancel"));
        assert_eq!(desc("retry").error, "Bad Passphrase (try 2 of 3)");
        let new = desc("new");
        assert_eq!(new.desc, "Please enter the passphrase to\nprotect your new key");
        assert_eq!((new.repeat.as_deref(), new.repeat_error.as_str()), (Some("Repeat:"), MISMATCH));
        assert_eq!(
            desc("card").desc,
            format!("Please unlock the card\n\"{USER_ID}\"\n\nNumber\u{1f}: 0006 12345678\nHolder\u{1f}: First Last\nCounter\u{1f}: 12\n\nRemaining attempts: 2")
        );
        assert_eq!(desc("card").prompt, "PIN:");
        assert_eq!(desc("ssh").desc, "Please enter the passphrase for the ssh key\n  SHA256:3yYhPjqQm0JgVKzq2s6s8LgEw3x4n5B9o0Xq7tZc1uA\n  (last@laptop)");
        let confirm = desc("confirm");
        assert!(confirm.desc.starts_with(&format!("{DELETE_INTRO}\n\"{USER_ID}\"\n")), "{}", confirm.desc);
        assert_eq!((confirm.ok.as_str(), confirm.cancel.as_str()), ("Delete key", "No"));
    }

    #[test]
    fn prompt_replaces_the_passphrase_label_but_not_a_cards() {
        let en = |id: &'static str| id.to_string();
        let prompt = |cfg: &Config, name: &str| {
            let (_, _, kind, make) = SAMPLES.iter().find(|s| s.0 == name).unwrap();
            request(*make, *kind, &en, cfg).unwrap().prompt
        };
        let cfg = Config { prompt: Some("Password:".into()), ..Config::default() };
        for name in ["key", "retry", "new", "ssh"] {
            assert_eq!(prompt(&cfg, name), "Password:", "{name}");
        }
        assert_eq!(prompt(&cfg, "card"), "PIN:");
        // Hiding the card's details doesn't make it a passphrase prompt.
        let hidden = Config { show: crate::config::Show { card: false, ..Default::default() }, ..cfg };
        assert_eq!(prompt(&hidden, "card"), "PIN:");
        let cfg = Config { prompt: Some("🔑 {prompt}\x1b[2J".into()), ..Config::default() };
        assert_eq!(prompt(&cfg, "key"), "🔑 Passphrase:[2J");
    }

    /// Every sample, in every saved and installed language, takes its
    /// translations whole and is read as it is in English.
    #[test]
    fn samples_read_right_in_gnupgs_languages() {
        let none = Show { origin: false, intro: false, identity: false, key: false, created: false, card: false, attempts: false };
        let cfg = Config { show: Show { intro: true, ..none }, intro: Some("{identity}|{card}|{attempts}".into()), ..Config::default() };
        let langs = saved::all();
        assert!(!langs.is_empty());
        let mut misread = Vec::new();
        for (lang, msgs) in &langs {
            let t = saved::tr(msgs);
            // A translation's conversions are as the msgid's, so it's used.
            for id in MSGIDS {
                let s = t(id);
                let convs = |s: &str| s.match_indices('%').count() - 2 * s.matches("%%").count();
                assert_eq!(convs(&s), convs(id), "{lang}: {id:?} translated as {s:?}");
            }
            for (name, _, kind, make) in SAMPLES {
                let req = request(*make, *kind, &t, &cfg).unwrap();
                let at = format!("{lang} {name}: {:?}", req.desc);
                let want = match *name {
                    "key" | "retry" | "confirm" => format!("{USER_ID}||"),
                    "card" => format!("{USER_ID}|0006 12345678|2"),
                    "ssh" => "last@laptop||".into(),
                    _ => String::new(),
                };
                if !want.is_empty() && req.desc.lines().next() != Some(want.as_str()) {
                    misread.push(at.clone());
                }
                assert!(!req.desc.contains("%0A"), "{at}");
                assert!(!req.prompt.is_empty() && !req.prompt.starts_with('|'), "{at}");
                eprintln!("{at}");
            }
        }
        assert!(misread.is_empty(), "misread:\n{}", misread.join("\n"));
    }
}
