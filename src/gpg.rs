//! Naming the key a prompt is about, for descriptions that only give its
//! fingerprint (gpg-agent's ssh prompts, when the key has no comment) or
//! the card it's on (smartcard PIN prompts).

use std::fs::{self, File};
use std::io::Read;
use std::os::fd::AsRawFd;
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::OnceLock;
use std::time::{Duration, Instant};

use crate::config::Show;
use crate::ui::{self, Secret};
use crate::{origin, sys};

/// Never hold up the prompt for long just to name the key.
const TIMEOUT: Duration = Duration::from_secs(1);

/// Most of a key file looked at: stubs are well under this.
const MAX_KEY_FILE: usize = 64 * 1024;

/// The user ID of the OpenPGP key holding the keygrip in a SETKEYINFO
/// argument ("n/GRIP"), if gpg knows it.
pub fn key_name(keyinfo: &str) -> Option<String> {
    let (_, grip) = keyinfo.split_once('/')?;
    grip_name(grip, Instant::now() + TIMEOUT)
}

/// The user ID of the OpenPGP key holding `grip`, if gpg says by `deadline`.
fn grip_name(grip: &str, deadline: Instant) -> Option<String> {
    if grip.len() != 40 || !grip.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let listing = colons(&["--list-keys", "--", &format!("&{grip}")], deadline)?;
    user_id(&String::from_utf8_lossy(&listing))
}

/// The user ID of the OpenPGP key with subkeys on the card a PIN prompt
/// names ("Number: 30 774 964"). gpg-agent sends no keyinfo for those, and
/// is busy with the card meanwhile, so asking gpg for secret keys would
/// stall: read the agent's key stubs instead, which name their card.
pub fn card_name(desc: &str) -> Option<String> {
    let number = card_number(desc)?;
    let dir = Path::new(&homedir()?).join("private-keys-v1.d");
    let mut grips: Vec<String> = fs::read_dir(dir)
        .ok()?
        .flatten()
        .filter_map(|e| {
            let grip = e.file_name().to_str()?.strip_suffix(".key")?.to_string();
            let serial = read_token(&e.path())?;
            on_card(&serial, &number).then_some(grip)
        })
        .collect();
    grips.sort();
    // A card holds a few keys: TIMEOUT is for them all.
    let deadline = Instant::now() + TIMEOUT;
    grips.iter().find_map(|g| grip_name(g, deadline))
}

/// The card serial in the key file at `path`, if it's a stub for a key on
/// a card. Read a little at a time, no further than it takes to tell, and
/// wiped when done: it may be a real key, and not even protected.
fn read_token(path: &Path) -> Option<String> {
    let mut file = File::open(path).ok()?;
    let mut buf = Secret::with_capacity(MAX_KEY_FILE);
    let mut chunk = [0u8; 256];
    while buf.0.len() < MAX_KEY_FILE {
        let n = file.read(&mut chunk).ok()?;
        buf.extend(&chunk[..n]);
        chunk.fill(0);
        if let Some(settled) = token(&buf.0, n == 0) {
            return settled;
        }
        if n == 0 {
            break;
        }
    }
    None
}

/// The card serial number in a key file's `Token:` line, if it's a stub
/// for a key on a card: Some(Some(serial)). Some(None) once it's settled
/// that there's none, which a real key's `Key:` line says at once: no need
/// to look further. None while the `key` read so far hasn't said, unless
/// it's `all` of the file.
fn token(key: &[u8], all: bool) -> Option<Option<String>> {
    const SHADOWED: &[u8] = b"Key: (shadowed-private-key";
    let mut lines: Vec<&[u8]> = key.split(|&b| b == b'\n').collect();
    // The last piece is a line only at the end of the file.
    let tail = if all { None } else { lines.pop() };
    for line in lines {
        if let Some(t) = line.strip_prefix(b"Token: ") {
            let serial = t.split(|&b| b == b' ').next().unwrap_or_default();
            return Some(std::str::from_utf8(serial).ok().filter(|s| !s.is_empty()).map(String::from));
        }
        if line.starts_with(b"Key: ") && !line.starts_with(SHADOWED) {
            return Some(None);
        }
    }
    // A real key's `Key:` line is long: the start of it is enough.
    match tail {
        Some(t) if t.starts_with(b"Key: ") && t.len() >= SHADOWED.len() && !t.starts_with(SHADOWED) => Some(None),
        _ if all => Some(None),
        _ => None,
    }
}

/// Whether the OpenPGP card with application ID `serial` (D27600012401,
/// version, 4 digits of maker, 8 of serial, 0000) is the one a prompt
/// numbers: by its serial alone, or with the maker in front. A YubiKey's
/// is shown as a decimal number, which may be only 7 digits long.
fn on_card(serial: &str, number: &str) -> bool {
    let serial = serial.to_ascii_uppercase();
    let number = number.to_ascii_uppercase();
    // ASCII, so the slices below fall on characters.
    serial.is_ascii()
        && serial.len() == 32
        && serial.starts_with("D27600012401")
        && match number.len() {
            7 | 8 => serial[20..28] == format!("{number:0>8}"),
            12 => serial[16..28] == number,
            _ => false,
        }
}

/// The card number in a PIN prompt, without spaces.
fn card_number(desc: &str) -> Option<String> {
    // The first of the card's details, in any language.
    let lines: Vec<&str> = desc.lines().collect();
    let first = clean(lines[*card_block(&lines)?.start()]);
    let number: String = first.split_once(':')?.1.split_whitespace().collect();
    (!number.is_empty() && number.bytes().all(|b| b.is_ascii_hexdigit())).then_some(number)
}

/// The `--homedir` gpg-agent, our parent, was started with. It needn't be in
/// the environment it gave us, and without it gpg would look in ~/.gnupg.
fn agent_homedir() -> Option<String> {
    static DIR: OnceLock<Option<String>> = OnceLock::new();
    DIR.get_or_init(|| homedir_arg(&origin::args(std::os::unix::process::parent_id()))).clone()
}

fn homedir_arg(args: &[String]) -> Option<String> {
    args.iter().enumerate().find_map(|(i, a)| match a.strip_prefix("--homedir") {
        Some("") => args.get(i + 1).cloned(),
        Some(v) => v.strip_prefix('=').map(String::from),
        None => None,
    })
}

/// gpg's home: gpg-agent's, else GNUPGHOME, else ~/.gnupg.
fn homedir() -> Option<String> {
    agent_homedir()
        .or_else(|| std::env::var("GNUPGHOME").ok())
        .or_else(|| std::env::var("HOME").ok().map(|h| format!("{h}/.gnupg")))
}

/// Runs gpg with `--with-colons` and `args`, if it's done by `deadline`.
fn colons(args: &[&str], deadline: Instant) -> Option<Vec<u8>> {
    if Instant::now() >= deadline {
        return None;
    }
    let mut gpg = Command::new("gpg");
    // It finds GNUPGHOME and ~/.gnupg itself. Spelt out, ~/.gnupg can look
    // like another home to it, with its own sockets and daemons.
    if let Some(dir) = agent_homedir() {
        gpg.arg("--homedir").arg(dir);
    }
    let mut child = gpg
        .args(["--batch", "--no-auto-check-trustdb", "--with-colons"])
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .ok()?;
    let mut out = child.stdout.take()?;
    let (mut buf, mut chunk) = (Vec::new(), [0; 4096]);
    let done = loop {
        let Some(left) = deadline.checked_duration_since(Instant::now()) else { break false };
        match sys::poll(&[out.as_raw_fd()], Some(left)) {
            Ok(r) if r[0] != 0 => {}
            _ => break false,
        }
        match out.read(&mut chunk) {
            Ok(0) => break true,
            Ok(n) => buf.extend_from_slice(&chunk[..n]),
            Err(_) => break false,
        }
    };
    if !done {
        let _ = child.kill();
    }
    let ok = child.wait().is_ok_and(|s| s.success());
    (done && ok).then_some(buf)
}

/// The primary user ID from a `--with-colons` listing. There's no field for
/// it: gpg lists the primary first, and only moves a revoked one down. As
/// it may be shown, with nothing in it that would do more than show.
fn user_id(listing: &str) -> Option<String> {
    listing
        .lines()
        .map(|l| l.split(':').collect::<Vec<_>>())
        .find(|f| f[0] == "uid" && f.get(1) != Some(&"r"))
        .and_then(|f| f.get(9).map(|uid| ui::clean(&unescape(uid), false)))
        .filter(|uid| !uid.is_empty())
}

/// Undoes gpg's `\xNN` escapes in colon listings.
fn unescape(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        let hex = b.get(i + 2..i + 4).and_then(|h| std::str::from_utf8(h).ok());
        match (b[i], b.get(i + 1), hex.and_then(|h| u8::from_str_radix(h, 16).ok())) {
            (b'\\', Some(b'x'), Some(v)) => {
                out.push(v);
                i += 4;
            }
            (c, ..) => {
                out.push(c);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Puts `name` next to the fingerprint in `desc`, or on a line of its own:
/// for a card, after the text ahead of the card's details, so those (and
/// scdaemon's remaining attempts) aren't taken for the intro. It's quoted
/// the way gpg quotes user IDs, so the line style picks it up.
pub fn add_name(desc: &str, name: &str) -> String {
    let mut lines: Vec<String> = desc.lines().map(String::from).collect();
    let quoted = format!("\"{name}\"");
    if let Some(line) = lines.iter_mut().find(|l| is_fingerprint(l.trim())) {
        line.push_str(&format!(" {quoted}"));
    } else if let Some(i) = card_block(&lines.iter().map(String::as_str).collect::<Vec<_>>()).map(|c| *c.start()) {
        let at = (0..i).rev().find(|&j| !lines[j].trim().is_empty()).map_or(0, |j| j + 1);
        lines.insert(at, quoted);
    } else {
        lines.push(quoted);
    }
    lines.join("\n")
}

#[derive(Clone, Copy, PartialEq)]
enum Part {
    Note,
    Intro,
    Identity,
    Key,
    Created,
    /// ssh's one line holding the key's fingerprint and, after it, the
    /// quoted name: both the key and the identity.
    Print,
    /// The key's comment, in parentheses under ssh's fingerprint. Some
    /// translations go on after it with the rest of the intro.
    Comment,
    /// A card's details: "Number: ...", then "Holder: ", "Counter: ".
    Card,
    /// "Remaining attempts: 2".
    Attempts,
    Other,
}

/// ssh's fingerprint line split into the fingerprint and the quoted name
/// after it, if it has one. None for any other line.
fn split_print(l: &str) -> Option<(&str, &str)> {
    let t = l.trim();
    let (fp, rest) = t.split_once(char::is_whitespace).map_or((t, ""), |(a, b)| (a, b.trim()));
    (is_fingerprint(fp) && (rest.is_empty() || rest.starts_with('"'))).then_some((fp, rest))
}

/// ssh's comment line split into the comment, in its parentheses, and
/// what a translation puts after it ("(me@host) için ..."). None for a
/// line that doesn't start with one.
fn split_comment(l: &str) -> Option<(&str, &str)> {
    let t = l.trim();
    if !t.starts_with('(') {
        return None;
    }
    let mut depth = 0;
    let close = t.char_indices().find(|&(_, c)| {
        depth += i32::from(c == '(') - i32::from(c == ')');
        depth == 0
    });
    match close {
        Some((i, _)) => Some((&t[..=i], t[i + 1..].trim())),
        // Unbalanced inside: all of it, if it closes.
        None => t.ends_with(')').then_some((t, "")),
    }
}

fn words(l: &str) -> impl Iterator<Item = &str> {
    // Anything else ends a word, a translation's punctuation included.
    l.split(|c: char| !(c.is_ascii_alphanumeric() || c == '-')).filter(|w| !w.is_empty())
}

/// The quote marks gpg's translations put around a user ID: each opening
/// one, and what may close it.
const QUOTES: [(char, &[char]); 5] =
    [('"', &['"']), ('“', &['”']), ('„', &['“', '”']), ('«', &['»']), ('»', &['«'])];

fn opens_quote(l: &str) -> bool {
    l.trim().starts_with(|c| QUOTES.iter().any(|q| q.0 == c))
}

/// The user ID quoted in `desc`: in plain quotes anywhere, else in a
/// translation's at the start of a line. It runs to the last closing mark
/// on its line, as a user ID may hold quotes of its own.
pub fn quoted_name(desc: &str) -> Option<&str> {
    fn plain(l: &str) -> Option<&str> {
        let (start, end) = (l.find('"')?, l.rfind('"')?);
        (end > start).then(|| &l[start + 1..end])
    }
    // A translation's own marks first on their line: the user ID inside
    // may hold plain quotes.
    fn translated(l: &str) -> Option<&str> {
        let mut chars = l.trim().chars();
        let open = chars.next().filter(|&c| c != '"')?;
        let close = QUOTES.iter().find(|q| q.0 == open)?.1;
        let rest = chars.as_str();
        rest.rfind(close).map(|end| rest[..end].trim())
    }
    desc.lines().find_map(|l| translated(l).or_else(|| plain(l)))
}

/// A user ID's name, comment and address, by the usual "Name (comment)
/// <address>". Any may be empty. A lone word with an @ is an address, and
/// what's otherwise unlike that, an X.509 subject included, is all name.
fn split_id(id: &str) -> (&str, &str, &str) {
    let id = id.trim();
    if id.starts_with('/') {
        return (id, "", "");
    }
    let (rest, address) = match id.strip_suffix('>').and_then(|i| i.rsplit_once('<')) {
        Some((rest, address)) => (rest.trim(), address),
        None if id.contains('@') && !id.contains([' ', '(', '<']) => ("", id),
        None => (id, ""),
    };
    // The comment is the last parentheses, which may hold more of them.
    let mut depth = 0;
    let open = rest.ends_with(')').then(|| {
        rest.char_indices().rev().find(|&(_, c)| {
            depth += i32::from(c == ')') - i32::from(c == '(');
            depth == 0
        })
    });
    match open.flatten() {
        Some((i, _)) => (rest[..i].trim(), &rest[i + 1..rest.len() - 1], address),
        None => (rest, "", address),
    }
}

/// A YYYY-MM-DD date, as gpg writes them in any language.
fn date(w: &str) -> bool {
    let b = w.as_bytes();
    b.len() == 10 && b[4] == b'-' && b[7] == b'-' && b.iter().enumerate().all(|(i, c)| i == 4 || i == 7 || c.is_ascii_digit())
}

/// A key ID as gpg's keyid-format writes it: 16 digits, or 0x and 8 or 16.
/// A bare 8 isn't taken: a card's number looks the same.
fn key_id(w: &str) -> bool {
    let (id, short) = w.strip_prefix("0x").map_or((w, false), |id| (id, id.len() == 8));
    (id.len() == 16 || short) && id.bytes().all(|b| b.is_ascii_hexdigit())
}

/// What each line of `desc` is. Told apart by their shape, which holds in
/// any language: the user ID is quoted (ssh has a
/// fingerprint, with its comment below), the key line names a key ID,
/// the created line has a date, and the intro is what comes before the user
/// ID. gpg-agent's note is ahead of a blank line.
fn parts(desc: &str) -> Vec<(Part, &str)> {
    let lines: Vec<&str> = desc.lines().collect();
    // The note, if any: up to the first blank line, with more after it,
    // and no user ID in it (a card's prompt has a blank line after it).
    let quoted = |l: &&str| opens_quote(l) || split_print(l).is_some_and(|(_, n)| !n.is_empty());
    let body = match lines.iter().position(|l| l.trim().is_empty()) {
        Some(i)
            if lines[..i].iter().any(|l| !l.trim().is_empty())
                && !lines[..i].iter().any(quoted)
                && lines[i..].iter().any(|l| !l.trim().is_empty()) =>
        {
            i
        }
        _ => 0,
    };
    // The user ID is quoted; ssh's prompt has none, only a fingerprint
    // (with the name after it if the key has one).
    let identity = lines[body..]
        .iter()
        .position(|l| opens_quote(l))
        .or_else(|| lines[body..].iter().position(|l| split_print(l).is_some()))
        .map(|i| i + body);
    let card = card_block(&lines);
    // The line just past the card's details, after a blank, that ends in a
    // count: "Remaining attempts: 2", in any language.
    let attempts = card.as_ref().and_then(|c| {
        let i = (c.end() + 1..lines.len()).find(|&i| !lines[i].trim().is_empty())?;
        // Chinese uses a full-width colon.
        let (label, n) = lines[i].trim().rsplit_once([':', '：'])?;
        let n = n.trim();
        let count = !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit());
        (count && !label.trim().is_empty() && !label.contains('\u{1f}')).then_some(i)
    });
    let part = |i: usize, t: &str| {
        if i < body {
            Part::Note
        } else if t.is_empty() {
            Part::Other
        } else if card.as_ref().is_some_and(|c| c.contains(&i)) {
            Part::Card
        } else if Some(i) == attempts {
            Part::Attempts
        } else if split_comment(t).is_some() && i > 0 && split_print(lines[i - 1]).is_some() {
            Part::Comment
        } else if Some(i) == identity {
            if split_print(t).is_some() { Part::Print } else { Part::Identity }
        } else if identity.is_some_and(|id| i < id) {
            Part::Intro
        } else if words(t).any(date) {
            Part::Created
        } else if words(t).any(key_id) {
            Part::Key
        } else {
            Part::Other
        }
    };
    lines.iter().enumerate().map(|(i, l)| (part(i, l.trim()), *l)).collect()
}

/// A line without scdaemon's unit separators, trimmed.
fn clean(l: &str) -> String {
    l.trim().replace('\u{1f}', "")
}

/// `desc` with what a translation got wrong set right: Norwegian's writes
/// scdaemon's unit separator as the text "\x1f".
pub fn mend_desc(desc: &str) -> String {
    desc.replace("\\x1f:", "\u{1f}:")
}

/// Whether `l` is one of scdaemon's card details: it puts a unit separator
/// after each label, for alignment ("Number\x1f: 0006 30774964").
pub fn is_card_detail(l: &str) -> bool {
    l.split_once(':').is_some_and(|(label, _)| label.trim_end().ends_with('\u{1f}') && !label.trim().is_empty())
}

/// The lines of a card's details: a run of them as scdaemon marks them,
/// else, in a translation without the marks (Italian's), a short label and
/// a card number ("Numero: 0006 30774964"), then the one-word fields after.
fn card_block(lines: &[&str]) -> Option<std::ops::RangeInclusive<usize>> {
    if let Some(i) = lines.iter().position(|l| is_card_detail(l)) {
        let n = lines[i + 1..].iter().take_while(|l| is_card_detail(l)).count();
        return Some(i..=i + n);
    }
    let numbered = |l: &&str| {
        card_field(l).is_some_and(|(label, value)| {
            let digits = value.chars().filter(char::is_ascii_hexdigit).count();
            (1..=2).contains(&label.split_whitespace().count())
                && digits >= 7
                && value.chars().all(|c| c.is_ascii_hexdigit() || c == ' ')
        })
    };
    let i = lines.iter().position(numbered)?;
    let n = lines[i + 1..]
        .iter()
        .take_while(|l| card_field(l).is_some_and(|(label, _)| label.split_whitespace().count() == 1))
        .count();
    Some(i..=i + n)
}

/// A "Label: value" line in a card's details; the value may be empty.
fn card_field(l: &str) -> Option<(String, String)> {
    let l = clean(l);
    let (label, value) = l.split_once(':')?;
    let short = (1..=2).contains(&label.split_whitespace().count());
    short.then(|| (label.trim().to_string(), value.trim().to_string()))
}

/// `desc` without the parts of gpg's description `show` leaves out, and
/// with its intro replaced by `intro`, if given, where {identity}, {key}
/// and {created} stand for those parts, {name}, {comment} and {address} for
/// the pieces of the identity, {date} for the created date, {card} for a
/// card's number and {attempts} for the PIN tries it has left (see `fill`
/// for optional `[...]` groups). gpg-agent's note, and anything not one of
/// these parts, stays.
pub fn trim_desc(desc: &str, show: &Show, intro: Option<&str>) -> String {
    let parts = parts(desc);
    let of = |p: Part| parts.iter().find(|(q, _)| *q == p).map_or("", |(_, l)| l.trim());
    let print = parts.iter().find(|(q, _)| *q == Part::Print).and_then(|(_, l)| split_print(l));
    let comment = split_comment(of(Part::Comment)).map_or("", |(c, _)| &c[1..c.len() - 1]);
    let line = print.map_or_else(|| of(Part::Identity), |(_, name)| name);
    let identity = quoted_name(line).unwrap_or(comment);
    let (name, id_comment, address) = split_id(identity);
    let key = print.map_or_else(|| of(Part::Key), |(fp, _)| fp);
    let card = of(Part::Card).replace('\u{1f}', "");
    let card = card.split_once(':').map_or("", |(_, n)| n.trim());
    let attempts = of(Part::Attempts).rsplit_once([':', '：']).map_or("", |(_, n)| n.trim());
    let mut out: Vec<String> = Vec::new();
    let mut intro_done = false;
    for &(part, line) in &parts {
        if part == Part::Print {
            // Whole when both its parts are shown; else only the one.
            match (show.key, show.identity, split_print(line)) {
                (true, true, _) => out.push(line.to_string()),
                (true, false, Some((fp, _))) => out.push(fp.to_string()),
                (false, true, Some((_, name))) if !name.is_empty() => out.push(name.to_string()),
                _ => {}
            }
            continue;
        }
        if part == Part::Comment {
            // An empty "()" says nothing; what follows it is the intro's.
            let (c, rest) = split_comment(line).unwrap_or_default();
            let lead = &line[..line.len() - line.trim_start().len()];
            match (show.identity && c != "()", show.intro && intro.is_none() && !rest.is_empty()) {
                (true, true) => out.push(line.to_string()),
                (true, false) => out.push(format!("{lead}{c}")),
                (false, true) => out.push(format!("{lead}{rest}")),
                (false, false) => {}
            }
            continue;
        }
        let shown = match part {
            Part::Note | Part::Other | Part::Print => true,
            Part::Intro => show.intro,
            Part::Identity => show.identity,
            Part::Comment => unreachable!("shown above"),
            Part::Key => show.key,
            Part::Created => show.created,
            // A detail with no value, such as an unset holder, says nothing.
            Part::Card => show.card && card_field(line).is_none_or(|(_, v)| !v.is_empty()),
            Part::Attempts => show.attempts,
        };
        match (part, intro) {
            _ if !shown => {}
            (Part::Intro, Some(t)) => {
                if !intro_done {
                    out.push(fill(
                        t,
                        &[
                            ("identity", identity),
                            ("name", name),
                            ("comment", id_comment),
                            ("address", address),
                            ("key", key.trim_end_matches([',', '，'])),
                            ("created", of(Part::Created).trim_end_matches(['.', '。'])),
                            ("date", words(of(Part::Created)).find(|w| date(w)).unwrap_or("")),
                            ("card", card),
                            ("attempts", attempts),
                        ],
                    ));
                    intro_done = true;
                }
            }
            _ => out.push(line.to_string()),
        }
    }
    out.join("\n")
}

/// `template` with each {placeholder} named in `values` replaced by its value,
/// in one pass, so a value is never itself filled in. A `[...]` group is left
/// out when one of the placeholders in it is empty; `|` splits a group into
/// branches, of which the first with none empty is shown, so `[{a}|{b}|none]`
/// falls back in turn. Groups nest. A backslash makes the next `\`, `[`, `]`,
/// `|`, `{` or `}` literal; before anything else it stays. An unclosed `[`, a
/// `]` or `|` outside a group, and any other {name} stay as written, and the
/// last does not count towards a group.
fn fill(template: &str, values: &[(&str, &str)]) -> String {
    // Each open group's branches: their text so far, and whether a placeholder
    // in them was empty. The outermost has one branch and never closes.
    let mut groups: Vec<Vec<(String, bool)>> = vec![vec![(String::new(), false)]];
    let mut rest = template;
    while let Some(c) = rest.chars().next() {
        let depth = groups.len();
        let branches = groups.last_mut().expect("the outermost group stays");
        let top = branches.last_mut().expect("a group has a branch");
        if let Some(e @ ('\\' | '[' | ']' | '|' | '{' | '}')) = rest.strip_prefix('\\').and_then(|r| r.chars().next()) {
            top.0.push(e);
            rest = &rest[1 + e.len_utf8()..];
            continue;
        }
        let value = (c == '{')
            .then(|| rest[1..].split_once('}'))
            .flatten()
            .and_then(|(w, _)| values.iter().find(|(k, _)| *k == w).map(|(_, v)| (w.len() + 2, *v)));
        match (c, value) {
            ('{', Some((len, v))) => {
                top.0 += v;
                top.1 |= v.is_empty();
                rest = &rest[len..];
                continue;
            }
            ('[', _) => groups.push(vec![(String::new(), false)]),
            ('|', _) if depth > 1 => branches.push((String::new(), false)),
            (']', _) if depth > 1 => {
                let closed = groups.pop().expect("more than one");
                if let Some((text, _)) = closed.into_iter().find(|(_, empty)| !empty) {
                    let outer = groups.last_mut().and_then(|g| g.last_mut()).expect("the outermost group stays");
                    outer.0 += &text;
                }
            }
            _ => top.0.push(c),
        }
        rest = &rest[c.len_utf8()..];
    }
    // Unclosed groups are literal, as filled.
    while let Some(branches) = groups.pop() {
        let text = branches.into_iter().map(|(t, _)| t).collect::<Vec<_>>().join("|");
        match groups.last_mut().and_then(|g| g.last_mut()) {
            Some(outer) => {
                outer.0.push('[');
                outer.0 += &text;
            }
            None => return text,
        }
    }
    unreachable!("the outermost group returns")
}

fn is_fingerprint(s: &str) -> bool {
    let hex = |s: &str| s.len() >= 16 && s.bytes().all(|b| b.is_ascii_hexdigit() || b == b':');
    !s.contains(char::is_whitespace)
        && (s.starts_with("SHA256:") || s.strip_prefix("MD5:").is_some_and(hex) || hex(s))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn trims_desc() {
        let desc = "Please enter the passphrase to unlock the OpenPGP secret key:\n\"User <a@x>\"\n255-bit EDDSA key, ID 3AA5C34371567BD2,\ncreated 2024-03-01.\n";
        let all = Show::default();
        let only = |f: fn(&mut Show)| {
            let mut s = Show { origin: false, intro: false, identity: false, key: false, created: false, card: false, attempts: false };
            f(&mut s);
            trim_desc(desc, &s, None)
        };
        assert_eq!(trim_desc(desc, &all, None), desc.trim_end());
        assert_eq!(only(|s| s.intro = true), "Please enter the passphrase to unlock the OpenPGP secret key:");
        assert_eq!(only(|s| s.identity = true), "\"User <a@x>\"");
        assert_eq!(only(|s| s.key = true), "255-bit EDDSA key, ID 3AA5C34371567BD2,");
        assert_eq!(only(|s| s.created = true), "created 2024-03-01.");
        // gpg-agent's note on a remote request, and what isn't known, stay.
        let remote = format!("Note: Request from a remote site.\n\n{desc}");
        assert_eq!(trim_desc(&remote, &Show { identity: false, ..all }, None).lines().next(), Some("Note: Request from a remote site."));
        assert_eq!(trim_desc("No card found.", &Show { intro: false, ..all }, None), "No card found.");
    }

    #[test]
    fn knows_the_key_line_in_any_keyid_format() {
        let show = Show { identity: true, intro: false, key: false, created: false, origin: false, card: false, attempts: false };
        for id in ["3AA5C34371567BD2", "0x3AA5C34371567BD2", "0x71567BD2"] {
            let desc = format!("Unlock:\n\"User <a@x>\"\n4096-bit RSA key, ID {id},\ncreated 2024-03-01.");
            assert_eq!(trim_desc(&desc, &show, None), "\"User <a@x>\"", "{id}");
        }
    }

    #[test]
    fn knows_translated_quotes() {
        let none = Show { origin: false, intro: false, identity: false, key: false, created: false, card: false, attempts: false };
        for (open, close) in [("“", "”"), ("„", "“"), ("„", "”"), ("«", "»"), ("«\u{a0}", "\u{a0}»"), ("»", "«")] {
            let id = format!("{open}User <a@x>{close}");
            let desc = format!("Unlock:\n{id}\n4096-bit RSA key, ID 3AA5C34371567BD2,\ncreated 2024-03-01.");
            assert_eq!(trim_desc(&desc, &none, None), "", "{id}");
            assert_eq!(trim_desc(&desc, &Show { identity: true, ..none }, None), id);
            assert_eq!(trim_desc(&desc, &Show { intro: true, ..none }, Some("{identity}")), "User <a@x>");
            assert_eq!(quoted_name(&desc), Some("User <a@x>"));
        }
    }

    #[test]
    fn knows_parts_beside_chinese_punctuation() {
        let desc = "请输入：\n\"/CN=U\"\nS/N 01，ID 0x1234ABCD，\n创建于 2024-03-01，过期于 2026-03-01。";
        let none = Show { origin: false, intro: false, identity: false, key: false, created: false, card: false, attempts: false };
        assert_eq!(trim_desc(desc, &none, None), "");
        let show = Show { intro: true, ..none };
        assert_eq!(trim_desc(desc, &show, Some("{key}|{date}")), "S/N 01，ID 0x1234ABCD|2024-03-01");
        assert!(trim_desc(desc, &show, Some("{created}")).ends_with("2026-03-01"));
    }

    #[test]
    fn ssh_comment_is_the_identity() {
        let fp = "SHA256:xkwLotlAn0n11CS5wQxDJgwquzzGFAcI7qTH0LAY9zM";
        let none = Show { origin: false, intro: false, identity: false, key: false, created: false, card: false, attempts: false };
        let identity = Show { identity: true, ..none };
        let intro = Show { intro: true, ..none };
        let desc = format!("Please enter the passphrase for the ssh key\n  {fp}\n  (me@host)");
        assert_eq!(trim_desc(&desc, &Show::default(), None), desc);
        assert_eq!(trim_desc(&desc, &none, None), "");
        assert_eq!(trim_desc(&desc, &identity, None), "  (me@host)");
        assert_eq!(trim_desc(&desc, &intro, Some("Unlock {identity}")), "Unlock me@host");
        // No comment: nothing to show for it.
        let bare = format!("Please enter the passphrase for the ssh key\n  {fp}\n  ()");
        assert_eq!(trim_desc(&bare, &identity, None), "");
        assert_eq!(trim_desc(&bare, &Show::default(), None), format!("Please enter the passphrase for the ssh key\n  {fp}"));
        // A name pit added goes ahead of the comment.
        let named = add_name(&desc, "User <a@x>");
        assert_eq!(trim_desc(&named, &identity, None), "\"User <a@x>\"\n  (me@host)");
        assert_eq!(trim_desc(&named, &intro, Some("{identity}")), "User <a@x>");
        // A translation's intro may go on after the comment (Turkish's).
        let tr = format!("Lütfen\n  {fp}\n  (me@host) ssh anahtarı için giriniz");
        assert_eq!(trim_desc(&tr, &identity, None), "  (me@host)");
        assert_eq!(trim_desc(&tr, &intro, None), "Lütfen\n  ssh anahtarı için giriniz");
        assert_eq!(trim_desc(&tr, &intro, Some("Unlock {identity}")), "Unlock me@host");
        assert_eq!(trim_desc(&tr, &Show::default(), None), tr);
        assert_eq!(split_comment("(a (b)) c"), Some(("(a (b))", "c")));
        assert_eq!(split_comment("(a (b)"), Some(("(a (b)", "")));
        // The question after it, when asked to allow its use, stays.
        let confirm = format!("An ssh process requested the use of key\n  {fp}\n  (me@host)\nDo you want to allow this?");
        assert_eq!(trim_desc(&confirm, &none, None), "Do you want to allow this?");
    }

    #[test]
    fn trims_ssh_desc() {
        let fp = "SHA256:xkwLotlAn0n11CS5wQxDJgwquzzGFAcI7qTH0LAY9zM";
        let desc = format!("Please enter the passphrase for the ssh key\n  {fp} \"User <a@x>\"");
        let all = Show::default();
        let none = Show { origin: false, intro: false, identity: false, key: false, created: false, card: false, attempts: false };
        assert_eq!(trim_desc(&desc, &all, None), desc);
        assert_eq!(trim_desc(&desc, &Show { intro: true, ..none }, None), "Please enter the passphrase for the ssh key");
        assert_eq!(trim_desc(&desc, &Show { identity: true, ..none }, None), "\"User <a@x>\"");
        assert_eq!(trim_desc(&desc, &Show { key: true, ..none }, None), fp);
        assert_eq!(trim_desc(&desc, &Show { key: true, identity: true, ..none }, None), format!("  {fp} \"User <a@x>\""));
        assert_eq!(trim_desc(&desc, &none, None), "");
        // A key with no name: nothing for the identity to show.
        let bare = format!("Please enter the passphrase for the ssh key\n  {fp}");
        assert_eq!(trim_desc(&bare, &Show { identity: true, ..none }, None), "");
        assert_eq!(trim_desc(&bare, &Show { key: true, ..none }, None), fp);
        // The intro replaced, as for gpg's.
        let show = Show { intro: true, key: true, ..none };
        assert_eq!(trim_desc(&desc, &show, Some("Unlock {identity}")), format!("Unlock User <a@x>\n{fp}"));
        // With gpg-agent's note ahead of it.
        let remote = format!("Note: Request from a remote site.\n\n{desc}");
        assert_eq!(trim_desc(&remote, &Show { intro: true, ..none }, None), "Note: Request from a remote site.\n\nPlease enter the passphrase for the ssh key");
    }

    #[test]
    fn replaces_intro() {
        let desc = "Please enter the passphrase to unlock\nthe OpenPGP secret key:\n\"User <a@x>\"\n255-bit EDDSA key, ID 3AA5C34371567BD2,\ncreated 2024-03-01.";
        let show = Show { identity: false, key: false, created: false, ..Show::default() };
        let t = "Unlock {identity} ({key}, {created}) {other}";
        assert_eq!(
            trim_desc(desc, &show, Some(t)),
            "Unlock User <a@x> (255-bit EDDSA key, ID 3AA5C34371567BD2, created 2024-03-01) {other}"
        );
        assert_eq!(trim_desc(desc, &Show { intro: false, ..show }, Some(t)), "");
        assert_eq!(trim_desc(desc, &show, Some("Unlock (Created {date})")), "Unlock (Created 2024-03-01)");
        // No user ID, no intro to replace.
        assert_eq!(trim_desc("Enter the PIN", &show, Some("x")), "Enter the PIN");
    }

    /// The msgids of a card PIN prompt's pieces.
    const CARD_KEYS: [&str; 3] =
        ["Please unlock the card", "%sNumber\u{1f}: %s%%0AHolder\u{1f}: %s%%0ACounter\u{1f}: %lu%s", "Remaining attempts: %d"];

    /// A card PIN prompt as scdaemon and gpg-agent put it together from a
    /// translation's `[unlock, details, attempts]`: number 0006 30774964, no
    /// holder, counter 12, two tries left.
    fn card_prompt(t: [&str; 3]) -> String {
        let mut details = t[1].to_string();
        for arg in ["", "0006 30774964", "", "12", ""] {
            // Skip each %% pair while looking for the next conversion.
            let mut from = 0;
            let found = loop {
                let Some(j) = details[from..].find('%').map(|j| from + j) else { break None };
                if details[j..].starts_with("%%") {
                    from = j + 2;
                    continue;
                }
                let end = details[j..].find(['s', 'u']).map_or(j + 1, |k| j + k + 1);
                break Some((j, end));
            };
            let (i, end) = found.expect("as many conversions as arguments");
            details.replace_range(i..end, arg);
        }
        let details = details.replace("%%0A", "\n");
        let desc = format!("{}\n\n{details}\n\n{}", t[0], t[2].replace("%d", "2"));
        mend_desc(&desc)
    }

    /// Fails naming the language when pit misreads its card prompt.
    fn check_card_prompt(lang: &str, t: [&str; 3]) {
        let desc = card_prompt(t);
        let at = |what: &str| format!("{lang}: {what} in {desc:?}");
        assert_eq!(card_number(&desc).as_deref(), Some("000630774964"), "{}", at("card number"));
        let named = add_name(&desc, "User <a@x>");
        let all = Show::default();
        let out = trim_desc(&named, &all, Some("{card}|{attempts}"));
        assert!(out.starts_with("0006 30774964|2\n"), "{}: got {out:?}", at("placeholders"));
        let out = trim_desc(&named, &all, None);
        assert!(!out.lines().any(|l| card_field(l).is_some_and(|(_, v)| v.is_empty())), "{}: got {out:?}", at("empty holder"));
        assert!(out.lines().any(|l| l.ends_with(": 12")), "{}: got {out:?}", at("counter"));
        assert!(!out.contains("\\x1f"), "{}: got {out:?}", at("separator written out"));
        let hidden = trim_desc(&named, &Show { card: false, attempts: false, ..all }, None);
        assert!(!hidden.contains("30774964") && !hidden.contains('2'), "{}: got {hidden:?}", at("hiding"));
        // Shown with --nocapture: what was read, the details as gpg wrote
        // them (unit separators as ␟), and what -card -attempts leaves.
        let read = trim_desc(&named, &all, Some("card={card} attempts={attempts}"));
        let read = read.lines().next().unwrap_or("");
        let details: Vec<String> = out.lines().filter(|l| l.contains([':', '：'])).map(|l| l.replace('\u{1f}', "␟")).collect();
        let left = hidden.lines().filter(|l| !l.trim().is_empty()).collect::<Vec<_>>().join(" / ");
        eprintln!("{lang}\n       {read}\n       shown:  {}\n       hidden: {left}", details.join(" / "));
    }

    /// The saved translations of a card prompt's pieces, one language a
    /// line: its name, then `CARD_KEYS` translated, tab-separated.
    const CARD_TSV: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/data/gnupg-card.tsv");

    fn tsv_escape(s: &str) -> String {
        s.replace('\\', "\\\\").replace('\t', "\\t").replace('\n', "\\n").replace('\u{1f}', "\\u1f")
    }

    fn tsv_unescape(s: &str) -> String {
        let mut out = String::new();
        let mut chars = s.chars();
        while let Some(c) = chars.next() {
            if c != '\\' {
                out.push(c);
                continue;
            }
            match chars.next() {
                Some('t') => out.push('\t'),
                Some('n') => out.push('\n'),
                Some('u') => {
                    let hex: String = chars.by_ref().take(2).collect();
                    out.push(char::from_u32(u32::from_str_radix(&hex, 16).unwrap()).unwrap());
                }
                Some(c) => out.push(c),
                None => out.push('\\'),
            }
        }
        out
    }

    type CardRows = std::collections::BTreeMap<String, [String; 3]>;

    fn read_card_tsv(text: &str) -> CardRows {
        text.lines()
            .filter(|l| !l.starts_with('#') && !l.is_empty())
            .map(|row| {
                let cols: Vec<String> = row.split('\t').map(tsv_unescape).collect();
                let [lang, a, b, c] = <[String; 4]>::try_from(cols).unwrap_or_else(|_| panic!("bad row {row:?}"));
                (lang, [a, b, c])
            })
            .collect()
    }

    fn write_card_tsv(rows: &CardRows) -> String {
        let mut out = String::from("# Card prompt translations from gnupg2's catalogs, for src/gpg.rs's tests.\n");
        out.push_str("# Rewrite: PIT_UPDATE_LOCALES=1 cargo test reads_card_prompts\n");
        for (lang, t) in rows {
            let cols: Vec<String> = std::iter::once(lang.as_str()).chain(t.iter().map(String::as_str)).map(tsv_escape).collect();
            out.push_str(&cols.join("\t"));
            out.push('\n');
        }
        out
    }

    /// The messages in a gettext .mo file.
    fn mo_catalog(b: &[u8]) -> Vec<(String, String)> {
        let u32_at = |i: usize| b.get(i..i + 4).map_or(0, |w| u32::from_le_bytes(w.try_into().unwrap()) as usize);
        if u32_at(0) != 0x9504_12de {
            return Vec::new();
        }
        let (n, ids, strs) = (u32_at(8), u32_at(12), u32_at(16));
        let text = |table: usize, i: usize| {
            let (len, off) = (u32_at(table + 8 * i), u32_at(table + 8 * i + 4));
            b.get(off..off + len).map_or_else(String::new, |t| String::from_utf8_lossy(t).into_owned())
        };
        (0..n).map(|i| (text(ids, i), text(strs, i))).collect()
    }

    /// The card prompt's pieces in each gnupg2 translation installed under
    /// $PIT_LOCALE_DIR, else /usr/share/locale, and in English; empty where
    /// there's no gnupg2. Those it leaves untranslated are left out.
    fn installed_card_rows() -> CardRows {
        let dir = std::env::var("PIT_LOCALE_DIR").unwrap_or_else(|_| "/usr/share/locale".into());
        let english = CARD_KEYS.map(String::from);
        let mut rows = CardRows::new();
        for e in fs::read_dir(&dir).into_iter().flatten().flatten() {
            let lang = e.file_name().to_string_lossy().into_owned();
            let Ok(bytes) = fs::read(e.path().join("LC_MESSAGES/gnupg2.mo")) else { continue };
            if lang.contains('@') {
                continue;
            }
            let cat = mo_catalog(&bytes);
            let get = |k: &str| cat.iter().find(|(id, _)| id == k).map_or(k.to_string(), |(_, s)| s.clone());
            let t = CARD_KEYS.map(get);
            if t != english {
                rows.insert(lang, t);
            }
        }
        if !rows.is_empty() {
            rows.insert("en".into(), english);
        }
        rows
    }

    /// Every saved and installed translation of a card prompt is read right.
    /// The saved ones (tests/data/gnupg-card.tsv) keep the test meaningful
    /// where gnupg isn't installed; the installed ones catch a gnupg upgrade.
    /// With no saved file the installed ones make it; PIT_UPDATE_LOCALES=1
    /// rewrites it from them, keeping saved languages not installed here.
    #[test]
    fn reads_card_prompts_in_gnupgs_languages() {
        let saved = fs::read_to_string(CARD_TSV).map(|t| read_card_tsv(&t)).unwrap_or_default();
        let installed = installed_card_rows();
        // Each translation once, marked where it's from.
        for (lang, t) in &saved {
            let from = match installed.get(lang) {
                Some(i) if i == t => "saved, installed",
                Some(_) => "saved",
                None => "saved, not installed",
            };
            check_card_prompt(&format!("{lang} ({from})"), [&t[0], &t[1], &t[2]]);
        }
        for (lang, t) in installed.iter().filter(|(l, t)| saved.get(*l) != Some(t)) {
            check_card_prompt(&format!("{lang} (installed, not saved)"), [&t[0], &t[1], &t[2]]);
        }
        let mut merged = saved.clone();
        merged.extend(installed.clone());
        let update = std::env::var_os("PIT_UPDATE_LOCALES").is_some();
        if merged != saved && (update || saved.is_empty()) {
            fs::write(CARD_TSV, write_card_tsv(&merged)).expect("write the saved translations");
            eprintln!("wrote {} languages to {CARD_TSV}", merged.len());
        } else if merged != saved {
            let new: Vec<&str> = merged.iter().filter(|(l, t)| saved.get(*l) != Some(t)).map(|(l, _)| l.as_str()).collect();
            eprintln!("installed gnupg differs from {CARD_TSV} in {new:?}; save with PIT_UPDATE_LOCALES=1");
        }
        // The shapes that once broke: no marks, marks as text, a full-width
        // colon; and the usual ones.
        for lang in ["en", "de", "it", "nb", "zh_CN", "fr", "ja", "ru"] {
            assert!(merged.contains_key(lang), "{lang} is neither saved nor installed");
        }
    }

    #[test]
    fn card_tsv_round_trips() {
        let rows: CardRows = [("x".to_string(), ["a\tb".to_string(), "N\u{1f}: %%0A\\x1f".into(), "c\nd".into()])].into();
        assert_eq!(read_card_tsv(&write_card_tsv(&rows)), rows);
        assert_eq!(mo_catalog(b"short"), []);
    }

    #[test]
    fn user_ids_may_hold_quotes() {
        assert_eq!(quoted_name("Unlock\n\"Ann \"Annie\" Lee <a@x>\"\nkey"), Some("Ann \"Annie\" Lee <a@x>"));
        assert_eq!(quoted_name("«Ann \"A\" <a@x>»"), Some("Ann \"A\" <a@x>"));
        let desc = "Please enter the passphrase for\n\"Ann \"Annie\" Lee <a@x>\"\n255-bit EDDSA key, ID 3AA5C34371567BD2,";
        assert!(trim_desc(desc, &Show::default(), Some("Unlock {identity} at {address}")).starts_with("Unlock Ann \"Annie\" Lee <a@x> at a@x\n"));
    }

    #[test]
    fn splits_the_user_id() {
        for (id, want) in [
            ("Ann Lee <ann@x.org>", ("Ann Lee", "", "ann@x.org")),
            ("Ann Lee (work) <ann@x.org>", ("Ann Lee", "work", "ann@x.org")),
            ("Ann (Annie) Lee (old (2019)) <a@x>", ("Ann (Annie) Lee", "old (2019)", "a@x")),
            ("Ann Lee (work)", ("Ann Lee", "work", "")),
            ("Ann Lee", ("Ann Lee", "", "")),
            ("<ann@x.org>", ("", "", "ann@x.org")),
            ("ann@x.org", ("", "", "ann@x.org")),
            ("me@host", ("", "", "me@host")),
            ("/CN=Ann Lee (x)", ("/CN=Ann Lee (x)", "", "")),
            ("unbalanced)", ("unbalanced)", "", "")),
            ("", ("", "", "")),
        ] {
            assert_eq!(split_id(id), want, "{id}");
        }
        let desc = "Unlock:\n\"Ann Lee (work) <a@x>\"\nID 3AA5C34371567BD2";
        let show = Show { identity: false, key: false, ..Show::default() };
        assert_eq!(trim_desc(desc, &show, Some("{name}|{comment}|{address}")), "Ann Lee|work|a@x");
        let bare = "Unlock:\n\"Ann Lee\"\nID 3AA5C34371567BD2";
        assert_eq!(trim_desc(bare, &show, Some("{name}[ ({comment})][ <{address}>]")), "Ann Lee");
    }

    #[test]
    fn fills_templates() {
        let v = [("name", "Ann"), ("comment", ""), ("address", "a@x"), ("odd", "{name}")];
        for (t, want) in [
            ("{name}[ ({comment})][ <{address}>]", "Ann <a@x>"),
            // Dropped when any placeholder in it is empty.
            ("[{name} {comment}]", ""),
            // Unknown placeholders are literal and do not count.
            ("[{name} {other}]", "Ann {other}"),
            ("[{other}]", "{other}"),
            // Nested: only the inner group goes.
            ("[{name}[ ({comment})] here]", "Ann here"),
            (r"\[{name}\]", "[Ann]"),
            (r"[\[{name}\]]", "[Ann]"),
            (r"\{name}", "{name}"),
            (r"[a\|b {name}|c]", "a|b Ann"),
            (r"a\\[{comment}]", r"a\"),
            (r"C:\x \", r"C:\x \"),
            ("[{name}]]", "Ann]"),
            ("[unclosed {name}", "[unclosed Ann"),
            ("[a [b {name}", "[a [b Ann"),
            ("stray ] and { and {name", "stray ] and { and {name"),
            // A value is not filled in again.
            ("{odd}", "{name}"),
            ("é[ {address}]", "é a@x"),
            // Branches: the first with none empty.
            ("[on {comment}|no comment]", "no comment"),
            ("[{comment}|{address}|none]", "a@x"),
            ("[{comment}|{other}]", "{other}"),
            ("[{comment}|]", ""),
            ("[{comment}]|[{name}]", "|Ann"),
            ("[{comment}|[{comment}|x]]", "x"),
            ("[{comment}|a", "[|a"),
        ] {
            assert_eq!(fill(t, &v), want, "{t}");
        }
    }

    #[test]
    fn picks_primary_user_id() {
        let listing = "pub:u:4096:1:401FEB2D1CDE5779:1753544617:::u:::cESCA::::::23::0:\n\
                       uid:r::::1::AAAA::Old <old@x>::::::::::0:\n\
                       uid:u::::1753544617::C0CE::User\\x3a Work <a@x>::::::::::0:\n\
                       sub:u:4096:1:D34730BA1575C063:1753544664:1830358800:::::a::::::23:\n";
        assert_eq!(user_id(listing).as_deref(), Some("User: Work <a@x>"));
        assert_eq!(user_id("pub:u:4096:1:401FEB2D1CDE5779:1:::u:::cESCA:\n"), None);
        assert_eq!(user_id(""), None);
        // A user ID goes into the prompt's text: nothing in it may draw.
        assert_eq!(user_id("uid:u::::1::C0CE::Eve\\x1b[2K\\x07 <e@x>::::::::::0:\n").as_deref(), Some("Eve[2K <e@x>"));
    }

    #[test]
    fn unescapes_colon_listing() {
        assert_eq!(unescape("a\\x3ab\\x5c\\xc3\\xa9"), "a:b\\é");
        assert_eq!(unescape("trailing\\x3"), "trailing\\x3");
    }

    #[test]
    fn rejects_bad_keyinfo() {
        assert_eq!(key_name("n/ABCDEF"), None);
        assert_eq!(key_name("--clear"), None);
        assert_eq!(key_name(&format!("n/{}", "Z".repeat(40))), None);
    }

    #[test]
    fn reads_only_stubs() {
        let stub = "Created: 20241205T193049\nKey: (shadowed-private-key (rsa (n #00D5#)))\n\
                    Token: D2760001240100000006307749640000 OPENPGP.1\n";
        let serial = Some(Some("D2760001240100000006307749640000".to_string()));
        assert_eq!(token(stub.as_bytes(), false), serial);
        assert_eq!(token(stub.as_bytes(), true), serial);
        assert_eq!(token("Key: (protected-private-key (rsa))\nToken: D276 X\n".as_bytes(), false), Some(None));
        assert_eq!(token("Key: (private-key (rsa))\n".as_bytes(), true), Some(None));
        // Cut short: a stub isn't settled until its Token line is whole, a
        // real key as soon as its Key line has begun.
        assert_eq!(token(&stub.as_bytes()[..60], false), None);
        assert_eq!(token("Created: 1\nToken: D276".as_bytes(), false), None);
        assert_eq!(token("Created: 1\nToken: D276".as_bytes(), true), Some(Some("D276".into())));
        assert_eq!(token("Created: 1\nKey: (protected-private-key (rsa (n #00".as_bytes(), false), Some(None));
        assert_eq!(token("Created: 1\nKey: (sh".as_bytes(), false), None);
        assert_eq!(token("Created: 1\n".as_bytes(), true), Some(None));
        assert_eq!(token("Token: \n".as_bytes(), false), Some(None));
    }

    #[test]
    fn reads_no_more_of_a_key_file_than_it_takes() {
        let dir = std::env::temp_dir().join(format!("pit-gpg-test-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let stub = dir.join("stub.key");
        fs::write(&stub, "Created: 1\nKey: (shadowed-private-key (rsa (n #00D5#)))\nToken: D2760001240100000006307749640000 OPENPGP.1\n").unwrap();
        assert_eq!(read_token(&stub).as_deref(), Some("D2760001240100000006307749640000"));
        let real = dir.join("real.key");
        fs::write(&real, format!("Created: 1\nKey: (protected-private-key (rsa (n #{}#)))\n", "AB".repeat(100_000))).unwrap();
        assert_eq!(read_token(&real), None);
        let big = dir.join("big.key");
        fs::write(&big, format!("Created: 1\n{}Token: X\n", "Comment: x\n".repeat(10_000))).unwrap();
        assert_eq!(read_token(&big), None, "stops at MAX_KEY_FILE");
        assert_eq!(read_token(&dir.join("missing.key")), None);
        // Through a fifo whose writer stays open after the head: reading any
        // further than the head would wait on it.
        let heads = [
            ("stub", "Created: 1\nKey: (shadowed-private-key (rsa (n #00D5#)))\nToken: D276000124010000000630774964 X\n", Some("D276000124010000000630774964")),
            ("real", "Created: 1\nKey: (protected-private-key (rsa (n #00", None),
        ];
        for (name, head, want) in heads {
            let fifo = dir.join(format!("{name}-fifo.key"));
            sys::mkfifo(&fifo).unwrap();
            let writer = fifo.clone();
            std::thread::spawn(move || {
                let mut w = File::options().write(true).open(writer).unwrap();
                std::io::Write::write_all(&mut w, head.as_bytes()).unwrap();
                std::thread::sleep(Duration::from_secs(5));
            });
            let start = Instant::now();
            assert_eq!(read_token(&fifo).as_deref(), want, "{name}");
            assert!(start.elapsed() < Duration::from_secs(2), "{name}: read past the head");
        }
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn matches_only_the_cards_serial() {
        let sn = "D2760001240100000006307749640000";
        assert!(on_card(sn, "30774964"));
        assert!(on_card(sn, "000630774964"));
        assert!(on_card(&sn.to_lowercase(), "30774964"));
        assert!(on_card("D2760001240103040006041234560000", "4123456"));
        // Across maker and serial, or the wrong card.
        assert!(!on_card(sn, "06307749"));
        assert!(!on_card(sn, "27425671"));
        assert!(!on_card(sn, "3077496"));
        assert!(!on_card(sn, "077496"));
        assert!(!on_card("D2760001240100000006307749", "30774964"));
        // 32 bytes, but not all characters: no panic slicing it.
        assert!(!on_card("D27600012401000é0006307749640000", "30774964"));
    }

    #[test]
    fn finds_the_agents_homedir() {
        let args = |a: &[&str]| a.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        assert_eq!(homedir_arg(&args(&["gpg-agent", "--homedir", "/h/gpg", "--daemon"])).as_deref(), Some("/h/gpg"));
        assert_eq!(homedir_arg(&args(&["gpg-agent", "--homedir=/h/gpg"])).as_deref(), Some("/h/gpg"));
        assert_eq!(homedir_arg(&args(&["gpg-agent", "--homedirx"])), None);
        assert_eq!(homedir_arg(&args(&["gpg-agent", "--daemon"])), None);
    }

    #[test]
    fn reads_the_card_number() {
        let desc = "Please unlock the card\n\nNumber\u{1f}: 0006 30774964\nHolder\u{1f}: \nCounter\u{1f}: 12";
        assert_eq!(card_number(desc).as_deref(), Some("000630774964"));
        // As gpg-agent passes on a YubiKey's: its serial in decimal.
        assert_eq!(card_number("Please unlock the card\n\nNumber: 30 774 964\nHolder: \nCounter: 3").as_deref(), Some("30774964"));
        assert_eq!(card_number("Please unlock the card\n\nNumber: 4 123 456\nHolder: ").as_deref(), Some("4123456"));
        assert_eq!(card_number("Please unlock the card\n\nHolder: x"), None);
        assert_eq!(card_number("Please unlock the card\n\nNumber: 0006 zz"), None);
    }

    #[test]
    fn card_details_and_attempts_are_parts() {
        let desc = "Please unlock the card\n\nNumber\u{1f}: 0006 30774964\nHolder\u{1f}: \nCounter\u{1f}: 12\n\nRemaining attempts: 2";
        let named = add_name(desc, "User <a@x>");
        assert_eq!(named, "Please unlock the card\n\"User <a@x>\"\n\nNumber\u{1f}: 0006 30774964\nHolder\u{1f}: \nCounter\u{1f}: 12\n\nRemaining attempts: 2");
        let none = Show { origin: false, intro: false, identity: false, key: false, created: false, card: false, attempts: false };
        assert_eq!(trim_desc(&named, &none, None), "\n");
        // The empty holder is left out.
        let all = Show::default();
        assert_eq!(trim_desc(&named, &all, None), "Please unlock the card\n\"User <a@x>\"\n\nNumber\u{1f}: 0006 30774964\nCounter\u{1f}: 12\n\nRemaining attempts: 2");
        assert_eq!(trim_desc(&named, &Show { card: true, ..none }, None), "\nNumber\u{1f}: 0006 30774964\nCounter\u{1f}: 12\n");
        assert_eq!(trim_desc(&named, &Show { attempts: true, ..none }, None), "\n\nRemaining attempts: 2");
        let intro = Some("Card {card} for {identity}[, {attempts} tries left]");
        assert!(trim_desc(&named, &all, intro).starts_with("Card 0006 30774964 for User <a@x>, 2 tries left\n"));
        // Unnamed, and with no attempts line.
        let plain = "Please unlock the card\n\nNumber: 30 774 964\nHolder: \n";
        assert_eq!(trim_desc(plain, &Show { card: false, ..all }, None), "Please unlock the card\n");
        // Behind gpg-agent's note on a remote request.
        let remote = format!("Note: Request from a remote site.\n\n{named}");
        assert_eq!(trim_desc(&remote, &none, None).lines().next(), Some("Note: Request from a remote site."));
        assert!(trim_desc(&remote, &all, None).ends_with("Remaining attempts: 2"));
        // Told by their shape, in any language.
        let de = "Bitte entsperren Sie die Karte\n\"User <a@x>\"\n\nNummer\u{1f}: 0006 30774964\nInhaber\u{1f}: \n\nVerbleibende Versuche: 2";
        assert_eq!(card_number(de).as_deref(), Some("000630774964"));
        assert_eq!(trim_desc(de, &none, None), "\n");
        let intro = Some("Karte {card}, {attempts} Versuche");
        assert!(trim_desc(de, &all, intro).starts_with("Karte 0006 30774964, 2 Versuche\n"));
        // Without the marks, attempts right after the details aren't one.
        let tight = "Please unlock the card\n\"U\"\n\nNumber: 1234567\nHolder: \nRemaining attempts: 2";
        assert_eq!(trim_desc(tight, &Show { attempts: false, ..all }, None), "Please unlock the card\n\"U\"\n\nNumber: 1234567");
    }

    #[test]
    fn name_goes_next_to_the_fingerprint() {
        let ssh = "Please enter the passphrase for the ssh key\n  SHA256:xkwLotlAn0n11CS5wQxDJgwquzzGFAcI7qTH0LAY9zM";
        assert_eq!(
            add_name(ssh, "User <a@x>"),
            "Please enter the passphrase for the ssh key\n  SHA256:xkwLotlAn0n11CS5wQxDJgwquzzGFAcI7qTH0LAY9zM \"User <a@x>\""
        );
        let md5 = "Key\n  MD5:0a:1b:2c:3d:4e:5f:60:71:82:93:a4:b5:c6:d7:e8:f9";
        assert!(add_name(md5, "A").ends_with("f9 \"A\""));
        let grip = "Unlock\nF7B3C2C05034670E19160ED6C2BE2E92C40D05DF";
        assert!(add_name(grip, "A").ends_with("05DF \"A\""));
        assert_eq!(add_name("Unlock the key", "A"), "Unlock the key\n\"A\"");
    }
}
