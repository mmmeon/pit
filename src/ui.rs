//! The prompt itself: what gets asked, how it's laid out, and the key loop.

use std::fmt::Write as _;
use std::fs::File;
use std::io::{self, Read, Write};
use std::mem;
use std::os::fd::AsRawFd;
use std::time::{Duration, Instant};

use unicode_width::{UnicodeWidthChar, UnicodeWidthStr};

use crate::assuan::{escape, escape_into, unescape};
use crate::{gpg, sys};

const BOLD: &str = "\x1b[1m";
const DIM: &str = "\x1b[2m";
const RED: &str = "\x1b[1;31m";
const RESET: &str = "\x1b[0m";
/// How long to wait for the rest of an escape sequence before taking a lone
/// Esc as "cancel".
const ESC_WAIT: Duration = Duration::from_millis(30);

#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub enum Kind {
    #[default]
    Pin,
    Confirm,
    Message,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub enum Style {
    /// Full-width strip above the status line.
    #[default]
    Bar,
    /// Small centred box.
    Box,
    /// One line, with the description in the border title.
    Line,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub enum Echo {
    /// A fixed-width marker that changes on every key but hides the length.
    #[default]
    Marker,
    Dots,
    None,
}

macro_rules! names {
    ($ty:ident { $($variant:ident = $name:literal),* }) => {
        impl $ty {
            pub fn parse(s: &str) -> Option<$ty> {
                match s.trim() { $($name => Some($ty::$variant),)* _ => None }
            }
            fn name(self) -> &'static str {
                match self { $($ty::$variant => $name,)* }
            }
        }
    };
}
names!(Kind { Pin = "pin", Confirm = "confirm", Message = "message" });
names!(Style { Bar = "bar", Box = "box", Line = "line" });
names!(Echo { Marker = "marker", Dots = "dots", None = "none" });

/// Bytes kept out of swap while they live and zeroed when dropped, for
/// anything holding a passphrase.
pub struct Secret(pub Vec<u8>);

impl Secret {
    pub fn new() -> Secret {
        Secret::with_capacity(512)
    }

    pub fn with_capacity(n: usize) -> Secret {
        Secret::from(Vec::with_capacity(n))
    }

    /// Appends `bytes`. Growing moves to a bigger buffer and zeroes the old
    /// one, where Vec would leave a copy behind.
    pub fn extend(&mut self, bytes: &[u8]) {
        let need = self.0.len() + bytes.len();
        if need > self.0.capacity() {
            let mut bigger = Secret::with_capacity(need.max(2 * self.0.capacity()));
            bigger.0.extend_from_slice(&self.0);
            mem::swap(self, &mut bigger);
        }
        self.0.extend_from_slice(bytes);
    }
}

impl From<Vec<u8>> for Secret {
    /// Takes `v` over, locking the whole of its allocation.
    fn from(v: Vec<u8>) -> Secret {
        sys::lock(v.as_ptr(), v.capacity());
        Secret(v)
    }
}

impl Drop for Secret {
    fn drop(&mut self) {
        // Zero the whole allocation: pops and clears leave bytes behind.
        let ptr = self.0.as_mut_ptr();
        for i in 0..self.0.capacity() {
            unsafe { ptr.add(i).write_volatile(0) };
        }
    }
}

/// Everything the prompt needs to know; sent from the wrapper to the popup.
#[derive(Clone, Debug, Default)]
pub struct Request {
    pub kind: Kind,
    pub style: Style,
    pub echo: Echo,
    pub title: String,
    /// The command and pane that asked, if known.
    pub origin: String,
    /// `origin` is a guess at who asked, not known.
    pub guess: bool,
    pub desc: String,
    pub prompt: String,
    pub error: String,
    pub repeat: Option<String>,
    pub repeat_error: String,
    pub ok: String,
    pub cancel: String,
    pub notok: Option<String>,
    pub timeout: u64,
    /// Content width, excluding border and padding.
    pub width: usize,
}

impl Request {
    pub fn encode(&self) -> String {
        let mut s = String::new();
        let mut put = |key: &str, value: &str| {
            let _ = writeln!(s, "{key} {}", escape(value.as_bytes()));
        };
        put("kind", self.kind.name());
        put("style", self.style.name());
        put("echo", self.echo.name());
        put("title", &self.title);
        put("origin", &self.origin);
        if self.guess {
            put("guess", "");
        }
        put("desc", &self.desc);
        put("prompt", &self.prompt);
        put("error", &self.error);
        if let Some(repeat) = &self.repeat {
            put("repeat", repeat);
        }
        put("repeat-error", &self.repeat_error);
        put("ok", &self.ok);
        put("cancel", &self.cancel);
        if let Some(notok) = &self.notok {
            put("notok", notok);
        }
        put("timeout", &self.timeout.to_string());
        put("width", &self.width.to_string());
        s
    }

    pub fn decode(s: &str) -> Option<Request> {
        let mut req = Request::default();
        for line in s.lines() {
            let (key, value) = line.split_once(' ').unwrap_or((line, ""));
            let value = String::from_utf8_lossy(&unescape(value)).into_owned();
            match key {
                "kind" => req.kind = Kind::parse(&value)?,
                "style" => req.style = Style::parse(&value)?,
                "echo" => req.echo = Echo::parse(&value)?,
                "title" => req.title = value,
                "origin" => req.origin = value,
                "guess" => req.guess = true,
                "desc" => req.desc = value,
                "prompt" => req.prompt = value,
                "error" => req.error = value,
                "repeat" => req.repeat = Some(value),
                "repeat-error" => req.repeat_error = value,
                "ok" => req.ok = value,
                "cancel" => req.cancel = value,
                "notok" => req.notok = Some(value),
                "timeout" => req.timeout = value.parse().ok()?,
                "width" => req.width = value.parse().ok()?,
                _ => {}
            }
        }
        Some(req)
    }

    /// The title, then who asked, for where there's no popup border to
    /// fit it to.
    pub fn heading(&self) -> String {
        let mark = if self.guess { " ?" } else { "" };
        if self.origin.is_empty() { self.title.clone() } else { format!("{} · {}{mark}", self.title, self.origin) }
    }
}

pub enum Outcome {
    Pin { pin: Secret, repeated: bool },
    Ok,
    NotOk,
    Cancel,
    Timeout,
    /// Something else started reading the terminal while the prompt was up.
    Taken,
}

impl Outcome {
    pub fn encode(&self) -> Secret {
        let len = match self {
            Outcome::Pin { pin, .. } => pin.0.len(),
            _ => 0,
        };
        // Room for every byte escaped, so it never grows.
        let mut s = Secret::with_capacity(3 * len + 16);
        match self {
            Outcome::Pin { pin, repeated } => {
                s.0.extend_from_slice(if *repeated { b"PIN 1 " } else { b"PIN 0 " });
                escape_into(&mut s.0, &pin.0);
            }
            Outcome::Ok => s.0.extend_from_slice(b"OK"),
            Outcome::NotOk => s.0.extend_from_slice(b"NOTOK"),
            Outcome::Cancel => s.0.extend_from_slice(b"CANCEL"),
            Outcome::Timeout => s.0.extend_from_slice(b"TIMEOUT"),
            Outcome::Taken => s.0.extend_from_slice(b"TAKEN"),
        }
        s.0.push(b'\n');
        s
    }

    pub fn decode(line: &[u8]) -> Outcome {
        let line = line.strip_suffix(b"\n").unwrap_or(line);
        match line {
            b"OK" => Outcome::Ok,
            b"NOTOK" => Outcome::NotOk,
            b"TIMEOUT" => Outcome::Timeout,
            b"TAKEN" => Outcome::Taken,
            _ => match line.strip_prefix(b"PIN ") {
                Some(rest) if rest.len() >= 2 => Outcome::Pin {
                    pin: Secret::from(unescape(&rest[2..])),
                    repeated: rest[0] == b'1',
                },
                _ => Outcome::Cancel,
            },
        }
    }
}

/// `s` without what would do more than show: control characters, which
/// draw on the terminal, and bidi overrides, which reorder what's shown.
/// Newlines stay if `lines`, for text that has its own, and so do the unit
/// separators scdaemon puts after a card detail's label: they tell a
/// card's details apart in any language, and `unmarked` takes them out
/// before the text is drawn.
pub fn clean(s: &str, lines: bool) -> String {
    const BIDI: [std::ops::RangeInclusive<char>; 3] = ['\u{200e}'..='\u{200f}', '\u{202a}'..='\u{202e}', '\u{2066}'..='\u{2069}'];
    let keep = |c: char| lines && (c == '\n' || c == '\u{1f}');
    s.chars().filter(|&c| keep(c) || !(c.is_control() || BIDI.iter().any(|r| r.contains(&c)))).collect()
}

/// `s` without scdaemon's unit separators, as it's drawn.
fn unmarked(s: &str) -> String {
    s.replace('\u{1f}', "")
}

pub fn width(s: &str) -> usize {
    UnicodeWidthStr::width(s)
}

/// Splits `s` after at most `w` columns (always taking at least one char).
pub fn split_at_width(s: &str, w: usize) -> (&str, &str) {
    let mut used = 0;
    for (i, c) in s.char_indices() {
        used += c.width().unwrap_or(0);
        if used > w && i > 0 {
            return s.split_at(i);
        }
    }
    (s, "")
}

/// Word-wraps each line of `text` to `w` columns.
fn wrap(text: &str, w: usize) -> Vec<String> {
    let mut lines = Vec::new();
    for para in text.lines() {
        let mut cur = String::new();
        for mut word in para.split_whitespace() {
            while !word.is_empty() {
                let sep = usize::from(!cur.is_empty());
                if width(&cur) + sep + width(word) <= w {
                    if sep == 1 {
                        cur.push(' ');
                    }
                    cur.push_str(word);
                    break;
                }
                if !cur.is_empty() {
                    lines.push(mem::take(&mut cur));
                    continue;
                }
                let (head, tail) = split_at_width(word, w);
                lines.push(head.to_string());
                word = tail;
            }
        }
        if !cur.is_empty() {
            lines.push(cur);
        }
    }
    lines
}

/// Joins `parts` with `sep`, breaking lines between parts where possible so
/// that e.g. a user ID isn't split across lines.
fn wrap_parts<'a>(parts: impl Iterator<Item = &'a str>, sep: &str, w: usize) -> Vec<String> {
    let mut lines: Vec<String> = Vec::new();
    for part in parts {
        let last = lines.last_mut().filter(|l| width(l) + width(sep) + width(part) <= w);
        match last {
            Some(line) => {
                line.push_str(sep);
                line.push_str(part);
            }
            None if width(part) <= w => lines.push(part.to_string()),
            None => lines.extend(wrap(part, w)),
        }
    }
    lines
}

/// "_Cancel" → ("Cancel", Some('c')); "__" is a literal underscore.
fn label(s: &str) -> (String, Option<char>) {
    let (mut text, mut key) = (String::new(), None);
    let mut chars = s.chars().peekable();
    while let Some(c) = chars.next() {
        if c != '_' {
            text.push(c);
        } else if chars.peek() == Some(&'_') {
            text.push(chars.next().unwrap());
        } else if key.is_none() {
            key = chars.peek().map(char::to_ascii_lowercase);
        }
    }
    (text, key)
}

#[derive(Clone, Copy)]
enum Choice {
    Ok,
    NotOk,
    Cancel,
}

struct Button {
    key: String,
    label: String,
    mnemonic: Option<char>,
    choice: Choice,
}

/// Whether `next` can follow `cur` as the echo marker: four cells, at
/// least two lit, and visibly different.
fn marker_after(cur: u32, next: u32) -> bool {
    next.count_ones() >= 2 && next != cur
}

/// A marker to follow `cur` without randomness: `cur` rotated, or a fixed
/// one when that changes nothing.
fn rotated_marker(cur: u32) -> u32 {
    let rotated = (cur << 1 | cur >> 3) & 0xf;
    if marker_after(cur, rotated) { rotated } else { 0b0011 }
}

fn buttons(req: &Request) -> Vec<Button> {
    let (ok, ok_key) = label(&req.ok);
    let mut v = vec![Button { key: "⏎".into(), label: ok, mnemonic: ok_key, choice: Choice::Ok }];
    if req.kind == Kind::Confirm {
        if let Some(notok) = &req.notok {
            let (text, key) = label(notok);
            let key = key.or_else(|| text.chars().next().map(|c| c.to_ascii_lowercase()));
            let shown = key.map(String::from).unwrap_or_default();
            v.push(Button { key: shown, label: text, mnemonic: key, choice: Choice::NotOk });
        }
        let (cancel, key) = label(&req.cancel);
        v.push(Button { key: "esc".into(), label: cancel, mnemonic: key, choice: Choice::Cancel });
    }
    v
}

const MARKER_WIDTH: usize = 6;
const DOTS_WIDTH: usize = 16;

/// Widest the input line can get (prompt plus echo, or the buttons).
fn input_width(req: &Request) -> usize {
    match req.kind {
        Kind::Pin => {
            let prompt = width(&req.prompt).max(req.repeat.as_deref().map_or(0, width));
            prompt + match req.echo {
                Echo::Marker => 1 + MARKER_WIDTH,
                Echo::Dots => 1 + DOTS_WIDTH,
                Echo::None => 0,
            }
        }
        _ => {
            let b = buttons(req);
            b.iter().map(|b| width(&b.key) + 1 + width(&b.label)).sum::<usize>()
                + 3 * b.len().saturating_sub(1)
        }
    }
}

/// Rejoins the sentences gpg hard-wraps: a line that doesn't end a phrase
/// continues on the next.
fn phrases(paras: &[&str]) -> Vec<String> {
    let mut parts: Vec<String> = Vec::new();
    let mut after_field = false;
    for p in paras {
        // gpg's card details ("Number: 30 774 964", "Holder: "): each its
        // own part, and one with no value is dropped.
        if let Some((label, value)) = field(p) {
            if !value.is_empty() {
                parts.push(format!("{label}: {value}"));
            }
            after_field = true;
            continue;
        }
        let joins = !std::mem::take(&mut after_field);
        match parts.last_mut() {
            Some(last) if joins && !last.ends_with([':', ',', '.', ';', '!', '?', '"']) => {
                last.push(' ');
                last.push_str(p);
            }
            _ => parts.push(p.to_string()),
        }
    }
    parts
}

/// One of a card's details, as scdaemon marks them ("Holder\x1f: "): its
/// label and value, which may be empty.
fn field(l: &str) -> Option<(&str, &str)> {
    if !gpg::is_card_detail(l) {
        return None;
    }
    let (label, value) = l.split_once(':')?;
    Some((label.trim_end().trim_end_matches('\u{1f}').trim(), value.trim()))
}

/// The user ID gpg quotes in its descriptions, else the first phrase.
fn summary(paras: &[&str]) -> Option<String> {
    let all = paras.join("\n");
    if let Some(quoted) = gpg::quoted_name(&all) {
        return Some(quoted.to_string());
    }
    // The first phrase, with the card details that follow it.
    let parts = phrases(paras);
    let first = parts.first()?.trim_end_matches(':');
    let fields = paras.iter().filter_map(|p| field(p)).filter(|(_, v)| !v.is_empty());
    let fields: Vec<String> = fields.map(|(l, v)| format!("{l}: {v}")).collect();
    Some(std::iter::once(first.to_string()).chain(fields).collect::<Vec<_>>().join(" · "))
}

/// The description's first paragraph, when a blank line sets it apart from
/// the rest. That's where gpg-agent puts its note on a request from a
/// remote site or the browser, in the user's language, ahead of the text
/// the client chose: the one sign of where the request came from.
fn lead(desc: &str) -> Option<String> {
    let mut lines = desc.lines().map(str::trim).skip_while(|l| l.is_empty());
    let first: Vec<&str> = lines.by_ref().take_while(|l| !l.is_empty()).collect();
    let more = lines.any(|l| !l.is_empty());
    // A card's prompt sets its user ID apart too: that's not a note.
    let first = first.join(" ");
    (more && !first.is_empty() && gpg::quoted_name(&first).is_none()).then_some(first)
}

/// Where everything goes. The popup is sized from this, so the wrapper and
/// the popup must compute the same thing from the same Request.
pub struct Layout {
    pub title: String,
    pub desc: Vec<String>,
    /// None when errors are shown inline on the input row.
    pub error_row: Option<usize>,
    pub input_row: usize,
    pub rows: usize,
    pub width: usize,
}

/// Most rows of description shown. gpg's longest runs to five or so; past
/// that it's padding, which mustn't push the first rows (gpg-agent's note
/// on a request from a remote site) off a short terminal, or make the popup
/// too tall for tmux to open.
const MAX_DESC_ROWS: usize = 12;

/// The first `MAX_DESC_ROWS` of `desc`, the last cut short to show it.
fn capped(mut desc: Vec<String>, w: usize) -> Vec<String> {
    if desc.len() > MAX_DESC_ROWS {
        desc.truncate(MAX_DESC_ROWS);
        let last = desc.last_mut().unwrap();
        *last = format!("{}…", split_at_width(last, w.saturating_sub(1)).0);
    }
    desc
}

pub fn layout(req: &Request, max: usize) -> Layout {
    let max = max.max(10);
    let paras: Vec<&str> = req.desc.lines().map(str::trim).filter(|l| !l.is_empty()).collect();
    let input_w = input_width(req);
    let repeat_error = req.repeat.as_ref().map(|_| req.repeat_error.as_str());
    let err_w = [Some(req.error.as_str()), repeat_error].into_iter().flatten().map(width).max();
    // Reserve the error row whenever one can appear, so the size never changes.
    let err_w = err_w.filter(|&w| w > 0 || req.repeat.is_some());
    let head = format!(" {}", req.title);

    match req.style {
        Style::Bar => {
            let parts = phrases(&paras);
            let parts: Vec<String> = parts.iter().map(|p| unmarked(p.trim_end_matches([':', ',']))).collect();
            let parts = parts.iter().map(String::as_str);
            let desc = capped(wrap_parts(parts, " · ", max), max);
            let error_row = err_w.map(|_| desc.len());
            let input_row = desc.len() + usize::from(err_w.is_some());
            let title = title(&head, &req.origin, req.guess, max);
            Layout { title, desc, error_row, input_row, rows: input_row + 1, width: max }
        }
        Style::Box => {
            let shown: Vec<String> = paras.iter().map(|p| unmarked(p)).collect();
            let paras: Vec<&str> = shown.iter().map(String::as_str).collect();
            let longest = paras.iter().map(|p| width(p)).max().unwrap_or(0);
            let w = longest.max(input_w).max(err_w.unwrap_or(0)).clamp(20.min(max), max.min(76));
            let desc = capped(wrap(&paras.join("\n"), w), w);
            let top = desc.len() + usize::from(!desc.is_empty());
            let error_row = err_w.map(|_| top);
            let input_row = top + usize::from(err_w.is_some());
            let title = title(&head, &req.origin, req.guess, w);
            Layout { title, desc, error_row, input_row, rows: input_row + 1, width: w }
        }
        Style::Line => {
            // The lead first, so a title cut short keeps it, unless the
            // summary already starts with it.
            let lead = lead(&req.desc).map(|l| unmarked(l.trim_end_matches(':')));
            let parts = match (lead, summary(&paras).map(|s| unmarked(&s))) {
                (Some(l), Some(s)) if s.starts_with(&l) => vec![s],
                (l, s) => l.into_iter().chain(s).collect(),
            };
            let bare = format!(" {} ", [req.title.clone()].into_iter().chain(parts).collect::<Vec<_>>().join(" · "));
            // Sized with the least the origin gets, not all of it: it may
            // then be cut.
            let line_w = err_w.map_or(0, |w| w + 2) + input_w;
            let origin_w = if req.origin.is_empty() { 0 } else { width(" · ") + MIN_ORIGIN };
            let w = line_w.max(width(&bare) + origin_w + 2).clamp(30.min(max), max);
            let title = title(bare.trim_end(), &req.origin, req.guess, w);
            Layout { title, desc: Vec::new(), error_row: None, input_row: 0, rows: 1, width: w }
        }
    }
}

/// Fewest columns of the origin worth showing in a title.
const MIN_ORIGIN: usize = 8;

/// The border title in `w` columns: `head`, then the origin, marked if it's
/// a `guess`. tmux would cut it mid-separator, so the cutting is done here,
/// keeping the mark. The origin says who asked, and a long head mustn't
/// crowd it out (in the line style the head carries the key's user ID,
/// which a remote client picks): it keeps at least MIN_ORIGIN columns, at
/// the head's expense, whenever there's room for both.
fn title(head: &str, origin: &str, guess: bool, w: usize) -> String {
    let cut = |s: &str, w| render(&[("", s.to_string())], w);
    let mark = if guess { " ?" } else { "" };
    let full = if origin.is_empty() { format!("{head} ") } else { format!("{head} · {origin}{mark} ") };
    if width(&full) <= w {
        return full;
    }
    // The separator, the mark and the trailing space.
    let fixed = width(" · ") + width(mark) + 1;
    let least = MIN_ORIGIN.min(width(origin));
    // Room for both means a few columns of the head too, not an ellipsis.
    if origin.is_empty() || w < fixed + least + width(head).min(4) {
        return format!("{} ", cut(head, w.saturating_sub(1)));
    }
    let origin_w = width(origin).min(w - fixed - 1).min((w - fixed).saturating_sub(width(head)).max(least));
    format!("{} · {}{mark} ", cut(head, w - fixed - origin_w), cut(origin, origin_w))
}

/// Renders styled segments, cut to `w` columns with an ellipsis.
fn render(segs: &[(&str, String)], w: usize) -> String {
    let cut = segs.iter().map(|(_, t)| width(t)).sum::<usize>() > w;
    // Leave a column for the ellipsis when cutting.
    let room = if cut { w.saturating_sub(1) } else { w };
    let (mut out, mut used) = (String::new(), 0);
    for (style, text) in segs {
        let fits = used + width(text) <= room;
        let text = match fits {
            true => text.as_str(),
            // split_at_width always takes a char: drop it if it doesn't fit.
            false => Some(split_at_width(text, room - used).0).filter(|t| used + width(t) <= room).unwrap_or(""),
        };
        out.push_str(style);
        out.push_str(text);
        if !style.is_empty() {
            out.push_str(RESET);
        }
        used += width(text);
        if !fits {
            break;
        }
    }
    if cut {
        out.push('…');
    }
    out
}

enum Key {
    Text(Vec<u8>),
    Enter,
    Backspace,
    Clear,
    Cancel,
    Eof,
    Ignore,
    Timeout,
    Hangup,
    /// The terminal is no longer ours alone.
    Taken,
}

/// How often to look again for another reader of the terminal.
const WATCH_EVERY: Duration = Duration::from_millis(250);

struct Ui<'a> {
    tty: &'a File,
    ctl: Option<&'a File>,
    interrupts: Option<&'a sys::Interrupts>,
    /// Says whether something else has started reading the terminal; asked
    /// every WATCH_EVERY while waiting for keys.
    watch: Option<&'a dyn Fn() -> bool>,
    watched: Instant,
    /// It has: the prompt is over, whatever is being parsed.
    taken: bool,
    req: &'a Request,
    lay: Layout,
    inline: bool,
    /// Cursor row, for relative movement when drawing inline.
    row: usize,
    /// Keys read but not yet handled: some of the passphrase.
    pending: Secret,
    pin: Secret,
    /// The first entry while asking to repeat it.
    first: Option<Secret>,
    error: String,
    marker: u32,
}

/// Shows the prompt on `tty` and waits for an answer. `inline` draws in place
/// on an ordinary terminal instead of filling a popup. The prompt gives up if
/// `ctl` hangs up, which means the wrapper has gone away, or, inline, when
/// we're interrupted; and when `watch` says the terminal has another reader,
/// which would take some of the keys: a command that opened it after the
/// prompt went up (ssh asking for a password at the other end of a pipe).
pub fn run(tty: &File, req: &Request, ctl: Option<&File>, inline: bool, watch: Option<&dyn Fn() -> bool>) -> io::Result<Outcome> {
    // Before raw mode, so it's never left behind; dropped after it.
    let interrupts = inline.then(sys::Interrupts::catch).transpose()?;
    let _raw = sys::RawMode::enable(tty.as_raw_fd())?;
    let mut ui = Ui {
        tty,
        ctl,
        interrupts: interrupts.as_ref(),
        watch,
        watched: Instant::now(),
        taken: false,
        req,
        lay: layout(req, req.width),
        inline,
        row: 0,
        pending: Secret::with_capacity(64),
        pin: Secret::new(),
        first: None,
        error: req.error.clone(),
        marker: 0,
    };
    ui.start()?;
    let deadline = (req.timeout > 0).then(|| Instant::now() + Duration::from_secs(req.timeout));
    let outcome = match req.kind {
        Kind::Pin => ui.pin_loop(deadline),
        _ => ui.button_loop(deadline),
    };
    let _ = ui.finish();
    outcome
}

impl Ui<'_> {
    fn write(&self, s: &str) -> io::Result<()> {
        let mut tty = self.tty;
        tty.write_all(s.as_bytes())?;
        tty.flush()
    }

    fn goto(&mut self, row: usize) -> String {
        if !self.inline {
            return format!("\x1b[{};1H", row + 1);
        }
        let mut s = match row.cmp(&self.row) {
            std::cmp::Ordering::Less => format!("\x1b[{}A", self.row - row),
            std::cmp::Ordering::Greater => format!("\x1b[{}B", row - self.row),
            std::cmp::Ordering::Equal => String::new(),
        };
        s.push('\r');
        self.row = row;
        s
    }

    fn row_text(&self, row: usize) -> String {
        let lay = &self.lay;
        let segs = if row < lay.desc.len() {
            vec![("", lay.desc[row].clone())]
        } else if Some(row) == lay.error_row {
            vec![(RED, self.error.clone())]
        } else if row == lay.input_row {
            self.input_segments()
        } else {
            Vec::new()
        };
        format!("\x1b[2K {}", render(&segs, lay.width))
    }

    fn input_segments(&self) -> Vec<(&'static str, String)> {
        let mut segs = Vec::new();
        if self.lay.error_row.is_none() && !self.error.is_empty() {
            segs.push((RED, self.error.clone()));
            segs.push(("", "  ".into()));
        }
        if self.req.kind != Kind::Pin {
            for (i, b) in buttons(self.req).into_iter().enumerate() {
                if i > 0 {
                    segs.push(("", "   ".into()));
                }
                segs.push((DIM, b.key));
                segs.push(("", " ".into()));
                segs.push((BOLD, b.label));
            }
            return segs;
        }
        let prompt = match (&self.first, &self.req.repeat) {
            (Some(_), Some(repeat)) => repeat.clone(),
            _ => self.req.prompt.clone(),
        };
        segs.push((BOLD, prompt));
        // Count chars, not bytes, without decoding the passphrase.
        let typed = self.pin.0.iter().filter(|&&b| b & 0xc0 != 0x80).count();
        match self.req.echo {
            Echo::Marker if typed == 0 => segs.push((DIM, " [····]".into())),
            Echo::Marker => {
                let dots: String = (0..4).map(|i| if self.marker >> i & 1 == 1 { '•' } else { '·' }).collect();
                segs.push(("", format!(" [{dots}]")));
            }
            Echo::Dots => segs.push(("", format!(" {}", "•".repeat(typed)))),
            Echo::None => {}
        }
        segs
    }

    fn start(&mut self) -> io::Result<()> {
        let mut s = String::from("\x1b[?25l");
        if self.inline {
            s.push('\r');
            for row in 0..self.lay.rows {
                if row > 0 {
                    s.push_str("\r\n");
                }
                s.push_str(&self.row_text(row));
            }
            self.row = self.lay.rows - 1;
        } else {
            s.push_str("\x1b[2J");
            for row in 0..self.lay.rows {
                s += &self.goto(row);
                s += &self.row_text(row);
            }
        }
        self.write(&s)
    }

    /// Redraws the rows that change while typing.
    fn refresh(&mut self) -> io::Result<()> {
        let mut s = String::new();
        for row in self.lay.error_row.into_iter().chain([self.lay.input_row]) {
            s += &self.goto(row);
            s += &self.row_text(row);
        }
        self.write(&s)
    }

    fn finish(&mut self) -> io::Result<()> {
        let mut s = String::new();
        if self.inline {
            s += &self.goto(0);
            s += "\x1b[J";
        }
        s += "\x1b[0m\x1b[?25h";
        self.write(&s)
    }

    /// Reads whatever input is ready. Returns a key only for timeouts and
    /// hangups; otherwise the bytes land in `pending`.
    fn fill(&mut self, timeout: Option<Duration>) -> io::Result<Option<Key>> {
        let mut fds = vec![self.tty.as_raw_fd()];
        fds.extend(self.ctl.map(|c| c.as_raw_fd()));
        fds.extend(self.interrupts.map(|i| i.fd()));
        // Waking to look again isn't the timeout asked for.
        let cut = self.watch.is_some() && timeout.is_none_or(|t| t > WATCH_EVERY);
        let revents = sys::poll(&fds, if cut { Some(WATCH_EVERY) } else { timeout })?;
        if let Some(taken) = self.watch
            && self.watched.elapsed() >= WATCH_EVERY
        {
            self.watched = Instant::now();
            // Before reading: what's typed and not yet read is flushed with
            // the terminal's modes, not left to the other reader.
            if taken() {
                self.taken = true;
                return Ok(Some(Key::Taken));
            }
        }
        if revents[1..].iter().any(|&r| r != 0) || revents[0] & (libc::POLLHUP | libc::POLLERR) != 0 {
            return Ok(Some(Key::Hangup));
        }
        if revents[0] == 0 {
            return Ok(if cut { None } else { Some(Key::Timeout) });
        }
        let mut buf = [0; 64];
        let n = (&mut &*self.tty).read(&mut buf)?;
        if n == 0 {
            return Ok(Some(Key::Hangup));
        }
        self.pending.extend(&buf[..n]);
        buf.fill(0);
        Ok(None)
    }

    /// Whether more input is waiting, giving it a moment to arrive.
    fn more(&mut self) -> io::Result<bool> {
        if self.pending.0.is_empty() {
            self.fill(Some(ESC_WAIT))?;
        }
        Ok(!self.pending.0.is_empty())
    }

    /// The next key byte read. Shifting the rest down leaves no copy behind
    /// but in the spare capacity, which is zeroed with the rest.
    fn next(&mut self) -> Option<u8> {
        (!self.pending.0.is_empty()).then(|| self.pending.0.remove(0))
    }

    fn key(&mut self, deadline: Option<Instant>) -> io::Result<Key> {
        // Found while waiting for the rest of a sequence, which doesn't
        // pass keys on.
        if self.taken {
            return Ok(Key::Taken);
        }
        while self.pending.0.is_empty() {
            let left = deadline.map(|d| d.saturating_duration_since(Instant::now()));
            if left == Some(Duration::ZERO) {
                return Ok(Key::Timeout);
            }
            if let Some(key) = self.fill(left)? {
                return Ok(key);
            }
        }
        let b = self.next().unwrap();
        Ok(match b {
            b'\r' | b'\n' => Key::Enter,
            0x7f | 0x08 => Key::Backspace,
            0x15 | 0x17 => Key::Clear,
            0x03 => Key::Cancel,
            0x04 => Key::Eof,
            0x1b if !self.more()? => Key::Cancel,
            0x1b => {
                // An escape sequence (arrow keys and such): skip it.
                match self.next() {
                    Some(b'[') => {
                        while self.more()? {
                            if (0x40..=0x7e).contains(&self.next().unwrap()) {
                                break;
                            }
                        }
                    }
                    Some(b'O') if self.more()? => drop(self.next()),
                    // A string (OSC, DCS, APC, PM, SOS), up to BEL or ESC \:
                    // the terminal's answer to a query, perhaps one put in
                    // the prompt's text. Taken whole, or its text would
                    // land in the passphrase or press a button.
                    Some(b']' | b'P' | b'_' | b'^' | b'X') => {
                        while self.more()? {
                            match self.next().unwrap() {
                                0x07 => break,
                                0x1b => {
                                    if self.more()? && self.pending.0[0] == b'\\' {
                                        self.next();
                                    }
                                    break;
                                }
                                _ => {}
                            }
                        }
                    }
                    _ => {}
                }
                Key::Ignore
            }
            ..0x20 => Key::Ignore,
            _ => {
                let len = match b {
                    0xc0..=0xdf => 2,
                    0xe0..=0xef => 3,
                    0xf0..=0xf7 => 4,
                    _ => 1,
                };
                // Never grows: a regrown Vec leaves its old buffer behind.
                let mut text = Vec::with_capacity(4);
                text.push(b);
                while text.len() < len && self.more()? {
                    text.push(self.next().unwrap());
                }
                Key::Text(text)
            }
        })
    }

    fn reroll_marker(&mut self) {
        self.marker = loop {
            match sys::random() {
                Some(r) if marker_after(self.marker, r & 0xf) => break r & 0xf,
                Some(_) => continue,
                // Without randomness the marker still changes on every key.
                None => break rotated_marker(self.marker),
            }
        };
    }

    fn pin_loop(&mut self, deadline: Option<Instant>) -> io::Result<Outcome> {
        loop {
            match self.key(deadline)? {
                Key::Text(mut text) => {
                    self.pin.extend(&text);
                    text.fill(0);
                    self.reroll_marker();
                }
                Key::Backspace => {
                    while let Some(b) = self.pin.0.pop() {
                        if b & 0xc0 != 0x80 {
                            break;
                        }
                    }
                    self.reroll_marker();
                }
                Key::Clear => self.pin.0.clear(),
                Key::Enter => {
                    let pin = mem::replace(&mut self.pin, Secret::new());
                    if self.req.repeat.is_none() {
                        return Ok(Outcome::Pin { pin, repeated: false });
                    }
                    match self.first.take() {
                        None => self.first = Some(pin),
                        Some(first) if first.0 == pin.0 => {
                            return Ok(Outcome::Pin { pin, repeated: true });
                        }
                        Some(_) => self.error = self.req.repeat_error.clone(),
                    }
                }
                Key::Eof if !self.pin.0.is_empty() => continue,
                Key::Cancel | Key::Eof | Key::Hangup => return Ok(Outcome::Cancel),
                Key::Timeout => return Ok(Outcome::Timeout),
                Key::Taken => return Ok(Outcome::Taken),
                Key::Ignore => continue,
            }
            self.refresh()?;
        }
    }

    fn button_loop(&mut self, deadline: Option<Instant>) -> io::Result<Outcome> {
        let message = self.req.kind == Kind::Message;
        let buttons = buttons(self.req);
        let choice = loop {
            match self.key(deadline)? {
                Key::Enter => break Choice::Ok,
                Key::Cancel | Key::Hangup if !message => break Choice::Cancel,
                Key::Cancel | Key::Hangup => break Choice::Ok,
                Key::Timeout => return Ok(Outcome::Timeout),
                Key::Taken => return Ok(Outcome::Taken),
                Key::Text(mut text) => {
                    let c = String::from_utf8_lossy(&text).chars().next().map(|c| c.to_ascii_lowercase());
                    // It may be a passphrase typed at the wrong prompt.
                    text.fill(0);
                    if let Some(b) = buttons.iter().find(|b| b.mnemonic.is_some() && b.mnemonic == c) {
                        break b.choice;
                    }
                }
                _ => {}
            }
        };
        Ok(match choice {
            Choice::Ok => Outcome::Ok,
            Choice::NotOk => Outcome::NotOk,
            Choice::Cancel => Outcome::Cancel,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn full_request() -> Request {
        Request {
            kind: Kind::Confirm,
            style: Style::Line,
            echo: Echo::Dots,
            title: "Unlock key".into(),
            origin: String::new(),
            guess: false,
            desc: "Please enter the passphrase for\n\"User <a@x>\"\n100% sure? 漢字".into(),
            prompt: "Pass phrase:".into(),
            error: "Bad\rpassphrase".into(),
            repeat: Some("Repeat:".into()),
            repeat_error: "mismatch %25".into(),
            ok: "_OK".into(),
            cancel: "_Cancel".into(),
            notok: Some("_No".into()),
            timeout: 42,
            width: 77,
        }
    }

    fn pin(outcome: Outcome) -> (Vec<u8>, bool) {
        match outcome {
            Outcome::Pin { pin, repeated } => (pin.0.clone(), repeated),
            _ => panic!("not a pin"),
        }
    }

    #[test]
    fn request_round_trips() {
        let req = full_request();
        let back = Request::decode(&req.encode()).unwrap();
        assert_eq!(back.encode(), req.encode());
        assert_eq!(back.desc, req.desc);
        assert_eq!(back.error, req.error);
        assert_eq!(back.repeat_error, req.repeat_error);
        assert_eq!((back.kind, back.style, back.echo), (req.kind, req.style, req.echo));
        assert_eq!((back.timeout, back.width), (42, 77));
        assert_eq!(back.notok.as_deref(), Some("_No"));
    }

    #[test]
    fn request_round_trips_optional_fields() {
        for (repeat, notok, guess) in [(None, None, false), (Some(String::new()), Some(String::new()), true)] {
            let req = Request { repeat: repeat.clone(), notok: notok.clone(), guess, ..full_request() };
            let back = Request::decode(&req.encode()).unwrap();
            assert_eq!((back.repeat, back.notok, back.guess), (repeat, notok, guess));
        }
        for kind in [Kind::Pin, Kind::Confirm, Kind::Message] {
            for style in [Style::Bar, Style::Box, Style::Line] {
                for echo in [Echo::Marker, Echo::Dots, Echo::None] {
                    let req = Request { kind, style, echo, ..full_request() };
                    let back = Request::decode(&req.encode()).unwrap();
                    assert_eq!((back.kind, back.style, back.echo), (kind, style, echo));
                }
            }
        }
    }

    #[test]
    fn heading_names_who_asked() {
        let req = Request { title: "gpg".into(), ..Request::default() };
        assert_eq!(req.heading(), "gpg");
        let req = Request { origin: "git commit @ work:2.1".into(), ..req };
        assert_eq!(req.heading(), "gpg · git commit @ work:2.1");
        assert_eq!(Request { guess: true, origin: "work:2.1".into(), ..req }.heading(), "gpg · work:2.1 ?");
    }

    #[test]
    fn request_decode_rejects_bad_values() {
        assert!(Request::decode("kind bogus\n").is_none());
        assert!(Request::decode("style\n").is_none());
        assert!(Request::decode("timeout soon\n").is_none());
        assert!(Request::decode("width -1\n").is_none());
        let req = Request::decode("future-key whatever\ntitle t\n").unwrap();
        assert_eq!(req.title, "t");
    }

    #[test]
    fn names_parse() {
        assert_eq!(Style::parse(" box\n"), Some(Style::Box));
        assert_eq!(Style::parse("BOX"), None);
        assert_eq!(Echo::parse("none"), Some(Echo::None));
        assert_eq!(Echo::parse("stars"), None);
        assert_eq!(Kind::parse("message"), Some(Kind::Message));
    }

    #[test]
    fn outcome_round_trips() {
        let secret = "p%ss\nwörd\x01 ".as_bytes().to_vec();
        for repeated in [false, true] {
            let line = Outcome::Pin { pin: Secret::from(secret.clone()), repeated }.encode();
            assert_eq!(line.0.iter().filter(|&&b| b == b'\n').count(), 1);
            assert_eq!(pin(Outcome::decode(&line.0)), (secret.clone(), repeated));
        }
        assert_eq!(pin(Outcome::decode(b"PIN 0 \n")), (Vec::new(), false));
        assert!(matches!(Outcome::decode(&Outcome::Ok.encode().0), Outcome::Ok));
        assert!(matches!(Outcome::decode(&Outcome::NotOk.encode().0), Outcome::NotOk));
        assert!(matches!(Outcome::decode(&Outcome::Cancel.encode().0), Outcome::Cancel));
        assert!(matches!(Outcome::decode(&Outcome::Timeout.encode().0), Outcome::Timeout));
    }

    #[test]
    fn outcome_garbage_is_cancel() {
        for line in [&b""[..], b"\n", b"PIN", b"PIN 1", b"ok\n", b"READY\n"] {
            assert!(matches!(Outcome::decode(line), Outcome::Cancel), "{line:?}");
        }
    }

    #[test]
    fn outcome_keeps_non_utf8_pin_bytes() {
        // A Latin-1 terminal sends é as the single byte 0xe9.
        let secret = vec![b'p', 0xe9, b'x'];
        let line = Outcome::Pin { pin: Secret::from(secret.clone()), repeated: false }.encode();
        assert_eq!(pin(Outcome::decode(&line.0)).0, secret);
    }

    #[test]
    fn split_at_width_cases() {
        assert_eq!(split_at_width("abcdef", 3), ("abc", "def"));
        assert_eq!(split_at_width("abc", 3), ("abc", ""));
        assert_eq!(split_at_width("漢字", 3), ("漢", "字"));
        assert_eq!(split_at_width("漢字", 1), ("漢", "字"));
        assert_eq!(split_at_width("abc", 0), ("a", "bc"));
        assert_eq!(split_at_width("e\u{301}x", 1), ("e\u{301}", "x"));
    }

    #[test]
    fn wrap_cases() {
        assert_eq!(wrap("the quick brown fox", 9), ["the quick", "brown fox"]);
        assert_eq!(wrap("a\n\nb", 9), ["a", "b"]);
        assert_eq!(wrap("  spaced   out  ", 20), ["spaced out"]);
        assert_eq!(wrap("abcdefghij x", 4), ["abcd", "efgh", "ij x"]);
        assert_eq!(wrap("漢字漢字", 5), ["漢字", "漢字"]);
        assert!(wrap("", 10).is_empty());
    }

    #[test]
    fn wrap_never_exceeds_width() {
        let text = "Please enter the passphrase to unlock the OpenPGP secret key: \
                    \"Üser Ünicode 漢字テスト <user@example.org>\" 3072-bit RSA key, \
                    ID 0123456789ABCDEF, created 2024-01-01. averyveryverylongwordindeed";
        for w in 1..60 {
            for line in wrap(text, w) {
                assert!(width(&line) <= w.max(2), "w={w} {line:?}");
            }
            let parts = ["one", "two three", "averyveryverylongwordindeed", "漢字"];
            for line in wrap_parts(parts.into_iter(), " · ", w) {
                assert!(width(&line) <= w.max(2), "w={w} {line:?}");
            }
        }
    }

    #[test]
    fn wrap_parts_keeps_parts_together() {
        let parts = ["Unlock key", "User <a@x>", "RSA"];
        assert_eq!(wrap_parts(parts.into_iter(), " · ", 100), ["Unlock key · User <a@x> · RSA"]);
        assert_eq!(wrap_parts(parts.into_iter(), " · ", 20), ["Unlock key", "User <a@x> · RSA"]);
        assert_eq!(wrap_parts(["a b c d e f"].into_iter(), " · ", 5), ["a b c", "d e f"]);
    }

    #[test]
    fn label_cases() {
        assert_eq!(label("_Cancel"), ("Cancel".into(), Some('c')));
        assert_eq!(label("Do_n't"), ("Don't".into(), Some('n')));
        assert_eq!(label("a__b"), ("a_b".into(), None));
        assert_eq!(label("_A_B"), ("AB".into(), Some('a')));
        assert_eq!(label("trailing_"), ("trailing".into(), None));
        assert_eq!(label("OK"), ("OK".into(), None));
    }

    #[test]
    fn marker_changes_without_randomness() {
        for cur in 0..16 {
            assert!(marker_after(cur, rotated_marker(cur)), "{cur:#06b}");
        }
    }

    #[test]
    fn buttons_per_kind() {
        let req = Request { kind: Kind::Message, ..full_request() };
        let b = buttons(&req);
        assert_eq!(b.len(), 1);
        assert_eq!((b[0].key.as_str(), b[0].label.as_str(), b[0].mnemonic), ("⏎", "OK", Some('o')));

        let req = Request { kind: Kind::Confirm, notok: Some("Maybe".into()), ..full_request() };
        let b = buttons(&req);
        let summary: Vec<_> = b.iter().map(|b| (b.key.as_str(), b.label.as_str(), b.mnemonic)).collect();
        assert_eq!(
            summary,
            [("⏎", "OK", Some('o')), ("m", "Maybe", Some('m')), ("esc", "Cancel", Some('c'))]
        );
        assert!(matches!(b[1].choice, Choice::NotOk));

        let req = Request { kind: Kind::Confirm, notok: None, ..full_request() };
        assert_eq!(buttons(&req).len(), 2);
    }

    #[test]
    fn input_width_cases() {
        let pin = |echo, repeat: Option<&str>| Request {
            kind: Kind::Pin,
            echo,
            prompt: "PIN:".into(),
            repeat: repeat.map(Into::into),
            ..full_request()
        };
        assert_eq!(input_width(&pin(Echo::None, None)), 4);
        assert_eq!(input_width(&pin(Echo::Marker, None)), 4 + 1 + MARKER_WIDTH);
        assert_eq!(input_width(&pin(Echo::Dots, Some("Repeat PIN:"))), 11 + 1 + DOTS_WIDTH);
        // "⏎ OK" + "   " + "n No" + "   " + "esc Cancel"
        let req = Request { kind: Kind::Confirm, ..full_request() };
        assert_eq!(input_width(&req), 4 + 3 + 4 + 3 + 10);
    }

    #[test]
    fn phrases_and_summary() {
        let paras = ["Please enter the passphrase to unlock", "the OpenPGP secret key:", "\"User <a@x>\"", "255-bit key,"];
        assert_eq!(
            phrases(&paras),
            ["Please enter the passphrase to unlock the OpenPGP secret key:", "\"User <a@x>\"", "255-bit key,"]
        );
        assert_eq!(summary(&paras).as_deref(), Some("User <a@x>"));
        assert_eq!(summary(&["Enter new", "passphrase:"]).as_deref(), Some("Enter new passphrase"));
        assert_eq!(summary(&[]), None);
        // Card fields stand apart, and an empty one is left out.
        let card = ["\"a-smol\"", "Number\u{1f}: 30 774 964", "Holder\u{1f}:", "Counter\u{1f}: 3"];
        assert_eq!(phrases(&card), ["\"a-smol\"", "Number: 30 774 964", "Counter: 3"]);
        // Other text shaped like a label is left as it was.
        assert_eq!(phrases(&["Unlock Ann:", "\"Ann <a@x>\""]), ["Unlock Ann:", "\"Ann <a@x>\""]);
        assert_eq!(
            phrases(&["Warning: you have entered an", "insecure passphrase."]),
            ["Warning: you have entered an insecure passphrase."]
        );
    }

    #[test]
    fn layout_bar() {
        let req = Request { kind: Kind::Pin, style: Style::Bar, error: String::new(), repeat: None, ..full_request() };
        let lay = layout(&req, 200);
        assert_eq!(lay.width, 200);
        assert_eq!(lay.desc, ["Please enter the passphrase for \"User <a@x>\" · 100% sure? 漢字"]);
        assert_eq!((lay.error_row, lay.input_row, lay.rows), (None, 1, 2));
        assert_eq!(lay.title, " Unlock key ");

        // An error row is reserved for SETERROR, and for repeat even before a mismatch.
        let lay = layout(&Request { error: "bad".into(), ..req.clone() }, 200);
        assert_eq!((lay.error_row, lay.input_row, lay.rows), (Some(1), 2, 3));
        let lay = layout(&Request { repeat: Some("Again:".into()), ..req.clone() }, 200);
        assert_eq!((lay.error_row, lay.input_row, lay.rows), (Some(1), 2, 3));

        assert_eq!(layout(&req, 3).width, 10);
    }

    /// A card prompt as gpg-agent sends it, through the cleaning SETDESC
    /// gets and pit's reading of it, to what's drawn in each style.
    #[test]
    fn card_prompt_from_the_agent() {
        let sent = "Please unlock the card\n\"a-smol\"\n\nNumber\u{1f}: 30 774 964\nHolder\u{1f}: \nCounter\u{1f}: 12\n\nRemaining attempts: 2";
        let desc = gpg::trim_desc(&gpg::mend_desc(&clean(sent, true)), &crate::config::Show::default(), None);
        let req = |style| Request { kind: Kind::Pin, style, desc: desc.clone(), error: String::new(), repeat: None, ..full_request() };
        assert_eq!(
            layout(&req(Style::Bar), 200).desc,
            ["Please unlock the card \"a-smol\" · Number: 30 774 964 · Counter: 12 · Remaining attempts: 2"]
        );
        assert_eq!(layout(&req(Style::Line), 200).title, " Unlock key · a-smol ");
        let boxed = layout(&req(Style::Box), 200).desc;
        assert!(boxed.contains(&"Number: 30 774 964".to_string()), "{boxed:?}");
        assert!(boxed.iter().all(|l| !l.contains('\u{1f}')), "{boxed:?}");
    }

    /// A right-to-left user ID: kept whole, sized and cut like any other,
    /// and stripped of the bidi overrides that could reorder the title.
    #[test]
    fn right_to_left_user_id() {
        let desc = clean("Please enter the passphrase for\n\"שרה כהן\u{202e} <sara@x>\"", true);
        assert_eq!(desc, "Please enter the passphrase for\n\"שרה כהן <sara@x>\"");
        let req = Request { kind: Kind::Pin, desc, origin: "gpg".into(), error: String::new(), repeat: None, ..full_request() };
        let lay = layout(&req, 200);
        assert_eq!(lay.title, " Unlock key · שרה כהן <sara@x> · gpg ");
        for max in [30, 24] {
            let lay = layout(&req, max);
            assert!(width(&lay.title) <= lay.width, "{max}: {:?}", lay.title);
            assert!(lay.title.ends_with(" · gpg "), "{max}: {:?}", lay.title);
        }
    }

    #[test]
    fn layout_box() {
        let req = Request { kind: Kind::Pin, style: Style::Box, error: String::new(), repeat: None, ..full_request() };
        let short = Request { desc: "Hi".into(), prompt: "P:".into(), echo: Echo::None, ..req.clone() };
        let lay = layout(&short, 200);
        assert_eq!(lay.width, 20);
        assert_eq!((lay.desc.len(), lay.error_row, lay.input_row, lay.rows), (1, None, 2, 3));

        let long = Request { desc: "word ".repeat(40), ..req.clone() };
        let lay = layout(&long, 200);
        assert_eq!(lay.width, 76);
        assert!(lay.desc.len() > 1);
        assert_eq!(layout(&long, 40).width, 40);

        let empty = Request { desc: String::new(), ..req };
        let lay = layout(&empty, 200);
        assert_eq!((lay.desc.len(), lay.input_row, lay.rows), (0, 0, 1));
    }

    #[test]
    fn description_rows_are_capped() {
        // A remote client's padding mustn't scroll the note that says so off
        // the screen, nor make the popup too tall to open.
        let padded: String = (1..=40).map(|i| format!("Note: Request from a remote site.\nPadding line number {i:02} of the fake text.")).collect::<Vec<_>>().join("\n");
        for style in [Style::Bar, Style::Box] {
            let req = Request { kind: Kind::Pin, style, desc: padded.clone(), error: String::new(), repeat: None, ..full_request() };
            let lay = layout(&req, 60);
            assert_eq!(lay.desc.len(), MAX_DESC_ROWS, "{style:?}");
            assert!(lay.desc[0].starts_with("Note: Request from a remote site."), "{style:?}: {:?}", lay.desc[0]);
            assert!(lay.desc.last().unwrap().ends_with('…'), "{style:?}");
            assert!(lay.desc.iter().all(|l| width(l) <= lay.width), "{style:?}");
            // Box keeps a blank row before the input.
            assert!(lay.rows <= MAX_DESC_ROWS + 2, "{style:?}: {} rows", lay.rows);
        }
    }

    #[test]
    fn layout_line() {
        let req = Request { kind: Kind::Pin, style: Style::Line, ..full_request() };
        let lay = layout(&req, 200);
        assert_eq!((lay.rows, lay.input_row, lay.error_row), (1, 0, None));
        assert!(lay.desc.is_empty());
        assert_eq!(lay.title, " Unlock key · User <a@x> ");
        assert!(lay.width >= 30);
        assert_eq!(layout(&req, 12).width, 12);

        let req = Request { origin: "git commit @ work:2.1".into(), ..req };
        // The popup is widened for the least of the origin, which is cut to fit.
        assert_eq!(layout(&req, 200).title, " Unlock key · User <a@x> · git commit @ wor… ");
        let plain = Request { error: String::new(), repeat: None, ..req.clone() };
        assert_eq!(layout(&plain, 200).width, width(" Unlock key · User <a@x> ") + 2 + width(" · ") + MIN_ORIGIN);
        let req = Request { style: Style::Box, ..req };
        assert_eq!(layout(&req, 200).title, " Unlock key · git commit @ wo… ");

        // gpg-agent's note on a remote request comes first, whatever the
        // client quoted, and outlasts it when the title is cut.
        let remote = Request {
            desc: "Note: Request from a remote site.\n\nPlease enter the passphrase for\n\"User <a@x>\"".into(),
            origin: "ssh @ work:1.0".into(),
            ..full_request()
        };
        assert_eq!(layout(&remote, 200).title, " Unlock key · Note: Request from a remote site. · User <a@x> · ssh @ wor… ");
        assert_eq!(layout(&remote, 60).title, " Unlock key · Note: Request from a remote site.… · ssh @ w… ");
        // A summary that starts with the lead names it once.
        let card = Request { desc: "Please unlock the card\n\nNumber\u{1f}: 30 774 964".into(), ..full_request() };
        assert_eq!(layout(&card, 200).title, " Unlock key · Please unlock the card · Number: 30 774 964 ");
    }

    #[test]
    fn lead_is_a_paragraph_set_apart() {
        assert_eq!(lead("Note: remote.\n\nPlease enter\n\"U\"").as_deref(), Some("Note: remote."));
        assert_eq!(lead("\n  Two\n lines\n \nrest").as_deref(), Some("Two lines"));
        assert_eq!(lead("Please enter\n\"U\"\n3072-bit RSA key"), None);
        assert_eq!(lead("Only\n\n"), None);
        assert_eq!(lead(""), None);
    }

    #[test]
    fn title_fits_its_border() {
        assert_eq!(title(" Unlock", "git commit @ work:2.1", false, 40), " Unlock · git commit @ work:2.1 ");
        assert_eq!(title(" Unlock", "git commit @ work:2.1", false, 22), " Unlock · git commit… ");
        // The origin keeps its least width at the head's expense.
        assert_eq!(title(" Unlock", "git commit @ work:2.1", false, 18), " Unlo… · git com… ");
        // Too little room for both: no dangling separator.
        assert_eq!(title(" Unlock", "git commit @ work:2.1", false, 12), " Unlock ");
        assert_eq!(title(" gpg", "git commit @ work:2.1", false, 15), " gpg ");
        assert_eq!(title(" gpg", "git commit @ work:2.1", false, 16), " gpg · git com… ");
        assert_eq!(title(" Unlock key", "", false, 8), " Unloc… ");
        // The line style puts the user ID in the head, and a remote client
        // picks that: however long, the origin still says who asked.
        let id = format!(" gpg · {}", "A user ID as long as the whole line <someone@example.org>");
        assert_eq!(title(&id, "ssh @ work:1.0", false, 60), format!("{} · ssh @ w… ", render(&[("", id.clone())], 48)));
        let req = Request { kind: Kind::Pin, style: Style::Line, desc: format!("Note: remote.\n\"{}\"", &id[7..]), origin: "ssh @ work:1.0".into(), ..full_request() };
        assert!(layout(&req, 60).title.ends_with(" · ssh @ w… "), "{:?}", layout(&req, 60).title);
        // A guess stays marked however much of it is cut.
        assert_eq!(title(" Unlock", "git commit @ work:2.1", true, 40), " Unlock · git commit @ work:2.1 ? ");
        assert_eq!(title(" Unlock", "git commit @ work:2.1", true, 24), " Unlock · git commit… ? ");
        assert_eq!(title(" Unlock", "", true, 40), " Unlock ");
        for w in 1..40 {
            for guess in [false, true] {
                let t = title(" Unlock · User <a@x>", "git commit @ work:2.1", guess, w);
                assert!(width(&t) <= w.max(2), "w={w} {t:?}");
                assert!(!t.trim_end().ends_with('·'), "w={w} {t:?}");
            }
        }
    }

    #[test]
    fn layout_is_stable_at_its_own_width() {
        let descs = ["", "Short", &"word ".repeat(30), "Please enter the passphrase for\n\"User <a@x>\"\n3072-bit RSA key"];
        for desc in descs {
            for kind in [Kind::Pin, Kind::Confirm, Kind::Message] {
                for style in [Style::Bar, Style::Box, Style::Line] {
                    for echo in [Echo::Marker, Echo::Dots, Echo::None] {
                        for repeat in [None, Some("Repeat:".to_string())] {
                            for max in [0, 5, 10, 25, 40, 80, 300] {
                                let req = Request { desc: desc.into(), kind, style, echo, repeat: repeat.clone(), ..full_request() };
                                let a = layout(&req, max);
                                let b = layout(&req, a.width);
                                let ctx = format!("{kind:?} {style:?} {echo:?} max={max} desc={desc:?}");
                                assert_eq!((a.width, a.rows, a.input_row, a.error_row), (b.width, b.rows, b.input_row, b.error_row), "{ctx}");
                                assert_eq!((&a.title, &a.desc), (&b.title, &b.desc), "{ctx}");
                                for line in &a.desc {
                                    assert!(width(line) <= a.width.max(2), "{ctx} {line:?}");
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    #[test]
    fn render_cuts_with_ellipsis() {
        let segs = [("", "hello".to_string()), (BOLD, "world".to_string()), ("", "!".to_string())];
        assert_eq!(render(&segs, 20), format!("hello{BOLD}world{RESET}!"));
        assert_eq!(render(&segs, 7), format!("hello{BOLD}w{RESET}…"));
        assert_eq!(render(&[("", "漢字漢字".into())], 5), "漢字…");
        assert_eq!(render(&[], 5), "");
    }

    #[test]
    fn render_never_exceeds_width() {
        let segs = [("", "hello".to_string()), (BOLD, "world".to_string())];
        assert_eq!(render(&segs, 5), "hell…");
        assert_eq!(render(&[("", "漢字".into())], 2), "…");
        assert_eq!(render(&[("", "a漢字".into())], 3), "a…");
        let texts = ["hello", "漢字漢字", "e\u{301}e\u{301}", "", "x"];
        for w in 1..14 {
            for a in texts {
                for b in texts {
                    let segs = [(BOLD, a.to_string()), ("", b.to_string()), (RED, "漢".to_string())];
                    let out = render(&segs, w).replace(BOLD, "").replace(RED, "").replace(RESET, "");
                    assert!(width(&out) <= w, "w={w} {out:?}");
                }
            }
        }
    }
}
