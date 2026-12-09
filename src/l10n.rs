//! gnupg's own messages in the user's language, from its installed gettext
//! catalogs: for `pit preview` to show a prompt as gpg-agent would send it.

use std::env;
use std::fs;
use std::path::PathBuf;
use std::process::{Command, Stdio};

use crate::assuan;

/// Looks up a msgid; the msgid itself when there's no translation.
pub type Tr<'a> = &'a dyn Fn(&'static str) -> String;

/// The messages in a gettext .mo file; none if it isn't one. Only the first
/// of a plural's forms, and nothing for an empty (untranslated) one.
pub fn parse_mo(b: &[u8]) -> Vec<(String, String)> {
    let word = |i: usize, le: bool| {
        b.get(i..i + 4).map_or(0, |w| {
            let w: [u8; 4] = w.try_into().expect("four bytes");
            (if le { u32::from_le_bytes(w) } else { u32::from_be_bytes(w) }) as usize
        })
    };
    let le = match word(0, true) {
        0x9504_12de => true,
        0xde12_0495 => false,
        _ => return Vec::new(),
    };
    let u = |i: usize| word(i, le);
    // No more entries than the file could hold.
    let (n, ids, strs) = (u(8).min(b.len() / 8), u(12), u(16));
    let text = |table: usize, i: usize| {
        let (len, off) = (u(table + 8 * i), u(table + 8 * i + 4));
        let t = b.get(off..off.saturating_add(len)).unwrap_or_default();
        String::from_utf8_lossy(t.split(|&c| c == 0).next().unwrap_or_default()).into_owned()
    };
    (0..n).map(|i| (text(ids, i), text(strs, i))).filter(|(_, s)| !s.is_empty()).collect()
}

/// The catalogs to look in, as gettext would for a program run with these
/// `var`s: none in the C locale (LC_ALL, else LC_MESSAGES, else LANG), else
/// those LANGUAGE lists, then that locale's; each also without its codeset,
/// modifier and country. gpg passes its locale on to gpg-agent, which
/// translates the prompts with it.
pub fn languages(var: impl Fn(&str) -> Option<String>) -> Vec<String> {
    let set = |v: &str| var(v).filter(|s| !s.is_empty());
    let Some(locale) = set("LC_ALL").or_else(|| set("LC_MESSAGES")).or_else(|| set("LANG")) else {
        return Vec::new();
    };
    if locale == "C" || locale == "POSIX" || locale.starts_with("C.") {
        return Vec::new();
    }
    let listed = set("LANGUAGE").unwrap_or_default();
    let mut out: Vec<String> = Vec::new();
    for name in listed.split(':').chain([locale.as_str()]) {
        for v in variants(name) {
            if !out.contains(&v) {
                out.push(v);
            }
        }
    }
    out
}

/// `ll_CC.codeset@mod` as gettext tries it: ll_CC@mod, ll_CC, ll@mod, ll.
fn variants(name: &str) -> Vec<String> {
    // It names a directory: nothing that could lead out of the locale dir.
    if name.is_empty() || name.starts_with('.') || name.contains('/') {
        return Vec::new();
    }
    let (base, modifier) = name.split_once('@').map_or((name, None), |(b, m)| (b, Some(m)));
    let base = base.split('.').next().unwrap_or_default();
    let lang = base.split('_').next().unwrap_or_default();
    let mut out = Vec::new();
    for b in [base, lang] {
        if b.is_empty() || out.contains(&b.to_string()) {
            continue;
        }
        if let Some(m) = modifier {
            out.push(format!("{b}@{m}"));
        }
        out.push(b.to_string());
    }
    out
}

/// Where gnupg's translations are: as gpgconf says, else the usual place.
fn locale_dir() -> PathBuf {
    let out = Command::new("gpgconf").args(["--list-dirs", "localedir"]).stdin(Stdio::null()).stderr(Stdio::null()).output();
    out.ok()
        .filter(|o| o.status.success())
        .map(|o| String::from_utf8_lossy(&assuan::unescape(o.stdout.trim_ascii())).into_owned())
        .filter(|d| d.starts_with('/'))
        .map_or_else(|| PathBuf::from("/usr/share/locale"), PathBuf::from)
}

/// gnupg's catalogs for the user's languages, in the order they're tried.
pub struct Catalogs(Vec<Vec<(String, String)>>);

impl Catalogs {
    pub fn installed() -> Catalogs {
        let dir = locale_dir();
        let langs = languages(|v| env::var(v).ok());
        Catalogs(langs.iter().filter_map(|l| fs::read(dir.join(l).join("LC_MESSAGES/gnupg2.mo")).ok()).map(|b| parse_mo(&b)).collect())
    }

    pub fn get(&self, msgid: &str) -> String {
        let found = self.0.iter().find_map(|c| c.iter().find(|(id, _)| id == msgid));
        found.map_or(msgid, |(_, s)| s.as_str()).to_string()
    }
}

/// `fmt` with its printf conversions filled from `args` in turn, the way
/// gnupg's C code fills its messages: %s, %d, %u, %lu and %.*s (one
/// argument here, the text), and %% for a %. None unless there's an
/// argument for each and no other conversion.
pub fn printf(fmt: &str, args: &[&str]) -> Option<String> {
    let mut out = String::new();
    let mut args = args.iter();
    let mut rest = fmt;
    while let Some(i) = rest.find('%') {
        out.push_str(&rest[..i]);
        rest = &rest[i + 1..];
        let conv = ["%", "s", "d", "u", "lu", ".*s"].into_iter().find(|c| rest.starts_with(c))?;
        rest = &rest[conv.len()..];
        match conv {
            "%" => out.push('%'),
            _ => out.push_str(args.next()?),
        }
    }
    out.push_str(rest);
    args.next().is_none().then_some(out)
}

/// `msgid` translated by `t` and filled with `args`; in English if the
/// translation doesn't take them the same way.
pub fn format(t: Tr, msgid: &'static str, args: &[&str]) -> String {
    printf(&t(msgid), args).or_else(|| printf(msgid, args)).unwrap_or_else(|| msgid.to_string())
}

/// Without the `|flags|` or `|context|` gnupg puts ahead of some messages.
pub fn strip_flags(s: &str) -> &str {
    s.strip_prefix('|').and_then(|r| r.split_once('|')).map_or(s, |(_, r)| r)
}

/// The translations saved in tests/data/gnupg-msgs.tsv, and those of the
/// gnupg installed here, of the msgids `pit preview` uses.
#[cfg(test)]
pub mod saved {
    use std::collections::BTreeMap;
    use std::fs;

    use crate::preview::MSGIDS;

    /// Each language's translations, by msgid.
    pub type Rows = BTreeMap<String, BTreeMap<String, String>>;

    pub const TSV: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/data/gnupg-msgs.tsv");

    fn escape(s: &str) -> String {
        s.replace('\\', "\\\\").replace('\t', "\\t").replace('\n', "\\n").replace('\u{1f}', "\\u1f")
    }

    fn unescape(s: &str) -> String {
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

    /// One translation a line: language, msgid, msgstr, tab-separated.
    pub fn read(text: &str) -> Rows {
        let mut rows = Rows::new();
        for row in text.lines().filter(|l| !l.starts_with('#') && !l.is_empty()) {
            let cols: Vec<String> = row.split('\t').map(unescape).collect();
            let [lang, id, s] = <[String; 3]>::try_from(cols).unwrap_or_else(|_| panic!("bad row {row:?}"));
            rows.entry(lang).or_default().insert(id, s);
        }
        rows
    }

    pub fn write(rows: &Rows) -> String {
        let mut out = String::from("# Translations of the msgids pit preview uses, from gnupg2's catalogs.\n");
        out.push_str("# Rewrite: PIT_UPDATE_LOCALES=1 cargo test saved_translations\n");
        for (lang, msgs) in rows {
            for (id, s) in msgs {
                out.push_str(&format!("{}\t{}\t{}\n", escape(lang), escape(id), escape(s)));
            }
        }
        out
    }

    pub fn saved() -> Rows {
        fs::read_to_string(TSV).map(|t| read(&t)).unwrap_or_default()
    }

    /// The msgids' translations in each gnupg2 catalog installed under
    /// $PIT_LOCALE_DIR, else /usr/share/locale; empty where there's none.
    pub fn installed() -> Rows {
        let dir = std::env::var("PIT_LOCALE_DIR").unwrap_or_else(|_| "/usr/share/locale".into());
        let mut rows = Rows::new();
        for e in fs::read_dir(&dir).into_iter().flatten().flatten() {
            let lang = e.file_name().to_string_lossy().into_owned();
            let Ok(bytes) = fs::read(e.path().join("LC_MESSAGES/gnupg2.mo")) else { continue };
            if lang.contains('@') {
                continue;
            }
            let msgs: BTreeMap<String, String> =
                super::parse_mo(&bytes).into_iter().filter(|(id, s)| MSGIDS.contains(&id.as_str()) && id != s).collect();
            if !msgs.is_empty() {
                rows.insert(lang, msgs);
            }
        }
        rows
    }

    /// The saved translations, with those installed here over them.
    pub fn all() -> Rows {
        let mut rows = saved();
        rows.extend(installed());
        rows
    }

    /// Looks up in `msgs`, and fails on a msgid that isn't one of MSGIDS:
    /// only those are saved and checked against gnupg's.
    pub fn tr(msgs: &BTreeMap<String, String>) -> impl Fn(&'static str) -> String + '_ {
        move |id| {
            assert!(MSGIDS.contains(&id), "{id:?} is not in preview::MSGIDS");
            msgs.get(id).cloned().unwrap_or_else(|| id.to_string())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::preview::MSGIDS;

    #[test]
    fn picks_languages_as_gettext_does() {
        let env = |vars: &'static [(&str, &str)]| move |v: &str| vars.iter().find(|(k, _)| *k == v).map(|(_, x)| x.to_string());
        assert_eq!(languages(env(&[("LANG", "de_DE.UTF-8")])), ["de_DE", "de"]);
        assert_eq!(languages(env(&[("LANG", "de_DE.UTF-8"), ("LC_MESSAGES", "fr_FR.UTF-8")])), ["fr_FR", "fr"]);
        assert_eq!(languages(env(&[("LANG", "de_DE"), ("LC_ALL", "pt_BR.UTF-8")])), ["pt_BR", "pt"]);
        assert_eq!(languages(env(&[("LANG", "sr_RS.UTF-8@latin")])), ["sr_RS@latin", "sr_RS", "sr@latin", "sr"]);
        assert_eq!(languages(env(&[("LANG", "de_DE.UTF-8"), ("LANGUAGE", "nb:en")])), ["nb", "en", "de_DE", "de"]);
        // The C locale is English, whatever LANGUAGE says.
        assert!(languages(env(&[("LANG", "C"), ("LANGUAGE", "de")])).is_empty());
        assert!(languages(env(&[("LC_ALL", "C.UTF-8"), ("LANG", "de_DE")])).is_empty());
        assert!(languages(env(&[("LANGUAGE", "de")])).is_empty());
        assert!(languages(env(&[("LANG", "../../etc")])).is_empty());
        assert_eq!(languages(env(&[("LANG", "de"), ("LANGUAGE", "/x:..:fr")])), ["fr", "de"]);
    }

    #[test]
    fn fills_printf_conversions() {
        assert_eq!(printf("%s: %d of %u, %lu%%", &["a", "1", "2", "3"]).as_deref(), Some("a: 1 of 2, 3%"));
        assert_eq!(printf("\"%.*s\"%%0A", &["User"]).as_deref(), Some("\"User\"%0A"));
        assert_eq!(printf("%s %s", &["a"]), None);
        assert_eq!(printf("%s", &["a", "b"]), None);
        assert_eq!(printf("%1$s", &["a"]), None);
        let t = |_: &'static str| "%s und %s".to_string();
        assert_eq!(format(&t, "%s and %s", &["a", "b"]), "a und b");
        let t = |_: &'static str| "%s".to_string();
        assert_eq!(format(&t, "%s and %s", &["a", "b"]), "a and b");
    }

    #[test]
    fn strips_flags() {
        assert_eq!(strip_flags("||Please unlock the card"), "Please unlock the card");
        assert_eq!(strip_flags("|pinentry-label|_OK"), "_OK");
        assert_eq!(strip_flags("_OK"), "_OK");
        assert_eq!(strip_flags("|unclosed"), "|unclosed");
    }

    #[test]
    fn reads_mo_files() {
        // A catalog of one message, as msgfmt writes it, either way round.
        let mo = |le: bool| {
            let w = |n: u32| if le { n.to_le_bytes() } else { n.to_be_bytes() };
            let mut b = Vec::new();
            for n in [0x9504_12de, 0, 1, 28, 36, 0, 0] {
                b.extend(w(n));
            }
            for (len, off) in [(2, 44), (5, 47)] {
                b.extend(w(len));
                b.extend(w(off));
            }
            b.extend(b"Hi\0Hallo\0");
            b
        };
        for le in [true, false] {
            assert_eq!(parse_mo(&mo(le)), [("Hi".to_string(), "Hallo".to_string())], "le {le}");
        }
        assert_eq!(parse_mo(b"short"), []);
        let mut huge = mo(true);
        huge[8..12].copy_from_slice(&u32::MAX.to_le_bytes());
        assert!(parse_mo(&huge).len() <= huge.len() / 8);
    }

    #[test]
    fn saved_rows_round_trip() {
        let rows: saved::Rows = [("x".to_string(), [("a\tb".to_string(), "N\u{1f}: %%0A\\x1f\nc".to_string())].into())].into();
        assert_eq!(saved::read(&saved::write(&rows)), rows);
    }

    /// Every msgid the samples use is gnupg's: some saved translation has
    /// it, and so does an installed one, where gnupg is installed. With no
    /// saved file the installed ones make it; PIT_UPDATE_LOCALES=1 rewrites
    /// it from them, keeping saved languages not installed here.
    #[test]
    fn saved_translations_are_gnupgs() {
        let saved = saved::saved();
        let installed = saved::installed();
        let merged = saved::all();
        for id in MSGIDS {
            assert!(merged.values().any(|m| m.contains_key(*id)), "{id:?} is in no translation of gnupg's: not one of its messages?");
            if !installed.is_empty() {
                assert!(installed.values().any(|m| m.contains_key(*id)), "{id:?} is in no installed gnupg2 catalog");
            }
        }
        let update = env::var_os("PIT_UPDATE_LOCALES").is_some();
        if merged != saved && (update || saved.is_empty()) {
            fs::write(saved::TSV, saved::write(&merged)).expect("write the saved translations");
            eprintln!("wrote {} languages to {}", merged.len(), saved::TSV);
        } else if merged != saved {
            let new: Vec<&str> = merged.iter().filter(|(l, t)| saved.get(*l) != Some(t)).map(|(l, _)| l.as_str()).collect();
            eprintln!("installed gnupg differs from {} in {new:?}; save with PIT_UPDATE_LOCALES=1", saved::TSV);
        }
        // The shapes that once broke: no marks, marks as text, a full-width
        // colon; and the usual ones.
        for lang in ["de", "it", "nb", "zh_CN", "fr", "ja", "ru"] {
            assert!(merged.contains_key(lang), "{lang} is neither saved nor installed");
        }
    }
}
