//! The locale warning: whether the image environment selects a locale that the pack staged.

use crate::display::escape_if_line_breaking;
use crate::resolver::{open_in, ElfInfo};
use crate::stager;
use std::io::Read;
use std::path::Path;

// The categories of glibc. It reads no other `LC_*` entry but `LC_ALL`.
const CATEGORIES: [&str; 12] = [
    "LC_CTYPE",
    "LC_NUMERIC",
    "LC_TIME",
    "LC_COLLATE",
    "LC_MONETARY",
    "LC_MESSAGES",
    "LC_PAPER",
    "LC_NAME",
    "LC_ADDRESS",
    "LC_TELEPHONE",
    "LC_MEASUREMENT",
    "LC_IDENTIFICATION",
];

// The value of `key`, which glibc takes for unset if it is empty. The image keeps the last entry of a name.
fn value_of<'a>(env: &'a [String], key: &str) -> Option<&'a str> {
    let mut entries = env.iter().rev().filter_map(|entry| entry.split_once('='));
    let (_, value) = entries.find(|(name, _)| *name == key)?;
    (!value.is_empty()).then_some(value)
}

// The locales that glibc takes for its categories, each once: for each category the first of `LC_ALL`, its
// own entry and `LANG` that is set.
fn locales_read(env: &[String]) -> Vec<&str> {
    let (all, lang) = (value_of(env, "LC_ALL"), value_of(env, "LANG"));
    let mut read = Vec::new();
    for category in CATEGORIES {
        let value = all.or_else(|| value_of(env, category)).or(lang);
        read.extend(value.filter(|value| !read.contains(value)));
    }
    read
}

// glibc resolves these without any data on disk, so selecting one is never a mismatch.
const BUILTIN_LOCALES: &[&str] = &["C", "POSIX"];

fn is_c_utf8(name: &str) -> bool {
    normalize_locale(name) == normalize_locale("C.UTF-8")
}

// The directories that glibc tries for the locale `name`, in its order. It drops the modifier, the
// territory and the codeset, and it shortens the codeset but never expands it: for `C.UTF-8` it also takes
// `C.utf8`, but for `C.utf8` not `C.UTF-8`. Left out: it puts `iso` before a codeset of digits only, whose
// character map then does not match.
fn names_read(name: &str) -> Vec<String> {
    let (base, modifier) = name.split_at(name.find('@').unwrap_or(name.len()));
    let (place, codeset) = base.split_at(base.find('.').unwrap_or(base.len()));
    let language = place.split('_').next().unwrap_or(place);
    let short = codeset.chars().filter(char::is_ascii_alphanumeric);
    let short = short.collect::<String>().to_ascii_lowercase();
    let codesets = [codeset, &format!(".{short}"), ""];
    let codesets = if codeset.is_empty() {
        &codesets[2..]
    } else {
        &codesets
    };
    let mut names = Vec::new();
    for modifier in [modifier, ""] {
        for place in [place, language] {
            names.extend(codesets.iter().map(|set| format!("{place}{set}{modifier}")));
        }
    }
    names
}

fn reads(name: &str, staged: &str) -> bool {
    names_read(name).iter().any(|read| read == staged)
}

// Whether glibc loads one of `locales` for `name`. It takes the first directory that is there, and refuses
// it if its data has another character map than `name`. That is checked here only for a directory that does
// not name one. If `charmap` cannot tell it, the warning stays.
fn loads(name: &str, locales: &[String], charmap: &dyn Fn(&str) -> Option<String>) -> bool {
    let names = names_read(name);
    let Some(found) = names.iter().find(|name| locales.contains(name)) else {
        return false;
    };
    let base = name.split('@').next().unwrap_or(name);
    let Some((_, asked)) = base.split_once('.').filter(|_| !found.contains('.')) else {
        return true;
    };
    // The image has no list of other names. glibc has a few built in, and only `UTF8` counts here, so the
    // warning stays for a rare one, such as `US-ASCII`.
    let is_utf8 = |name: &str| ["utf-8", "utf8"].contains(&&*name.to_ascii_lowercase());
    charmap(found)
        .is_some_and(|has| has.eq_ignore_ascii_case(asked) || is_utf8(&has) && is_utf8(asked))
}

/// The character map of the locale that the image `dest` has at `name`: the last string of its
/// `LC_MEASUREMENT`, a file of about 30 bytes.
pub(super) fn charmap(dest: &Path, name: &str) -> Option<String> {
    const MAX: u64 = 1024;
    let at = Path::new("/usr/lib/locale")
        .join(name)
        .join("LC_MEASUREMENT");
    let file = stager::opened_file(dest, &at)?;
    let file = open_in(Path::new("/"), &file, true).ok()?;
    let mut bytes = Vec::new();
    file.take(MAX + 1).read_to_end(&mut bytes).ok()?;
    let text = bytes
        .strip_suffix(b"\0")
        .filter(|_| bytes.len() as u64 <= MAX)?;
    let last = text.rsplit(|byte| *byte == 0).next()?;
    // The byte before it is the system of measurement, 1 or 2.
    let last = last
        .strip_prefix(b"\x01")
        .or(last.strip_prefix(b"\x02"))
        .unwrap_or(last);
    String::from_utf8(last.to_vec()).ok()
}

// The short one first: glibc reads it for each spelling of the codeset.
const C_UTF8_NAMES: [&str; 2] = ["C.utf8", "C.UTF-8"];

/// What decides whether `C.UTF-8` fails in the image.
pub(super) struct CUtf8 {
    // The directories of its data in the image. `None` if it does not fail, or the pack cannot tell.
    there: Option<Vec<&'static str>>,
    // The name that `--locale` finds its data by.
    source: &'static str,
}

impl CUtf8 {
    /// For the image `dest` of the program `info`. musl has `C.UTF-8` built in, and glibc has not. A static
    /// program can be of either one, or read no locale, so it counts only with a `--locale`. An added file
    /// can bring the data, and `LOCPATH` can name another place. `--locale` looks in each of `roots`.
    pub(super) fn of(
        dest: &Path,
        locales: &[String],
        env: &[String],
        info: &ElfInfo,
        roots: [&Path; 2],
    ) -> Self {
        let is_in = |root: &Path, name: &str| {
            let at = Path::new("/usr/lib/locale").join(name);
            stager::end_of_links(root, &at).is_some_and(|end| end.exists())
        };
        let is_glibc = !info.is_musl() && (info.interpreter.is_some() || !locales.is_empty());
        let can_fail =
            is_glibc && value_of(env, "LOCPATH").is_none() && !is_in(dest, "locale-archive");
        let there = C_UTF8_NAMES.into_iter().filter(|name| is_in(dest, name));
        let found = roots.into_iter().find_map(|root| {
            let mut names = C_UTF8_NAMES.into_iter();
            names.find(|name| is_in(root, name))
        });
        Self {
            there: can_fail.then(|| there.collect()),
            // `localedef` has no character map `utf8`, so it can compile only this one.
            source: found.unwrap_or("C.UTF-8"),
        }
    }

    // Whether the image has no data that glibc reads for `name`, one of the spellings of `C.UTF-8`.
    fn fails(&self, name: &str) -> bool {
        let there = self.there.as_ref();
        there.is_some_and(|there| !there.iter().any(|staged| reads(name, staged)))
    }

    // What makes `name` work, if it fails and there is no `--locale`.
    fn advice(&self, name: &str) -> String {
        let source = self.source;
        match self.there.as_deref() {
            Some([staged, ..]) => format!("Select {staged} in its place"),
            _ if reads(name, source) => format!("Add --locale {source}"),
            _ => format!("Select C.UTF-8 in its place, and add --locale {source}"),
        }
    }
}

// `en_US.utf8` and `en_US.UTF-8` are one locale to a user, and not always to glibc (see `names_read`). Compare
// names with the case folded and the codeset punctuation dropped, keeping any modifier.
fn normalize_locale(name: &str) -> String {
    let (base, modifier) = name.split_once('@').unwrap_or((name, ""));
    let (lang, codeset) = base.split_once('.').unwrap_or((base, ""));
    let codeset: String = codeset
        .chars()
        .filter(char::is_ascii_alphanumeric)
        .collect();
    format!(
        "{}.{}@{}",
        lang.to_ascii_lowercase(),
        codeset.to_ascii_lowercase(),
        modifier.to_ascii_lowercase()
    )
}

// A staged locale that nothing selects is dead weight, and a selector naming a locale the
// pack did not stage is worse: glibc falls back to the C locale, and a program that ignores
// the setlocale return value never says so. The selection lives in the image environment,
// not in the locale data, so both cases are named rather than shipped silently. With no `--locale`, only
// `C.UTF-8` is named, which many take for a built-in one.
pub(super) fn locale_env_warning(
    locales: &[String],
    env: &[String],
    c_utf8: &CUtf8,
    charmap: &dyn Fn(&str) -> Option<String>,
) -> Option<String> {
    let selected = locales_read(env);
    let Some(first) = locales.first() else {
        let mut selected = selected.into_iter().filter(|name| is_c_utf8(name));
        let name = selected.find(|name| c_utf8.fails(name))?;
        return Some(format!(
            "the image selects {}, which the pack did not stage, so glibc falls back to the C \
             locale there. {}",
            escape_if_line_breaking(name),
            c_utf8.advice(name)
        ));
    };
    if selected.is_empty() {
        return Some(format!(
            "staged {} locale(s), but the image sets no LANG, LC_ALL or LC_* entry that glibc reads, so \
             the binary runs in the C locale. Add --env LANG={}",
            locales.len(),
            escape_if_line_breaking(first)
        ));
    }
    let mut missing = selected;
    missing.retain(|name| {
        !BUILTIN_LOCALES.contains(name)
            && !loads(name, locales, charmap)
            && (!is_c_utf8(name) || c_utf8.fails(name))
    });
    if missing.is_empty() {
        return None;
    }
    // Two spellings of one locale look like a mistake of the warning.
    let other_spelling = missing.iter().find_map(|name| {
        let norm = normalize_locale(name);
        let staged = locales.iter().find(|l| normalize_locale(l) == norm)?;
        let (name, staged) = (
            escape_if_line_breaking(name),
            escape_if_line_breaking(staged),
        );
        Some(format!(
            ". glibc does not read {staged} for {name}, so select {staged}"
        ))
    });
    Some(format!(
        "the image selects {}, which the pack did not stage, so glibc falls back to the C \
         locale there. Staged: {}{}",
        escape_if_line_breaking(&missing.join(", ")),
        escape_if_line_breaking(&locales.join(", ")),
        other_spelling.unwrap_or_default()
    ))
}

#[cfg(test)]
// Tests may call the clippy.toml-banned methods: their fixtures need no owner-only dir or
// display escaping, and the lib build without cfg(test) still checks production code.
#[allow(clippy::disallowed_methods)]
mod tests {
    use super::*;

    // Shorthand for the warning over one staged locale and one env entry.
    fn locale_warning(env: &[&str]) -> Option<String> {
        let locales = vec!["en_US.UTF-8".to_string()];
        let env: Vec<String> = env.iter().map(|e| (*e).to_string()).collect();
        locale_env_warning(&locales, &env, &NO_DATA, &|_| None)
    }

    const NO_DATA: CUtf8 = CUtf8 {
        there: Some(Vec::new()),
        source: "C.UTF-8",
    };
    const CANNOT_FAIL: CUtf8 = CUtf8 {
        there: None,
        source: "C.UTF-8",
    };

    #[test]
    fn staged_locale_without_any_selector_warns() {
        let warning = locale_warning(&[]).expect("a staged locale needs a selector");
        assert!(warning.contains("LANG=en_US.UTF-8"), "{warning}");
        // No locale staged means nothing to select, so there is nothing to say.
        assert!(locale_env_warning(&[], &[], &NO_DATA, &|_| None).is_none());
    }

    #[test]
    fn a_selector_naming_the_staged_locale_is_quiet() {
        assert!(locale_warning(&["LANG=en_US.UTF-8"]).is_none());
        assert!(locale_warning(&["LC_ALL=en_US.UTF-8"]).is_none());
        // glibc reads each per-category LC_* as well, so one of those selects it too.
        assert!(locale_warning(&["LC_TIME=en_US.UTF-8"]).is_none());
        // An empty value selects nothing, so it reads as no selector at all.
        assert!(locale_warning(&["LANG="]).is_some());
    }

    // TASK-740: the JSON report holds a warning as it is here.
    #[test]
    fn a_locale_name_is_escaped_in_the_warnings() {
        let warning = |env: &[String]| {
            locale_env_warning(&["a\n\u{202e}b".into()], env, &NO_DATA, &|_| None).unwrap()
        };
        let none = warning(&[]);
        assert!(none.ends_with(r"--env LANG=a\n\u{202e}b"), "{none:?}");
        let other = warning(&["LANG=c\u{1b}d".into()]);
        assert!(other.contains(r"selects c\u{1b}d, which"), "{other:?}");
        assert!(other.ends_with(r"Staged: a\n\u{202e}b"), "{other:?}");
        let spelling = warning(&["LANG=A\n\u{202e}b".into()]);
        let hint = r". glibc does not read a\n\u{202e}b for A\n\u{202e}b, so select a\n\u{202e}b";
        assert!(spelling.ends_with(hint), "{spelling:?}");
    }

    #[test]
    fn a_selector_naming_an_unstaged_locale_warns() {
        // The invisible failure this feature exists to prevent: the image selects a locale
        // whose data it does not carry, so glibc silently falls back to C.
        let warning = locale_warning(&["LANG=fr_FR.UTF-8"]).expect("mismatch must warn");
        assert!(warning.contains("fr_FR.UTF-8"), "{warning}");
        assert!(warning.contains("en_US.UTF-8"), "{warning}");
        // A per-category selector naming an unstaged locale fails for that category alone,
        // which is just as invisible.
        assert!(locale_warning(&["LANG=en_US.UTF-8", "LC_TIME=fr_FR.UTF-8"]).is_some());
        // C and POSIX need no data on disk, so selecting one is never a mismatch.
        assert!(locale_warning(&["LANG=C"]).is_none());
        assert!(locale_warning(&["LC_ALL=POSIX"]).is_none());
    }

    // TASK-1161. Unlike C and POSIX, C.UTF-8 needs its data with glibc.
    #[test]
    fn a_selector_naming_an_unstaged_c_utf8_warns_with_glibc() {
        let env = |entry: &str| vec![entry.to_string()];
        let one = ["en_US.UTF-8".to_string()];
        for entry in ["LANG=C.UTF-8", "LC_ALL=C.UTF-8", "LC_CTYPE=C.utf8"] {
            let (_, name) = entry.split_once('=').unwrap();
            let start = format!(
                "the image selects {name}, which the pack did not stage, so glibc falls back to the \
                 C locale there. "
            );
            let with =
                |locales: &[String]| locale_env_warning(locales, &env(entry), &NO_DATA, &|_| None);
            assert_eq!(with(&one), Some(format!("{start}Staged: en_US.UTF-8")));
            assert_eq!(with(&["C.utf8".into()]), None);
            for locales in [&one[..], &[]] {
                assert_eq!(
                    locale_env_warning(locales, &env(entry), &CANNOT_FAIL, &|_| None),
                    None
                );
            }
        }
        // Without --locale, no other name gives a warning.
        assert_eq!(
            locale_env_warning(&[], &env("LANG=fr_FR.UTF-8"), &NO_DATA, &|_| None),
            None
        );
    }

    // Without --locale, only what glibc reads counts: LC_ALL, then the entry of the category, then LANG.
    #[test]
    fn an_unstaged_c_utf8_that_glibc_does_not_read_is_quiet() {
        let every = CATEGORIES.map(|name| format!("{name}=C"));
        let every: Vec<&str> = every.iter().map(String::as_str).collect();
        let lang = "LANG=C.UTF-8";
        for (env, warns) in [
            (vec!["LC_ALL=C", lang], false),
            (vec!["LC_ALL=C", "LC_CTYPE=C.UTF-8"], false),
            (vec!["LC_ALL=", lang], true),
            (vec!["LC_ALL=C.UTF-8", "LANG=C"], true),
            (vec!["LC_CTYPE=C", lang], true),
            (vec!["LC_CTYPE=", lang], true),
            ([&every[..], &[lang]].concat(), false),
            ([&every[1..], &[lang]].concat(), true),
            // No category of glibc.
            (vec!["LC_OTHER=C.UTF-8"], false),
            (vec![lang, "LANG=C"], false),
        ] {
            let env: Vec<String> = env.into_iter().map(String::from).collect();
            let told = locale_env_warning(&[], &env, &NO_DATA, &|_| None);
            assert_eq!(told.is_some(), warns, "{env:?}");
            // TASK-1173: with --locale too, where no entry that glibc reads is a warning of its own.
            let told = locale_env_warning(&["en_US.UTF-8".into()], &env, &NO_DATA, &|_| None);
            let told = told.is_some_and(|told| told.starts_with("the image selects C.UTF-8, "));
            assert_eq!(told, warns, "{env:?}");
        }
        let unread = locale_warning(&["LC_OTHER=fr_FR.UTF-8"]).unwrap();
        assert!(unread.contains("entry that glibc reads"), "{unread}");
        assert!(locale_warning(&["LC_ALL=en_US.UTF-8", "LANG=fr_FR.UTF-8"]).is_none());
        // Each locale once.
        let both = locale_warning(&["LANG=fr_FR.UTF-8", "LC_TIME=de_DE.UTF-8"]).unwrap();
        let start = "the image selects fr_FR.UTF-8, de_DE.UTF-8, which";
        assert!(both.starts_with(start), "{both}");
    }

    // TASK-1173, as setlocale of glibc 2.41 answers in a container.
    #[test]
    fn a_staged_locale_counts_only_for_the_names_that_glibc_reads_it_for() {
        for (staged, name, is_read) in [
            ("C.UTF-8", "C.UTF-8", true),
            ("C.UTF-8", "C.utf8", false),
            ("C.UTF-8", "C.utf-8", false),
            ("C.utf8", "C.UTF-8", true),
            ("C.utf8", "C.UTF8", true),
            ("C.utf8", "C.utf-8", true),
            ("C.utf8", "c.utf8", false),
            ("C.UTF8", "C.UTF-8", false),
            ("en_US.UTF-8", "en_US.utf8", false),
            ("en_US.utf8", "en_US.UTF-8", true),
            ("en_US.utf8", "en_us.utf8", false),
            ("en_US.UTF-8", "en_US", false),
            ("de_DE@euro", "de_DE@euro", true),
            ("de_DE@euro", "de_DE", false),
            ("de_DE.utf8@euro", "de_DE.UTF-8@euro", true),
            ("en_US.UTF-8", "POSIX", true),
            ("en_US.UTF-8", "posix", false),
            ("en_US.UTF-8", "c", false),
        ] {
            let there: Vec<_> = C_UTF8_NAMES.into_iter().filter(|n| *n == staged).collect();
            let c_utf8 = CUtf8 {
                there: Some(there),
                source: "C.UTF-8",
            };
            let env = [format!("LANG={name}")];
            let told = locale_env_warning(&[staged.into()], &env, &c_utf8, &|_| None);
            assert_eq!(told.is_none(), is_read, "{staged} for {name}: {told:?}");
        }
        let told = locale_warning(&["LANG=en_US.utf8"]).unwrap();
        assert_eq!(
            told,
            "the image selects en_US.utf8, which the pack did not stage, so glibc falls back to the C \
             locale there. Staged: en_US.UTF-8. glibc does not read en_US.UTF-8 for en_US.utf8, so \
             select en_US.UTF-8"
        );
    }

    // TASK-1173. Each row as setlocale of glibc 2.41 answers in a root with no more than its libc.
    #[test]
    fn a_staged_locale_counts_if_glibc_gets_to_it_and_takes_its_character_map() {
        const LATIN1: &str = "ISO-8859-1";
        for (staged, name, is_read) in [
            (&[("hi_IN", "UTF-8")][..], "hi_IN.UTF-8", true),
            (&[("hi_IN", "UTF-8")], "hi_IN.utf8", true),
            (&[("en_US", LATIN1)], "en_US.ISO-8859-1", true),
            (&[("en_US", LATIN1)], "en_US.iso-8859-1", true),
            (&[("en_US", LATIN1)], "en_US.iso88591", false),
            (&[("en_US", LATIN1)], "en_US.latin1", false),
            (&[("en_US", LATIN1)], "en_US.UTF-8", false),
            (&[("en_US", "UTF-8")], "en_US.ISO-8859-1", false),
            (&[("en_US", LATIN1)], "en_US@foo", true),
            (&[("de_DE.UTF-8", "UTF-8")], "de_DE.UTF-8@euro", true),
            (&[("de_DE.UTF-8", "UTF-8")], "de_DE.utf8@euro", false),
            (&[("C.UTF-8", "UTF-8")], "C.UTF-8@x", true),
            (&[("C.utf8", "UTF-8")], "C.UTF-8@x", true),
            (&[("C.UTF-8", "UTF-8")], "C.utf8@x", false),
            (&[("C", "UTF-8")], "C.UTF-8", true),
            (&[("en", "UTF-8")], "en_US.UTF-8", true),
            (&[("en.utf8", "UTF-8")], "en_US.UTF-8", true),
            (&[("en", LATIN1)], "en_US.UTF-8", false),
            (&[("en_US.UTF-8", "UTF-8")], "en.UTF-8", false),
            (&[("en_US.UTF-8", "UTF-8")], "en_GB.UTF-8", false),
            (
                &[("de_DE@euro", "ISO-8859-15")],
                "de_DE.ISO-8859-15@euro",
                true,
            ),
            (&[("de_DE@euro", "ISO-8859-15")], "de_DE.UTF-8@euro", false),
            // Only the first one that is there counts.
            (&[("en_US", LATIN1), ("en", "UTF-8")], "en_US.UTF-8", false),
            (&[("en_US", "UTF-8"), ("en", LATIN1)], "en_US.UTF-8", true),
            (
                &[("en_US.UTF-8", "UTF-8"), ("en_US@foo", LATIN1)],
                "en_US.UTF-8@foo",
                false,
            ),
        ] {
            let tmp = tempfile::tempdir().unwrap();
            for (dir, charmap) in staged {
                let dir = tmp.path().join("usr/lib/locale").join(dir);
                std::fs::create_dir_all(&dir).unwrap();
                // As `localedef` writes it: the magic, a count, two offsets, and the two values.
                let head = b"\x1e\x11\x03\x20\x02\0\0\0\x10\0\0\0\x11\0\0\0\x02";
                let file = [&head[..], charmap.as_bytes(), b"\0"].concat();
                std::fs::write(dir.join("LC_MEASUREMENT"), file).unwrap();
            }
            let locales: Vec<String> = staged.iter().map(|(dir, _)| (*dir).into()).collect();
            let env = [format!("LANG={name}")];
            let warning = |charmap| locale_env_warning(&locales, &env, &NO_DATA, charmap);
            let told = warning(&|dir| charmap(tmp.path(), dir));
            assert_eq!(told.is_none(), is_read, "{staged:?} for {name}: {told:?}");
        }
        // With no character map to read, the warning stays.
        let warning = |name: &str| {
            let env = [format!("LANG={name}")];
            locale_env_warning(&["en_US".into()], &env, &NO_DATA, &|_| None)
        };
        assert!(warning("en_US.UTF-8").is_some());
        assert!(warning("en_US").is_none());
    }

    // TASK-1173. `--locale` finds the data by the name of a directory, or compiles `C.UTF-8`.
    #[test]
    fn the_advice_for_c_utf8_names_a_locale_that_the_pack_finds_and_glibc_reads() {
        let tmp = tempfile::tempdir().unwrap();
        let [dest, root, host] = ["dest", "root", "host"].map(|dir| tmp.path().join(dir));
        let glibc = crate::resolver::tests::elf(&[], &[], &[], Some("/lib64/ld-linux-x86-64.so.2"));
        let put = |root: &Path, name: &str| {
            std::fs::create_dir_all(root.join("usr/lib/locale").join(name)).unwrap();
        };
        let advice = |name: &str| {
            let env = [format!("LANG={name}")];
            let c_utf8 = CUtf8::of(&dest, &[], &env, &glibc, [&root, &host]);
            let told = locale_env_warning(&[], &env, &c_utf8, &|_| None)?;
            Some(told.split_once("locale there. ").unwrap().1.to_string())
        };
        let select = "Select C.UTF-8 in its place, and add --locale ";
        for (dir, for_long, for_short) in [
            (None, "Add --locale C.UTF-8", format!("{select}C.UTF-8")),
            (
                Some((&host, "C.UTF-8")),
                "Add --locale C.UTF-8",
                format!("{select}C.UTF-8"),
            ),
            (
                Some((&host, "C.utf8")),
                "Add --locale C.utf8",
                "Add --locale C.utf8".into(),
            ),
            // The root comes first.
            (
                Some((&root, "C.UTF-8")),
                "Add --locale C.UTF-8",
                format!("{select}C.UTF-8"),
            ),
            (
                Some((&root, "C.utf8")),
                "Add --locale C.utf8",
                "Add --locale C.utf8".into(),
            ),
        ] {
            if let Some((root, name)) = dir {
                put(root, name);
            }
            assert_eq!(advice("C.UTF-8").as_deref(), Some(for_long), "{dir:?}");
            assert_eq!(advice("C.utf8"), Some(for_short), "{dir:?}");
        }
        assert_eq!(advice("c.utf8"), Some(format!("{select}C.utf8")));
        // The image has the data by an added file, so `--locale` would refuse to replace it.
        put(&dest, "C.UTF-8");
        assert_eq!(advice("C.UTF-8"), None);
        assert_eq!(
            advice("C.utf8").as_deref(),
            Some("Select C.UTF-8 in its place")
        );
    }

    #[test]
    fn only_glibc_without_the_data_lacks_c_utf8() {
        let elf = |loader| crate::resolver::tests::elf(&[], &[], &[], loader);
        let glibc = elf(Some("/lib64/ld-linux-x86-64.so.2"));
        let musl = elf(Some("/lib/ld-musl-x86_64.so.1"));
        let fixed = elf(None);
        let tmp = tempfile::tempdir().unwrap();
        let dest = tmp.path();
        let one = ["en_US.UTF-8".to_string()];
        let fails = |locales: &[String], env: &[String], info| {
            CUtf8::of(dest, locales, env, info, [dest, dest]).fails("C.UTF-8")
        };
        assert!(fails(&[], &[], &glibc));
        assert!(fails(&one, &[], &glibc));
        assert!(!fails(&[], &[], &musl));
        assert!(!fails(&[], &[], &fixed));
        assert!(fails(&one, &[], &fixed));
        assert!(!fails(&[], &["LOCPATH=/opt".into()], &glibc));
        // Unset for glibc.
        assert!(fails(&[], &["LOCPATH=".into()], &glibc));
        for name in ["C.UTF-8", "C.utf8", "locale-archive"] {
            let at = dest.join("usr/lib/locale").join(name);
            std::fs::create_dir_all(&at).unwrap();
            assert!(!fails(&[], &[], &glibc), "{name}");
            std::fs::remove_dir(at).unwrap();
        }
    }

    #[test]
    fn locale_names_normalize_over_the_spelling_of_the_codeset() {
        assert_eq!(
            normalize_locale("en_US.UTF-8"),
            normalize_locale("en_us.utf8")
        );
        // A modifier is part of the identity, and a missing codeset is not the same locale.
        assert_ne!(normalize_locale("de_DE.UTF-8"), normalize_locale("de_DE"));
        assert_ne!(
            normalize_locale("de_DE.UTF-8@euro"),
            normalize_locale("de_DE.UTF-8")
        );
    }
}
