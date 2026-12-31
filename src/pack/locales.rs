//! The locale warning: whether the image environment selects a locale that the pack staged.

use crate::display::escape_if_line_breaking;
use crate::resolver::ElfInfo;
use crate::stager;
use std::path::Path;

// glibc reads LC_ALL first, then each per-category LC_*, then LANG, so any of the three
// selects a locale.
fn locale_selectors(env: &[String]) -> Vec<&str> {
    env.iter()
        .filter_map(|e| e.split_once('='))
        .filter(|(key, _)| *key == "LANG" || key.starts_with("LC_"))
        .map(|(_, value)| value)
        .filter(|value| !value.is_empty())
        .collect()
}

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

// The locale that glibc takes for each category: the first of `LC_ALL`, the category's own entry and
// `LANG` that is set.
fn locales_read(env: &[String]) -> impl Iterator<Item = &str> {
    let (all, lang) = (value_of(env, "LC_ALL"), value_of(env, "LANG"));
    CATEGORIES
        .into_iter()
        .filter_map(move |category| all.or_else(|| value_of(env, category)).or(lang))
}

// glibc resolves these without any data on disk, so selecting one is never a mismatch.
const BUILTIN_LOCALES: &[&str] = &["C", "POSIX"];

fn is_c_utf8(name: &str) -> bool {
    normalize_locale(name) == normalize_locale("C.UTF-8")
}

/// Whether `C.UTF-8` fails in the image `dest` of the program `info` for want of its data. musl has it
/// built in, and glibc has not. A static program can be of either one, or read no locale, so it counts
/// only with a `--locale`. An added file can bring the data, and `LOCPATH` can name another place.
pub(super) fn lacks_c_utf8(
    dest: &Path,
    locales: &[String],
    env: &[String],
    info: &ElfInfo,
) -> bool {
    let is_glibc = !info.is_musl() && (info.interpreter.is_some() || !locales.is_empty());
    let is_there = |name: &str| {
        let at = Path::new("/usr/lib/locale").join(name);
        stager::end_of_links(dest, &at).is_some_and(|end| end.exists())
    };
    is_glibc
        && value_of(env, "LOCPATH").is_none()
        && !["C.UTF-8", "C.utf8", "locale-archive"]
            .into_iter()
            .any(is_there)
}

// `LANG=en_US.utf8` and `--locale en_US.UTF-8` name one locale to glibc. Compare names with
// the case folded and the codeset punctuation dropped, keeping any modifier.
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
// `C.UTF-8` is named, which many take for a built-in one. For `lacks_c_utf8`, see there.
pub(super) fn locale_env_warning(
    locales: &[String],
    env: &[String],
    lacks_c_utf8: bool,
) -> Option<String> {
    let Some(first) = locales.first() else {
        let name = locales_read(env).find(|name| is_c_utf8(name));
        let name = escape_if_line_breaking(name.filter(|_| lacks_c_utf8)?);
        return Some(format!(
            "the image selects {name}, which the pack did not stage, so glibc falls back to the C \
             locale there. Add --locale {name}"
        ));
    };
    let selectors = locale_selectors(env);
    if selectors.is_empty() {
        return Some(format!(
            "staged {} locale(s), but the image sets no LANG, LC_ALL or LC_* entry, so the \
             binary runs in the C locale. Add --env LANG={}",
            locales.len(),
            escape_if_line_breaking(first)
        ));
    }
    let staged: Vec<String> = locales.iter().map(|l| normalize_locale(l)).collect();
    let missing: Vec<&str> = selectors
        .iter()
        .filter(|s| {
            let norm = normalize_locale(s);
            !staged.contains(&norm)
                && !BUILTIN_LOCALES.iter().any(|b| normalize_locale(b) == norm)
                && (lacks_c_utf8 || !is_c_utf8(s))
        })
        .copied()
        .collect();
    (!missing.is_empty()).then(|| {
        format!(
            "the image selects {}, which the pack did not stage, so glibc falls back to the C \
             locale there. Staged: {}",
            escape_if_line_breaking(&missing.join(", ")),
            escape_if_line_breaking(&locales.join(", "))
        )
    })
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
        locale_env_warning(&locales, &env, true)
    }

    #[test]
    fn staged_locale_without_any_selector_warns() {
        let warning = locale_warning(&[]).expect("a staged locale needs a selector");
        assert!(warning.contains("LANG=en_US.UTF-8"), "{warning}");
        // No locale staged means nothing to select, so there is nothing to say.
        assert!(locale_env_warning(&[], &[], true).is_none());
    }

    #[test]
    fn a_selector_naming_the_staged_locale_is_quiet() {
        assert!(locale_warning(&["LANG=en_US.UTF-8"]).is_none());
        assert!(locale_warning(&["LC_ALL=en_US.UTF-8"]).is_none());
        // glibc reads each per-category LC_* as well, so one of those selects it too.
        assert!(locale_warning(&["LC_TIME=en_US.UTF-8"]).is_none());
        // glibc treats en_US.utf8 and en_US.UTF-8 as one locale, so the codeset punctuation
        // and the case must not decide this.
        assert!(locale_warning(&["LANG=en_us.utf8"]).is_none());
        // An empty value selects nothing, so it reads as no selector at all.
        assert!(locale_warning(&["LANG="]).is_some());
    }

    // TASK-740: the JSON report holds a warning as it is here.
    #[test]
    fn a_locale_name_is_escaped_in_the_warnings() {
        let warning =
            |env: &[String]| locale_env_warning(&["a\n\u{202e}b".into()], env, true).unwrap();
        let none = warning(&[]);
        assert!(none.ends_with(r"--env LANG=a\n\u{202e}b"), "{none:?}");
        let other = warning(&["LANG=c\u{1b}d".into()]);
        assert!(other.contains(r"selects c\u{1b}d, which"), "{other:?}");
        assert!(other.ends_with(r"Staged: a\n\u{202e}b"), "{other:?}");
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
            let with = |locales: &[String]| locale_env_warning(locales, &env(entry), true);
            assert_eq!(with(&one), Some(format!("{start}Staged: en_US.UTF-8")));
            assert_eq!(with(&[]), Some(format!("{start}Add --locale {name}")));
            assert_eq!(with(&["C.UTF-8".into()]), None);
            for locales in [&one[..], &[]] {
                assert_eq!(locale_env_warning(locales, &env(entry), false), None);
            }
        }
        // Without --locale, no other name gives a warning.
        assert_eq!(
            locale_env_warning(&[], &env("LANG=fr_FR.UTF-8"), true),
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
            let told = locale_env_warning(&[], &env, true);
            assert_eq!(told.is_some(), warns, "{env:?}");
        }
        // With --locale, each entry counts as before.
        assert!(locale_warning(&["LC_ALL=C", lang]).is_some());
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
        assert!(lacks_c_utf8(dest, &[], &[], &glibc));
        assert!(lacks_c_utf8(dest, &one, &[], &glibc));
        assert!(!lacks_c_utf8(dest, &[], &[], &musl));
        assert!(!lacks_c_utf8(dest, &[], &[], &fixed));
        assert!(lacks_c_utf8(dest, &one, &[], &fixed));
        assert!(!lacks_c_utf8(dest, &[], &["LOCPATH=/opt".into()], &glibc));
        // Unset for glibc.
        assert!(lacks_c_utf8(dest, &[], &["LOCPATH=".into()], &glibc));
        for name in ["C.UTF-8", "C.utf8", "locale-archive"] {
            let at = dest.join("usr/lib/locale").join(name);
            std::fs::create_dir_all(&at).unwrap();
            assert!(!lacks_c_utf8(dest, &[], &[], &glibc), "{name}");
            std::fs::remove_dir(at).unwrap();
        }
    }

    #[test]
    fn locale_names_normalize_down_to_what_glibc_sees() {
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
