//! What the binary's C library and architecture allow: the `--sysroot` refusals, which `strip`
//! reads the binary, and the glibc-only options that a musl binary refuses.

use super::PackOptions;
use crate::display;
use crate::resolver;
use anyhow::{bail, Result};
use std::path::Path;

// What `--sysroot` and `--sysroot-image` do not cover yet, refused before anything is read under the
// root. Its cause is named, so each refusal goes away with the step that lifts it.
pub(super) fn refuse_for_sysroot(
    binary: &Path,
    info: &resolver::ElfInfo,
    opts: &PackOptions,
) -> Result<()> {
    let bin = display::printable(binary);
    let flag = match opts.sysroot_image {
        Some(_) => "--sysroot-image",
        None => "--sysroot",
    };
    if info.is_musl() {
        // The walk refuses it too, but with exit 1. With `--sysroot` it has always been exit 2.
        resolver::ensure_packable_musl(binary, info)
            .map_err(|e| crate::error::UsageError(format!("{e:#}")))?;
        return Ok(());
    }
    // A foreign-arch image needs a loader cache in that machine's format, written here for
    // these two machines only.
    let supported = [
        goblin::elf::header::EM_X86_64,
        goblin::elf::header::EM_AARCH64,
    ];
    if info.interpreter.is_some()
        && info.machine != resolver::host_machine()
        && !supported.contains(&info.machine)
    {
        bail!(crate::error::UsageError(format!(
            "{bin} is built for {}, and {flag} packs another architecture only for x86_64 \
             and aarch64. Pack it on a host of its own architecture",
            goblin::elf::header::machine_to_str(info.machine),
        )));
    }
    Ok(())
}

// The strip that reads the binary's machine. This host's `strip` reads only its own, so a
// foreign-arch ELF takes the target's binutils strip, then `llvm-strip`, which reads every
// machine. Asked before anything is staged. The refusal is a usage error (exit 2) only with
// `--sysroot`, which is new: without it, a static foreign-arch `--strip` already failed with
// exit 1, and still does.
pub(super) fn strip_program(
    binary: &Path,
    info: &resolver::ElfInfo,
    sysroot: bool,
    runs: impl Fn(&str) -> bool,
) -> Result<String> {
    use goblin::elf::header::{machine_to_str, EM_AARCH64, EM_X86_64};
    if info.machine == resolver::host_machine() {
        return Ok("strip".to_string());
    }
    let triplet = match info.machine {
        EM_X86_64 => Some("x86_64-linux-gnu"),
        EM_AARCH64 => Some("aarch64-linux-gnu"),
        _ => None,
    };
    let candidates: Vec<String> = triplet
        .map(|t| format!("{t}-strip"))
        .into_iter()
        .chain(["llvm-strip".to_string()])
        .collect();
    if let Some(found) = candidates.iter().find(|c| runs(c)) {
        return Ok(found.clone());
    }
    let msg = format!(
        "--strip: {} is built for {}, and this host's strip reads only {}. Install {}, or drop \
         --strip",
        display::printable(binary),
        machine_to_str(info.machine),
        machine_to_str(resolver::host_machine()),
        candidates.join(" or "),
    );
    if sysroot {
        bail!(crate::error::UsageError(msg));
    }
    bail!(msg)
}

// The program starts and answers `--version`.
pub(super) fn tool_runs(program: &str) -> bool {
    crate::proc::tool(program)
        .arg("--version")
        .output()
        .is_ok_and(|o| o.status.success())
}

// musl has no NSS and reads no compiled glibc locale, so `--nss` and `--locale` would do
// nothing for a musl binary. Refuse an explicit value rather than drop it without a word. The
// set-in places come from the raw values, before `--nss` falls back to `files,dns`.
pub(super) fn refuse_glibc_only_options(binary: &Path, opts: &PackOptions) -> Result<()> {
    let bin = display::printable(binary);
    let drop = |flag: &str, key: &str, set_in: &str| {
        if set_in == "the command line" {
            format!("Drop {flag}.")
        } else {
            format!("The `{key}` key is set in {set_in}: remove it there.")
        }
    };
    if let Some(set_in) = &opts.nss_set_in {
        bail!(crate::error::UsageError(format!(
            "--nss selects glibc NSS modules, and {bin} uses musl, which has no NSS. {}",
            drop("--nss", "nss", set_in)
        )));
    }
    if let Some(set_in) = &opts.locale_set_in {
        bail!(crate::error::UsageError(format!(
            "--locale compiles glibc locales, and {bin} uses musl, which does not read them. \
             musl has a built-in C.UTF-8. {}",
            drop("--locale", "locale", set_in)
        )));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pack::tests::glibc_program;

    #[test]
    fn a_foreign_strip_takes_the_target_strip_then_llvm_strip_then_refuses() {
        use goblin::elf::header::{EM_AARCH64, EM_X86_64};
        let main = glibc_program();
        let app = Path::new("/app");
        let host = strip_program(app, &main, true, |_| false).unwrap();
        assert_eq!(host, "strip");
        let (other, triplet) = if main.machine == EM_AARCH64 {
            (EM_X86_64, "x86_64-linux-gnu")
        } else {
            (EM_AARCH64, "aarch64-linux-gnu")
        };
        let foreign = resolver::ElfInfo {
            machine: other,
            ..main.clone()
        };
        let both = strip_program(app, &foreign, true, |_| true).unwrap();
        assert_eq!(both, format!("{triplet}-strip"));
        let llvm = strip_program(app, &foreign, true, |p| p == "llvm-strip").unwrap();
        assert_eq!(llvm, "llvm-strip");
        let err = strip_program(app, &foreign, true, |_| false).unwrap_err();
        assert!(crate::error::is_usage(&err));
        let shown = format!("{err:#}");
        assert!(
            shown.contains(&format!("{triplet}-strip or llvm-strip")),
            "{shown}"
        );
        // Without --sysroot the combination already failed, with exit 1, and still does.
        let err = strip_program(app, &foreign, false, |_| false).unwrap_err();
        assert!(!crate::error::is_usage(&err));
    }

    // `--sysroot` refuses what it does not cover, as a usage error that names the cause.
    #[test]
    fn a_sysroot_pack_refuses_an_unsupported_architecture() {
        let main = glibc_program();
        let opts = PackOptions::default();
        let refuse = |info: &resolver::ElfInfo| refuse_for_sysroot(Path::new("/app"), info, &opts);
        assert!(refuse(&main).is_ok());
        let (x86, arm) = (
            goblin::elf::header::EM_X86_64,
            goblin::elf::header::EM_AARCH64,
        );
        // Either machine packs on either host. What no musl pack takes stays a usage error here.
        for (loader, machine, why) in [
            ("/lib/ld-musl-x86_64.so.1", x86, None),
            ("/lib/ld-musl-aarch64.so.1", arm, None),
            (
                "/lib/ld-musl-riscv64.so.1",
                goblin::elf::header::EM_RISCV,
                Some("x86_64 and aarch64"),
            ),
            ("/lib/ld-musl-x86_64.so.1", arm, Some("ld-musl-x86_64")),
        ] {
            let musl = resolver::ElfInfo {
                interpreter: Some(loader.to_string()),
                machine,
                ..main.clone()
            };
            match (refuse(&musl), why) {
                (Ok(()), None) => {}
                (Err(err), Some(why)) => {
                    assert!(crate::error::is_usage(&err), "{err:#}");
                    assert!(format!("{err:#}").contains(why), "{err:#}");
                }
                (result, _) => panic!("{loader} on {machine}: {result:?}"),
            }
        }
        let other = resolver::ElfInfo {
            machine: if main.machine == goblin::elf::header::EM_AARCH64 {
                goblin::elf::header::EM_X86_64
            } else {
                goblin::elf::header::EM_AARCH64
            },
            ..main.clone()
        };
        // The other of the two supported machines packs; any other machine is refused.
        assert!(refuse(&other).is_ok());
        let riscv = resolver::ElfInfo {
            machine: goblin::elf::header::EM_RISCV,
            ..main.clone()
        };
        let err = refuse(&riscv).unwrap_err();
        assert!(crate::error::is_usage(&err));
        assert!(format!("{err:#}").contains("only for x86_64"), "{err:#}");
        // A static ELF of another machine loads nothing from the root, so it packs.
        let riscv_static = resolver::ElfInfo {
            interpreter: None,
            ..riscv
        };
        assert!(refuse(&riscv_static).is_ok());
    }
}
