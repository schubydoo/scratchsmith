//! Helpers shared by the differential pack-and-run tests, `tests/differential.rs` (glibc) and
//! `tests/differential_musl.rs` (musl), so a fix to the seed loop, the layout sums or the chroot
//! run reaches both. `tests/fixtures.rs` uses `in_rootfs` and `chroot_available` too.
//!
//! Each file keeps its own `Lib`, generator and build, so a change to one cannot shift the
//! other's seeds.

use std::path::Path;
use std::process::{Command, Output};

/// xorshift64*: enough randomness for layouts, and no dev-dependency.
pub struct Rng(u64);

impl Rng {
    pub fn new(seed: u64) -> Self {
        // A zero state never leaves zero.
        Rng(seed ^ 0x9e37_79b9_7f4a_7c15)
    }
    pub fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_f491_4f6c_dd1d)
    }
    pub fn below(&mut self, n: usize) -> usize {
        usize::try_from(self.next() % n as u64).unwrap()
    }
    pub fn chance(&mut self, percent: u64) -> bool {
        self.next() % 100 < percent
    }
    pub fn pick<T: Copy>(&mut self, items: &[T]) -> T {
        items[self.below(items.len())]
    }
}

/// The library of a case layout, as the shared helpers read it. Objects are numbered 0 for the
/// program and j + 1 for library j.
pub trait Node {
    fn index(&self) -> usize;
    fn dir(&self) -> &'static str;
    /// None: the program needs it. Some(j): library j needs it.
    fn parent(&self) -> Option<usize>;
    /// A second needer, as an object number.
    fn also(&self) -> Option<usize>;
    fn value(&self) -> u64 {
        self.index() as u64 + 1
    }
}

/// The directory an object sits in, relative to the case root.
pub fn dir_of<L: Node>(libs: &[L], object: usize) -> &'static str {
    if object == 0 {
        "bin"
    } else {
        libs[object - 1].dir()
    }
}

/// Does `object` name `lib` in its `DT_NEEDED`?
pub fn needs<L: Node>(lib: &L, object: usize) -> bool {
    lib.parent().map_or(0, |p| p + 1) == object || lib.also() == Some(object)
}

/// What `object`'s function returns: its own value plus each child's, once per needer.
pub fn total<L: Node>(libs: &[L], object: usize) -> u64 {
    let own = if object == 0 {
        0
    } else {
        libs[object - 1].value()
    };
    let children: u64 = libs
        .iter()
        .filter(|l| needs(*l, object))
        .map(|l| total(libs, l.index() + 1))
        .sum();
    own + children
}

pub fn s(p: &Path) -> String {
    p.display().to_string()
}

/// Run `check` on each seed from `SCRATCHSMITH_DIFF_SEED` for `SCRATCHSMITH_DIFF_CASES` cases,
/// then fail with every broken case. `check` returns whether pack succeeded, or the report of
/// the broken invariant, which starts `seed 0x...: ` for the nightly sweep's summary.
// libtest captures the print macros only, not a write to std::io::stderr().
#[allow(clippy::disallowed_macros)]
pub fn run_cases(
    label: &str,
    default_seed: u64,
    default_cases: u64,
    check: impl Fn(u64) -> Result<bool, String>,
) {
    let first = env_u64("SCRATCHSMITH_DIFF_SEED", default_seed);
    let cases = env_u64("SCRATCHSMITH_DIFF_CASES", default_cases);
    let mut failures = Vec::new();
    let mut packed = 0;
    for seed in first..first + cases {
        match check(seed) {
            Ok(true) => packed += 1,
            Ok(false) => {}
            Err(e) => failures.push(e),
        }
    }
    eprintln!(
        "{cases} {label} cases from seed {first:#x}: {packed} packed and ran, {} refused, {} failed",
        cases - packed - failures.len() as u64,
        failures.len()
    );
    assert!(
        failures.is_empty(),
        "{} of {cases} {label} cases broke an invariant. Repeat one with \
         SCRATCHSMITH_DIFF_SEED=<seed> SCRATCHSMITH_DIFF_CASES=1.\n\n{}",
        failures.len(),
        failures.join("\n\n")
    );
    // Without a packed case, the run proved nothing about the images.
    assert!(
        cases < 8 || packed > 0,
        "no case packed: the generator is broken"
    );
}

/// Run `cmd` with the loader's environment overrides cleared, so the host's own settings
/// cannot change what a case finds.
pub fn run(cmd: &mut Command) -> Output {
    cmd.env_remove("LD_LIBRARY_PATH")
        .env_remove("LD_PRELOAD")
        .output()
        .expect("spawn")
}

pub fn text(out: &Output) -> String {
    format!(
        "exit {:?}\nstdout: {}\nstderr: {}",
        out.status.code(),
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    )
}

/// Run `program` inside `rootfs` as an unprivileged root, with a fresh /proc as every container
/// engine gives an image. Without /proc, glibc's ld.so cannot read /proc/self/exe and drops each
/// `$ORIGIN` entry of the main program, and musl cannot expand the program's `$ORIGIN`. The run
/// would then fail for a reason no image has.
pub fn in_rootfs(rootfs: &Path, program: &Path) -> Command {
    let mut cmd = Command::new("unshare");
    cmd.args(["-r", "-m", "-p", "-f"])
        .arg(format!("--mount-proc={}", rootfs.join("proc").display()))
        .arg("chroot")
        .arg(rootfs)
        .arg(program);
    cmd
}

/// Can this host run `in_rootfs`? False, not a panic, when `unshare` cannot be spawned.
pub fn chroot_available() -> bool {
    in_rootfs(Path::new("/"), Path::new("/bin/true"))
        .env_remove("LD_LIBRARY_PATH")
        .env_remove("LD_PRELOAD")
        .output()
        .is_ok_and(|out| out.status.success())
}

/// `name` from the environment as decimal or `0x` hex, or `default` when unset.
pub fn env_u64(name: &str, default: u64) -> u64 {
    match std::env::var(name) {
        Ok(v) => {
            let v = v.trim();
            let parsed = match v.strip_prefix("0x") {
                Some(hex) => u64::from_str_radix(hex, 16),
                None => v.parse(),
            };
            parsed.unwrap_or_else(|_| panic!("{name}={v:?} is not a number"))
        }
        Err(_) => default,
    }
}
