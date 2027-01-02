#![no_main]
// The clippy.toml bans guard production code: a fuzz input's throwaway dir needs no owner-only
// mode. The allow also covers escape_debug, which no fuzz target calls.
#![allow(clippy::disallowed_methods)]
//! Fuzz a `--no-build` pack from a `--sysroot` root of crafted programs and libraries, for another
//! architecture than the host's, so no `ldconfig` runs. It reaches the two checks of the finished
//! tree: whether the image's own loader finds each library, and whether it opens the one that the
//! resolver found. A needed path with the root's prefix, or a search entry over a link that the image
//! lacks, is the usual way to miss one.
//!
//! No warning and no refusal may hold a character that breaks a line. For the first two warnings that one
//! `--add-file` alone fixes, the image has no file at that path, and a pack with that option does not give
//! the warning again (only with `--symlinks copy-all`). If one says that a program loads another library,
//! the image has both, and they are two files. If it blames the shared cache, the loaded path is also the
//! first one that the cache lists.
//!
//! A program can be marked as a PIE, which makes it no library. A packed image holds each name of
//! `--require` and none of `--deny`, which does not judge a file of `--add-file`. It can lack a required
//! name that is only the `DT_SONAME` of a library that the loader finds under another name, or that is
//! added under one. For musl it can also lack `libc.so.6`, which the loader answers to. A crafted file can name libraries in `DT_AUDIT`, `DT_DEPAUDIT`, `DT_FILTER`
//! and `DT_AUXILIARY`, and `other_loads` reads back what the loader would take of them.
//!
//! The program can lie in a host tree beside the root, with links into the root and libraries of its own.
//! Such a library ships only if the program, or a library of that tree, searches its folder or names it in
//! a path. The root can have a library at the path of one of that tree, with an added program that finds
//! it, so two libraries have one place in the image. More programs, and libraries at their own place in the
//! image, can join. The image has each file of `--add-binary` at its place. Where a file of the image needs
//! a library by its path there, without the root's prefix, the image has a file or a link at that path,
//! unless an added file is where a folder must be. This leaves out a file of `--add-file`, and a tini that
//! `pack` could not complete.
//!
//! The root can have a dynamic tini for `--init`, and links and libraries for `--add-file`, with each of
//! the `--symlinks` modes. A pack without `--init` shows what the image had before tini came. Each of its
//! files, links and folders is the same in the image with tini, which has no more than `/tini` if `pack`
//! says that it did not add tini's libraries.
//!
//! A file can have another byte order than the others, or a `PT_INTERP` that the kernel cannot use. A case
//! can be of 32-bit ARM, with a static program and a float type for each file. `pack` prints its warnings about
//! these, and no such line may hold a character that breaks a line either.
//!
//! A case can be one of musl, with a search path file in some roots. Its image has no loader cache, and its
//! loader searches by other rules. A program can need `dlopen`, so that it can load both copies of an added
//! library.
//!
//! No pack changes the root or the host tree, and the first one of an input reports no write that the host
//! refused: a link of the image can lead to a real folder of the host.
use arbitrary::Arbitrary;
use libfuzzer_sys::fuzz_target;
use scratchsmith::display::breaks_a_line;
use scratchsmith::pack::{stage_only, PackOptions};
use scratchsmith::packages::PackagesSelection;
use scratchsmith::resolver::{canonical_in, other_loads, parse_elf_info, resolve, Root, Sysroot};
use scratchsmith::stager::{AddFile, NssSelection, SymlinkMode};
use scratchsmith::stderr::said;
use std::collections::{BTreeMap, HashSet};
use std::os::unix::fs::{symlink, MetadataExt};
use std::path::{Path, PathBuf};

#[path = "common/elf.rs"]
mod elf;

// In the warning on another copy that the cache leads to.
const SHARED_CACHE: &str = "share one loader cache";
// In the same warning for a musl program, which reads no cache.
const MUSL_DIRS: &str = "the directories that musl's loader searches in the image";
// In the warning on an added library that the image has at two places.
const SECOND_TIME: &str = " a second time at ";
// After the path of a library that the image does not have, in the warning on another copy.
const HERE: &str = " on this machine";
// In the warning on a dynamic tini that may not start: the image lacks a file of it, or has them all.
const NOT_ADDED: &str = "`pack` did not add them";
const NOTHING_TO_ADD: &str = "`pack` had nothing to add";
// How an error ends if the host refused a write (EPERM, EACCES, EROFS). Nothing in the target's own folder
// is closed to it. As text, because a warning has no error to look at.
const HOST_REFUSED: [&str; 3] = ["(os error 1)", "(os error 13)", "(os error 30)"];
const DT_NEEDED: u64 = 1;
const DT_SONAME: u64 = 14;
const DT_RPATH: u64 = 15;
const DT_RUNPATH: u64 = 29;
const DT_FLAGS_1: u64 = 0x6fff_fffb;
const DF_1_PIE: usize = 0x0800_0000;
// The `e_flags` of ARM: the version 5 of its EABI, and its two float types.
const EF_ARM_EABI_VER5: u32 = 0x0500_0000;
const EF_ARM_ABI_FLOAT_SOFT: u32 = 0x200;
const EF_ARM_ABI_FLOAT_HARD: u32 = 0x400;
// `other_loads` gives the first two first, in this order, and only for a program. The others keep the
// order of the file.
const OTHER_TAGS: [(u64, &str); 4] = [
    (0x6fff_fefc, "DT_AUDIT"),
    (0x6fff_fefb, "DT_DEPAUDIT"),
    (0x7fff_fffd, "DT_AUXILIARY"),
    (0x7fff_ffff, "DT_FILTER"),
];
// The most libraries of a case.
const LIBRARIES: usize = 8;
// The folder of the program, in the root or in the host tree. The search entries of the host tree start
// from a folder at this depth. Those of a library in `opt/a/sub` lead nowhere.
const PROGRAM_DIR: &str = "opt/a";
// At the end of each library of the host tree, before its folder. No loader reads it.
const HOST_MARK: &[u8] = b"SSFZ-HOST:";
const DIRS: [&str; 7] = [
    "usr/lib",
    "opt/a",
    "opt/b",
    "opt/a/sub",
    "lib/aarch64-linux-gnu",
    "lib/x86_64-linux-gnu",
    "opt/\u{1b}c",
];
// A folder that no entry of a list can spell, except where the resolver reads a whole string as one.
const COLON_DIR: &str = "opt/x:y";
// For copies of a library that need a newer CPU. The first one sorts before `usr/lib`.
const LEVEL_DIRS: [&str; 2] = [
    "lib/aarch64-linux-gnu/glibc-hwcaps/x86-64-v3",
    "usr/lib/glibc-hwcaps/x86-64-v3",
];
const LEVEL_END: &str = "glibc-hwcaps/x86-64-v3";
// A byte that means the first one.
const LEVEL: u8 = 248;
// In the warning on a name that has only such a copy.
const NO_BASELINE: &str = "on a CPU without the level of a `glibc-hwcaps` directory";
// The last six cannot be pasted, or only in quotes. The loader reads the numbers of the last three as 1.
const NAMES: [&str; 10] = [
    "liba.so.1",
    "libb.so.1",
    "libc.so.6",
    "libd.so",
    "e f.so",
    "g`.so",
    "libh\n.so",
    "libh\n1.so",
    "libh\n4294967297.so",
    "libh\n01.so",
];

#[derive(Arbitrary, Debug, Clone, Copy)]
struct Place {
    dir: u8,
    name: u8,
}

impl Place {
    // From the image's root, with no `/` at its start.
    fn path(self) -> PathBuf {
        Path::new(dir_of(self.dir)).join(name_of(self.name))
    }
}

#[derive(Arbitrary, Debug)]
enum Entry {
    Dir(u8),
    // With the root's prefix.
    Prefixed(u8),
    // Over a link of the root to the directory. The image has no such link.
    Linked(u8),
    Origin,
    // From the `$ORIGIN` of a program, or of a library in `/opt`.
    Beside(u8),
    Lib,
    // Through a folder that is not there.
    Climb(u8),
    Raw(String),
}

impl Entry {
    fn text(&self, root: &Path) -> String {
        match self {
            Entry::Dir(dir) => format!("/{}", dir_of(*dir)),
            Entry::Prefixed(dir) => format!("{}/{}", root.display(), dir_of(*dir)),
            Entry::Linked(dir) => format!("/{}", link_to(dir_of(*dir))),
            Entry::Origin => "$ORIGIN".into(),
            Entry::Beside(dir) => format!("$ORIGIN/../../{}", dir_of(*dir)),
            Entry::Lib => "/usr/$LIB".into(),
            Entry::Climb(dir) => format!("/none/../{}", dir_of(*dir)),
            Entry::Raw(raw) => raw.chars().filter(|c| *c != '\0').take(64).collect(),
        }
    }
}

#[derive(Arbitrary, Debug)]
enum Need {
    Name(u8),
    // `$ORIGIN/` and a name.
    Origin(u8),
    Path(Place),
    Prefixed(Place),
}

impl Need {
    fn text(&self, root: &Path) -> String {
        match self {
            Need::Name(name) => name_of(*name).into(),
            Need::Origin(name) => format!("$ORIGIN/{}", name_of(*name)),
            Need::Path(at) => format!("/{}", at.path().display()),
            Need::Prefixed(at) => root.join(at.path()).display().to_string(),
        }
    }
}

#[derive(Arbitrary, Debug, Default)]
struct Object {
    needed: Vec<Need>,
    search: Vec<Entry>,
    runpath: bool,
}

impl Object {
    fn bytes(
        &self,
        root: &Path,
        abi: elf::Abi,
        interp: Option<&str>,
        soname: Option<&str>,
        more: &More,
    ) -> Vec<u8> {
        let search = self.search.iter().take(4).map(|entry| entry.text(root));
        let search = search.collect::<Vec<_>>().join(":");
        let needed: Vec<String> = self.needed.iter().take(4).map(|n| n.text(root)).collect();
        let mut strings: Vec<(u64, &[u8])> = Vec::new();
        strings.extend(needed.iter().map(|name| (DT_NEEDED, name.as_bytes())));
        strings.extend(soname.map(|name| (DT_SONAME, name.as_bytes())));
        if !search.is_empty() {
            let tag = if self.runpath { DT_RUNPATH } else { DT_RPATH };
            strings.push((tag, search.as_bytes()));
        }
        let loads = more.loads.iter();
        strings.extend(loads.map(|(tag, names)| (OTHER_TAGS[*tag].0, names.as_bytes())));
        let pie = more.pie.then_some((DT_FLAGS_1, DF_1_PIE));
        let abi = elf::Abi {
            big_endian: more.big_endian,
            flags: more.float.unwrap_or(abi.flags),
            dlopen: more.dlopen,
            machine: match more.foreign {
                // That of this host, as `target` gives none of it.
                Some(Foreign::Machine) if abi.machine == 183 => 62,
                Some(Foreign::Machine) => 183,
                _ => abi.machine,
            },
            wide: abi.wide != matches!(more.foreign, Some(Foreign::Class)),
        };
        let mut bytes = elf::dynamic(abi, interp, &strings, pie.as_slice());
        more.check(&bytes, interp.is_some());
        if let Some(interp) = interp {
            let end = bytes.len() - 1;
            match more.fault {
                Some(Fault::NoNul) => bytes[end] = b'x',
                // In place of the first byte, so the path is relative too.
                Some(Fault::NotUtf8) => bytes[end - interp.len()] = 0xff,
                None => {}
            }
        }
        bytes
    }
}

// What the extras of an input give one file.
#[derive(Default)]
struct More {
    pie: bool,
    dlopen: bool,
    // An index of `OTHER_TAGS`, and the text.
    loads: Vec<(usize, String)>,
    big_endian: bool,
    // The `e_flags`, in a case of ARM.
    float: Option<u32>,
    fault: Option<Fault>,
    foreign: Option<Foreign>,
}

// A file that the loader passes over.
#[derive(Clone, Copy)]
enum Foreign {
    Machine,
    // 32-bit in place of 64-bit, or the other way.
    Class,
}

#[derive(Clone, Copy)]
enum Fault {
    NoNul,
    NotUtf8,
}

impl More {
    // `file` counts the program, the added one, and then the libraries. After them, tini has only the odd
    // parts.
    fn of(input: &Input, file: usize) -> Self {
        let files = input.files();
        let mut more = Self::default();
        for extra in input.extras() {
            let of = usize::from(extra.of);
            match extra.what() {
                What::Pie => more.pie |= of % 2 == file,
                What::Dlopen => more.dlopen |= of % 2 == file,
                What::Load(tag) if of % files == file => more.loads.push((tag, extra.list())),
                What::Odd(odd) if of % (files + 1) == file => match odd {
                    Odd::BigEndian => more.big_endian = true,
                    Odd::Float(flags) => more.float = Some(EF_ARM_EABI_VER5 | flags),
                    Odd::Fault(fault) => more.fault = Some(fault),
                    Odd::Foreign(foreign) => more.foreign = Some(foreign),
                    Odd::Slash(_) => {}
                },
                _ => {}
            }
        }
        more
    }

    fn check(&self, bytes: &[u8], program: bool) {
        let named = |(tag, names): &(usize, String)| (OTHER_TAGS[*tag].1, names.clone());
        let named: Vec<_> = self.loads.iter().map(named).collect();
        // The last one of each, unless it lists nothing.
        let audits = OTHER_TAGS[..2].iter().filter(|_| program);
        let audits = audits.filter_map(|(_, kind)| named.iter().rfind(|(own, _)| own == kind));
        let mut want: Vec<_> = audits.filter(|(_, names)| !names.is_empty()).collect();
        let filters = named.iter();
        want.extend(filters.filter(|(kind, _)| OTHER_TAGS[2..].iter().any(|(_, own)| own == kind)));
        let read = other_loads(bytes).expect("the crafted file is an ELF");
        assert!(read.entries.iter().eq(want), "{read:?} of {named:?}");
        for (kind, name) in &read.entries {
            let warning = read.warning(Path::new("/usr/lib/libh\n.so"), kind, name);
            assert!(!warning.chars().any(breaks_a_line), "{warning:?}");
        }
    }
}

#[derive(Arbitrary, Debug)]
struct Library {
    at: Place,
    soname: Option<u8>,
    object: Object,
}

// One more property of a case. Only four bytes, because libFuzzer starts with short inputs.
#[derive(Arbitrary, Clone, Copy, Debug)]
struct Extra {
    what: u8,
    of: u8,
    names: [u8; 2],
}

enum What {
    // Of the packed program, or of the added one.
    Pie,
    Require(&'static str),
    Deny(&'static str),
    // An entry of the `OTHER_TAGS`, in the file `of`.
    Load(usize),
    // The program is in the host tree, which has this file.
    Host(Place, Hosted),
    // The program is in the host tree, which has a library here. The root has another one at the same path,
    // the added program there is the packed one again, and each finds its own if it searches for it.
    Shared(Place),
    // The library with this index, at the given place in the image, or at its own.
    Library(usize, Option<u8>),
    // As many more programs in this folder. With `true`, as the packed one, or else as the added one.
    Programs(u8, u8, bool),
    // Only the first one counts. `write_tini` reads the rest of the extra.
    Tini,
    // `added_files` reads the rest of the extra.
    AddFile,
    // In the file `of`, which can be tini.
    Odd(Odd),
    // Each program loads through musl, unless the case is one of ARM. `write_path_file` reads the rest of
    // the extra.
    Musl,
    // The packed program, or the added one, needs the symbol.
    Dlopen,
}

#[derive(Clone, Copy)]
enum Odd {
    BigEndian,
    // Makes each file of the case one of ARM, the others with hard float.
    Float(u32),
    Fault(Fault),
    Foreign(Foreign),
    // The end of the loader path. In tini, or else in every program, because `pack` takes only one loader.
    Slash(&'static str),
}

// A file of the host tree.
#[derive(Clone, Copy)]
enum Hosted {
    // To the library of the root with this index.
    Link(usize),
    // With a search path to this folder of the host tree, or with none.
    Library(Option<u8>),
}

impl Extra {
    fn what(self) -> What {
        let name = name_of(self.names[0]);
        match self.what % 8 {
            // `Pie` too before, as the values below 128 still are.
            0 if self.what >= 128 && (self.what / 8).is_multiple_of(2) => What::Tini,
            0 if self.what >= 128 => What::AddFile,
            0 => What::Pie,
            1 => What::Require(name),
            2 => What::Deny(name),
            // `DT_FILTER` too before, as 7 below 128 still is.
            3 => self.more(),
            7 if self.what >= 128 => What::Odd(self.odd()),
            // `DT_AUDIT` and `DT_DEPAUDIT` before, as the lower values still are.
            4 if self.what >= 128 => What::Musl,
            5 if self.what >= 192 => What::Dlopen,
            tag => What::Load(usize::from(tag) % OTHER_TAGS.len()),
        }
    }

    fn odd(self) -> Odd {
        let which = self.names[0];
        let floats = [
            0,
            EF_ARM_ABI_FLOAT_SOFT,
            EF_ARM_ABI_FLOAT_HARD,
            EF_ARM_ABI_FLOAT_SOFT | EF_ARM_ABI_FLOAT_HARD,
        ];
        match self.what / 8 % 4 {
            // One of the four below before, as the values below 224 still are.
            _ if self.what >= 224 => Odd::Foreign(pick(&[Foreign::Machine, Foreign::Class], which)),
            0 => Odd::BigEndian,
            1 => Odd::Float(pick(&floats, which)),
            2 => Odd::Fault(pick(&[Fault::NoNul, Fault::NotUtf8], which)),
            _ => Odd::Slash(pick(&["/", "/."], which)),
        }
    }

    fn more(self) -> What {
        let ([first, second], which) = (self.names, usize::from(self.of / 4));
        let at = Place {
            dir: first,
            name: second,
        };
        match self.what / 8 % 4 {
            // `Host` too before, as the values below 128 still are.
            0 | 1 if self.what >= 128 => What::Shared(at),
            0 | 1 => What::Host(
                at,
                match self.of % 4 {
                    0 | 1 => Hosted::Link(which),
                    2 => Hosted::Library(None),
                    _ => Hosted::Library(Some(self.of / 4)),
                },
            ),
            2 => What::Library(which, (self.of % 4 == 3).then_some(first)),
            _ => What::Programs(first, 1 + second % 4, self.of.is_multiple_of(2)),
        }
    }

    // What an entry holds: one name, a list of two, or a list of none.
    fn list(self) -> String {
        let [first, second] = self.names.map(name_of);
        match self.names[1] % 4 {
            0 => format!("{first}:{second}"),
            1 if self.names[0].is_multiple_of(4) => String::new(),
            _ => first.into(),
        }
    }
}

#[derive(Arbitrary, Debug, Default)]
struct Case {
    program: Object,
    libraries: Vec<Library>,
    // A second program, in the image without the root's prefix or with it.
    added: Option<(Object, bool)>,
    // A library that a program opens after its start.
    opened: Option<(Place, bool)>,
    // Each at the first place, to the second one from the image's root.
    links: Vec<(Place, Place)>,
    library_path: Vec<Entry>,
}

// An input is read twice from its start, as a case and as its extras. After the other fields, the
// extras would rarely get a byte.
#[derive(Debug)]
struct Input {
    case: Case,
    extras: Vec<Extra>,
}

impl<'a> Arbitrary<'a> for Input {
    fn arbitrary(u: &mut arbitrary::Unstructured<'a>) -> arbitrary::Result<Self> {
        let bytes = u.peek_bytes(u.len()).unwrap_or_default();
        Ok(Input {
            extras: Vec::arbitrary_take_rest(arbitrary::Unstructured::new(bytes))?,
            case: Case::arbitrary(u)?,
        })
    }

    fn arbitrary_take_rest(u: arbitrary::Unstructured<'a>) -> arbitrary::Result<Self> {
        let bytes = u.peek_bytes(u.len()).unwrap_or_default();
        Ok(Input {
            extras: Vec::arbitrary_take_rest(arbitrary::Unstructured::new(bytes))?,
            case: Case::arbitrary_take_rest(u)?,
        })
    }

    fn size_hint(depth: usize) -> (usize, Option<usize>) {
        Case::size_hint(depth)
    }
}

impl Input {
    fn extras(&self) -> impl Iterator<Item = Extra> + '_ {
        self.extras.iter().copied().take(8)
    }

    // Without tini and those of `What::Programs`.
    fn files(&self) -> usize {
        2 + self.case.libraries.len().min(LIBRARIES)
    }

    // What the files are built for, and the path of the loader.
    fn target(&self) -> (elf::Abi, &'static str) {
        let (wide, (machine, loader), flags) = if self.is_arm() {
            let flags = EF_ARM_EABI_VER5 | EF_ARM_ABI_FLOAT_HARD;
            (false, (40, "/lib/ld-linux-armhf.so.3"), flags)
        } else if self.musl().is_some() {
            (true, (target().0, MUSL_LOADER), 0)
        } else {
            (true, target(), 0)
        };
        let abi = elf::Abi {
            wide,
            machine,
            flags,
            ..elf::Abi::default()
        };
        (abi, loader)
    }

    // The `PT_INTERP` of tini, or of the other programs. Of ARM, these are libraries: `pack` takes no dynamic
    // program of it on another host, and no dynamic one beside the static one.
    fn interp(&self, of_tini: bool) -> Option<String> {
        if self.is_arm() && !of_tini {
            return None;
        }
        let (files, loader) = (self.files(), self.target().1);
        let end = self.extras().find_map(|extra| match extra.what() {
            What::Odd(Odd::Slash(end)) => {
                let only_tini = usize::from(extra.of) % (files + 1) == files;
                (of_tini || !only_tini).then_some(end)
            }
            _ => None,
        });
        Some(format!("{loader}{}", end.unwrap_or_default()))
    }

    fn library(&self, i: u8) -> Option<&Library> {
        let count = self.case.libraries.len().min(LIBRARIES);
        self.case.libraries.get(usize::from(i).checked_rem(count)?)
    }

    fn tini(&self) -> Option<Extra> {
        self.extras()
            .find(|extra| matches!(extra.what(), What::Tini))
    }

    fn musl(&self) -> Option<Extra> {
        self.extras()
            .find(|extra| matches!(extra.what(), What::Musl))
            .filter(|_| !self.is_arm())
    }

    // Whether the packed program is static.
    fn is_static(&self) -> bool {
        self.is_arm() || self.tini().is_some_and(|extra| extra.of >= 128)
    }

    fn is_arm(&self) -> bool {
        self.extras()
            .any(|extra| matches!(extra.what(), What::Odd(Odd::Float(_))))
    }

    // The files of the host tree. If there is one, the program lies there too.
    fn hosted(&self) -> Vec<(Place, Hosted)> {
        let hosted = self.extras().filter_map(|extra| match extra.what() {
            What::Host(at, file) => Some((at, file)),
            What::Shared(at) => Some((at, Hosted::Library(None))),
            _ => None,
        });
        hosted.collect()
    }

    // The folders of the host tree that a file there searches or names in a path, or `None` if the target
    // cannot tell. It counts each file, also one that the program does not lead to.
    fn named_by_host(&self) -> Option<HashSet<&'static str>> {
        let mut named = HashSet::new();
        for entry in &self.case.program.search {
            match entry {
                Entry::Origin => _ = named.insert(PROGRAM_DIR),
                Entry::Beside(dir) => _ = named.insert(dir_of(*dir)),
                Entry::Raw(_) => return None,
                // Under the root.
                _ => {}
            }
        }
        let mut needed = self.case.program.needed.iter();
        if needed.any(|need| matches!(need, Need::Origin(_))) {
            named.insert(PROGRAM_DIR);
        }
        for (_, file) in self.hosted() {
            if let Hosted::Library(Some(dir)) = file {
                named.insert(dir_of(dir));
            }
        }
        Some(named)
    }

    // The names of `--require`, and those of `--deny`.
    fn policy(&self) -> [Vec<String>; 2] {
        let mut lists = [Vec::new(), Vec::new()];
        for extra in self.extras() {
            match extra.what() {
                What::Require(name) => lists[0].push(name.into()),
                What::Deny(name) => lists[1].push(name.into()),
                _ => {}
            }
        }
        lists
    }
}

// The four values after the last full round of the first nine `NAMES` mean the last one, as in `dir_of`.
fn name_of(i: u8) -> &'static str {
    let (last, others) = NAMES.split_last().expect("there are names");
    if i >= 252 {
        last
    } else {
        pick(others, i)
    }
}

fn link_to(dir: &str) -> String {
    format!("ssfz-{}", dir.replace(['/', ':'], "-"))
}

// The four values after the last full round of `DIRS` mean `COLON_DIR`, and the four before them
// `LEVEL_DIRS`. The others mean what they did before both.
fn dir_of(i: u8) -> &'static str {
    match i {
        252.. => COLON_DIR,
        LEVEL.. => pick(&LEVEL_DIRS, i),
        _ => pick(&DIRS, i),
    }
}

fn dirs() -> impl Iterator<Item = &'static str> {
    DIRS.into_iter().chain([COLON_DIR]).chain(LEVEL_DIRS)
}

fn pick<T: Copy>(of: &[T], i: u8) -> T {
    of[usize::from(i) % of.len()]
}

// Neither is the host's, and `pack` writes the cache of both.
const fn target() -> (u16, &'static str) {
    if cfg!(target_arch = "x86_64") {
        (183, "/lib/ld-linux-aarch64.so.1")
    } else {
        (62, "/lib64/ld-linux-x86-64.so.2")
    }
}

// For the machine of `target`.
const MUSL_LOADER: &str = if cfg!(target_arch = "x86_64") {
    "/lib/ld-musl-aarch64.so.1"
} else {
    "/lib/ld-musl-x86_64.so.1"
};
const MUSL_PATH_FILE: &str = if cfg!(target_arch = "x86_64") {
    "etc/ld-musl-aarch64.path"
} else {
    "etc/ld-musl-x86_64.path"
};

// Writes the search path file of musl's loader, which replaces `/lib:/usr/local/lib:/usr/lib`, if the case has
// one.
fn write_path_file(input: &Input, root: &Path) -> std::io::Result<()> {
    let Some(extra) = input.musl() else {
        return Ok(());
    };
    let [first, second] = extra.names.map(dir_of);
    let text = match extra.of % 4 {
        0 => return Ok(()),
        1 => format!("/{first}\n/{second}\n"),
        2 => format!("/{}:/{second}", link_to(first)),
        // The loader reads the first one from the working directory.
        _ => format!("{first}\n\n/{second}\0/usr/lib"),
    };
    std::fs::create_dir_all(root.join("etc"))?;
    std::fs::write(root.join(MUSL_PATH_FILE), text)
}

// Writes the files of the host tree.
fn write_host(input: &Input, root: &Path, host: &Path) -> std::io::Result<()> {
    let libraries = &input.case.libraries;
    let libraries = &libraries[..libraries.len().min(LIBRARIES)];
    for dir in dirs() {
        std::fs::create_dir_all(host.join(dir))?;
    }
    for (at, file) in input.hosted() {
        let path = host.join(at.path());
        // The first file at a place counts.
        if path.symlink_metadata().is_ok() {
            continue;
        }
        match file {
            Hosted::Link(_) if libraries.is_empty() => {}
            Hosted::Link(i) => {
                symlink(root.join(libraries[i % libraries.len()].at.path()), path)?;
            }
            Hosted::Library(dir) => {
                let object = Object {
                    search: dir.map(Entry::Beside).into_iter().collect(),
                    runpath: true,
                    ..Object::default()
                };
                let mut bytes = object.bytes(root, input.target().0, None, None, &More::default());
                bytes.extend(HOST_MARK);
                bytes.extend(dir_of(at.dir).as_bytes());
                std::fs::write(path, bytes)?;
            }
        }
    }
    Ok(())
}

// The added program of `What::Shared` with its place in the image, if there is one. Writes it, and the
// libraries at the paths of those in the host tree `tree`.
fn write_shared(
    input: &Input,
    root: &Path,
    tree: &Path,
) -> std::io::Result<Option<(PathBuf, PathBuf)>> {
    let (abi, loader) = (input.target().0, input.interp(false));
    let in_root = root.join(tree.strip_prefix("/").unwrap_or(tree));
    let mut added = None;
    for extra in input.extras() {
        let What::Shared(at) = extra.what() else {
            continue;
        };
        for dir in dirs() {
            std::fs::create_dir_all(in_root.join(dir))?;
        }
        // Without `HOST_MARK`, so not the bytes of the other one.
        let library = Object::default().bytes(root, abi, None, None, &More::default());
        std::fs::write(in_root.join(at.path()), library)?;
        let own = Path::new(PROGRAM_DIR).join("ssfz-shared");
        let program = &input.case.program;
        let program = program.bytes(root, abi, loader.as_deref(), None, &More::default());
        std::fs::write(in_root.join(&own), program)?;
        added = Some((in_root.join(&own), tree.join(own)));
    }
    Ok(added)
}

// The added files that the extras give, each with its place in the image. Writes the programs among them.
fn write_more(input: &Input, root: &Path) -> std::io::Result<Vec<(PathBuf, PathBuf)>> {
    let (case, abi, loader) = (&input.case, input.target().0, input.interp(false));
    let (mut more, mut programs) = (Vec::new(), 0);
    for extra in input.extras() {
        match extra.what() {
            What::Library(i, dir) if !case.libraries.is_empty() => {
                let own = case.libraries[i % case.libraries.len().min(LIBRARIES)].at;
                let at = Place {
                    dir: dir.unwrap_or(own.dir),
                    ..own
                };
                more.push((root.join(own.path()), Path::new("/").join(at.path())));
            }
            What::Programs(dir, count, as_packed) => {
                let object = case.added.as_ref().map(|(object, _)| object);
                let object = object.filter(|_| !as_packed).unwrap_or(&case.program);
                // Without the mark they are libraries too, and no warning joins them.
                let pie = More {
                    pie: true,
                    ..More::default()
                };
                let bytes = object.bytes(root, abi, loader.as_deref(), None, &pie);
                for _ in 0..count {
                    let at = Path::new(dir_of(dir)).join(format!("ssfz-p{programs}"));
                    std::fs::write(root.join(&at), &bytes)?;
                    more.push((root.join(&at), Path::new("/").join(at)));
                    programs += 1;
                }
            }
            _ => {}
        }
    }
    Ok(more)
}

fn program_bytes(input: &Input, root: &Path) -> Vec<u8> {
    let (abi, mut more) = (input.target().0, More::of(input, 0));
    if input.is_static() {
        // A static PIE, so the image has no loader before tini.
        (more.pie, more.loads) = (true, Vec::new());
        return Object::default().bytes(root, abi, None, None, &more);
    }
    let program = &input.case.program;
    program.bytes(root, abi, input.interp(false).as_deref(), None, &more)
}

// Writes the tini of the root, with the program's needs, the added one's, or its own.
fn write_tini(input: &Input, root: &Path) -> std::io::Result<Option<Extra>> {
    let Some(extra) = input.tini() else {
        return Ok(None);
    };
    let (abi, loader) = (input.target().0, input.interp(true).unwrap_or_default());
    let ([library, dir], of) = (extra.names, extra.of);
    // Most often there, so that `pack` goes on to the image.
    let library = input.library(library).map(|library| library.at);
    let own = Object {
        needed: library.map(|at| Need::Name(at.name)).into_iter().collect(),
        search: [Some(dir), library.map(|at| at.dir)]
            .into_iter()
            .flatten()
            .map(Entry::Dir)
            .collect(),
        runpath: of % 2 == 1,
    };
    let object = match (of % 4, &input.case.added) {
        (0 | 1, _) => &own,
        (3, Some((added, _))) => added,
        _ => &input.case.program,
    };
    let interp = match of / 4 % 4 {
        // The kernel opens it from the working directory.
        2 => loader.trim_start_matches('/').into(),
        3 => format!("/none/..{loader}"),
        _ => loader,
    };
    let at = root.join(pick(&["usr/bin/tini", "sbin/tini"], of / 16 % 2));
    std::fs::create_dir_all(at.parent().unwrap_or(root))?;
    let more = More::of(input, input.files());
    std::fs::write(at, object.bytes(root, abi, Some(&interp), None, &more))?;
    Ok(Some(extra))
}

// The files of `--add-file` that the extras give, and the mode for the links among them.
fn added_files(input: &Input, root: &Path) -> std::io::Result<(Vec<AddFile>, SymlinkMode)> {
    let mut files: Vec<AddFile> = Vec::new();
    let extras = input.extras();
    let extras = extras.filter(|extra| matches!(extra.what(), What::AddFile));
    let extras: Vec<_> = extras.collect();
    let mode = extras.first().map_or(0, |extra| extra.of / 4);
    for (n, extra) in extras.into_iter().enumerate() {
        let ([from, to], of) = (extra.names, extra.of);
        let place = |dir, name| Place { dir, name }.path();
        let (src, dst): (PathBuf, PathBuf) = match of % 4 {
            // A link of the root to a folder, in place of a folder or at the name of a library.
            0 => (link_to(dir_of(from)).into(), dir_of(to).into()),
            1 => (link_to(dir_of(from)).into(), place(to, of / 16)),
            // A folder that is a link to the program's, and a link that goes up from it. The text of its
            // value leads to a file that only the root has.
            2 => {
                let up = Path::new(dir_of(from)).join("..");
                let up = up.join(if of < 128 { "a" } else { "b" });
                if root.join(&up).symlink_metadata().is_err() {
                    std::fs::write(root.join(&up), b"file")?;
                }
                let link = format!("ssfz-up{n}");
                symlink(Path::new("/").join(up), root.join(&link))?;
                let src = root.join(link_to(PROGRAM_DIR));
                add_file(&mut files, src, Path::new(dir_of(from)));
                (link.into(), Path::new(dir_of(to)).join("ssfz-up"))
            }
            // A library, at its own name, at another one, or where a loader goes.
            _ => {
                let Some(library) = input.library(from) else {
                    continue;
                };
                let dst = match of / 64 {
                    0 => place(to, library.at.name),
                    1 => place(to, of / 16),
                    _ => input.target().1.trim_start_matches('/').into(),
                };
                (library.at.path(), dst)
            }
        };
        add_file(&mut files, root.join(src), &dst);
    }
    let modes = [
        SymlinkMode::CopyAll,
        SymlinkMode::Preserve,
        SymlinkMode::CopyUnsafe,
        SymlinkMode::SkipUnsafe,
    ];
    Ok((files, pick(&modes, mode)))
}

fn add_file(files: &mut Vec<AddFile>, src: PathBuf, at: &Path) {
    let (dst, bare) = (Path::new("/").join(at), false);
    // Two at one place are refused.
    if files.iter().all(|add| add.dst != dst) {
        files.push(AddFile { src, dst, bare });
    }
}

// Writes the root, and returns the program and the options to pack it.
fn write_root(input: &Input, root: &Path) -> std::io::Result<(PathBuf, PackOptions)> {
    let case = &input.case;
    let (abi, loader) = input.target();
    let write = |at: &Path, bytes: Vec<u8>| {
        std::fs::create_dir_all(at.parent().unwrap_or(root))?;
        std::fs::write(at, bytes)
    };
    for dir in dirs() {
        std::fs::create_dir_all(root.join(dir))?;
        symlink(Path::new("/").join(dir), root.join(link_to(dir)))?;
    }
    let file = loader.trim_start_matches('/');
    let own_name = file.rsplit('/').next();
    let plain = Object::default();
    write(
        &root.join(file),
        plain.bytes(root, abi, None, own_name, &More::default()),
    )?;
    write_path_file(input, root)?;
    for (i, library) in case.libraries.iter().take(LIBRARIES).enumerate() {
        let soname = library.soname.map(name_of);
        let bytes = library
            .object
            .bytes(root, abi, None, soname, &More::of(input, 2 + i));
        write(&root.join(library.at.path()), bytes)?;
    }
    for (at, to) in case.links.iter().take(4) {
        // Fails for a name that is taken.
        let to = Path::new("/").join(to.path());
        let _ = symlink(to, root.join(at.path()));
    }
    let mut tree = root.to_path_buf();
    if !input.hosted().is_empty() {
        tree.set_file_name("host");
        write_host(input, root, &tree)?;
    }
    let program = tree.join(PROGRAM_DIR).join("ssfz-app");
    write(&program, program_bytes(input, root))?;
    let tini = write_tini(input, root)?;
    let mut added: Vec<AddFile> = Vec::new();
    let mut add_at = |src: PathBuf, dst: PathBuf| {
        // Two at one place are refused.
        if added.iter().all(|add| add.dst != dst) {
            let bare = false;
            added.push(AddFile { src, dst, bare });
        }
    };
    let mut add = |at: PathBuf, prefixed: bool| {
        let src = root.join(&at);
        let dst = if prefixed {
            src.clone()
        } else {
            Path::new("/").join(at)
        };
        add_at(src, dst);
    };
    if let Some((object, prefixed)) = &case.added {
        let at = "opt/b/ssfz-tool";
        let (interp, more) = (input.interp(false), More::of(input, 1));
        let bytes = object.bytes(root, abi, interp.as_deref(), None, &more);
        write(&root.join(at), bytes)?;
        add(at.into(), *prefixed);
    }
    let mut includes = Vec::new();
    match &case.opened {
        Some((at, true)) => add(at.path(), true),
        Some((at, false)) => includes.push(format!("/{}", at.path().display())),
        None => {}
    }
    let shared = write_shared(input, root, &tree)?;
    for (src, dst) in write_more(input, root)?.into_iter().chain(shared) {
        add_at(src, dst);
    }
    let (add_files, symlinks) = added_files(input, root)?;
    let [require, deny] = input.policy();
    let mut opts = PackOptions {
        require,
        deny,
        add_binaries: added,
        add_files,
        symlinks,
        includes,
        nss: NssSelection::NONE,
        packages: PackagesSelection {
            report: false,
            sbom: false,
            image: false,
            explicit: true,
        },
        sysroot: Root::new(root),
        ..PackOptions::default()
    };
    opts.extras.init = tini.is_some();
    if tini.is_some_and(|extra| extra.of / 32 % 2 == 1) {
        opts.image.workdir = Some(format!("/{PROGRAM_DIR}"));
    }
    if !case.library_path.is_empty() {
        let dirs = case.library_path.iter().take(3).map(|e| e.text(root));
        let dirs = dirs.collect::<Vec<_>>().join(":");
        opts.image.env = vec![format!("LD_LIBRARY_PATH={dirs}")];
    }
    Ok((program, opts))
}

// The regular file that the image opens at `at`.
fn opened(image: &Path, at: &Path) -> Option<PathBuf> {
    let at = image.join(at.strip_prefix("/").unwrap_or(at));
    canonical_in(image, &at).filter(|end| end.is_file())
}

// The option that a warning gives to paste, if that alone puts the library where the loader looks.
fn advised(warning: &str) -> Option<AddFile> {
    let (_, fix) = warning.rsplit_once("Put it where the loader looks: `--add-file ")?;
    let word = fix.strip_suffix('`')?;
    // More text follows the option if the loader also needs a folder. No word to paste has a "`".
    if word.contains('`') {
        return None;
    }
    let spec = word.strip_prefix('\'').and_then(|w| w.strip_suffix('\''));
    Some(AddFile::parse(spec.unwrap_or(word)).expect("the option parses"))
}

// The path that a program loads for a name, the name, and the path that `pack` found, with `HERE` if the
// image has nothing of it.
fn other_copy(warning: &str) -> Option<(&str, &str, &str)> {
    let rest = warning.strip_prefix("in the image, ")?;
    let (rest, _) = rest.split_once(", which `pack` found for it")?;
    let (_, rest) = rest.split_once(" loads ")?;
    let (loaded, rest) = rest.split_once(" for `")?;
    let (name, found) = rest.split_once("`, not ")?;
    // An escaped name is not the one in the cache.
    (!rest.contains('\\') && !loaded.contains('\\')).then_some((loaded, name, found))
}

fn check_other_copy(image: &Path, warning: &str) {
    let Some((loaded, name, found)) = other_copy(warning) else {
        return;
    };
    if warning.contains(SHARED_CACHE) {
        let cache = std::fs::read(image.join("etc/ld.so.cache")).expect("the image has a cache");
        let paths = scratchsmith::ldcache::index(&cache).expect("the cache reads back");
        let first = paths.get(name.as_bytes()).and_then(|paths| paths.first());
        assert_eq!(first, Some(&loaded.as_bytes()), "{warning}");
    }
    let in_image = |path: &str| {
        let file = opened(image, Path::new(path));
        file.unwrap_or_else(|| panic!("no {path}: {warning}"))
    };
    let loaded = in_image(loaded);
    if let Some(found) = found.strip_suffix(HERE) {
        assert!(Path::new(found).is_file(), "no {found}: {warning}");
    } else {
        assert_ne!(loaded, in_image(found), "{warning}");
    }
}

// Each file and link of the image.
fn files_of(image: &Path) -> std::io::Result<Vec<PathBuf>> {
    let (mut files, mut dirs) = (Vec::new(), vec![image.to_path_buf()]);
    while let Some(dir) = dirs.pop() {
        for entry in std::fs::read_dir(dir)? {
            let entry = entry?;
            let found = if entry.file_type()?.is_dir() {
                &mut dirs
            } else {
                &mut files
            };
            found.push(entry.path());
        }
    }
    Ok(files)
}

// The mode of each file, link and folder of a tree, with the bytes of a file or the value of a link.
fn tree_of(image: &Path) -> std::io::Result<BTreeMap<PathBuf, (u32, Vec<u8>)>> {
    let (mut tree, mut dirs) = (BTreeMap::new(), vec![image.to_path_buf()]);
    while let Some(dir) = dirs.pop() {
        for entry in std::fs::read_dir(dir)? {
            let at = entry?.path();
            let meta = at.symlink_metadata()?;
            let held = if meta.is_dir() {
                dirs.push(at.clone());
                Vec::new()
            } else if meta.is_symlink() {
                at.read_link()?.into_os_string().into_encoded_bytes()
            } else {
                std::fs::read(&at)?
            };
            let at = at.strip_prefix(image).unwrap_or(&at).to_path_buf();
            tree.insert(at, (meta.mode(), held));
        }
    }
    Ok(tree)
}

// Whether the warning says that the image got nothing for tini.
fn adds_nothing(warning: &str) -> bool {
    warning.contains(NOT_ADDED) || warning.contains(NOTHING_TO_ADD)
}

// What tini adds changes nothing of the image `without` it, and a refusal leaves only `/tini`.
fn check_tini(without: &Path, image: &Path, warnings: &[String]) -> std::io::Result<()> {
    let (before, mut after) = (tree_of(without)?, tree_of(image)?);
    for (at, held) in &before {
        let now = after.remove(at);
        assert!(now.as_ref() == Some(held), "tini changes {}", at.display());
    }
    assert!(after.remove(Path::new("tini")).is_some(), "no /tini");
    if let Some(why) = warnings.iter().find(|w| adds_nothing(w)) {
        let left: Vec<_> = after.keys().collect();
        assert!(left.is_empty(), "{left:?} stays: {why}");
    }
    Ok(())
}

// Whether a file of the image needs the library `name`.
fn is_needed(files: &[PathBuf], name: &str) -> bool {
    files.iter().any(|file| {
        let is_file = file.symlink_metadata().is_ok_and(|meta| meta.is_file());
        let bytes = is_file.then(|| std::fs::read(file)).and_then(Result::ok);
        let info = bytes.and_then(|bytes| parse_elf_info(&bytes).ok());
        info.is_some_and(|info| info.needed.iter().any(|need| need == name))
    })
}

// Whether `name` is the `DT_SONAME` of a library that the image holds under another name that a file
// needs, or under one of `named`. `--require` counts it, but no loader has to open a file of that name.
fn is_only_soname(image: &Path, files: &[PathBuf], name: &str, named: &[&str]) -> bool {
    let read = |file: &PathBuf| {
        let is_file = file.symlink_metadata().ok()?.is_file();
        let bytes = is_file.then(|| std::fs::read(file)).and_then(Result::ok)?;
        Some((file.clone(), parse_elf_info(&bytes).ok()?))
    };
    let objects: Vec<_> = files.iter().filter_map(read).collect();
    let needed = objects.iter().flat_map(|(_, info)| &info.needed);
    let needed = needed.filter_map(|need| need.rsplit('/').next());
    let others: Vec<_> = needed
        .chain(named.iter().copied())
        .filter(|need| *need != name)
        .collect();
    objects.iter().any(|(file, info)| {
        let leads = |at: &&PathBuf| {
            others.iter().any(|other| at.ends_with(other))
                && canonical_in(image, at).as_ref() == Some(file)
        };
        info.soname.as_deref() == Some(name) && files.iter().any(|at| leads(&at))
    })
}

// No file of the host tree ships, except from a folder that a file there names. Only the end of a file
// tells, because a search entry of any library can hold the mark.
fn check_hosted(input: &Input, files: &[PathBuf]) {
    let Some(named) = input.named_by_host() else {
        return;
    };
    for file in files {
        let is_file = file.symlink_metadata().is_ok_and(|meta| meta.is_file());
        let Some(bytes) = is_file.then(|| std::fs::read(file)).and_then(Result::ok) else {
            continue;
        };
        let is_from = |dir: &&'static str| {
            let rest = bytes.strip_suffix(dir.as_bytes());
            rest.is_some_and(|rest| rest.ends_with(HOST_MARK))
        };
        if let Some(dir) = dirs().find(is_from) {
            let is_named = named.contains(dir);
            assert!(is_named, "{} ships from the host tree", file.display());
        }
    }
}

// Each file of `--add-binary` is at its place. A path without the root's prefix that a crafted file of the
// image needs, and at which the root has a library, holds something in the image too, unless an added file
// is where a folder must be. A warning tells if that is another file. `alone` holds the files that came
// without what they need.
fn check_places(
    root: &Path,
    image: &Path,
    opts: &PackOptions,
    files: &[PathBuf],
    alone: &[PathBuf],
) {
    for add in &opts.add_binaries {
        let [there, src] = [opened(image, &add.dst), canonical_in(root, &add.src)];
        let [there, src] = [there, src].map(|file| file.and_then(|file| std::fs::read(file).ok()));
        assert!(
            there.is_some() && there == src,
            "{} is another file",
            add.dst.display()
        );
    }
    for file in files.iter().filter(|file| !alone.contains(file)) {
        let is_file = file.symlink_metadata().is_ok_and(|meta| meta.is_file());
        let bytes = is_file.then(|| std::fs::read(file).ok()).flatten();
        let Some(info) = bytes.and_then(|bytes| parse_elf_info(&bytes).ok()) else {
            continue;
        };
        for name in info.needed.iter().filter(|name| name.starts_with('/')) {
            let at = Path::new(name);
            let at = at.strip_prefix(root).unwrap_or(at);
            // The root's prefix is a folder of the image only for some files.
            if Path::new(name).starts_with(root) || opened(root, at).is_none() {
                continue;
            }
            let in_image = opened(image, at).is_some();
            let at = image.join(at.strip_prefix("/").unwrap_or(at));
            // Only the first one sees through a link of `--add-file` on the way.
            let there = in_image || at.symlink_metadata().is_ok();
            // An added file can be where a folder must be.
            let no_dir = at.ancestors().skip(1).any(Path::is_file);
            assert!(there || no_dir, "{} needs {name:?}", file.display());
        }
    }
}

// A CPU without the level gets the first library of a name in the image's cache, as no entry has a mark. If
// that is a file of a level directory, one warning names both.
fn check_levels(image: &Path, warnings: &[String]) {
    let about = warnings.iter().filter(|w| w.contains(NO_BASELINE));
    let about: Vec<_> = about.collect();
    let Ok(cache) = std::fs::read(image.join("etc/ld.so.cache")) else {
        assert!(about.is_empty(), "{about:?}");
        return;
    };
    let own = if target().0 == 183 { 0x0a03 } else { 0x0303 };
    let (mut seen, mut want) = (HashSet::new(), Vec::new());
    for entry in scratchsmith::ldcache::parse(&cache).expect("the cache reads back") {
        if entry.flags != own || !seen.insert(entry.soname.clone()) {
            continue;
        }
        let path = String::from_utf8_lossy(&entry.path).into_owned();
        let file = opened(image, Path::new(&path));
        if file.is_some_and(|file| file.parent().is_some_and(|dir| dir.ends_with(LEVEL_END))) {
            want.push(String::from_utf8_lossy(&entry.soname).into_owned());
        }
    }
    let Some(name) = want.first() else { return };
    let [about] = about[..] else {
        panic!("no one warning for {name:?}: {warnings:?}");
    };
    // It names ten at most, and escapes a name.
    let plain = |name: &&String| !name.contains(['\n', '`', '"']);
    for name in want.iter().filter(plain).filter(|_| want.len() <= 10) {
        let named = format!("\" for \"{name}\"");
        assert!(about.contains(&named), "no {name:?}: {about}");
    }
}

fn check_line(line: &str) {
    assert!(!line.chars().any(breaks_a_line), "{line:?}");
    let refused = HOST_REFUSED.iter().any(|end| line.contains(end));
    assert!(!refused, "pack tried the host: {line}");
}

// The warnings of the pack, or `None` if it refused the case. The outer error is the target's own.
fn run(input: &Input) -> std::io::Result<Option<Vec<String>>> {
    let tmp = tempfile::tempdir()?;
    let base = tmp.path().canonicalize()?;
    let root = base.join("root");
    let (program, opts) = write_root(input, &root)?;
    let mut sources = vec![root.clone()];
    if !input.hosted().is_empty() {
        sources.push(base.join("host"));
    }
    let trees = || sources.iter().map(|dir| tree_of(dir)).collect();
    let before: std::io::Result<Vec<_>> = trees();
    let ran = run_in(input, &base, &program, opts)?;
    assert!(
        before? == trees()?,
        "pack changes the root or the host tree"
    );
    Ok(ran)
}

fn run_in(
    input: &Input,
    base: &Path,
    program: &Path,
    mut opts: PackOptions,
) -> std::io::Result<Option<Vec<String>>> {
    let (root, image) = (base.join("root"), base.join("image"));
    if !input.hosted().is_empty() {
        // `pack` prints the hints, and does not return them.
        if let Ok(walk) = resolve(program, &Sysroot::new(&root)) {
            for line in walk.hints.iter().chain(&walk.arch_warnings) {
                assert!(!line.chars().any(breaks_a_line), "{line:?}");
            }
        }
    }
    let packed = stage_only(program, &image, &opts);
    for line in said() {
        assert!(!line.chars().any(breaks_a_line), "{line:?}");
    }
    let report = match packed {
        Ok(report) => report,
        Err(e) => {
            check_line(&format!("{e:#}"));
            return Ok(None);
        }
    };
    let files = files_of(&image)?;
    check_hosted(input, &files);
    if opts.extras.init {
        let without = base.join("without");
        opts.extras.init = false;
        let packed = stage_only(program, &without, &opts);
        opts.extras.init = true;
        packed.expect("the case packs without tini too");
        check_tini(&without, &image, &report.warnings)?;
    }
    let refused = report.warnings.iter().any(|w| adds_nothing(w));
    let mut alone: Vec<_> = opts.add_files.iter().map(|add| &*add.dst).collect();
    alone.extend(refused.then_some(Path::new("/tini")));
    let alone: Vec<_> = alone.iter().filter_map(|at| opened(&image, at)).collect();
    check_places(&root, &image, &opts, &files, &alone);
    let holds = |name: &str| files.iter().any(|file| file.ends_with(name));
    let opened_name = input.case.opened.as_ref();
    let mut named: Vec<_> = opened_name
        .map(|(at, _)| name_of(at.name))
        .into_iter()
        .collect();
    // The image can lack a link by the `DT_SONAME` of an added library too.
    let added = opts.add_binaries.iter();
    named.extend(added.filter_map(|add| add.dst.file_name()?.to_str()));
    for name in &opts.require {
        // musl's loader answers to this name, so it counts as one of the loader if a file needs it.
        let of_loader = input.musl().is_some() && name == "libc.so.6" && is_needed(&files, name);
        let right = holds(name) || of_loader || is_only_soname(&image, &files, name, &named);
        assert!(right, "the image lacks the required {name:?}");
    }
    // `--deny` does not judge a file of `--add-file`.
    let added = |name: &str| opts.add_files.iter().any(|add| add.dst.ends_with(name));
    for name in opts.deny.iter().filter(|name| !added(name)) {
        assert!(!holds(name), "the image holds the denied {name:?}");
    }
    check_levels(&image, &report.warnings);
    for warning in &report.warnings {
        check_line(warning);
        check_other_copy(&image, warning);
    }
    let advice = report.warnings.iter();
    let advice = advice.filter_map(|warning| Some((warning, advised(warning)?)));
    // A kept link can lead another way than the copy of its file.
    let most = if opts.symlinks == SymlinkMode::CopyAll {
        2
    } else {
        0
    };
    let files = opts.add_files.clone();
    for (i, (warning, add)) in advice.take(most).enumerate() {
        assert!(
            opened(&image, &add.dst).is_none(),
            "the loader finds it: {warning}"
        );
        opts.add_files = files.iter().cloned().chain([add]).collect();
        // Refused if a folder or a link is there already.
        if let Ok(fixed) = stage_only(program, &base.join(format!("fixed{i}")), &opts) {
            assert!(!fixed.warnings.contains(warning), "not fixed: {warning}");
        }
    }
    Ok(Some(report.warnings))
}

fn run_plain(case: Case, extras: Vec<Extra>) -> Option<Vec<String>> {
    run(&Input { case, extras }).expect("the target's own files")
}

// Without this, a pack that refuses each case, or that never warns, would pass. `dir` holds the second
// copy of the library `name`.
fn check_plain_cases(dir: u8, name: u8) -> [String; 2] {
    let library = |dir| Library {
        at: Place { dir, name },
        soname: Some(name),
        object: Object::default(),
    };
    let program = |dir| Object {
        needed: vec![Need::Name(name)],
        search: vec![Entry::Linked(dir)],
        runpath: true,
    };
    let case = |needed: Option<Need>, added| Case {
        program: Object {
            needed: vec![needed.unwrap_or(Need::Name(name))],
            ..program(1)
        },
        libraries: vec![library(1), library(dir)],
        added,
        ..Case::default()
    };
    let warning = |case: Case| {
        let ran = run_plain(case, Vec::new()).expect("a plain case packs");
        <[String; 1]>::try_from(ran).expect("one warning")
    };
    // One cache for two programs, each with its own copy.
    let [copy] = warning(case(None, Some((program(dir), false))));
    // A needed path with the root's prefix.
    let [missed] = warning(case(Some(Need::Prefixed(Place { dir, name })), None));
    [copy, missed]
}

// Two libraries of one soname, each at the end of the other's link. Each program loads the other one,
// from its own search entry.
fn check_crossed_links() {
    let place = |dir, name| Place { dir, name };
    let library = |dir| Library {
        at: place(dir, 3),
        soname: Some(0),
        object: Object::default(),
    };
    let program = |dir| Object {
        needed: vec![Need::Name(0)],
        search: vec![Entry::Dir(dir)],
        runpath: false,
    };
    let case = Case {
        program: program(1),
        libraries: vec![library(1), library(2)],
        added: Some((program(2), false)),
        links: vec![(place(1, 0), place(2, 3)), (place(2, 0), place(1, 3))],
        ..Case::default()
    };
    let ran = run_plain(case, Vec::new()).expect("a plain case packs");
    let copies: Vec<_> = ran.iter().filter_map(|w| other_copy(w)).collect();
    let one = |a, b| (a, "liba.so.1", b);
    let want = [
        one("/opt/a/liba.so.1", "/opt/b/libd.so"),
        one("/opt/b/liba.so.1", "/opt/a/libd.so"),
    ];
    assert_eq!(copies, want);
    assert!(!ran.iter().any(|w| w.contains(SHARED_CACHE)), "{ran:?}");
}

// Each option and tag on its own, with two programs that load the library `name`.
fn check_extras(name: u8) {
    let (other, soname) = (name + 1, name + 2);
    let program = || Object {
        needed: vec![Need::Name(name)],
        search: vec![Entry::Dir(1)],
        runpath: true,
    };
    let packs = |what, of, names| {
        let case = Case {
            program: program(),
            libraries: vec![Library {
                at: Place { dir: 1, name },
                soname: Some(soname),
                object: Object::default(),
            }],
            added: Some((program(), false)),
            ..Case::default()
        };
        run_plain(case, vec![Extra { what, of, names }]).is_some()
    };
    let [pie, require, deny] = [0, 1, 2];
    for shipped in [name, soname] {
        assert!(packs(require, 0, [shipped, 0]));
        assert!(!packs(deny, 0, [shipped, 0]));
    }
    assert!(!packs(require, 0, [other, 0]));
    assert!(packs(deny, 0, [other, 0]));
    assert!(packs(pie, 0, [0, 0]) && packs(pie, 1, [0, 0]));
    for tag in 4..8 {
        for file in [0, 2] {
            assert!(packs(tag, file, [name, 2]));
        }
    }
}

// A required name that only a link in the root has. The image holds that link.
fn check_required_link() {
    let place = |name| Place { dir: 1, name };
    let case = Case {
        program: Object {
            needed: vec![Need::Name(0)],
            search: vec![Entry::Dir(1)],
            runpath: true,
        },
        libraries: vec![Library {
            at: place(3),
            soname: None,
            object: Object::default(),
        }],
        links: vec![(place(0), place(3))],
        ..Case::default()
    };
    let require = Extra {
        what: 1,
        of: 0,
        names: [0, 0],
    };
    assert!(run_plain(case, vec![require]).is_some());
}

// A library that finds another through `$ORIGIN`, added over a link in `dir`: ld.so would look there.
fn check_origin(dir: u8) {
    let library = |name, object| Library {
        at: Place { dir: 1, name },
        soname: None,
        object,
    };
    let through_origin = Object {
        needed: vec![Need::Name(1)],
        search: vec![Entry::Origin],
        runpath: true,
    };
    let link = Place { dir, name: 0 };
    let case = Case {
        libraries: vec![library(0, through_origin), library(1, Object::default())],
        opened: Some((link, true)),
        links: vec![(link, Place { dir: 1, name: 0 })],
        ..Case::default()
    };
    assert_eq!(run_plain(case, Vec::new()), None);
}

// The extra that `Extra::more` reads as the kind `kind`.
fn more(kind: u8, of: u8, names: [u8; 2]) -> Extra {
    let what = 3 + 8 * kind;
    Extra { what, of, names }
}

// The program lies in the host tree and leads to a library of the root, whose own search path leads to a
// file `name` in the folder `dir` of that tree. Only a program that searches the folder too gets it.
fn check_host_tree(dir: u8, name: u8) {
    let packs = |search: Vec<Entry>| {
        let case = Case {
            program: Object {
                needed: vec![Need::Name(3)],
                search,
                runpath: true,
            },
            libraries: vec![Library {
                at: Place { dir: 1, name: 3 },
                soname: None,
                object: Object {
                    needed: vec![Need::Name(name)],
                    search: vec![Entry::Beside(dir)],
                    runpath: true,
                },
            }],
            ..Case::default()
        };
        let extras = vec![more(0, 0, [1, 3]), more(0, 2, [dir, name])];
        run_plain(case, extras).is_some()
    };
    assert!(!packs(vec![Entry::Origin]));
    assert!(packs(vec![Entry::Origin, Entry::Beside(dir)]));
}

// The program in the host tree and the added one of the root each have their own library `name`, at one path
// in the folder `dir`. The image has one place for both, and keeps that of the added program.
fn check_shared_place(dir: u8, name: u8) {
    let case = Case {
        program: Object {
            needed: vec![Need::Name(name)],
            search: vec![Entry::Beside(dir)],
            runpath: true,
        },
        ..Case::default()
    };
    let ran = run_plain(case, vec![more(16, 0, [dir, name])]).expect("a plain case packs");
    let copies: Vec<_> = ran.iter().filter_map(|w| other_copy(w)).collect();
    let at = Place { dir, name }.path();
    let [(loaded, _, found)] = copies[..] else {
        panic!("one library is lost: {ran:?}");
    };
    let found = found.strip_suffix(HERE).expect("the image has no copy");
    assert!(Path::new(found).ends_with(Path::new("host").join(&at)));
    assert!(loaded.ends_with(&format!("/../../{}", at.display())));
}

// The image holds the added `libd.so` only at its `DST`, and at its own path the link to the library
// `other`, which has this `DT_SONAME`. A third library needs both, so one file is at the places of two
// libraries.
fn check_link_at_own_place(other: u8) {
    let library = |name, soname, needed: &[u8]| Library {
        at: Place { dir: 1, name },
        soname,
        object: Object {
            needed: needed.iter().map(|name| Need::Name(*name)).collect(),
            search: vec![Entry::Dir(1)],
            runpath: false,
        },
    };
    let case = Case {
        program: Object {
            search: vec![Entry::Dir(1)],
            ..Object::default()
        },
        libraries: vec![
            library(3, None, &[1]),
            library(1, None, &[3, other]),
            library(other, Some(3), &[]),
        ],
        ..Case::default()
    };
    let ran = run_plain(case, vec![more(2, 3, [2, 0])]).expect("a plain case packs");
    let copies: Vec<_> = ran.iter().filter_map(|w| other_copy(w)).collect();
    assert_eq!(copies, [("/opt/a/libd.so", "libd.so", "/opt/b/libd.so")]);
}

// The one string of the search path is the name of the folder.
fn check_colon_dir() {
    let case = Case {
        program: Object {
            needed: vec![Need::Name(0)],
            search: vec![Entry::Dir(252)],
            runpath: true,
        },
        libraries: vec![Library {
            at: Place { dir: 252, name: 0 },
            soname: Some(0),
            object: Object::default(),
        }],
        ..Case::default()
    };
    assert!(run_plain(case, Vec::new()).is_some());
}

// Added libraries at their own place in the image. The first one finds the second one through a `..` from
// its folder, and the second one needs the first one back by a path that is a link in the root.
fn check_own_places() {
    let place = |dir, name| Place { dir, name };
    let library = |at, need, search| Library {
        at,
        soname: None,
        object: Object {
            needed: vec![need],
            search,
            runpath: false,
        },
    };
    let case = || Case {
        libraries: vec![
            library(place(1, 0), Need::Name(1), vec![Entry::Beside(2)]),
            library(place(2, 1), Need::Path(place(0, 3)), Vec::new()),
        ],
        links: vec![(place(0, 3), place(1, 0))],
        ..Case::default()
    };
    let [first, second] = [0, 4].map(|of| more(2, of, [0, 0]));
    for extras in [vec![first], vec![first, second], vec![second, first]] {
        assert_eq!(run_plain(case(), extras), Some(Vec::new()));
    }
    // The first one needs the second one by its path. The third one goes to the folder `dir`, under the name
    // of the second one.
    let packs = |dir| {
        let plain = |at, soname| Library {
            at,
            soname,
            object: Object::default(),
        };
        let case = Case {
            libraries: vec![
                library(place(1, 0), Need::Path(place(2, 1)), Vec::new()),
                plain(place(2, 1), None),
                plain(place(3, 1), Some(3)),
            ],
            ..Case::default()
        };
        run_plain(case, vec![first, more(2, 11, [dir, 0])]).is_some()
    };
    assert!(packs(1));
    assert!(!packs(2));
}

// Five programs open one added library, which needs another one by a path with the root's prefix. The image
// does not have it there, and one warning names three of the programs.
fn check_many_programs() {
    let library = |name, needed| Library {
        at: Place { dir: 1, name },
        soname: None,
        object: Object {
            needed,
            ..Object::default()
        },
    };
    let need = Need::Prefixed(Place { dir: 1, name: 1 });
    let case = Case {
        libraries: vec![library(0, vec![need]), library(1, Vec::new())],
        ..Case::default()
    };
    let extras = vec![more(2, 0, [0, 0]), more(3, 0, [2, 3])];
    let ran = run_plain(case, extras).expect("a plain case packs");
    assert!(ran.iter().any(|w| w.contains(" and 2 more")), "{ran:?}");
}

// tini needs the library `name` of the folder 1. The image has it only because of tini, or has another
// one of that name. In the last case, tini needs the one of the folder 2, as the program does.
fn check_tini_cases(name: u8) {
    let library = |dir| Library {
        at: Place { dir, name },
        soname: Some(name),
        object: Object::default(),
    };
    let warnings = |needed, of, names, more: Option<Extra>| {
        let case = Case {
            program: Object {
                needed,
                search: vec![Entry::Dir(2)],
                runpath: true,
            },
            libraries: vec![library(1), library(2)],
            ..Case::default()
        };
        let what = 128;
        let mut extras = vec![Extra { what, of, names }];
        extras.extend(more);
        run_plain(case, extras).expect("a plain case packs")
    };
    let [dynamic, of_static, relative] = [1, 129, 1 + 8 + 32];
    for of in [dynamic, of_static] {
        assert_eq!(warnings(Vec::new(), of, [0, 1], None), [""; 0]);
    }
    let own = || vec![Need::Name(name)];
    // A library of `--add-file` where the image has no loader yet.
    let at_loader = Extra {
        what: 136,
        of: 255,
        names: [0, 0],
    };
    for (needed, of, names, more, text) in [
        (own(), dynamic, [0, 1], None, NOT_ADDED),
        (Vec::new(), relative, [0, 1], None, NOT_ADDED),
        (Vec::new(), of_static, [0, 1], Some(at_loader), NOT_ADDED),
        // tini needs the library of the program, and the image also has the other one.
        (
            own(),
            dynamic,
            [1, 2],
            Some(more(2, 0, [0, 0])),
            NOTHING_TO_ADD,
        ),
    ] {
        let ran = warnings(needed, of, names, more);
        assert!(ran.iter().any(|w| w.contains(text)), "{ran:?}");
    }
}

// `/opt/b` is a kept link to `/usr/lib`, which nearly every host has, and `/opt/b/liba.so.1` one to
// `/opt/a`. A stager that lets the host read the first one tries to write there.
fn check_linked_folder() {
    let kept = |of, names| Extra {
        what: 136,
        of,
        names,
    };
    let links = vec![kept(4, [0, 2]), kept(1, [1, 2])];
    assert_eq!(run_plain(Case::default(), links), Some(Vec::new()));
}

// The loader takes one of these libraries for both names. The warning holds `text`.
fn check_equal_names(other: u8, text: &str) {
    let library = |name| Library {
        at: Place { dir: 0, name },
        soname: None,
        object: Object::default(),
    };
    let case = Case {
        program: Object {
            needed: vec![Need::Name(7), Need::Name(other)],
            ..Object::default()
        },
        libraries: vec![library(7), library(other)],
        ..Case::default()
    };
    let ran = run_plain(case, Vec::new()).expect("a plain case packs");
    assert!(ran.iter().any(|w| w.contains(text)), "{ran:?}");
}

// The program, the added one, a library `name` that `--add-binary` adds, and a tini that needs it. In each
// case one extra makes files odd, and `pack` prints a warning about each that holds `text`.
fn check_odd_files(name: u8) {
    let [of_program, of_added, of_library, of_tini]: [u8; 4] = [0, 1, 2, 3];
    let [big_endian, float, fault, slash]: [u8; 4] = [0, 1, 2, 3];
    let printed = |kind: u8, of, which| {
        // `pack` reads no such path, and takes no added program with a loader beside a program without one.
        let alone = (kind, of, which) == (fault, of_program, 1);
        let case = Case {
            libraries: vec![Library {
                at: Place { dir: 1, name },
                soname: None,
                object: Object::default(),
            }],
            added: (!alone).then(|| (Object::default(), false)),
            ..Case::default()
        };
        let extra = |what, of, names| Extra { what, of, names };
        let extras = vec![
            extra(128, 0, [0, 1]),
            more(2, 0, [0, 0]),
            extra(135 + 8 * kind, of, [which, 0]),
        ];
        let input = Input { case, extras };
        let ran = run(&input).expect("the target's own files");
        assert!(ran.is_some(), "a plain case packs");
        // Once more, as the last pack of `run` has no tini.
        let tmp = tempfile::tempdir().expect("a folder");
        let (program, opts) = write_root(&input, &tmp.path().join("root")).expect("a root");
        stage_only(&program, &tmp.path().join("image"), &opts).expect("the same case packs");
        said()
    };
    let (app, tool, tini) = ("/ssfz-app", "/ssfz-tool", "/tini");
    let library = Place { dir: 1, name }.path();
    let library = scratchsmith::display::escape_for_display(&library.to_string_lossy());
    let all = [app, tool, tini];
    for (kind, of, which, files, text) in [
        (big_endian, of_added, 0, &[tool][..], "is a big-endian"),
        (big_endian, of_library, 0, &[&*library], "is a big-endian"),
        (big_endian, of_tini, 0, &[tini], "is a big-endian"),
        (float, of_added, 1, &[tool], "is a soft-float"),
        (float, of_library, 1, &[&*library], "is a soft-float"),
        (fault, of_program, 0, &[app], "with no NUL"),
        (fault, of_program, 1, &[app], "not UTF-8"),
        (fault, of_added, 0, &[tool], "with no NUL"),
        (fault, of_tini, 0, &[tini], "with no NUL"),
        (fault, of_added, 1, &[tool], "not UTF-8"),
        (fault, of_tini, 1, &[tini], "not UTF-8"),
        (slash, of_tini, 0, &[tini], "ends in `/`"),
        (slash, of_tini, 1, &[tini], "ends in `/.`"),
        (slash, of_program, 0, &all, "ends in `/`"),
        (slash, of_program, 1, &all, "ends in `/.`"),
    ] {
        let lines = printed(kind, of, which);
        for file in files {
            let about = |line: &String| {
                let rest = line.split_once(file).map(|(_, rest)| rest);
                rest.is_some_and(|rest| rest.contains(text))
            };
            assert!(lines.iter().any(about), "no {file} {text}: {lines:?}");
        }
    }
}

// Two programs load a library `name` each from its own folder, and both search `/usr/lib` first. The copy
// there is foreign, so it changes nothing.
fn check_foreign(name: u8) {
    let library = |dir| Library {
        at: Place { dir, name },
        soname: Some(name),
        object: Object::default(),
    };
    let program = |dir| Object {
        needed: vec![Need::Name(name)],
        search: vec![Entry::Dir(0), Entry::Linked(dir)],
        runpath: true,
    };
    for which in [0, 1] {
        let case = Case {
            program: program(1),
            libraries: vec![library(0), library(1), library(2)],
            added: Some((program(2), false)),
            ..Case::default()
        };
        let extra = |what, of, names| Extra { what, of, names };
        let shipped = extra(136, 3, [0, 0]);
        let ran = run_plain(case, vec![extra(231, 2, [which, 0]), shipped]);
        let ran = ran.expect("a plain case packs");
        let copies: Vec<_> = ran.iter().filter_map(|w| other_copy(w)).collect();
        let (loaded, _, found) = copies.first().unwrap_or_else(|| panic!("{ran:?}"));
        assert_eq!((*loaded, *found), ("/opt/a/liba.so.1", "/opt/b/liba.so.1"));
    }
}

// A copy of a library for a CPU level: alone, as the end of a link in the level directory, and with a
// baseline that another program loads. Its directory sorts before that of the baseline.
fn check_level_cases(name: u8) {
    let library = |dir, name| Library {
        at: Place { dir, name },
        soname: None,
        object: Object::default(),
    };
    let program = |dir| Object {
        needed: vec![Need::Name(name)],
        search: vec![Entry::Dir(dir)],
        runpath: true,
    };
    let case = |libraries, links| Case {
        program: program(LEVEL),
        libraries,
        links,
        ..Case::default()
    };
    let warns = |case| {
        let ran = run_plain(case, Vec::new()).expect("a plain case packs");
        ran.iter().any(|w| w.contains(NO_BASELINE))
    };
    assert!(warns(case(vec![library(LEVEL, name)], Vec::new())));
    let place = |dir, name| Place { dir, name };
    let link = vec![(place(LEVEL, name), place(2, name + 1))];
    assert!(warns(case(vec![library(2, name + 1)], link)));
    let mut both = case(vec![library(LEVEL, name), library(0, name)], Vec::new());
    both.added = Some((program(0), false));
    assert!(!warns(both));
    // Only tini needs it, for a static program, so the cache comes with tini.
    let case = Case {
        libraries: vec![library(LEVEL, name)],
        ..Case::default()
    };
    let tini = Extra {
        what: 144,
        of: 144,
        names: [0, LEVEL],
    };
    let ran = run_plain(case, vec![tini]).expect("a plain case packs");
    assert!(ran.iter().any(|w| w.contains(NO_BASELINE)), "{ran:?}");
}

// The extra that makes a case one of musl.
fn musl(of: u8, names: [u8; 2]) -> Extra {
    let what = 196;
    Extra { what, of, names }
}

// What musl's loader misses in the image, or takes from another file. `name` is that of the library.
fn check_musl_cases(name: u8) {
    let library = |dir| Library {
        at: Place { dir, name },
        soname: None,
        object: Object::default(),
    };
    let program = |need, search| Object {
        needed: vec![need],
        search,
        runpath: true,
    };
    let own = || Need::Name(name);
    let ran = |case, extras: Vec<Extra>, file| {
        let extras = [vec![file], extras].concat();
        run_plain(case, extras).expect("a plain case packs")
    };
    // Of `/opt/b`, or of a directory that breaks a line.
    let odd = if name == 0 { 2 } else { 6 };
    // By a path, and by a search entry, with the root's prefix.
    let prefixed = Need::Prefixed(Place { dir: odd, name });
    for program in [
        program(prefixed, Vec::new()),
        program(own(), vec![Entry::Prefixed(odd)]),
    ] {
        let case = Case {
            program,
            libraries: vec![library(odd)],
            ..Case::default()
        };
        let missed = ran(case, Vec::new(), musl(0, [0, 0]));
        let why = "where the loader does not look for it";
        assert!(matches!(&missed[..], [w] if w.contains(why)), "{missed:?}");
        if name == 0 {
            assert!(advised(&missed[0]).is_some(), "{missed:?}");
        }
    }
    // The other library is in the last directory of the loader, or of its path file.
    for (dir, file) in [(0, musl(0, [0, 0])), (1, musl(1, [3, 1]))] {
        let case = Case {
            program: program(own(), vec![Entry::Prefixed(odd)]),
            libraries: vec![library(odd), library(dir)],
            added: Some((program(own(), Vec::new()), false)),
            ..Case::default()
        };
        let copies = ran(case, Vec::new(), file);
        assert!(
            matches!(&copies[..], [w] if w.contains(MUSL_DIRS)),
            "{copies:?}"
        );
        if name == 0 {
            let want = format!("/{}", library(dir).at.path().display());
            let copy = other_copy(&copies[0]);
            assert_eq!(copy, Some((&*want, "liba.so.1", "/opt/b/liba.so.1")));
        }
    }
    // Only the path file names the directory, or a link to it.
    for of in [1, 2, 3] {
        let case = Case {
            program: program(own(), Vec::new()),
            libraries: vec![library(2)],
            ..Case::default()
        };
        assert_eq!(ran(case, Vec::new(), musl(of, [2, 2])), [""; 0]);
    }
    let case = Case {
        program: program(Need::Name(2), Vec::new()),
        ..Case::default()
    };
    let require = Extra {
        what: 1,
        of: 0,
        names: [2, 0],
    };
    assert_eq!(ran(case, vec![require], musl(0, [0, 0])), [""; 0]);
    check_musl_tini(name);
}

// A static program, and a tini of musl that needs the library.
fn check_musl_tini(name: u8) {
    let case = Case {
        libraries: vec![Library {
            at: Place { dir: 2, name },
            soname: None,
            object: Object::default(),
        }],
        ..Case::default()
    };
    let tini = Extra {
        what: 128,
        of: 129,
        names: [0, 1],
    };
    let ran = run_plain(case, vec![musl(0, [0, 0]), tini]);
    assert_eq!(ran, Some(Vec::new()));
}

// A program needs the library, and can open the added one by its other path, which is a link in the root.
fn check_second_copy(extras: &[Extra]) {
    let place = |dir| Place { dir, name: 0 };
    for opens in [false, true] {
        let case = Case {
            program: Object {
                needed: vec![Need::Name(0)],
                search: vec![Entry::Dir(1)],
                runpath: true,
            },
            libraries: vec![Library {
                at: place(1),
                soname: None,
                object: Object::default(),
            }],
            links: vec![(place(2), place(1))],
            ..Case::default()
        };
        let dlopen = Extra {
            what: 197,
            of: 0,
            names: [0, 0],
        };
        let mut extras = [extras, &[more(2, 3, [2, 0])]].concat();
        extras.extend(opens.then_some(dlopen));
        let ran = run_plain(case, extras).expect("a plain case packs");
        assert_eq!(
            ran.iter().any(|w| w.contains(SECOND_TIME)),
            opens,
            "{ran:?}"
        );
    }
}

fn before_the_first_run() {
    // An odd `$TMPDIR` is part of the paths, and gives other warnings.
    let odd = |c: char| !(c.is_ascii_alphanumeric() || "/._-".contains(c));
    if std::env::temp_dir().to_string_lossy().contains(odd) {
        return;
    }
    let [copy, missed] = check_plain_cases(2, 0);
    let (loaded, _, found) = other_copy(&copy).expect("a warning of another copy");
    assert_eq!((loaded, found), ("/opt/a/liba.so.1", "/opt/b/liba.so.1"));
    let add = advised(&missed).expect("a warning with a fix");
    assert_eq!(add.src, add.dst);
    check_crossed_links();
    // With characters that break a line in the directory and the name.
    check_plain_cases(6, 6);
    check_extras(0);
    check_extras(6);
    // The image has no link by the `DT_SONAME` of `e f.so`.
    check_extras(4);
    check_required_link();
    check_origin(6);
    check_host_tree(2, 0);
    check_host_tree(6, 6);
    check_shared_place(2, 0);
    // Sorted before and after `libd.so`.
    check_link_at_own_place(0);
    check_link_at_own_place(6);
    check_colon_dir();
    check_own_places();
    check_many_programs();
    check_tini_cases(0);
    check_tini_cases(6);
    check_linked_folder();
    check_foreign(0);
    check_level_cases(0);
    check_level_cases(6);
    check_odd_files(0);
    check_odd_files(6);
    check_equal_names(8, "2147483647");
    check_equal_names(252, "differ only in zeros");
    check_musl_cases(0);
    check_musl_cases(6);
    check_second_copy(&[]);
    check_second_copy(&[musl(0, [0, 0])]);
}

fuzz_target!(init: before_the_first_run(), |input: Input| {
    run(&input).expect("the target's own files");
});
