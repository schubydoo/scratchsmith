//! glibc's `/etc/ld.so.cache` for a foreign-arch image. The host's `ldconfig` skips libraries
//! of another architecture and writes an empty cache, so a foreign-arch pack builds it here.
//! It scans the staged directories the way `ldconfig -r` does (glibc 2.39 `elf/ldconfig.c`
//! `search_dir`) and writes the new cache format (`elf/cache.c` `save_cache`). A same-arch
//! pack keeps the host's `ldconfig`.

use crate::resolver::{canonical_in, printable};
use anyhow::{Context, Result};
use goblin::elf::header::{EM_AARCH64, EM_X86_64, ET_DYN};
use std::cmp::Ordering;
use std::collections::HashSet;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

const MAGIC: &[u8] = b"glibc-ld.so.cache1.1";
const HEADER: usize = 48;
const ENTRY: usize = 24;
// `cache_file_new_flags_endian_little`: both supported targets are little-endian.
const ENDIAN_LITTLE: u8 = 2;
const FLAG_ELF_LIBC6: i32 = 0x0003;
const FLAG_X8664_LIB64: i32 = 0x0300;
const FLAG_AARCH64_LIB64: i32 = 0x0a00;

/// One cache entry: ld.so looks up `soname` and opens `path` (an image path).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    pub soname: Vec<u8>,
    pub path: Vec<u8>,
    pub flags: i32,
}

// The flags ld.so accepts on this target (`_DL_CACHE_DEFAULT_ID`), its multiarch triplet,
// and whether its C `char` is signed, which `_dl_cache_libcmp` depends on.
fn target(machine: u16) -> Option<(i32, &'static str, bool)> {
    match machine {
        EM_X86_64 => Some((FLAG_ELF_LIBC6 | FLAG_X8664_LIB64, "x86_64-linux-gnu", true)),
        EM_AARCH64 => Some((
            FLAG_ELF_LIBC6 | FLAG_AARCH64_LIB64,
            "aarch64-linux-gnu",
            false,
        )),
        _ => None,
    }
}

/// The cache that `ldconfig -r root` would write on a `machine` host for an `ld.so.conf`
/// that lists `conf_dirs`, in its file format. Like `ldconfig`, it creates a missing soname
/// link next to a library whose file name is not its soname.
pub fn build(root: &Path, conf_dirs: &[PathBuf], machine: u16) -> Result<Vec<u8>> {
    Ok(encode(&scan(root, conf_dirs, machine)?))
}

/// The entries of `build`, in cache order.
pub(crate) fn scan(root: &Path, conf_dirs: &[PathBuf], machine: u16) -> Result<Vec<Entry>> {
    let (flags, triplet, signed) = target(machine).with_context(|| {
        format!(
            "no loader cache format for {}",
            goblin::elf::header::machine_to_str(machine)
        )
    })?;
    // ldconfig's built-in directories, after the configured ones (Debian's multiarch order,
    // which matches the loader's own search on these targets).
    let system: Vec<PathBuf> = [
        format!("/lib/{triplet}"),
        format!("/usr/lib/{triplet}"),
        "/lib".into(),
        "/usr/lib".into(),
    ]
    .into_iter()
    .map(PathBuf::from)
    .collect();

    let mut seen = HashSet::new();
    let mut entries = Vec::new();
    for dir in conf_dirs.iter().chain(&system) {
        // ldconfig drops trailing slashes and keeps the path as written in the entry.
        let shown = dir.as_os_str().as_bytes();
        let end = shown.iter().rposition(|&b| b != b'/').map_or(0, |i| i + 1);
        if end == 0 {
            continue;
        }
        let shown = &shown[..end];
        let Some(host) = canonical_in(root, &root.join(dir.strip_prefix("/").unwrap_or(dir)))
        else {
            continue;
        };
        // A directory listed twice, by any name, is scanned once, under its first name.
        let Ok(meta) = std::fs::metadata(&host) else {
            continue;
        };
        if !seen.insert((meta.dev(), meta.ino())) {
            continue;
        }
        for soname in search_dir(root, &host, machine, signed)? {
            let mut path = shown.to_vec();
            path.push(b'/');
            path.extend_from_slice(&soname);
            entries.push(Entry {
                soname,
                path,
                flags,
            });
        }
    }
    // `compare` in cache.c: descending by soname. All entries share one flags value and no
    // hwcaps, and the sort is stable, as ldconfig's insertion is.
    entries.sort_by(|a, b| libcmp(&b.soname, &a.soname, signed));
    Ok(entries)
}

struct Dlib {
    name: Vec<u8>,
    soname: Vec<u8>,
    is_link: bool,
}

// The sonames that ldconfig caches for one directory, creating the soname links it would.
fn search_dir(root: &Path, dir: &Path, machine: u16, signed: bool) -> Result<Vec<Vec<u8>>> {
    let Ok(read) = std::fs::read_dir(dir) else {
        return Ok(Vec::new());
    };
    let mut names: Vec<_> = read.filter_map(|e| e.ok()).map(|e| e.file_name()).collect();
    names.sort();

    let mut dlibs: Vec<Dlib> = Vec::new();
    for name in &names {
        let n = name.as_bytes();
        if !is_dso(n) || skipped(n) {
            continue;
        }
        let file = dir.join(name);
        let Ok(lmeta) = std::fs::symlink_metadata(&file) else {
            continue;
        };
        let mut is_link = lmeta.file_type().is_symlink();
        let real = match is_link {
            true => match canonical_in(root, &file) {
                Some(real) => real,
                None => continue,
            },
            false => file.clone(),
        };
        if !std::fs::metadata(&real).is_ok_and(|m| m.is_file()) {
            continue;
        }
        let Some(elf_soname) = std::fs::read(&real)
            .ok()
            .and_then(|b| dso_soname(&b, machine))
        else {
            continue;
        };
        let mut soname = elf_soname.unwrap_or_else(|| n.to_vec());
        // DT_SONAME is read out of the file and names the link made next to it, so a name
        // that is not one plain file name would place that link outside the directory.
        if soname.is_empty() || soname.contains(&b'/') || soname == b"." || soname == b".." {
            continue;
        }
        // A link counts as one only when it is named for the soname, or is the `.so` link
        // for ld(1) whose name starts the soname. Any other link is treated as a file.
        if is_link && n != soname.as_slice() && !(n.ends_with(b".so") && soname.starts_with(n)) {
            is_link = false;
        }
        if is_link {
            soname = n.to_vec();
        }
        match dlibs.iter_mut().find(|d| d.soname == soname) {
            // Prefer a file to a link, else the newer name.
            Some(d) => {
                if (!is_link && d.is_link)
                    || (is_link == d.is_link && libcmp(&d.name, n, signed) == Ordering::Less)
                {
                    d.name = n.to_vec();
                    d.is_link = is_link;
                }
            }
            None => dlibs.push(Dlib {
                name: n.to_vec(),
                soname,
                is_link,
            }),
        }
    }

    for d in &dlibs {
        if !d.is_link && d.name != d.soname {
            link_soname(dir, &d.name, &d.soname)?;
        }
    }
    Ok(dlibs.into_iter().map(|d| d.soname).collect())
}

// `create_links`: point the soname at the library unless a file already holds that name or
// a link to it already resolves to the same file.
fn link_soname(dir: &Path, name: &[u8], soname: &[u8]) -> Result<()> {
    let name = Path::new(std::ffi::OsStr::from_bytes(name));
    let at = dir.join(std::ffi::OsStr::from_bytes(soname));
    match std::fs::symlink_metadata(&at) {
        Ok(m) if !m.file_type().is_symlink() => return Ok(()),
        Ok(_) if std::fs::read_link(&at).is_ok_and(|t| t == name) => return Ok(()),
        Ok(_) => {
            std::fs::remove_file(&at).with_context(|| format!("removing {}", printable(&at)))?
        }
        Err(_) => {}
    }
    std::os::unix::fs::symlink(name, &at).with_context(|| format!("linking {}", printable(&at)))
}

/// Every DT_SONAME name an ELF holds, read as glibc's ldconfig (`process_elf_file`) reads it:
/// the dynamic entries at the last PT_DYNAMIC, walked to DT_NULL, and the string table at the
/// first DT_STRTAB less the first PT_LOAD's `p_vaddr - p_offset`. Each name runs to its NUL or
/// to the end of the file, since ldconfig maps the file and the rest of the page reads as zeros.
/// ldconfig reads the fields in the host's byte order, so the names are read in that order and
/// in the file's. The bytes are untrusted. The list errs wide: a caller refuses a name, and a
/// name that ldconfig would not read costs nothing.
pub fn raw_sonames(bytes: &[u8]) -> Vec<Vec<u8>> {
    let mut names = Vec::new();
    if bytes.len() < 16 || bytes[..4] != *b"\x7fELF" {
        return names;
    }
    // glibc's x86 ldconfig reads any class but ELFCLASS32 as ELF64, so an unknown class is
    // read both ways.
    let widths: &[bool] = match bytes[4] {
        1 => &[false],
        2 => &[true],
        _ => &[false, true],
    };
    let file_le = bytes[5] != 2;
    for &wide in widths {
        for le in [file_le, cfg!(target_endian = "little")] {
            for name in sonames_read(bytes, wide, le) {
                if !names.contains(&name) {
                    names.push(name);
                }
            }
        }
    }
    names
}

// `raw_sonames` in one byte order. A field past the end of the file reads as zeros.
fn sonames_read(bytes: &[u8], wide: bool, le: bool) -> Vec<Vec<u8>> {
    let len = bytes.len() as u64;
    let field = |at: u64, size: u64| -> u64 {
        let mut v = [0u8; 8];
        for i in 0..size {
            let b = at
                .checked_add(i)
                .and_then(|at| usize::try_from(at).ok())
                .and_then(|at| bytes.get(at))
                .copied()
                .unwrap_or(0);
            let i = i as usize;
            v[if le { i } else { size as usize - 1 - i }] = b;
        }
        u64::from_le_bytes(v)
    };
    // ELF32 addresses wrap at 32 bits in ldconfig's arithmetic.
    let (addr, mask) = if wide {
        (8, u64::MAX)
    } else {
        (4, u64::from(u32::MAX))
    };
    let (phoff, phnum, phsize) = if wide {
        (field(32, 8), field(56, 2), 56)
    } else {
        (field(28, 4), field(44, 2), 32)
    };
    let (off_at, vaddr_at, filesz_at) = if wide { (8, 16, 32) } else { (4, 8, 16) };
    let mut loadaddr = mask;
    let mut dynamic = None;
    for i in 0..phnum {
        let Some(ph) = i.checked_mul(phsize).and_then(|o| phoff.checked_add(o)) else {
            break;
        };
        match field(ph, 4) {
            1 if loadaddr == mask => {
                loadaddr = field(ph + vaddr_at, addr).wrapping_sub(field(ph + off_at, addr)) & mask
            }
            // glibc keeps this offset in an `unsigned int`, so a 64-bit one loses its high half.
            2 => {
                let at = field(ph + off_at, addr) & u64::from(u32::MAX);
                dynamic = Some((at, field(ph + filesz_at, addr)));
            }
            _ => {}
        }
    }
    if loadaddr == mask {
        loadaddr = 0;
    }
    let Some((dyn_at, dyn_size)) = dynamic else {
        return Vec::new();
    };
    if dyn_size == 0 {
        return Vec::new();
    }
    // The entries up to DT_NULL, each starting inside the file, as ldconfig's `check_ptr` asks.
    let mut entries = Vec::new();
    let mut at = dyn_at;
    while at <= len {
        let tag = field(at, addr);
        if tag == 0 {
            break;
        }
        entries.push((tag, field(at + addr, addr)));
        at += 2 * addr;
    }
    // `file_contents + d_val - loadaddr` is pointer arithmetic, which wraps on a 64-bit host. An
    // ELF32 value is 32 bits wide and cannot wrap the pointer, so there it goes below the file.
    // ldconfig's `check_ptr` refuses a table outside the file, but a name's offset can wrap back
    // in, so the table is not bounded here: only each name is, which errs wide.
    let Some(strings) = entries.iter().find(|e| e.0 == 5).and_then(|e| {
        if wide {
            Some(e.1.wrapping_sub(loadaddr))
        } else {
            e.1.checked_sub(loadaddr)
        }
    }) else {
        return Vec::new();
    };
    let mut names = Vec::new();
    for &(tag, val) in &entries {
        if tag != 1 && tag != 14 {
            continue;
        }
        // `dynamic_strings + d_val` wraps too. ldconfig skips a library with a name outside the
        // file; the names inside it are still read here, to err wide.
        // `check_ptr` accepts a pointer at the end of the file, where the name reads as empty.
        let start = strings.wrapping_add(val);
        if start > len {
            continue;
        }
        if tag == 14 {
            let tail = &bytes[start as usize..];
            let end = tail.iter().position(|&b| b == 0).unwrap_or(tail.len());
            names.push(tail[..end].to_vec());
        }
    }
    names
}

// `process_elf_file`: a 64-bit shared object of the target machine with a dynamic string
// table. Its soname, which may be absent; `None` when ldconfig would skip the file.
fn dso_soname(bytes: &[u8], machine: u16) -> Option<Option<Vec<u8>>> {
    let elf = goblin::elf::Elf::parse(bytes).ok()?;
    if !elf.is_64 || elf.header.e_machine != machine || elf.header.e_type != ET_DYN {
        return None;
    }
    if elf.dynamic.as_ref()?.info.strtab == 0 {
        return None;
    }
    Some(elf.soname.map(|s| s.as_bytes().to_vec()))
}

// `_dl_is_dso`: lib*.so*, ld-*.so*, ld.so.*, ld64.so.*.
fn is_dso(name: &[u8]) -> bool {
    let has_so = name.windows(3).any(|w| w == b".so");
    ((name.starts_with(b"lib") || name.starts_with(b"ld-")) && has_so)
        || name.starts_with(b"ld.so.")
        || name.starts_with(b"ld64.so.")
}

// `skip_dso_based_on_name`: prelink, rpm and dpkg temporary files.
fn skipped(name: &[u8]) -> bool {
    // `.#prelink#.XXXXXX`: the marker, then six characters.
    let tmp = name.len() >= 17 && &name[name.len() - 17..name.len() - 6] == b".#prelink#.";
    name.ends_with(b".#prelink#")
        || tmp
        || name.contains(&b';')
        || name.ends_with(b".dpkg-new")
        || name.ends_with(b".dpkg-tmp")
}

/// `_dl_cache_libcmp`: runs of digits compare as numbers and sort after other characters.
/// `signed` is the target's C `char`, which decides how bytes above 0x7f compare.
pub(crate) fn libcmp(a: &[u8], b: &[u8], signed: bool) -> Ordering {
    let at = |s: &[u8], i: usize| -> i32 {
        let c = s.get(i).copied().unwrap_or(0);
        if signed {
            i32::from(c as i8)
        } else {
            i32::from(c)
        }
    };
    let digit = |c: i32| (i32::from(b'0')..=i32::from(b'9')).contains(&c);
    let (mut i, mut j) = (0, 0);
    while at(a, i) != 0 {
        let (c1, c2) = (at(a, i), at(b, j));
        if digit(c1) {
            if !digit(c2) {
                return Ordering::Greater;
            }
            // C `int` arithmetic, wrapping as the compiled loader does.
            let run = |s: &[u8], k: &mut usize| {
                let mut v = 0i32;
                while digit(at(s, *k)) {
                    v = v.wrapping_mul(10).wrapping_add(at(s, *k) - i32::from(b'0'));
                    *k += 1;
                }
                v
            };
            let (v1, v2) = (run(a, &mut i), run(b, &mut j));
            if v1 != v2 {
                return v1.wrapping_sub(v2).cmp(&0);
            }
        } else if digit(c2) {
            return Ordering::Less;
        } else if c1 != c2 {
            return (c1 - c2).cmp(&0);
        } else {
            i += 1;
            j += 1;
        }
    }
    (at(a, i) - at(b, j)).cmp(&0)
}

/// The cache file: header, entries, then the string table they point into. String offsets
/// count from the start of the file. No extension directory (offset 0), which ld.so allows.
pub(crate) fn encode(entries: &[Entry]) -> Vec<u8> {
    let str_offset = HEADER + entries.len() * ENTRY;
    let mut strings: Vec<u8> = Vec::new();
    let mut intern = |s: &[u8]| -> u32 {
        let at = str_offset + strings.len();
        strings.extend_from_slice(s);
        strings.push(0);
        at as u32
    };
    let mut table = Vec::with_capacity(entries.len() * ENTRY);
    for e in entries {
        let key = intern(&e.soname);
        let value = intern(&e.path);
        table.extend_from_slice(&e.flags.to_le_bytes());
        table.extend_from_slice(&key.to_le_bytes());
        table.extend_from_slice(&value.to_le_bytes());
        table.extend_from_slice(&0u32.to_le_bytes()); // osversion_unused
        table.extend_from_slice(&0u64.to_le_bytes()); // hwcap
    }

    let mut out = Vec::with_capacity(str_offset + strings.len());
    out.extend_from_slice(MAGIC);
    out.extend_from_slice(&(entries.len() as u32).to_le_bytes());
    out.extend_from_slice(&(strings.len() as u32).to_le_bytes());
    out.push(ENDIAN_LITTLE);
    out.extend_from_slice(&[0; 3]);
    out.extend_from_slice(&0u32.to_le_bytes()); // extension_offset
    out.extend_from_slice(&[0; 12]);
    debug_assert_eq!(out.len(), HEADER);
    out.extend_from_slice(&table);
    out.extend_from_slice(&strings);
    out
}

/// Read back a new-format cache's entries. The tests compare a cache the host's `ldconfig`
/// wrote with ours, and the fuzz target reads back what `build` wrote.
pub fn parse(bytes: &[u8]) -> Result<Vec<Entry>> {
    use anyhow::bail;
    let u32_at = |o: usize| -> Result<u32> {
        Ok(u32::from_le_bytes(
            bytes.get(o..o + 4).context("truncated")?.try_into()?,
        ))
    };
    let cstr = |o: usize| -> Result<Vec<u8>> {
        let rest = bytes.get(o..).context("string out of range")?;
        let end = rest.iter().position(|&b| b == 0).context("unterminated")?;
        Ok(rest[..end].to_vec())
    };
    if !bytes.starts_with(MAGIC) {
        bail!("not a new-format ld.so.cache");
    }
    let n = u32_at(20)? as usize;
    (0..n)
        .map(|i| {
            let o = HEADER + i * ENTRY;
            Ok(Entry {
                flags: u32_at(o)? as i32,
                soname: cstr(u32_at(o + 4)? as usize)?,
                path: cstr(u32_at(o + 8)? as usize)?,
            })
        })
        .collect()
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use std::fs;
    use std::os::unix::fs::symlink;

    // A minimal 64-bit shared object: one PT_LOAD over the file, a PT_DYNAMIC with a string
    // table and an optional DT_SONAME. Enough for both ldconfig and goblin.
    fn tiny_dso(machine: u16, soname: Option<&str>) -> Vec<u8> {
        tiny_dso_bytes(machine, soname.map(str::as_bytes))
    }

    // `tiny_dso` with a DT_SONAME of any bytes.
    pub(crate) fn tiny_dso_bytes(machine: u16, soname: Option<&[u8]>) -> Vec<u8> {
        let mut dynamic: Vec<(u64, u64)> = vec![(5, 0), (10, 0)]; // DT_STRTAB, DT_STRSZ
        if soname.is_some() {
            dynamic.push((14, 1)); // DT_SONAME at string offset 1
        }
        dynamic.push((0, 0));
        let dyn_off = 64 + 2 * 56;
        let str_off = dyn_off + dynamic.len() * 16;
        let mut strtab = vec![0u8];
        if let Some(s) = soname {
            strtab.extend_from_slice(s);
            strtab.push(0);
        }
        dynamic[0].1 = str_off as u64;
        dynamic[1].1 = strtab.len() as u64;
        let total = (str_off + strtab.len()) as u64;

        let mut b = b"\x7fELF\x02\x01\x01".to_vec();
        b.resize(16, 0);
        b.extend(3u16.to_le_bytes()); // ET_DYN
        b.extend(machine.to_le_bytes());
        b.extend(1u32.to_le_bytes());
        b.extend(0u64.to_le_bytes()); // e_entry
        b.extend(64u64.to_le_bytes()); // e_phoff
        b.extend(0u64.to_le_bytes()); // e_shoff
        b.extend(0u32.to_le_bytes());
        for half in [64u16, 56, 2, 64, 0, 0] {
            b.extend(half.to_le_bytes());
        }
        b.extend(1u32.to_le_bytes()); // PT_LOAD
        b.extend(5u32.to_le_bytes());
        for word in [0, 0, 0, total, total, 0x1000] {
            b.extend(word.to_le_bytes());
        }
        let dyn_len = (dynamic.len() * 16) as u64;
        let d = dyn_off as u64;
        b.extend(2u32.to_le_bytes()); // PT_DYNAMIC
        b.extend(6u32.to_le_bytes());
        for word in [d, d, d, dyn_len, dyn_len, 8] {
            b.extend(word.to_le_bytes());
        }
        for (tag, val) in dynamic {
            b.extend(tag.to_le_bytes());
            b.extend(val.to_le_bytes());
        }
        b.extend(strtab);
        b
    }

    fn put(root: &Path, image: &str, bytes: &[u8]) {
        let at = root.join(image.trim_start_matches('/'));
        fs::create_dir_all(at.parent().unwrap()).unwrap();
        fs::write(at, bytes).unwrap();
    }

    fn link(root: &Path, image: &str, target: &str) {
        let at = root.join(image.trim_start_matches('/'));
        fs::create_dir_all(at.parent().unwrap()).unwrap();
        symlink(target, at).unwrap();
    }

    const CONF: [&str; 3] = ["/lib64", "/opt/app/lib", "/usr/lib/x86_64-linux-gnu"];

    // A usrmerged root with the cases search_dir decides: a real name with no soname link, a
    // dev link, two versions of one soname, a link not named for its soname, no soname,
    // another arch, temporary and non-DSO names, and a system dir outside ld.so.conf.
    fn tree(root: &Path, machine: u16) {
        let other = if machine == EM_X86_64 {
            EM_AARCH64
        } else {
            EM_X86_64
        };
        let t = target(machine).unwrap().1;
        let dso = |s: Option<&str>| tiny_dso(machine, s);
        link(root, "/lib", "usr/lib");
        put(
            root,
            &format!("/usr/lib/{t}/libc.so.6"),
            &dso(Some("libc.so.6")),
        );
        put(
            root,
            &format!("/usr/lib/{t}/libz.so.1.3.1"),
            &dso(Some("libz.so.1")),
        );
        link(root, &format!("/usr/lib/{t}/libz.so"), "libz.so.1.3.1");
        put(root, "/lib64/ld-linux.so.2", &dso(Some("ld-linux.so.2")));
        put(root, "/opt/app/lib/libbar.so.9", &dso(Some("libbar.so.1")));
        put(root, "/opt/app/lib/libbar.so.10", &dso(Some("libbar.so.1")));
        put(root, "/opt/app/lib/libnoname.so", &dso(None));
        link(
            root,
            "/opt/app/lib/libalias.so.2",
            &format!("../../../usr/lib/{t}/libc.so.6"),
        );
        put(
            root,
            "/opt/app/lib/libforeign.so.1",
            &tiny_dso(other, Some("libforeign.so.1")),
        );
        put(
            root,
            "/opt/app/lib/libtmp.so.1.dpkg-new",
            &dso(Some("libtmp.so.1")),
        );
        put(root, "/opt/app/lib/notes.txt", b"not a library");
        fs::create_dir_all(root.join("opt/app/lib/libdir.so.d")).unwrap();
        put(root, "/usr/lib/libsys.so.1", &dso(Some("libsys.so.1")));
        put(root, "/usr/lib/libsys2.so.1", &dso(Some("libsys2.so.1")));
    }

    fn conf() -> Vec<PathBuf> {
        CONF.iter().map(PathBuf::from).collect()
    }

    fn links(root: &Path) -> Vec<(PathBuf, PathBuf)> {
        let mut out = Vec::new();
        let mut todo = vec![root.to_path_buf()];
        while let Some(dir) = todo.pop() {
            for e in fs::read_dir(&dir).unwrap() {
                let p = e.unwrap().path();
                let ft = fs::symlink_metadata(&p).unwrap().file_type();
                if ft.is_symlink() {
                    out.push((
                        p.strip_prefix(root).unwrap().into(),
                        fs::read_link(&p).unwrap(),
                    ));
                } else if ft.is_dir() {
                    todo.push(p);
                }
            }
        }
        out.sort();
        out
    }

    fn shown(entries: &[Entry]) -> Vec<String> {
        entries
            .iter()
            .map(|e| {
                format!(
                    "{} {:#06x} {}",
                    String::from_utf8_lossy(&e.soname),
                    e.flags,
                    String::from_utf8_lossy(&e.path)
                )
            })
            .collect()
    }

    // What glibc 2.39's ldconfig (Ubuntu 24.04) writes for `tree` on x86_64, read back with
    // `parse`. The pinned golden: it does not move with the CI image's glibc.
    const GOLDEN: [&str; 9] = [
        "libz.so.1 0x0303 /usr/lib/x86_64-linux-gnu/libz.so.1",
        "libz.so 0x0303 /usr/lib/x86_64-linux-gnu/libz.so",
        "libsys2.so.1 0x0303 /lib/libsys2.so.1",
        "libsys.so.1 0x0303 /lib/libsys.so.1",
        "libnoname.so 0x0303 /opt/app/lib/libnoname.so",
        "libc.so.6 0x0303 /opt/app/lib/libc.so.6",
        "libc.so.6 0x0303 /usr/lib/x86_64-linux-gnu/libc.so.6",
        "libbar.so.1 0x0303 /opt/app/lib/libbar.so.1",
        "ld-linux.so.2 0x0303 /lib64/ld-linux.so.2",
    ];

    #[test]
    fn scan_matches_the_pinned_glibc_golden() {
        let tmp = tempfile::tempdir().unwrap();
        tree(tmp.path(), EM_X86_64);
        let entries = scan(tmp.path(), &conf(), EM_X86_64).unwrap();
        assert_eq!(shown(&entries), GOLDEN);
        // The newer of two names for one soname gets the soname link.
        let lib = tmp.path().join("opt/app/lib");
        assert_eq!(
            fs::read_link(lib.join("libbar.so.1")).unwrap(),
            Path::new("libbar.so.10")
        );
        assert_eq!(
            fs::read_link(lib.join("libc.so.6")).unwrap(),
            Path::new("libalias.so.2")
        );
    }

    // R4's oracle: the host's own ldconfig on the same tree gives the same entries, in the
    // same order, and makes the same links.
    #[test]
    fn scan_matches_the_host_ldconfig_on_a_host_arch_tree() {
        if crate::resolver::host_machine() != EM_X86_64 {
            crate::test_support::skip_optional("the tree is laid out for an x86_64 host");
            return;
        }
        let ldconfig = ["ldconfig", "/usr/sbin/ldconfig", "/sbin/ldconfig"]
            .into_iter()
            .find(|p| {
                std::process::Command::new(p)
                    .arg("--version")
                    .output()
                    .is_ok()
            });
        let Some(ldconfig) = ldconfig else {
            crate::test_support::skip_optional("ldconfig is not installed");
            return;
        };
        let theirs = tempfile::tempdir().unwrap();
        let ours = tempfile::tempdir().unwrap();
        tree(theirs.path(), EM_X86_64);
        tree(ours.path(), EM_X86_64);
        put(
            theirs.path(),
            "/etc/ld.so.conf",
            (CONF.join("\n") + "\n").as_bytes(),
        );
        let out = std::process::Command::new(ldconfig)
            .arg("-r")
            .arg(theirs.path())
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        let host = parse(&fs::read(theirs.path().join("etc/ld.so.cache")).unwrap()).unwrap();

        let entries = scan(ours.path(), &conf(), EM_X86_64).unwrap();
        assert_eq!(shown(&entries), shown(&host));
        assert_eq!(links(ours.path()), links(theirs.path()));
    }

    #[test]
    fn an_arm64_tree_gets_arm64_flags_and_its_triplet_dirs() {
        let tmp = tempfile::tempdir().unwrap();
        tree(tmp.path(), EM_AARCH64);
        let conf: Vec<PathBuf> = ["/lib64", "/opt/app/lib", "/usr/lib/aarch64-linux-gnu"]
            .iter()
            .map(PathBuf::from)
            .collect();
        let entries = scan(tmp.path(), &conf, EM_AARCH64).unwrap();
        let want: Vec<String> = GOLDEN
            .iter()
            .map(|l| l.replace("0x0303", "0x0a03").replace("x86_64", "aarch64"))
            .collect();
        assert_eq!(shown(&entries), want);
    }

    // A soname with a `/` would place its link outside the directory, so the file gets no
    // entry and no link.
    #[test]
    fn a_soname_that_is_not_a_file_name_is_skipped() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().canonicalize().unwrap().join("root");
        let lib = root.join("lib");
        std::fs::create_dir_all(&lib).unwrap();
        for (name, soname) in [("libup.so.1", "../up.so.1"), ("libdot.so.1", "..")] {
            std::fs::write(lib.join(name), tiny_dso(EM_X86_64, Some(soname))).unwrap();
        }
        let entries = scan(&root, &[PathBuf::from("/lib")], EM_X86_64).unwrap();
        assert!(entries.is_empty(), "{entries:?}");
        assert!(std::fs::symlink_metadata(root.join("up.so.1")).is_err());
    }

    // ldconfig reads DT_SONAME as bytes, so `raw_sonames` does too, a name that is not UTF-8
    // included, where goblin's full parse refuses the file.
    #[test]
    fn raw_sonames_reads_the_bytes_ldconfig_reads() {
        let read = |soname: Option<&[u8]>| raw_sonames(&tiny_dso_bytes(EM_X86_64, soname));
        assert_eq!(read(Some(b"libx.so.1")), vec![b"libx.so.1".to_vec()]);
        assert_eq!(read(Some(b"../\xff/x.so")), vec![b"../\xff/x.so".to_vec()]);
        assert!(goblin::elf::Elf::parse(&tiny_dso_bytes(EM_X86_64, Some(b"\xff"))).is_err());
        assert!(read(None).is_empty());
        // A DT_SONAME offset past the file, a file cut before its names, and no ELF at all.
        let mut far = tiny_dso_bytes(EM_X86_64, Some(b"libx.so.1"));
        let at = far
            .windows(16)
            .position(|w| w[..8] == 14u64.to_le_bytes())
            .unwrap();
        far[at + 8..at + 16].copy_from_slice(&(1u64 << 40).to_le_bytes());
        assert!(raw_sonames(&far).is_empty());
        let whole = tiny_dso_bytes(EM_X86_64, Some(b"libx.so.1"));
        for cut in [0, 16, 64, 120] {
            assert!(raw_sonames(&whole[..cut]).is_empty(), "cut at {cut}");
        }
        assert!(raw_sonames(b"not an ELF").is_empty());
    }

    // The review of F4: ldconfig reads a name with no NUL to the end of the file, takes the
    // string table's address less the first PT_LOAD's `p_vaddr - p_offset`, and keeps the last
    // DT_SONAME. Each reading is one `raw_sonames` returns.
    #[test]
    fn raw_sonames_reads_names_where_ldconfig_finds_them() {
        // No NUL before the end of the file.
        let whole = tiny_dso_bytes(EM_X86_64, Some(b"../../x.so"));
        assert_eq!(
            raw_sonames(&whole[..whole.len() - 1]),
            vec![b"../../x.so".to_vec()]
        );
        // A PT_LOAD whose address is not its offset: DT_STRTAB holds the address.
        let mut shifted = tiny_dso_bytes(EM_X86_64, Some(b"../y.so"));
        shifted[64 + 16..64 + 24].copy_from_slice(&0x40_0000u64.to_le_bytes()); // p_vaddr
                                                                                // `tiny_dso_bytes` puts DT_STRTAB first and DT_STRSZ second, after two program headers.
        let strtab = 64 + 2 * 56;
        assert_eq!(shifted[strtab..strtab + 8], 5u64.to_le_bytes());
        let at = u64::from_le_bytes(shifted[strtab + 8..strtab + 16].try_into().unwrap());
        shifted[strtab + 8..strtab + 16].copy_from_slice(&(at + 0x40_0000).to_le_bytes());
        assert_eq!(raw_sonames(&shifted), vec![b"../y.so".to_vec()]);
        // Two DT_SONAME entries: both are read.
        let mut two = tiny_dso_bytes(EM_X86_64, Some(b"libz.so.1"));
        let strsz = 64 + 2 * 56 + 16;
        assert_eq!(two[strsz..strsz + 8], 10u64.to_le_bytes());
        // Turn DT_STRSZ into a second DT_SONAME at string offset 5 (`.so.1`), before the real one.
        two[strsz..strsz + 8].copy_from_slice(&14u64.to_le_bytes());
        two[strsz + 8..strsz + 16].copy_from_slice(&5u64.to_le_bytes());
        assert_eq!(
            raw_sonames(&two),
            vec![b".so.1".to_vec(), b"libz.so.1".to_vec()]
        );
        // A DT_SONAME offset that wraps the pointer back into the file: the string table
        // moved 5 bytes on, and the name's offset is -4.
        let mut wrapped = tiny_dso_bytes(EM_X86_64, Some(b"../w.so"));
        let entry =
            |b: &[u8], at: usize| u64::from_le_bytes(b[at + 8..at + 16].try_into().unwrap());
        let table = entry(&wrapped, strtab);
        wrapped[strtab + 8..strtab + 16].copy_from_slice(&(table + 5).to_le_bytes());
        let soname = strtab + 32;
        assert_eq!(wrapped[soname..soname + 8], 14u64.to_le_bytes());
        wrapped[soname + 8..soname + 16].copy_from_slice(&(-4i64 as u64).to_le_bytes());
        assert_eq!(raw_sonames(&wrapped), vec![b"../w.so".to_vec()]);
        // The string table at the end of the file, which `check_ptr` accepts, and a name that
        // wraps back to the real one.
        let mut at_end = tiny_dso_bytes(EM_X86_64, Some(b"../e.so"));
        let end = at_end.len() as u64;
        let name = entry(&at_end, strtab) + 1;
        at_end[strtab + 8..strtab + 16].copy_from_slice(&end.to_le_bytes());
        at_end[soname + 8..soname + 16].copy_from_slice(&name.wrapping_sub(end).to_le_bytes());
        assert_eq!(raw_sonames(&at_end), vec![b"../e.so".to_vec()]);
        // A PT_DYNAMIC offset above 4 GiB, whose low half names the real entries.
        let mut high = tiny_dso_bytes(EM_X86_64, Some(b"../h.so"));
        let dynamic = 64 + 56 + 8; // the second program header's p_offset
        let at = u64::from_le_bytes(high[dynamic..dynamic + 8].try_into().unwrap());
        high[dynamic..dynamic + 8].copy_from_slice(&((1u64 << 32) + at).to_le_bytes());
        assert_eq!(raw_sonames(&high), vec![b"../h.so".to_vec()]);
        // An ELF class that is neither 32 nor 64 bits, which x86's ldconfig reads as 64.
        let mut classless = tiny_dso_bytes(EM_X86_64, Some(b"../c.so"));
        classless[4] = 0;
        assert_eq!(raw_sonames(&classless), vec![b"../c.so".to_vec()]);
    }

    // F75: a link that cannot be made names its path, which comes from the soname, so the
    // path's control characters are escaped.
    #[test]
    fn a_failed_soname_link_escapes_its_path() {
        let tmp = tempfile::tempdir().unwrap();
        let soname = [&b"lib\x1b[2J"[..], &[b'x'; 300]].concat();
        let err = link_soname(tmp.path(), b"libx.so.1.0", &soname).unwrap_err();
        let err = format!("{err:#}");
        assert!(err.contains("linking"), "{err}");
        assert!(!err.contains('\x1b'), "{err}");
    }

    #[test]
    fn another_arch_has_no_cache_format() {
        let tmp = tempfile::tempdir().unwrap();
        let err = scan(tmp.path(), &[], goblin::elf::header::EM_RISCV).unwrap_err();
        assert!(err.to_string().contains("no loader cache format"), "{err}");
    }

    #[test]
    fn encode_round_trips_through_parse_with_offsets_from_the_file_start() {
        let entries = vec![
            Entry {
                soname: b"libz.so.1".to_vec(),
                path: b"/lib/libz.so.1".to_vec(),
                flags: 0x0a03,
            },
            Entry {
                soname: b"libc.so.6".to_vec(),
                path: b"/lib/libc.so.6".to_vec(),
                flags: 0x0a03,
            },
        ];
        let bytes = encode(&entries);
        assert_eq!(&bytes[..20], MAGIC);
        assert_eq!(bytes[28], ENDIAN_LITTLE);
        // The first key sits right after the header and both entries.
        assert_eq!(u32::from_le_bytes(bytes[52..56].try_into().unwrap()), 96);
        assert_eq!(parse(&bytes).unwrap(), entries);
        assert!(parse(b"ld.so-1.7.0").is_err());
    }

    #[test]
    fn libcmp_orders_digit_runs_as_numbers_after_letters() {
        use Ordering::*;
        for signed in [true, false] {
            assert_eq!(libcmp(b"libfoo.so.10", b"libfoo.so.9", signed), Greater);
            assert_eq!(libcmp(b"libfoo.so.1", b"libfoo.so.1", signed), Equal);
            assert_eq!(libcmp(b"libfoo.so.1", b"libfoo.so.a", signed), Greater);
            assert_eq!(libcmp(b"libfoo.so.a", b"libfoo.so.1", signed), Less);
            assert_eq!(libcmp(b"libfoo.so", b"libfoo.so.1", signed), Less);
            assert_eq!(libcmp(b"libb", b"liba", signed), Greater);
            assert_eq!(libcmp(b"libfoo.so.01", b"libfoo.so.1", signed), Equal);
        }
        // A byte above 0x7f is negative as a signed char, so it sorts first on x86_64 only.
        assert_eq!(libcmp(b"lib\xe9", b"liba", true), Less);
        assert_eq!(libcmp(b"lib\xe9", b"liba", false), Greater);
        assert_eq!(libcmp(b"lib", b"lib\xe9", true), Greater);
    }

    #[test]
    fn dso_names_and_temporary_files() {
        for name in [
            "libc.so.6",
            "ld-linux.so.2",
            "ld.so.1",
            "ld64.so.2",
            "libx.so",
        ] {
            assert!(is_dso(name.as_bytes()), "{name}");
        }
        for name in ["c.so.6", "libc.a", "ld-linux", "notes.txt"] {
            assert!(!is_dso(name.as_bytes()), "{name}");
        }
        for name in [
            "libx.so.1.#prelink#",
            "libx.so.1.#prelink#.Ab12Cd",
            "libx.so.1;5f3a",
            "libx.so.1.dpkg-new",
            "libx.so.1.dpkg-tmp",
        ] {
            assert!(skipped(name.as_bytes()), "{name}");
        }
        assert!(!skipped(b"libx.so.1"));
        assert!(!skipped(b"libx.so.1.#prelink#.Ab12C"));
    }
}
