# Fuzzing

Scratchsmith fuzzes the main entry points that parse untrusted external bytes. The `fuzz/`
crate is a member of the root workspace and shares its `Cargo.lock`. It is not a default
member, so the main build never compiles it. Run a target with cargo-fuzz on nightly, from the
`fuzz/` folder:

```sh
cd fuzz
cargo +nightly fuzz run <target>
```

Run cargo-fuzz from `fuzz/`, not from the repository root. The root release profile turns on
LTO, which drops the sanitizer-coverage symbols, so the link fails. When you run cargo-fuzz
from `fuzz/`, cargo reads `fuzz/.cargo/config.toml`, which turns LTO and symbol stripping off.
`.clusterfuzzlite/build.sh` sets the same values for the ClusterFuzzLite build.

## Targets

| Target | Entry point | What it reaches |
|---|---|---|
| `parse_elf_info` | `resolver::parse_elf_info`, `lint::hardening_from_bytes`, `ensure_packable_musl`, `ldcache::raw_sonames`, `ldcache::climbing_soname`, `ldcache::climbing_soname_read`, `has_go_build_info`, `symbol_versions`, `other_loads` | ELF header and dynamic-section parse, compared with goblin's (`elf::assert_reads_as_goblin`), and the byte-level DT_SONAME check that runs before the host's `ldconfig`. Also the search for Go build info and the symbol-version read. Asserts that the musl loader and arch refusals hold no character that breaks a line, and that the names it copies stay within their limits. A refusal is one line of a bounded length, and so is each warning about the libraries that `other_loads` finds, at most 16 of a file. `lint` accepts each file that it accepts. In such a file, the loader entries agree, the dynamic entries agree, and, if the file has a `PT_LOAD`, segments hold the dynamic table and the string table. A model of the memory that the kernel, glibc and musl map holds no other program headers and no other name or flag in its dynamic entries, if they name a string table and their names lie in that memory (`elf::assert_loaders_read_the_same`). It does not read the names themselves. It also compares the one-pass check with the plain read of every name, for an input of up to 64 KiB. The check must refuse a name if, and only if, the plain read finds one with a `..` part. The name it refuses is one of those. A block read finds the same name as a whole read: its first 256 bytes and its length. Only the block read refuses a file with more than 65536 `DT_SONAME` entries to check. |
| `glibc_versions` | `resolver::symbol_versions`, `glibc_release` | The `DT_VERNEED` and `DT_VERDEF` read behind the library version warning, and the `GLIBC_x.y` parse. Asserts that the number of names it copies stays within its limit. |
| `analyze_hardening` | `lint::postures_from_bytes` | ELF hardening read (PIE, RELRO, NX, canary, fortify), with the same comparison. Asserts that RELRO is reported if, and only if, the last `PT_GNU_RELRO` entry leaves a page to protect. Also reads what 3.0 will report: a program with no loader and neither the ABI note of glibc nor that of Android has no RELRO, and every other file has the RELRO of today. A second reading of the notes checks that, except for a file with more notes than `lint` reads. For the canary and fortify of 3.0, it asserts only that today's report has them too. |
| `resolve_graph` | `resolver::resolve_with`, `resolve_musl_library_with`, `canonical_in`, `parse_ld_conf` | `ld.so` search: RPATH, RUNPATH, `$ORIGIN`, soname lookup, and the refusals: a corrupt, non-ELF, or wrong-type library or loader, and `$PLATFORM` with no value. Some `DT_NEEDED` and `--include` names start with `$ORIGIN`, and some end in `/` or `/.` after the file. Asserts that no hint, no `$PLATFORM` error and no text that names the missing libraries (`Resolution::missing_for_display`) holds a character that breaks a line, and that no link in the root resolves outside it. The same for the warnings of a library that the loader does not take or does not find (`Resolution::arch_warnings`), and one about `$ORIGIN` needs a search path that holds a token. The loader can know itself by another name than `PT_INTERP`. The target asserts that a needed name equal to it (for glibc, a name without a `/`) leads to the loader, and that musl's search path file lies where that name puts it. With `musl` set, the same graph runs the musl walk (see below). It resolves each graph in two more ways, which must find the same libraries: with the search directories listed after the first lookup in place of never (`resolver::FUZZ_LOOKUPS_MAX`, only in a fuzz build), and with other spellings of the same directories, some padded to about the longest path that opens. The program can also lie beside the root (see below). The root can have an `ld.so.conf` made from a list of words and some raw bytes, which must not change what a walk without it finds if that one misses no library. `parse_ld_conf` also gets the raw input bytes. Structured input. |
| `unpack` | `unpack::run` | The outer OCI-archive parse (tar, gzip, JSON) on raw bytes, with the header checks that layers get too: tar format, size of a header-only entry, PAX records, GNU long names, name prefix and mode. Also the archive's name cleaning, the JSON key checks, the compression sniff, and the guard that follows tar's reading to bound its meta entries and count every byte read. |
| `unpack_structured` | `unpack::run`, `unpack::run_for` | Layer application, whiteout deletion and its symlink containment, digest checks, the check of each layer against the diff IDs of the image config, media dispatch, and the check of a `docker save` manifest.json against the index. Also the `--platform` pick among the images of the index and of a nested index. The platform comes from the descriptor or from the image config. The pick skips an absent image of another platform. It fails on no match, on several matches, and on an absent image that matches or names no platform. Asserts that a pick applies the one image that matches, and fails when none or several do. For the first image, any error passes, and after a success it compares only the number of files. Which platform names mean the same comes from scratchsmith's own table (`Platform::matches`), so a wrong alias there goes unseen. Some images of the index share one config and one layer. Some inputs come through a pipe, so the archive read also takes its pipe path: the blob spool, and a layer read back from it. An archive can hold a second index.json, also under a name beneath a link, or a `repositories` file without a manifest.json, and the target asserts that `unpack` refuses it. A layer can also hold hard links, devices, FIFOs, files of tar types that Docker and podman refuse, entries for the image root that are no directory or have a mode that keeps out a user who is not root, PAX global headers, an empty GNU long name before a file or a folder, closed folders, overlay attributes and the names of AUFS. The index can give images names, and the image config can have wrong types or repeated keys. Some links lead to a folder beside the output, by a relative or an absolute path. Asserts that nothing beside the output changes, that each whiteout of a plain last layer has its directory unless another one deletes it, that a first image of only files, folders, symlinks and whiteouts gives the files that a small model of the layers says, where the model can tell (so a whiteout under a link that its layer replaces deletes nothing), that a file at a path of more than 4096 bytes and its whiteout work, and that `unpack` refuses each such entry, name or config that it must refuse whatever else the image holds. Files of several layers can have capabilities. Where that model can tell, the report must give those of each file that is left, and call the list complete unless one does not decode. With a hard link, the model cannot tell. The target then asserts only that the list is incomplete if, and only if, a warning says so, and a few fixed images check the two cases in which runtimes can disagree. Each input also unpacks one file or link after a PAX header of arbitrary records. The target splits that header as Go's tar reader does. Asserts that `unpack` refuses the entry or gives it the name, link target, size, owner and file capabilities that Go reads, unless its name is the image root or a whiteout marker, that the report calls its list of file capabilities complete unless the entry's value does not decode, and that it takes an entry that tar and Go read as the same sound one. Before the first input, a few fixed images check that links to that folder stay contained and that plain ones unpack. Structured input. |
| `registry_parse` | `registry::parse_child_manifest`, `parse_child_config`, `manifest_kind`, `select_token`, `image_for`, `image_blobs`, `one_image_index`, `supplychain::require_signature`, `provenance::read`, `unpack::checked_json` | Registry manifest, config blob and token-response JSON, the index and the manifest that `--sysroot-image` pulls, a source of `index` that is an index itself, the output of `cosign verify` and of `cosign verify-attestation`, and the JSON of an image (see below). Asserts that the first three give what a parse of the whole JSON gives, that no error quotes a token, that each blob to pull has a well-formed digest, that the sizes of the layers and the config are within the limits, that what `index` takes over from an index is well-formed and all that it lists, that only an image signature passes, and that only a provenance record of scratchsmith gives a claim, with a well-formed hash. |
| `registry_text` | `registry::shown` | The text from a registry or token host in an error or a warning. Asserts that it holds no secret planted in a URL and no character that breaks a line, and that its length is bounded. |
| `trace_log` | `supplychain::read_trace_log` | The trace log of syft and grype. Asserts that the cut of the log does not change the result, and that a file name in it cannot hide a lost file. |
| `grype_config` | `supplychain::project_threshold` | The reader of `fail-on-severity` in a project's grype file, as YAML, JSON or TOML. Asserts that YAML without the key sets no gate, and that a comment or another value in the file cannot hide the gate. |
| `rpm_headers` | `rpm::header_names` | The rpm header-list reader behind `--packages` on an rpm host: the split into headers, the check against rpm's header limits, and the field reads. |
| `rpm_rows` | `rpm::row_fields` | The reader of `rpm -q` and `rpm -qf` rows behind `--packages` on an rpm host. Asserts that a line is a row if, and only if, it has six fields and a number as the epoch. Also asserts that each value equals its field, with the epoch compared as a number. The source package name must be the last field without the version, the release and the suffix, or the whole field when it has another form. |
| `dpkg_output` | `packages::parse_dpkg_output` | The readers of `dpkg-query` output behind `--packages` on a dpkg host: owner rows and diversions, package rows, and status stanzas. Asserts that every package name and record file name is one safe path component. |
| `apk_installed` | `packages::apk::parse_installed` | The reader of apk's installed database behind `--packages` on an apk host. Asserts that an accepted database gives the owners that a plain reading of its lines gives, that each name, version, architecture and source is one printable word, and that the records for the image read back as the same packages, with no file. |
| `ld_cache` | `ldcache::build`, `ldcache::host_cache`, `ldcache::missed`, `ldcache::parse`, `ldcache::index`, `stager::link_value_inside` | The loader cache of a pack: the scan of a tree of crafted libraries, 32-bit ones too, with their names and links, also many names with a number past 2^31, which the loader's compare wraps, and two that differ only in zeros before a number, and the cache format, also from any bytes. For a loader of the host's architecture it runs the steps around `ldconfig`: the soname links, the order of the directories, the types, and the repeated entries that long numbers need, also in a cache with the extension of glibc 2.33 and later. It also makes the cache that `pack --sysroot` writes itself, with the marks for libraries in `glibc-hwcaps` directories and the ISA level that their property note asks for, also from any bytes as the note. Asserts that each marked entry is in the directory of its level, leads to a file, and goes before the entries of its name without a mark. Asserts that no link lands outside the root, that each cache reads back, and that each entry has the type of its file, except for a path that goes on through a link that the scan made or replaced. Each directory that a program needs first goes first, if no earlier need is against it. The names in the extension stay readable. The names that `missed` lists are those that a second copy of the loader's search does not find, or finds as another library. The target does not assert that there are none, because some sets of names have no order in which the loader finds each one. Also the link value that syft and grype get in place of an image's own: it is relative, stays in the root, goes through no other link and leads to the same file. Structured input. |
| `pack_sysroot` | `pack::stage_only` | A whole `--no-build` pack from a `--sysroot` root of crafted programs and libraries, for another architecture than the host's, so no `ldconfig` runs. It reaches the two checks of the finished image in `Loads::warnings`: whether the loader finds each library, and whether it opens the one that `pack` found. Some programs are marked as a PIE, some cases use `--require` and `--deny`, and some files name libraries in `DT_AUDIT`, `DT_DEPAUDIT`, `DT_FILTER` and `DT_AUXILIARY`. Asserts that no warning and no refusal holds a character that breaks a line, that a packed image holds each required name and no denied one, except at a file of `--add-file`, which `--deny` does not judge (it can lack a required name that is only the `DT_SONAME` of a library found or added under another name), and that `resolver::other_loads` reads back the entries that glibc's loader takes. The target does not check which of those entries `pack` leaves out of its warnings. A program, a library or the tini can have another byte order than the rest. A program or the tini can have a loader path with no NUL at its end, not UTF-8, or with `/` or `/.` after the file. A case can be of 32-bit ARM, with a float type for each file. Its program is static, because `pack` takes no dynamic one of ARM on another host. So the warnings about an added program or a tini of another float type are not reached. A file can also be for another machine or ELF class. A library can lie in a `glibc-hwcaps` directory. Asserts that one warning names each library that a CPU without the level gets from there, or only comes, for more than ten or a name with a newline, a backtick or a quote. `pack` prints these warnings too. Asserts that no line that it prints once in a pack (`stderr::said`) holds a character that breaks a line. Fixed cases at the start check that the warning comes for each of those loader paths, in the packed program, an added one and the tini, for an added program, an added library and the tini that are big-endian beside a little-endian program, and for an added file and an added library of soft float beside a hard-float program. For the first two warnings of a pack that one `--add-file` alone fixes, the image has no file there, and a pack with that option does not give the warning again. If a warning says that a program loads another library, the image has both, and they are two files, unless it says that the other one is only on this machine. If it blames the shared loader cache, the cache also lists the loaded path first. The program can lie in a host tree beside the root, with links into the root. The root can have a library at the path of one of that tree, with an added program that finds it, so that two libraries have one place in the image. Asserts that a library of that tree ships only if a file of the tree searches its folder or names it in a path. This check is off if the program has a raw search entry. Libraries can join at their own place in the image, and so can more programs. Asserts that each file of `--add-binary` is at its place, and that where a file of the image needs a library of the root by its path there, without the root's prefix, the image has something at that path, unless an added file is where a folder must be. This check leaves out what comes without its libraries: a file of `--add-file`, and a tini that `pack` warns about. The root can also have a dynamic tini, which `--init` stages with its loader and libraries, for a dynamic or a static program. Such an input packs once more without `--init`. Asserts that each file, link and folder of that image is the same in the image with tini, by its mode and its bytes or link value, and that the image has nothing more than `/tini` if a warning says that `pack` did not add the libraries or had nothing to add. It does not see a file that `pack` changes and puts back, or replaces with an equal one, nor what a pack leaves that `--deny` fails. Asserts too that no pack changes the root or the host tree, by the same measure, and that no warning and no refusal of the first pack reports a write that the host refused, because an added link can lead to a real folder of the host, such as `/usr/lib`. It does not see such a write if the host allows it. Some inputs add links and libraries of the root with `--add-file`, in each `--symlinks` mode, so tini's files can go through a link, and `stager::correct_links` runs on links of the root. If the mode is not `copy-all`, the check of an advised `--add-file` is off. The target does not notice a warning that is missing, except for the one about a `glibc-hwcaps` directory and in the plain cases that it checks at its start. Structured input. |
| `workflow_commands` | `actions::neutralise`, `neutralise_hook`, `Neutraliser`, `Checked`, `proc::quote_output`, `proc::LiveQuote` | The GitHub Actions workflow-command filters for scratchsmith's own output and for hook output. Asserts that no command survives, except a hook's line-leading `::add-mask::`. Also asserts that the result does not depend on how the input is split, and that JSON stays JSON. It also writes the input in chunks through `Checked`, the check of an archive on a stream in GitHub Actions. What reaches the stream must be a prefix of the input with no command. For lines up to 64 KiB, the check must refuse the input if, and only if, the filter changes it. When it refuses nothing, it must send the whole input. It also quotes the input as a child tool's output, whole in an error and in chunks as it comes. No line of the quote can pass for scratchsmith's own. |
| `source_spec` | `fetch::parse_source_spec` | The `pack go` source spec: the package path checks, the program name, and the exact-version rule. Asserts that an accepted spec names one plain file in `/usr/local/bin` and an exact version, and that no refusal holds a character that breaks a line. |
| `github_spec` | `fetch::github::parse_release_spec`, `release_url`, `Request::new`, `Request::check_cosign_version` | What the user names for `pack github`: the source spec with the API address made from it, the release file, the program in it, the hash, the signer's pattern with the bundle or the attestation, the output of `cosign version --json`, and the repository that signed the file. Asserts that the address stays on the API's host, and that the tag is one path segment that reads back as given. An accepted request holds 64 hex digits. The program it names, if it names one, is one plain file for `/usr/local/bin`. An accepted pattern starts with `^`, and the bundle, if one is named, has a plain name. A repository that signed it goes only with a bundle, and has the form of one in a source spec. Only a request with a pattern can need another cosign, and one built with Go 1.26.0 is good for each. An archive with no member given names none: `github_archive` covers that pick. No refusal holds a character that breaks a line. |
| `github_release` | `fetch::github::parse_release`, `Release::asset`, `Release::repository` | The reader of the GitHub API's release JSON, the pick of a file by name, and the name of the repository. Asserts that the pick has the name asked for, that the repository is the one asked for but for its case, and that no error holds a character that breaks a line. |
| `github_bundle` | `fetch::github::require_file_signature` | The check of the signature bundle that `pack github --asset-bundle` downloads, before cosign reads it. Asserts that an accepted bundle holds a signature of a file, no attestation and no key of cosign's older form, and that no error holds a character that breaks a line. |
| `github_attestations` | `fetch::github::parse_attestations`, `provenance_bundle` | What `pack github --asset-attestation` reads before cosign does: the API's list of attestations, and a stored bundle. Asserts that each address in an accepted list is an https one in the domain where GitHub stores them, that an accepted bundle holds a build provenance and an entry in the transparency log, and that no error holds a character that breaks a line. |
| `github_archive` | `fetch::github::extract_member` | The pick of one program out of a release's tar: paths, entry types, PAX records and cut-off archives. Asserts that the program's name is one plain file name, that its path is the one asked for, if any, and that no error holds a character that breaks a line. For an input with no PAX record, no sparse or raw entry type and at most 1024 bytes cut off, it also asserts that the program's bytes are those of the one regular file at that path. Structured input. |
| `go_build_info` | `fetch::parse_build_info` | The reader of `go version -m` output for a program that `pack go` built: the Go version, the package path, the main module with its version and hash, and the dependencies. Asserts that each value equals the field of the line it comes from: the last `path` line, the last `mod` line, and every `dep` line in order. |
| `bearer_realm` | `registry::bearer_in`, `registry::extract_challenge_param` | The read of a `WWW-Authenticate` line for the Bearer realm that a login asks for a token. Compares it with http-auth, the parser oci-client uses: where oci-client finds a Bearer challenge with a realm, scratchsmith must find a Bearer challenge with the same realm and service. On a miss, a password login goes to the registry as Basic auth, with no token exchange. Through 2.7.0, oci-client sent it to that realm with no https check. |
| `walk_in_root` | `resolver::open_both_ways`, `canonical_in`, `only_on_host` | The userspace walk that stands in for openat2 under `--sysroot` on a kernel without it, or where it is blocked. The target builds a root of directories, files and links, some of which point at a host tree beside the root. It asserts that the walk opens the same file as openat2 with `RESOLVE_IN_ROOT`, or fails with the same errno. It also gives `canonical_in` a path that starts in the host tree and leads into the root. If the host's own walk ends in the root, the answer must be the same. If that walk meets a link in the root and ends outside, the answer must be the file that openat2 opens from that link on, except below a regular file, where `canonical_in` goes on after `..` and the kernel does not. For a path of the root, `only_on_host` must give what a second walk by the same rules finds on this host alone. Structured input. |
| `stage_files` | `stager::stage`, `stage_added_files_as`, `stage_added_files_in` | The staging of a pack's files: the path of each `DT_NEEDED` name, `PT_INTERP`, each path that musl's search found through a link and the search path file of a loader with another name, with planted links on the way. Asserts that no file, folder or link lands outside the output folder, and that each link that `stager::stage` makes is relative and ends inside it. Each input also adds up to eight files and links in one of the three `--symlinks` modes that keep a link: chains, loops, a `..` behind another link, a link in place of a folder, and a `/` after a file. Asserts that this too changes nothing outside the output folder, that no warning and no refusal holds a character that breaks a line, and that a link that `stager::correct_links` placed leads to something in the output folder, as openat2 reads it there. That last check is off if openat2 is missing or blocked, and for links read as under `--sysroot`: only `pack_sysroot` corrects those, without this check. The check for changes sees the target's own temporary folder, with the bytes of its files, and eleven fixed names at the host's `/`, such as `/ssfz-b`. The target does not start on a host that has one of them. A write that the host refuses also counts as an escape. It runs no `ldconfig`. Structured input. |

The `unpack` target feeds raw bytes, which rarely form a valid archive, so it covers the
outer parse. The `unpack_structured` target assembles a real OCI-layout archive from
`Arbitrary` layers, so it reaches the layer and whiteout code the raw target cannot. `tar`
refuses to write a `..` entry, so this target writes such a name into the header itself. That
reaches the refusal of an entry that escapes the target. Keep both targets.

In a fuzz build a layer can have 1024 entries (`MAX_LAYER_RECORDS`), and `unpack_structured` checks at
its start that one more is refused. It takes each line that starts with `some container runtimes`, also a
wrong one, and does not notice a missing one.

`registry_parse` gives its input to `unpack::checked_json` as a manifest, an image config and a
`docker save` manifest.json. The result must be that of a parse of the whole JSON.

For one cache per input, `ld_cache` also marks entries of a copy with a CPU level or other bits.
`ldcache::without_level` must give the first entry of each name with no level, or else its first one.

The `resolve_graph` target reaches the "starts like an ELF and cannot be parsed" error by two
routes. A library with `no_facts` set has the ELF magic and no scripted facts. When a
`DT_NEEDED` entry names that library, the walk fails it. With `non_elf` too, it drives the
refusal of a library that is not an ELF. The target's own loader, `/lib64/ld-fuzz.so.2`, has
no facts unless `interp_core` gives it some. So `place_interp` alone makes the PT_INTERP read
fail before the walk starts. Its line-break assertions exercise the search-path entry in the
`$PLATFORM` error, and the `DT_NEEDED` and `--include` names in the hints and in the
missing-library text, with the paths built from them. The name of a real file is always a safe one,
but one directory that holds libraries has an escape in its name.

With `musl` set, the binary loads through `/lib/ld-musl-x86_64.so.1` or, for an odd machine number,
`/lib/ld-musl-aarch64.so.1`, so the same graph runs the musl walk instead. `musl_path_file` writes the bytes of musl's search path file, and the
target first checks that `parse_musl_path_file` splits them into absolute entries, each
listed once, with no `:`, newline or NUL. The musl walk's note quotes a search path string, so
the target checks that no note carries a character that breaks a line.

With `More::Beside`, the program and the libraries of `/app` lie beside the root, as for `graph --sysroot`.
A library whose bit is set lies in the root at that same path. Fixed cases check which copy musl's walk
takes. With `More::MuslFault`, musl's arm64 loader reads a file
in another way, and no arm64 walk may lead to it.

## Functions with no target

- `Config::load`: a config file is trusted like a script (see [SECURITY.md](../SECURITY.md)),
  and the `toml` crate limits its nesting.
- `supplychain::parse_grype`: `serde_json` reads the JSON, and the code only counts severities and checks if one setting is empty.
- `SmokeOutcome::exec_format_failed`, `exec_refused`, `start_refused`, `refused_at_limit` and `loader_failed`: they search the run's
  stderr for fixed phrases, and look at the exit code too. `exec_format_failed` skips nerdctl's own
  warning. `exec_refused` counts only a runtime's own line about the entrypoint. `start_refused` and `refused_at_limit` also count one of crun or of tini about the program. In `loader_failed`, two phrases have a condition.
  `no such file or directory` counts only after an exec word on the same line. `not found (required
  by` does not count if it is only about weak versions. Before the kept end of the stderr, it counts
  only with exit code 1 and a version that is not weak. The unit
  tests in `src/smoke.rs` hold a line for each phrase and crafted version names, and a target can
  only repeat the same rules.
- `src/packages/db_copy.rs`: the private copy of a root's package database. It parses no bytes: it
  copies files with fixed names, and those of a listing that `dpkg_reads` picks. Each one is opened
  by the walk that `walk_in_root` covers. What is left is the kind of each entry (a link, a FIFO, a
  folder, no permission) and the size limit, and the unit tests there hold a case for each.
- `registry::session::token_realm`: the rule that a login goes only to an `https` realm, or to a
  loopback one for a local registry. `bearer_realm` covers the read of the realm, and the `url`
  crate parses it. The rule is one match on the scheme and the host, so a target can only repeat it.
  The unit test `the_token_realm_must_be_https_except_on_loopback_for_a_local_registry` holds the
  cases.
- `registry::session::redirected` and `follow`: a redirect to another origin drops the login. The
  only input is the status and the `Location`, which the `url` crate parses. `redirected` then
  compares the two origins, and a unit test in `src/registry/session/tests.rs` holds the cases with
  another scheme, host or port. `follow` needs a server that answers. A unit test runs it against
  two mock servers, with a way back to the first one.
- `Openers::resolve_musl` in `src/pack/add_binary.rs`: the programs of `pack_sysroot` are all glibc ones.
  `resolve_graph` covers the walk of an added musl library. For the same reason, no target reaches the
  musl half of the checks in `src/pack/unfound.rs`: a library that the loader misses or takes from another
  file, a second copy of an added one, and what a musl tini loads. They split search paths that
  `parse_elf_info` read, and escape what they print.
- `pull_refused`, `start_time` and `nerdctl_started` in `src/smoke.rs`: they read a short answer of the
  engine, or look for fixed words in the run's stderr. Tests in `src/smoke.rs` and `tests/cli.rs` hold
  the cases.
- `said_no` in `src/packages.rs` and in `src/rpm.rs`: whether an exit `1` of `dpkg-query` or `rpm` is its
  own "no". They look for fixed sentences in the output. Those of `dpkg-query`, and rpm's message for a
  missing file, must also name what was asked for. So a target can only repeat the same rules. No name
  from the output goes further. The unit tests in both files hold these sentences, and lines that are no
  such answer.
- The part of `hwcaps_order` in `src/stager.rs` that lists the directory above `glibc-hwcaps`: it runs only
  for a loader of the host's architecture. Unit tests in `src/stager/tests.rs` hold the cases.
- The limit of the list of file capabilities in `src/unpack/layer.rs`: `unpack_structured` runs the count
  of its bytes, up and down. But an input that reaches the 64 MiB needs thousands of files with every
  capability, which is too slow for each run. The unit test `the_record_of_file_capabilities_has_a_limit`
  holds the cases at the limit.
- `name_program` and `named_in_image` in `src/pack/output.rs`: they take the path of the staged tree out
  of the SBOM of syft, and put a stable id in place of the one that syft made from that path. `serde_json`
  reads the JSON. The path that they replace does not come from the image, whose file names only pass
  through. Unit tests in `src/pack/output.rs` and `src/pack/view.rs` hold the cases.
- `reproducible_spdx` in `src/registry/docker_sbom.rs`: it replaces two fields in the SBOM of syft, which
  `serde_json` reads. Unit tests in `src/registry/docker_sbom/tests.rs` hold the cases.
- `rpm::keep_wanted` and `OddAnswers`: `rpm_headers` runs the same reader and field reads as the first.
  What is left is a comparison with the owners and a size limit. The second counts the answers of
  `rpm` that are empty or hold a line that is no row, which `rpm_rows` covers, and escapes and quotes
  the first one. Tests in `src/rpm.rs` and `tests/pack_sysroot.rs` hold the cases.

## Seeds

A target whose entry point parses a concrete format starts from a seed corpus. The
`Arbitrary`-driven targets (`resolve_graph`, `unpack_structured`, `ld_cache`, `pack_sysroot`,
`walk_in_root`, `stage_files`, `github_archive`) synthesize their own structure, so they take no seed.
`.clusterfuzzlite/build.sh` generates the seeds in CI, and they are not committed:

- `parse_elf_info`, `glibc_versions` and `analyze_hardening`: a real dynamic executable plus link-variant ELFs
  (RPATH, RUNPATH with `$ORIGIN`, a shared object, a static PIE, and a full-RELRO build), plus
  three musl-shaped ELFs (x86_64, aarch64, and an x86_64 one with the aarch64 loader), one with two `PT_GNU_RELRO` entries, a static
  program with glibc's ABI note, and three with a segment whose file offset is at the top of the address
  range.
- `unpack`: a real OCI-layout archive whose blob digests match.
- `registry_parse` and `workflow_commands`: a valid child manifest, config blob, token response, an
  index with no `mediaType`, an index and a manifest that can be pulled,
  an index of one image and its attestation manifest, a `cosign verify` list, and a provenance statement.
- `registry_text`: a URL in a JSON answer and in an error of reqwest.
- `trace_log`: a log with a lost file of the image, and one with a failed update of grype's database.
- `grype_config`: a YAML, a JSON and a TOML file that set the key.
- `rpm_headers`: one small valid header with a name, a version, a release and an architecture.
- `rpm_rows`: two owner rows, and the line rpm prints for a file with no owner.
- `dpkg_output`: one text for each `dpkg-query` mode: owner rows with a diversion, package
  rows, and two status stanzas.
- `apk_installed`: two packages as apk writes them, one with no file.
- `source_spec`: a module root at a tag, a `/v2` package at a pre-release, and a
  pseudo-version.
- `github_spec`: a file that is the program itself, an archive with a member and a hash, a
  tag with a slash, and a file with a signer.
- `github_release`: a release with the file that the target asks for, and one without it.
- `github_bundle`: a signature of a file, an attestation, and a bundle of cosign's older form.
- `github_attestations`: a list with one address, the JSON of a bundle, and a statement.
- `go_build_info`: the output for a tagged module with a hash and dependencies, and for a
  program built from a checkout.
- `bearer_realm`: a registry's Bearer challenge, a Basic challenge before a Bearer one in one
  line, and `forms.txt`, with a key in capitals, spaces around `=` and an escaped quote.

`fuzz/corpus/` is gitignored, and ClusterFuzzLite persists the accumulated corpus in the
`scratchsmith-fuzz-corpus` repo. To seed a local run, copy inputs into the target's corpus
first:

```sh
cd fuzz
mkdir -p corpus/parse_elf_info
cp /usr/bin/id corpus/parse_elf_info/
cargo +nightly fuzz run parse_elf_info -- -max_total_time=60
```

## Coverage reports

There are two coverage views: the weekly published report and a local replay.

The weekly `cflite_cron` run builds an HTML report over the whole stored corpus, across every
target. The report lists every linked file. Rust links each crate into the fuzzer, so the
crates, the C dependencies, and the toolchain all appear next to our source. ClusterFuzzLite
blanks `COVERAGE_EXTRA_ARGS` before it runs the coverage step, so there is no in-pipeline hook
to narrow the report to `src/`. The corpus repo is private, so GitHub Pages cannot serve the
report. The run uploads it as the `fuzz-coverage-report` artifact instead. To read it, open
the latest `ClusterFuzzLite cron` run, download the artifact, unzip it, and open `index.html`.

For a view of only `src/`, use the local replay. It needs no ClusterFuzzLite run, but it
covers only the byte-in targets. `cargo llvm-cov` excludes dependencies by default. Grow each
corpus first, then read it:

```sh
cd fuzz
cargo +nightly fuzz run parse_elf_info -- -max_total_time=60
cargo +nightly fuzz run glibc_versions -- -max_total_time=60
cargo +nightly fuzz run analyze_hardening -- -max_total_time=60
cargo +nightly fuzz run unpack -- -max_total_time=60
cargo +nightly fuzz run registry_parse -- -max_total_time=60
cargo +nightly fuzz run registry_text -- -max_total_time=60
cargo +nightly fuzz run trace_log -- -max_total_time=60
cargo +nightly fuzz run grype_config -- -max_total_time=60
cargo +nightly fuzz run rpm_headers -- -max_total_time=60
cargo +nightly fuzz run rpm_rows -- -max_total_time=60
cargo +nightly fuzz run dpkg_output -- -max_total_time=60
cargo +nightly fuzz run apk_installed -- -max_total_time=60
cargo +nightly fuzz run source_spec -- -max_total_time=60
cargo +nightly fuzz run github_spec -- -max_total_time=60
cargo +nightly fuzz run github_release -- -max_total_time=60
cargo +nightly fuzz run github_bundle -- -max_total_time=60
cargo +nightly fuzz run github_attestations -- -max_total_time=60
cargo +nightly fuzz run go_build_info -- -max_total_time=60
cd ..
cargo llvm-cov --test fuzz_corpus_replay -- --ignored
```

`tests/fuzz_corpus_replay.rs` replays the byte-in corpora from `fuzz/corpus/`. It is
`#[ignore]`d, so a normal `cargo test` and CI skip it. The `resolve_graph`, `unpack_structured`,
`ld_cache`, `pack_sysroot`, `walk_in_root`, `stage_files` and `github_archive` targets take
structured input, so the local replay skips them.
The local replay also skips `workflow_commands` and `bearer_realm`, which have no replay test
yet. The weekly report covers all of these, because it replays every target's stored corpus.

## Checking it compiles

The required `fuzz harness check` CI job runs clippy on this crate, with the pedantic lints. So an
API change that breaks a target, or a new clippy hit, fails a required check. Run the same command
locally:

```sh
RUSTFLAGS="-D warnings" CFLAGS=-O1 cargo clippy --locked --manifest-path fuzz/Cargo.toml -- -D warnings
```
