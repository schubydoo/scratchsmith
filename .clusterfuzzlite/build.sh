#!/bin/bash -eu
# Build the cargo-fuzz targets and stage their binaries where ClusterFuzzLite expects them.
# --debug-assertions turns on assertions during fuzzing (fault detection before deployment).
cd "$SRC/scratchsmith"
# Toolchain selection is coverage-sensitive.
#
# The base image ships nightly 1.91 (LLVM 21), older than our MSRV (Cargo.toml rust-version =
# 1.96), so fuzz builds must move off it. For the address/plain builds we roll to the current
# nightly (`rustup update`, not `install`, which no-ops when nightly exists); those never feed
# llvm-profdata, so a newer LLVM is harmless.
#
# The weekly coverage run is different: ClusterFuzzLite's runner reads the .profraw with its own
# pinned llvm-profdata (LLVM 22 -> raw profile format v10) and can only *upgrade* older formats,
# never downgrade. The current nightly is LLVM 23 (profraw v11), one ahead, so the merge dies
# ("raw profile version mismatch") and the report lands empty. Pin the coverage build to a
# nightly that clears MSRV yet is still LLVM 22 (v10), matching the runner. The pin is frozen in
# time: it always emits v10, and the runner's reader only moves up, so v10 stays upgradable.
if [ "${SANITIZER:-}" = "coverage" ]; then
  # Not a 1.99 nightly: filetime uses fs::set_times on any rustc 1.99+, and that API was still
  # unstable in every LLVM-22 nightly of 1.99.
  coverage_nightly="nightly-2026-07-05" # rustc 1.98, LLVM 22.1.8 — an LLVM-22 nightly >= MSRV 1.96
  rustup toolchain install "$coverage_nightly" --profile minimal >/dev/null
  export RUSTUP_TOOLCHAIN="$coverage_nightly"
else
  rustup update nightly
  export RUSTUP_TOOLCHAIN=nightly
fi
# fuzz/ is a member of the root workspace, so it builds with the root [profile.release], which
# strips symbols and turns on LTO for the shipped binary. Undo those for the fuzz build: LTO drops
# the sanitizer-coverage symbols and fails the link, and a crash stack and the coverage report
# need the symbols. These are the defaults the fuzz crate had as a detached workspace.
export CARGO_PROFILE_RELEASE_LTO=false
export CARGO_PROFILE_RELEASE_STRIP=false
export CARGO_PROFILE_RELEASE_CODEGEN_UNITS=16
export CARGO_PROFILE_RELEASE_PANIC=unwind
cargo fuzz build -O --debug-assertions
FUZZ_TARGET_OUTPUT_DIR="$SRC/scratchsmith/target/x86_64-unknown-linux-gnu/release"
for f in fuzz/fuzz_targets/*.rs; do
  target="$(basename "${f%.*}")"
  cp "$FUZZ_TARGET_OUTPUT_DIR/$target" "$OUT/"
done

# Stage committed libFuzzer dictionaries (<target>.dict) so the engine knows the ld.so tokens
# ($ORIGIN, $LIB, sonames) it would otherwise have to rediscover byte-by-byte.
for d in fuzz/*.dict; do
  [ -e "$d" ] && cp "$d" "$OUT/"
done

# Seed corpora, one per format. Only a target whose entry point parses a concrete format gains
# from a seed; the Arbitrary-driven targets (resolve_graph, unpack_structured, ld_cache,
# pack_sysroot, walk_in_root, stage_files, github_archive) synthesise their own structure, so a
# raw seed is noise — leave them unseeded.
# Generated here from the image, never committed. Consumed as OSS-Fuzz/ClusterFuzzLite `<target>_seed_corpus.zip`.

# ELF seeds for the ELF parsers: a real dynamic exec plus link-variant ELFs, so mutation
# reaches resolver's interpreter/RPATH/RUNPATH/$ORIGIN/soname branches and lint's hardening
# branches (parse_elf_info sat at ~10% without them). Bare `clang` (NOT $CC/$CFLAGS) keeps them
# small, clean ELFs rather than sanitizer-instrumented ones.
elf_seed="$(mktemp -d)"
cp /usr/bin/id "$elf_seed/real-id" # real dynamic exec: interpreter + DT_NEEDED + versioned sonames
printf 'int main(void){return 0;}\n' > "$elf_seed/s.c"
clang -Wl,--disable-new-dtags,-rpath,/opt/lib     -o "$elf_seed/elf-rpath"          "$elf_seed/s.c" # RPATH
# shellcheck disable=SC2016 # $ORIGIN is a literal ELF rpath token, not a shell expansion
clang -Wl,--enable-new-dtags,-rpath,'$ORIGIN/lib' -o "$elf_seed/elf-runpath-origin" "$elf_seed/s.c" # RUNPATH + $ORIGIN
clang -shared -fPIC -Wl,-soname,libseed.so.1      -o "$elf_seed/elf-shared.so"      "$elf_seed/s.c" # ET_DYN + soname
clang -static-pie                                 -o "$elf_seed/elf-static-pie"     "$elf_seed/s.c" # static PIE: no INTERP
clang -Wl,-z,relro,-z,now                         -o "$elf_seed/elf-full-relro"     "$elf_seed/s.c" # PT_GNU_RELRO + BIND_NOW -> lint's Relro::Full
# musl-shaped ELFs: only PT_INTERP changes, so no musl toolchain is needed. In parse_elf_info the
# first reaches is_musl, uses_libc and the x86_64 pass of ensure_packable_musl. The second names
# another arch in its loader than its own, so ensure_packable_musl refuses it. The third is the second
# with the e_machine of aarch64, which passes.
clang -Wl,--dynamic-linker=/lib/ld-musl-x86_64.so.1  -o "$elf_seed/elf-musl-x86_64"  "$elf_seed/s.c" # musl PT_INTERP
clang -Wl,--dynamic-linker=/lib/ld-musl-aarch64.so.1 -o "$elf_seed/elf-musl-mixed" "$elf_seed/s.c" # musl loader of another arch
cp "$elf_seed/elf-musl-mixed" "$elf_seed/elf-musl-aarch64"
printf '\267' | dd of="$elf_seed/elf-musl-aarch64" bs=1 seek=18 conv=notrunc status=none # EM_AARCH64
rm -f "$elf_seed/s.c"
# Only headers, with NUL for each space: a PT_GNU_RELRO entry of one page, then an empty one, which decides.
printf '\177ELF\2\1\1%9s\3%15s@%21s8 \2%7sR\345td%13s0%23s\20%14sR\345td%13s0%38s' '' '' '' '' '' '' '' '' '' |
  tr ' ' '\0' > "$elf_seed/elf-two-relro"
put() { printf '%b' "$2" | dd of="$elf_seed/$name" bs=1 seek="$(($1))" conv=notrunc status=none; }
# A static program with only a PT_GNU_RELRO entry of one page and glibc's ABI tag, which decides if 3.0
# reports RELRO.
name="elf-static-note"
truncate -s 196 "$elf_seed/$name"
put 0 '\177ELF\2\1\1' && put 16 '\2\0\76\0\1' && put 32 '\100' && put 52 '\100\0\70\0\2'
put 64 'R\345td' && put 105 '\20' && put 120 '\4' && put 128 '\260' && put 152 '\24'
put 176 '\4\0\0\0\4\0\0\0\1\0\0\0GNU'
# A library with a symbol whose name is in a segment with a file offset at the top of the address range.
for far in '\0\360' '\0\340' '\377\377'; do
  name="elf-far-segment-${far//\\/}"
  truncate -s 4096 "$elf_seed/$name"
  put 0 '\177ELF\2\1\1' && put 16 '\3\0\76\0\1' && put 32 '\100' && put 52 '\100\0\70\0\3'
  put 64 '\1\0\0\0\4' && put 97 '\20' && put 105 '\20' && put 113 '\20'                                 # PT_LOAD, all of the file
  put 120 '\1\0\0\0\4' && put 128 "$far\377\377\377\377\377\377" && put 138 '\2'                       # PT_LOAD at the top
  put 153 '\20' && put 161 '\20' && put 169 '\20'
  put 176 '\2\0\0\0\4' && put 185 '\3' && put 193 '\3' && put 208 '\140' && put 216 '\140'               # PT_DYNAMIC
  put 768 '\5' && put 777 '\4' && put 784 '\12' && put 792 '\20' && put 800 '\6' && put 809 '\5'          # DT_STRTAB, STRSZ, SYMTAB
  put 816 '\13' && put 824 '\30' && put 832 '\4' && put 841 '\6'                                        # DT_SYMENT, DT_HASH
  put 1024 '\0abc\0defg\0hijkl' && put 1304 '\200\13\2\0\22' && put 1536 '\1\0\0\0\2'
done

# An OCI-archive seed for the raw `unpack` parser: a real layout whose blob digests match, so
# mutation explores the tar/gzip/index/manifest paths from a valid base instead of bouncing off
# the outer parse. Built with coreutils (sha256sum/tar/gzip), so it needs no scratchsmith binary
# at fuzz-build time. Verified locally: `scratchsmith unpack` accepts it.
oci_seed="$(mktemp -d)"
oci="$(mktemp -d)"
mkdir -p "$oci/blobs/sha256"
layer_tar="$(mktemp)"
tar -cf "$layer_tar" -C "$elf_seed" real-id
gzip -n -c "$layer_tar" > "$oci/layer.gz"
ldig="$(sha256sum "$oci/layer.gz" | cut -d' ' -f1)"
mv "$oci/layer.gz" "$oci/blobs/sha256/$ldig"
printf '{}' > "$oci/cfg"
cdig="$(sha256sum "$oci/cfg" | cut -d' ' -f1)"
mv "$oci/cfg" "$oci/blobs/sha256/$cdig"
mfst="$(printf '{"config":{"digest":"sha256:%s"},"layers":[{"mediaType":"application/vnd.oci.image.layer.v1.tar+gzip","digest":"sha256:%s"}]}' "$cdig" "$ldig")"
printf '%s' "$mfst" > "$oci/mfst"
mdig="$(sha256sum "$oci/mfst" | cut -d' ' -f1)"
mv "$oci/mfst" "$oci/blobs/sha256/$mdig"
printf '{"manifests":[{"digest":"sha256:%s"}]}' "$mdig" > "$oci/index.json"
printf '{"imageLayoutVersion":"1.0.0"}' > "$oci/oci-layout"
( cd "$oci" && tar -cf "$oci_seed/app.oci.tar" oci-layout index.json blobs )
rm -f "$layer_tar"

# JSON seeds for registry_parse: a valid child manifest, config blob, token response, an
# index with no mediaType (the manifest-kind reader's other branch), an index of one image and its
# attestation manifest, an index and a manifest that `--sysroot-image` can pull, cosign's list with an
# attestation and a signature, and a provenance statement, so mutation reaches each field (mediaType/config.digest,
# architecture/os/variant, token/access_token, manifests, critical.type) from valid JSON
# instead of bouncing off the outer serde parse.
json_seed="$(mktemp -d)"
zero="0000000000000000000000000000000000000000000000000000000000000000"
printf '{"mediaType":"application/vnd.oci.image.manifest.v1+json","config":{"digest":"sha256:%s"}}' "$zero" > "$json_seed/manifest.json"
printf '{"architecture":"amd64","os":"linux","variant":"v8"}' > "$json_seed/config.json"
printf '{"token":"t","access_token":"a"}' > "$json_seed/token.json"
printf '{"schemaVersion":2,"manifests":[]}' > "$json_seed/index.json"
one="$(printf '1%.0s' $(seq 64))"
oci_type='"mediaType":"application/vnd.oci.image'
printf '{%s.index.v1+json","manifests":[{%s.manifest.v1+json","digest":"sha256:%s","size":1,"platform":{"architecture":"amd64","os":"linux"}},{%s.manifest.v1+json","digest":"sha256:%s","size":1,"annotations":{"vnd.docker.reference.digest":"sha256:%s","vnd.docker.reference.type":"attestation-manifest"},"platform":{"architecture":"unknown","os":"unknown"}}]}' \
  "$oci_type" "$oci_type" "$zero" "$oci_type" "$one" "$zero" > "$json_seed/one-image.json"
printf '{"manifests":[{"digest":"sha256:%s","size":9,"platform":{"os":"linux","architecture":"amd64"}}]}' "$zero" > "$json_seed/pull-index.json"
printf '{"config":{"digest":"sha256:%s","size":9},"layers":[{"mediaType":"application/vnd.oci.image.layer.v1.tar+gzip","digest":"sha256:%s","size":9}]}' "$zero" "$zero" > "$json_seed/pull-manifest.json"
printf '[{"critical":{"type":"https://slsa.dev/provenance/v1"}},{"critical":{"type":"cosign container image signature"}}]' > "$json_seed/cosign.json"
page="https://schubydoo.github.io/scratchsmith/latest/provenance/"
printf '{"predicateType":"https://slsa.dev/provenance/v1","predicate":{"buildDefinition":{"buildType":"%s#github-v1","externalParameters":{"source":"o/r@v1"},"resolvedDependencies":[{"name":"source","digest":{"sha256":"%s"}}]},"runDetails":{"builder":{"id":"%s#local-v1"}}}}' \
  "$page" "$zero" "$page" > "$json_seed/provenance.json"

# An rpm header seed for rpm_headers: the 8-byte magic, an entry count of 4, a data length of
# 8, four STRING index entries (NAME 1000, VERSION 1001, RELEASE 1002, ARCH 1022, each
# tag/type/offset/count as big-endian 32-bit), then the data "a", "1", "1", "x". Without it
# every input bounces off the magic check.
rpm_seed="$(mktemp -d)"
{
  printf '\216\255\350\001\000\000\000\000\000\000\000\004\000\000\000\010'
  printf '\000\000\003\350\000\000\000\006\000\000\000\000\000\000\000\001'
  printf '\000\000\003\351\000\000\000\006\000\000\000\002\000\000\000\001'
  printf '\000\000\003\352\000\000\000\006\000\000\000\004\000\000\000\001'
  printf '\000\000\003\376\000\000\000\006\000\000\000\006\000\000\000\001'
  printf 'a\0001\0001\000x\000'
} > "$rpm_seed/header.bin"

# Text seeds for rpm_rows: two owner rows, one with an epoch, and rpm's "no owner" line.
rows_seed="$(mktemp -d)"
printf 'glibc\t0\t2.43\t9.fc44\tx86_64\tglibc-2.43-9.fc44.src.rpm\nopenssl-libs\t1\t3.5.4\t1.fc44\tx86_64\topenssl-3.5.4-1.fc44.src.rpm\n' > "$rows_seed/rows.txt"
printf 'file /opt/app is not owned by any package\n' > "$rows_seed/no-owner.txt"

# Text seeds for dpkg_output, one per `dpkg-query` mode that the readers take: `-S` owner rows
# with a diversion, `-W` rows (five fields, and the two-field status form), and one `-s`
# stanza. Without them the engine has to find the row shapes one byte at a time.
dpkg_seed="$(mktemp -d)"
printf 'diversion by dash from: /bin/sh\ndiversion by dash to: /bin/sh.distrib\ndash: /bin/sh\nlibc6:amd64, libc6:i386: /usr/lib/os-release\n' > "$dpkg_seed/search.txt"
printf 'libc6:amd64\tlibc6\t2.41-12\tamd64\tglibc\nlibc6:amd64\tinstalled\n' > "$dpkg_seed/show.txt"
printf 'Package: libc6\nStatus: install ok installed\nArchitecture: amd64\nVersion: 2.41-12\n\nPackage: libc6\nArchitecture: i386\n' > "$dpkg_seed/status.txt"

# Text seed for apk_installed: two packages as apk writes them, one with no file.
apk_seed="$(mktemp -d)"
printf 'C:Q1VPLhJlEs16glt3PVwsn8AmZb1OI=\nP:musl\nV:1.2.6-r7\nA:x86_64\nT:the musl c library\no:musl\np:so:libc.musl-x86_64.so.1=1\nF:lib\nM:0:0:755\nR:ld-musl-x86_64.so.1\na:0:0:755\nZ:Q1tmzMaXvIXZYwekoH7SBdBqOeLdQ=\n\nP:a\nV:1\nA:noarch\n\n' > "$apk_seed/installed.txt"

# Text seeds for source_spec: a module root at a tag, a major-version package at a pre-release,
# and a pseudo-version, so the engine starts past the package checks and into the version rule.
spec_seed="$(mktemp -d)"
printf 'github.com/owner/repo@v1.2.3' > "$spec_seed/tag.txt"
printf 'github.com/owner/repo/v2/cmd/tool@v2.0.0-rc.1' > "$spec_seed/prerelease.txt"
printf 'golang.org/x/example/hello@v0.0.0-20250915201037-7f05d217867b' > "$spec_seed/pseudo.txt"

# Text seeds for go_build_info: `go version -m` of a program from a tagged module with a hash and
# dependencies, one of them replaced, and of one built from a checkout, with no hash.
go_seed="$(mktemp -d)"
printf '/tmp/b/hello: go1.24.7\n\tpath\tex.com/m/cmd/hello\n\tmod\tex.com/m\tv1.2.3\th1:+gZE=\n\tdep\tgolang.org/x/text\tv0.1.0\n\t=>\tex.com/text\tv0.1.1\th1:x=\n\tdep\tgolang.org/x/sys\tv0.2.0\th1:y=\n\tbuild\t-trimpath=true\n' > "$go_seed/tagged.txt"
printf '/b: go1.24.7\n\tpath\tex.com/m\n\tmod\tex.com/m\t(devel)\t\n' > "$go_seed/devel.txt"

# Text seeds for bearer_realm: a registry's Bearer challenge, a Basic challenge before a Bearer
# one in one line, and forms.txt, with a key in capitals, spaces around "=" and an escaped quote,
# so the engine starts with both parsers finding the realm.
auth_seed="$(mktemp -d)"
printf 'Bearer realm="https://ghcr.io/token",service="ghcr.io",scope="repository:o/i:pull"' > "$auth_seed/bearer.txt"
printf 'Basic realm="registry", Bearer realm="https://auth.example/token",service="example"' > "$auth_seed/basic-bearer.txt"
printf 'Bearer REALM = tok, realm="a\\"b",Service = "s"' > "$auth_seed/forms.txt" # key case, spaces, escape

# Text seeds for github_spec: NULs split the source, the release file, the program in it, the hash,
# the signer's pattern and the bundle. A file that is the program itself, an archive with a hash, a
# tag with a slash, and a file with a signer.
github_spec_seed="$(mktemp -d)"
printf 'owner/repo@v1.2.3\000tool-linux-amd64' > "$github_spec_seed/raw.bin"
printf 'owner/repo@v1.2.3\000tool.tar.gz\000./tool-1.2.3/bin/tool\000sha256:%s' "$zero" > "$github_spec_seed/archive.bin"
printf 'owner/repo@tool/v1.2.3\000tool.tgz' > "$github_spec_seed/slash-tag.bin"
printf 'owner/repo@v1.2.3\000tool\000\000\000^https://github\\.com/owner/repo/\000tool.sigstore.json' > "$github_spec_seed/signer.bin"

# JSON seeds for github_release: a release with the file `tool` that the target asks for, and one
# with other files, which reaches the error that lists them.
release_seed="$(mktemp -d)"
printf '{"tag_name":"v1.2.3","html_url":"https://github.com/owner/repo/releases/tag/v1.2.3","assets":[{"id":7,"name":"tool","size":1}]}' > "$release_seed/tool.json"
printf '{"tag_name":"v1.2.3","assets":[{"id":7,"name":"a.tar.gz","size":1,"digest":"sha256:%s"},{"id":8,"name":"b.txt","size":2,"digest":null}]}' "$zero" > "$release_seed/others.json"

# JSON seeds for github_bundle: a signature of a file, an attestation, and cosign's older form.
bundle_seed="$(mktemp -d)"
printf '{"mediaType":"application/vnd.dev.sigstore.bundle.v0.3+json","verificationMaterial":{"certificate":{"rawBytes":"AA=="}},"messageSignature":{"messageDigest":{"algorithm":"SHA2_256","digest":"AA=="},"signature":"AA=="}}' > "$bundle_seed/signature.json"
printf '{"mediaType":"application/vnd.dev.sigstore.bundle.v0.3+json","verificationMaterial":{},"dsseEnvelope":{"payload":"AA==","payloadType":"application/vnd.in-toto+json","signatures":[{"sig":"AA=="}]}}' > "$bundle_seed/attestation.json"
printf '{"base64Signature":"AA==","cert":"AA==","rekorBundle":{}}' > "$bundle_seed/older.json"

# Seeds for github_attestations: a byte that picks the form, then the API's list, the JSON of a bundle, and
# the statement in one.
attestations_seed="$(mktemp -d)"
printf '\000{"attestations":[{"bundle_url":"https://a.blob.core.windows.net/b/1.json.sn?sig=c","bundle":null}]}' > "$attestations_seed/list.bin"
printf '\002{"mediaType":"application/vnd.dev.sigstore.bundle.v0.3+json","verificationMaterial":{"tlogEntries":[{}]},"dsseEnvelope":{"payload":"%s","payloadType":"application/vnd.in-toto+json","signatures":[{"sig":"AA=="}]}}' "$(printf '{"predicateType":"https://slsa.dev/provenance/v1"}' | base64 -w0)" > "$attestations_seed/bundle.bin"
printf '\003{"_type":"https://in-toto.io/Statement/v1","predicateType":"https://slsa.dev/provenance/v1"}' > "$attestations_seed/statement.bin"

# Text seeds for registry_text: NULs split the text before a URL, the URL and the text after it. A
# JSON answer, and reqwest's error with a port and a user.
text_seed="$(mktemp -d)"
printf '{"see":\000https://s3.example/b/k?X-Amz-Date=1&a=b,c\000,"code":403}' > "$text_seed/json.bin"
printf 'error for url (\000http://u:p@127.0.0.1:5000/v2/#top\000): refused?' > "$text_seed/reqwest.bin"

# Text seeds for trace_log: four bytes for the chunk sizes, then a log with a lost file of the image, and
# one with a failed update of grype's database and a crash.
trace_seed="$(mktemp -d)"
printf '\007\001\100\377[0000] DEBUG config:\n  key: x\n[0001] TRACE error=write /t/.tmpAb/syft-1/c/archive-a.jar: no space left on device location=/app/a.jar\n' > "$trace_seed/image-file.bin"
printf '\100\100\100\100[0000]  WARN error=write /t/.tmpAb/getter1/archive: no space left on device\npanic: x\n' > "$trace_seed/database.bin"

# Text seeds for grype_config: a byte that picks YAML, JSON or TOML, then a file that sets the key.
config_seed="$(mktemp -d)"
printf '\000# why\n---\nonly-fixed: true\nfail-on-severity: "high" # why\ndb:\n  a: b\n' > "$config_seed/yaml.bin"
printf '\001{"db":{"a":"b"},"fail-on-severity":"low"}' > "$config_seed/json.bin"
printf "\\002fail-on-severity = 'medium'\\n[db]\\na = 'b'\\n" > "$config_seed/toml.bin"

# Map each target to its seed set (empty = no seed), zip, and stage in $OUT.
seed_dir_for() {
  case "$1" in
  parse_elf_info | glibc_versions | analyze_hardening) printf '%s' "$elf_seed" ;;
  unpack) printf '%s' "$oci_seed" ;;
  registry_parse | workflow_commands) printf '%s' "$json_seed" ;;
  rpm_headers) printf '%s' "$rpm_seed" ;;
  rpm_rows) printf '%s' "$rows_seed" ;;
  dpkg_output) printf '%s' "$dpkg_seed" ;;
  apk_installed) printf '%s' "$apk_seed" ;;
  source_spec) printf '%s' "$spec_seed" ;;
  go_build_info) printf '%s' "$go_seed" ;;
  bearer_realm) printf '%s' "$auth_seed" ;;
  github_spec) printf '%s' "$github_spec_seed" ;;
  github_release) printf '%s' "$release_seed" ;;
  github_bundle) printf '%s' "$bundle_seed" ;;
  github_attestations) printf '%s' "$attestations_seed" ;;
  registry_text) printf '%s' "$text_seed" ;;
  trace_log) printf '%s' "$trace_seed" ;;
  grype_config) printf '%s' "$config_seed" ;;
  *) printf '' ;;
  esac
}
for f in fuzz/fuzz_targets/*.rs; do
  target="$(basename "${f%.*}")"
  src="$(seed_dir_for "$target")"
  [ -n "$src" ] || continue
  dest="$OUT/${target}_seed_corpus.zip"
  rm -f "$dest" # zip appends; keep it idempotent if $OUT is reused
  ( cd "$src" && zip -q -r "$dest" . )
done
rm -rf "$elf_seed" "$oci_seed" "$oci" "$json_seed" "$rpm_seed" "$rows_seed" "$dpkg_seed" "$apk_seed" "$spec_seed" "$go_seed" "$auth_seed" "$github_spec_seed" "$release_seed" "$bundle_seed" "$attestations_seed" "$text_seed" "$trace_seed" "$config_seed"
