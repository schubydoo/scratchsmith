#!/bin/sh
# The Alpine CI job's in-container half (plan 025, slice 4), on x86_64 in ci.yml and on arm64 in
# arm64.yml. Run it inside the ALPINE image of ci.yml with the static musl scratchsmith:
#
#   scripts/alpine-musl-check.sh <scratchsmith> <out-dir>
#
# 1. The musl oracle: for each dynamic program in /bin, /sbin, /usr/bin and /usr/sbin (one
#    with a PT_INTERP, read with readelf), `scratchsmith graph` must resolve exactly the files
#    that musl's own loader lists (`ld-musl-<arch>.so.1 --list`). This is the musl twin of
#    tests/differential.rs, and the main guard against a wrong musl rule: a wrong rule gives an
#    image that exits 127 while `pack` exits 0.
# 2. `pack --ca-certs /usr/bin/curl --oci-archive <out-dir>/curl.tar`, with a `libc` of "musl".
#    The runner then loads and runs the archive, where Docker is, and makes one HTTPS request
#    with it, which needs the CA bundle at Alpine's /etc/ssl/cert.pem.
# 3. `pack --oci-archive <out-dir>/static.tar <scratchsmith>`: a static program, packed where
#    /sbin/ldconfig is Alpine's stub, which writes no cache. A static program has no loader,
#    so the pack must not run it (TASK-302). The runner runs the archive's `--version`.
# 4. `pack go`, with Alpine's Go, of a module served by a file proxy (no network, so GOSUMDB is
#    off): the default build, which is static, to <out-dir>/hello.tar, and with `--cgo`, which
#    on Alpine is a dynamic musl program, to <out-dir>/hellocgo.tar (TASK-304). The runner runs
#    both.
# 5. `pack --strip` with a 200 KB environment runs strip once, not once per file: the budget for
#    one call comes from the stack limit, not from musl's sysconf, which always says 128 KiB.
# 6. `pack --init` with a dynamic tini that finds a library by its own RUNPATH: it starts in the
#    image of a static program (TASK-1226).
set -eu

bin=${1:?usage: alpine-musl-check.sh <scratchsmith> <out-dir>}
out=${2:?usage: alpine-musl-check.sh <scratchsmith> <out-dir>}
loader=/lib/ld-musl-$(uname -m).so.1

# binutils for readelf: the check reads each PT_INTERP itself, not from scratchsmith.
# go, gcc and musl-dev for the `pack go` cases, zip for their module.
apk add --no-cache binutils curl jq go gcc musl-dev zip >/dev/null

# Real paths, one per line, sorted: what musl's loader maps for "$1", the loader included.
# Its first line names the loader alone; every other line is `name => path (address)`.
oracle() {
    "$loader" --list "$1" 2>&1 | awk '
        $2 == "=>" { print $3; next }
        NR == 1 { print $1 }
    ' | while read -r path; do realpath "$path"; done | sort -u
}

# The same set from `scratchsmith graph`: every node but the root, plus the loader.
graphed() {
    printf '%s\n' "$1" | jq -r '(.nodes[1:][].id), (.interpreter // empty)' |
        while read -r path; do realpath "$path"; done | sort -u
}

checked=0
failed=0
seen=$(mktemp)
for f in /bin/* /sbin/* /usr/bin/* /usr/sbin/*; do
    # busybox applets are links to one file: check each real file once.
    [ -f "$f" ] || continue
    real=$(realpath "$f")
    if grep -qxF "$real" "$seen"; then continue; fi
    printf '%s\n' "$real" >>"$seen"
    # An ELF only. A script has no loader to ask.
    [ "$(head -c 4 "$real" | od -An -c | tr -d ' ')" = '177ELF' ] || continue
    # A static program has no loader, and nothing to compare. Decide that from the ELF, not
    # from scratchsmith: a resolver that wrongly calls a dynamic program static must fail here.
    interp=$(readelf -lW "$real" 2>/dev/null |
        sed -n 's/.*\[Requesting program interpreter: \(.*\)\]$/\1/p')
    [ -n "$interp" ] || continue
    checked=$((checked + 1))
    json=$("$bin" graph --format json "$real" 2>/dev/null) || {
        echo "FAIL $real: scratchsmith graph exited non-zero"
        "$bin" graph "$real" || true
        failed=$((failed + 1))
        continue
    }
    if [ -z "$(printf '%s\n' "$json" | jq -r '.interpreter // empty')" ]; then
        echo "FAIL $real: PT_INTERP is $interp, but scratchsmith graph reports no interpreter"
        failed=$((failed + 1))
        continue
    fi
    libc=$(printf '%s\n' "$json" | jq -r '.libc')
    missing=$(printf '%s\n' "$json" | jq -r '.missing | join(" ")')
    want=$(oracle "$real")
    got=$(graphed "$json")
    if [ "$libc" != musl ] || [ -n "$missing" ] || [ "$want" != "$got" ]; then
        echo "FAIL $real: libc=$libc missing=[$missing]"
        echo "  musl --list: $(echo "$want" | tr '\n' ' ')"
        echo "  graph:       $(echo "$got" | tr '\n' ' ')"
        failed=$((failed + 1))
    fi
done
rm -f "$seen"
echo "musl oracle: $checked dynamic programs checked, $failed failed"
# Alpine's base has a handful of dynamic programs, and curl and binutils add more. Zero
# checked means the walk found none, which is a broken check, not a pass.
[ "$checked" -gt 0 ] || { echo "the oracle checked no program"; exit 1; }
[ "$failed" -eq 0 ]

report=$("$bin" pack --format json --ca-certs --oci-archive "$out/curl.tar" /usr/bin/curl)
printf '%s\n' "$report" | jq -e --arg loader "$loader" '.libc == "musl" and .interpreter == $loader' >/dev/null || {
    echo "the curl pack did not report musl: $report"
    exit 1
}
echo "packed /usr/bin/curl into $out/curl.tar"

# scratchsmith itself is a static musl program, so it is the static case at hand.
report=$("$bin" pack --format json --oci-archive "$out/static.tar" "$bin")
printf '%s\n' "$report" | jq -e '.interpreter == null' >/dev/null || {
    echo "the static pack reported an interpreter: $report"
    exit 1
}
echo "packed the static $bin into $out/static.tar"

# A module as the Go proxy protocol serves it, from files, like tests/pack_go.rs: hello prints
# a greeting, and hellocgo calls a C function, so it builds only with cgo on.
proxy=$(mktemp -d)
src=$(mktemp -d)
mod=$src/example.com/hello@v1.0.0
mkdir -p "$mod/hellocgo" "$proxy/example.com/hello/@v"
printf 'module example.com/hello\n\ngo 1.21\n' >"$mod/go.mod"
printf 'package main\n\nimport "fmt"\n\nfunc main() { fmt.Println("hello from go") }\n' >"$mod/main.go"
printf 'package main\n\n// int answer(void) { return 42; }\nimport "C"\n\nimport "fmt"\n\nfunc main() { fmt.Println("cgo says", C.answer()) }\n' >"$mod/hellocgo/main.go"
(cd "$src" && zip -qr "$proxy/example.com/hello/@v/v1.0.0.zip" example.com/hello@v1.0.0)
cp "$mod/go.mod" "$proxy/example.com/hello/@v/v1.0.0.mod"
printf '{"Version":"v1.0.0","Time":"2024-01-01T00:00:00Z"}' >"$proxy/example.com/hello/@v/v1.0.0.info"
printf 'v1.0.0\n' >"$proxy/example.com/hello/@v/list"
GOMODCACHE=$(mktemp -d)
export GOPROXY="file://$proxy" GOSUMDB=off GOMODCACHE

report=$("$bin" pack go example.com/hello@v1.0.0 --format json --oci-archive "$out/hello.tar")
printf '%s\n' "$report" | jq -e '.interpreter == null and .source.ecosystem == "go"' >/dev/null || {
    echo "the default pack go was not a static Go program: $report"
    exit 1
}
echo "packed the default pack go program into $out/hello.tar"

report=$("$bin" pack go example.com/hello/hellocgo@v1.0.0 --cgo --format json --oci-archive "$out/hellocgo.tar")
printf '%s\n' "$report" | jq -e --arg loader "$loader" '.libc == "musl" and .interpreter == $loader' >/dev/null || {
    echo "the pack go --cgo program did not report musl: $report"
    exit 1
}
echo "packed the pack go --cgo program into $out/hellocgo.tar"

# A strip that only logs its call. Two variables, because one string over 128 KiB fails any exec.
fake=$(mktemp -d)
printf '#!/bin/sh\necho "$#" >>"%s/calls"\n' "$fake" >"$fake/strip"
chmod +x "$fake/strip"
pad=$(head -c 100000 /dev/zero | tr '\0' x)
PAD1=$pad PAD2=$pad PATH="$fake:$PATH" "$bin" pack --strip --no-build --output "$fake/rootfs" /usr/bin/curl >/dev/null
calls=$(wc -l <"$fake/calls")
files=$(($(head -n 1 "$fake/calls") - 1))
if [ "$calls" -ne 1 ] || [ "$files" -lt 2 ]; then
    echo "pack --strip with a large environment ran strip $calls times, $files files in the first"
    exit 1
fi
echo "pack --strip with a large environment ran strip once for $files files"

# Any program serves as tini here: this one exits with the 7 of its library.
own=$(mktemp -d)
echo 'int own(void) { return 7; }' >"$own/own.c"
echo 'int own(void); int main(void) { return own(); }' >"$own/tini.c"
gcc -shared -fPIC -Wl,-soname,libown.so -o "$own/libown.so" "$own/own.c"
gcc -o /usr/bin/tini "$own/tini.c" "$own/libown.so" -Wl,-rpath,"$own"
"$bin" pack --init --no-build --output "$own/rootfs" "$bin" >/dev/null
code=0
chroot "$own/rootfs" /tini || code=$?
if [ "$code" -ne 7 ]; then
    echo "a tini with a RUNPATH exited $code in the image, not 7"
    exit 1
fi
echo "pack --init with a tini that has a RUNPATH starts it in the image"
