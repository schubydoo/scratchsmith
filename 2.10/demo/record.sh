#!/usr/bin/env bash
# Re-record the README demo. Requires: docker, syft, asciinema, svg-term
# (npm i -g svg-term-cli@2) and a release build of scratchsmith (cargo build --release).
# Record on Debian 13 (trixie), so that the base image has the same `id` as the host,
# with Docker 29 or later and its containerd image store: the README names its DISK USAGE.
#
#   docs/demo/record.sh
#
# Produces docs/demo/scratchsmith.svg — the animated SVG embedded in the README.
set -euo pipefail

here="$(cd "$(dirname "$0")" && pwd)"
root="$(cd "$here/../.." && pwd)"

base=debian:trixie-slim
packed=scratchsmith/id:packed
remove=("$packed")

work="$(mktemp -d)"
cleanup() {
    rm -rf "$work"
    docker image rm "${remove[@]}" >/dev/null 2>&1 || true
}
trap cleanup EXIT

cp "$here/play.sh" "$work/play.sh"
cp "$root/target/release/scratchsmith" "$work/scratchsmith"

# Fresh image each run, so the cast always shows the real pack, load, and run.
docker image rm "$packed" >/dev/null 2>&1 || true

# The base image for the comparison. Keep it afterwards only if it was here before.
docker image inspect "$base" >/dev/null 2>&1 || remove+=("$base")
docker pull --quiet "$base"

cast="$work/demo.cast"
( cd "$work" && PATH="$work:$PATH" \
    asciinema rec --overwrite --idle-time-limit 4.5 --cols 92 --rows 22 \
      --command "bash play.sh" "$cast" )

svg-term --in "$cast" --out "$here/scratchsmith.svg" --window --width 92 --height 22

echo "wrote $here/scratchsmith.svg"
