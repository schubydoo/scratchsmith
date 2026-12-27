#!/usr/bin/env bash
# The scripted session asciinema records. Types each command behind a prompt at
# human speed, pauses so the output can be read, then runs it. It packs a program
# that every Linux host has, then shows the size of the image next to Debian's slim
# image, which has the same program. The sizes come second, so that they show early and
# are still on the screen in the final frame. `| cat` drops the legend that Docker 29
# draws above the table on a terminal.
#
# Pacing knobs (seconds): CHAR = per step of STEP characters (each step is a frame of
# the SVG, so a smaller STEP makes a larger file), PRE = pause after typing before
# running, POST = pause after the command's output so it can be read. Bump these
# to slow the cast down; keep record.sh's --idle-time-limit >= POST plus the
# final 2.5, or the last pause is clipped.
set -euo pipefail

PROMPT='\033[1;32m$\033[0m '
STEP=4
CHAR=0.08
PRE=0.4
POST=1.8

type_cmd() {
    local line=$1 i
    printf '%b' "$PROMPT"
    for ((i = 0; i < ${#line}; i += STEP)); do
        printf '%s' "${line:i:STEP}"
        sleep "$CHAR"
    done
    printf '\n'
}

demo() {
    type_cmd "$1"
    sleep "$PRE"
    bash -c "$1"
    printf '\n'
    sleep "$POST"
}

demo 'scratchsmith pack --sbom /usr/bin/id'
demo 'docker images -f reference=debian:trixie-slim -f reference=scratchsmith/id | cat'
demo 'docker run --rm scratchsmith/id:packed'
demo 'scratchsmith lint /usr/bin/id'

# Hold on the final frame so the sizes, the run and the lint stay readable before the
# SVG loops back to the start. asciinema timestamps terminal OUTPUT, not sleeps, so a
# write must follow the pause or the hold never lands. No fresh prompt here: once the
# screen has scrolled, svg-term cuts off the last row.
sleep 2.5
printf ' \b'
