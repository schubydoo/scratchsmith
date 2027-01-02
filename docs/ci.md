# CI and automation

- On GitHub, start with the [GitHub Action](github-action.md).
- For GitLab CI, Jenkins and others, see [Other CI systems](#other-ci-systems-gitlab-ci-jenkins).
- To fail a job on a vulnerability, a library or a size, see
  [Security gates in CI](check-image.md#security-gates-in-ci).
- For a pack after each build on your own machine, see
  [Pack again on every change](#pack-again-on-every-change).

Some sections are closed at first. Select the title of a section to open it.

## Other CI systems (GitLab CI, Jenkins)

Scratchsmith is one program, so it can run in a CI job on Linux (amd64 or arm64). The steps are the
same in each system:

1. Pack in the image that built the program, because scratchsmith copies the libraries from there.
2. Install a fixed version of scratchsmith. The
   [releases page](https://github.com/schubydoo/scratchsmith/releases) lists the tags.
3. Write the registry login to a Docker configuration file.
4. Run `pack --push`. It needs no Docker daemon.

### GitLab CI

This job builds a program in a Debian image, packs it, and pushes it to the container registry of
the project. It runs for each tag:

```yaml
pack:
  image: debian:trixie
  rules:
    - if: $CI_COMMIT_TAG
  variables:
    SCRATCHSMITH_VERSION: v<ver>              # the newest tag on the releases page
  before_script:
    - apt-get update
    - apt-get install -y --no-install-recommends ca-certificates curl gcc libc6-dev make
    - curl -fsSLO "https://raw.githubusercontent.com/schubydoo/scratchsmith/$SCRATCHSMITH_VERSION/install.sh"
    - VERSION="$SCRATCHSMITH_VERSION" BIN_DIR=/usr/local/bin bash install.sh
  script:
    - make                                      # build ./app here
    - export DOCKER_CONFIG="$(mktemp -d)"
    - AUTH="$(printf '%s:%s' "$CI_REGISTRY_USER" "$CI_REGISTRY_PASSWORD" | base64 | tr -d '\n')"
    - printf '{"auths":{"%s":{"auth":"%s"}}}' "$CI_REGISTRY" "$AUTH" > "$DOCKER_CONFIG/config.json"
    - scratchsmith pack --push "$CI_REGISTRY_IMAGE:$CI_COMMIT_TAG" --format json ./app > report.json
  artifacts:
    paths: [report.json]
```

GitLab sets the `CI_` variables. The `CI_REGISTRY` ones are there only if the container registry is
on. The commands of this job were tested in a `debian:trixie` container with a test registry, not on
a GitLab runner.

- To use your own job image, it needs `bash`, `curl`, CA certificates, `tar`, `gzip`, `sha256sum` and
  `base64`, `ldconfig` for a glibc program, and the libraries of your program. GitLab itself needs a
  shell and `grep` in it.
- `--sbom` needs `syft` in the job image, and `--scan` needs `grype`.
- If the login file is missing, `pack` goes on with no login and no warning. If the file cannot be read or is
  not valid JSON, it warns and goes on. A registry that needs a login then refuses the push with the code `401`.
- For a registry whose certificate comes from a private CA, set `SSL_CERT_FILE` to a file with that CA and
  the public ones. `cosign` and `crane` read it too. See [Registry connections](reference.md#registry-connections).

#### Sign the image on gitlab.com

This section is for gitlab.com. On your own GitLab server, push without `--sign`, or
[sign with your own key](#sign-with-your-own-key).

cosign can sign with a token that GitLab gives to the job, so you need no key. By default, cosign records the
signature in Sigstore's public log, and the entry names your project, also a private one. Make three changes to the
job:

1. Add `cosign` to the `apt-get install` line. `install.sh` then also checks the signature of the
   scratchsmith release. Without cosign, it checks only the SHA-256.
2. Add the token:

    ```yaml
      id_tokens:
        SIGSTORE_ID_TOKEN:
          aud: sigstore
    ```

3. Add `--sign` to the `pack` command. The field `signed` in `report.json` then holds the image with
   its digest.

If the signing fails, the tag is already in the registry. To add it only after the signature, replace the
`pack` line of the job with these two:

```yaml
    - scratchsmith pack --push "$CI_REGISTRY_IMAGE" --push-untagged --sign --format json ./app > report.json
    - crane tag "$(jq -r .signed report.json)" "$CI_COMMIT_TAG"
```

They need `jq` and `crane`. [The Jenkins section](#jenkins-and-others) has the commands that install both.

To check the signature, name the project, the CI file and the tag. The machine that checks needs cosign 2.6.3 or
newer, or for cosign 3, [3.1.6 or later](verifying.md#verifying-releases):

```sh
scratchsmith verify registry.gitlab.com/you/app@sha256:... \
  --certificate-identity 'https://gitlab.com/you/app//.gitlab-ci.yml@refs/tags/v1.0.0' \
  --certificate-oidc-issuer https://gitlab.com
```

The two slashes before `.gitlab-ci.yml` are correct.

The signed job, and the form that adds the tag last, were not tested. The token and the identity come from
[GitLab's page on Sigstore](https://docs.gitlab.com/ci/yaml/signing_examples/). The
job must be in the CI file of the project itself: GitLab does not support this for Auto DevOps, a CI file
from another repository or a child pipeline.

### Jenkins and others

This script does all steps in a shell on Linux. It signs with [your own key](#sign-with-your-own-key), because
many systems do not give a job the identity token that signing without a key needs. It pushes the image with
no tag, signs it, and adds the tag last. So a failed signature leaves no tag. The script calls `cosign`
itself. `--sign` with `COSIGN_KEY` works too, as the next section shows.

First install the tools, for example in the Dockerfile of your agent image. Debian has no package for `crane`,
which adds the tag. As root in `debian:trixie`:

```sh
apt-get update
apt-get install -y --no-install-recommends ca-certificates curl gcc libc6-dev make jq cosign
CRANE_VERSION=vX.Y.Z    # the newest tag on github.com/google/go-containerregistry/releases
base="https://github.com/google/go-containerregistry/releases/download/$CRANE_VERSION"
file=go-containerregistry_Linux_x86_64.tar.gz    # on arm64: go-containerregistry_Linux_arm64.tar.gz
curl -fsSLO "$base/$file"
curl -fsSLO "$base/checksums.txt"
sha256sum --ignore-missing --strict -c checksums.txt && tar -xzf "$file" -C /usr/local/bin crane
```

Another job image also needs the tools that the [GitLab section](#gitlab-ci) lists. Then run the script:

```sh
set -eu
set +x    # Jenkins prints each command, and some of them hold the login
# Set these in the job:
#   SCRATCHSMITH_VERSION=v<ver>           the newest tag on the releases page
#   REGISTRY=registry.example.com
#   IMAGE=registry.example.com/you/app    with no tag
#   TAG=v1.0.0
# Take these from the credentials store:
#   REGISTRY_USER, REGISTRY_PASSWORD, SIGNING_KEY (the path of the key file), COSIGN_PASSWORD

curl -fsSLO "https://raw.githubusercontent.com/schubydoo/scratchsmith/$SCRATCHSMITH_VERSION/install.sh"
VERSION="$SCRATCHSMITH_VERSION" BIN_DIR="$PWD/bin" bash install.sh
export PATH="$PWD/bin:$PATH"

make                                      # build ./app here

DOCKER_CONFIG="$(mktemp -d)"
export DOCKER_CONFIG
trap 'rm -rf "${DOCKER_CONFIG:?}"' EXIT
trap 'exit 1' HUP INT TERM    # without this, dash leaves the login behind if the job is aborted
AUTH="$(printf '%s:%s' "$REGISTRY_USER" "$REGISTRY_PASSWORD" | base64 | tr -d '\n')"
printf '{"auths":{"%s":{"auth":"%s"}}}' "$REGISTRY" "$AUTH" > "$DOCKER_CONFIG/config.json"

scratchsmith pack --push "$IMAGE" --push-untagged --format json ./app > report.json
image=$(jq -r .pushed report.json)
cosign sign --yes --key "$SIGNING_KEY" "$image"
crane tag "$image" "$TAG"
```

- In Jenkins, save the script as a file, such as `ci/pack.sh`. Set the first four variables in the job, and
  give the script the four secrets with `withCredentials`:

    ```groovy
    withCredentials([
      usernamePassword(credentialsId: 'registry', usernameVariable: 'REGISTRY_USER', passwordVariable: 'REGISTRY_PASSWORD'),
      file(credentialsId: 'cosign-key', variable: 'SIGNING_KEY'),
      string(credentialsId: 'cosign-password', variable: 'COSIGN_PASSWORD')
    ]) {
      sh 'sh ci/pack.sh'
    }
    ```

    Your build also sees these secrets. If it runs code that you do not trust, build in an earlier step,
    outside `withCredentials`, and remove the `make` line of the script.

- By default, cosign records the signature in Sigstore's public log.
- For Docker Hub, set `REGISTRY=https://index.docker.io/v1/` and `IMAGE=docker.io/you/app`. cosign and
  crane look for the login under that address.
- To push with no signature, replace the last four lines with
  `scratchsmith pack --push "$IMAGE:$TAG" ./app`.

The install commands were tested on amd64. The script was tested in a `debian:trixie` container with a test
registry, and with no entry in Sigstore's public log. The values for Docker Hub were tested with a local registry in its place. No
Jenkins job and no push to Docker Hub was tested.

### Sign with your own key

If you have no key, make one on your own machine:

```sh
cosign generate-key-pair
```

It asks for a password and writes two files. `cosign.key` is the secret key for the job. `cosign.pub` is for
everyone who checks the signature.

Install `cosign` in the job. Name the key file in `COSIGN_KEY`, put its password in `COSIGN_PASSWORD`, and add
`--sign`:

```sh
COSIGN_KEY=cosign.key scratchsmith pack --push registry.example.com/you/app:v1.0.0 --sign ./app
```

In GitLab, make a CI/CD variable `COSIGN_KEY` of the type File, and a masked variable `COSIGN_PASSWORD`. GitLab
sets both in the job, so the command needs no `COSIGN_KEY=`. Then change two lines of the
[GitLab job](#gitlab-ci). In `before_script`, add `cosign` to the `apt-get install` line:

```yaml
    - apt-get install -y --no-install-recommends ca-certificates curl gcc libc6-dev make cosign
```

In `script`, add `--sign` to the `pack` line:

```yaml
    - scratchsmith pack --push "$CI_REGISTRY_IMAGE:$CI_COMMIT_TAG" --sign --format json ./app > report.json
```

- Protect both variables, and protect the release tags too. Only protected branches and tags get a protected
  variable. On any other tag, the job pushes the image, and cosign tries to sign without your key:
    - In a job with no `id_tokens` entry, the signing fails after up to 10 minutes, because cosign waits for a
      Sigstore login in a browser.
    - With an `id_tokens` entry, the job can pass, but the signature is not from your key.

- Every command of the job sees both variables. So do not build code that you do not trust in it.
- Use scratchsmith v2.7.4 or later. An older `install.sh` also reads `COSIGN_KEY` and can refuse a good release.

With this command, the tag is in the registry before the signature, and it stays there if the signing fails. To
add it only after the signature, use `jq` and [`crane`](#jenkins-and-others). In GitLab, leave out
`COSIGN_KEY=cosign.key`:

```sh
COSIGN_KEY=cosign.key scratchsmith pack --push registry.example.com/you/app --push-untagged --sign --format json ./app > report.json
crane tag "$(jq -r .signed report.json)" v1.0.0
```

The GitLab variables and this last form were not tested.

By default, cosign also records the signature in Sigstore's public log. [Push without a
tag](usage.md#push-without-a-tag) says what the push and the signature add to the repository.

Check this signature with `cosign verify --key cosign.pub`. `scratchsmith verify` does not take a key.
It checks only a signature that carries an identity.

### The toolbox image as the job image

The [`:toolbox` image](#run-pack-in-a-container-the-toolbox-image) has the tools that `pack` uses,
but not the libraries of your program. So use it for a static program, for one whose libraries the
toolbox also has, or with `--sysroot` or `--sysroot-image`. Its entrypoint is `scratchsmith`, and a CI job
runs a shell. So clear the entrypoint first. In GitLab:

```yaml
image:
  name: ghcr.io/schubydoo/scratchsmith:<ver>-toolbox
  entrypoint: [""]
```

## Pack again on every change

While you develop the program that you pack, `--watch` packs it again after each build. It
packs one time, and then packs again each time the binary changes:

```sh
scratchsmith pack --watch ./target/release/app
```

Scratchsmith looks at the binary two times each second. After a change, it waits until the file
is the same on two looks in a row. That keeps most half-written binaries out. If the linker
stalls for longer, the pack of the half-written file fails, and the finished file packs next.
If the binary is gone for five seconds, scratchsmith says so one time and continues to watch.

A new size or modification time starts a pack. If only the inode or the change time is new, as after
`cp -p`, `mv` or `chmod`, scratchsmith reads the file and packs it only if its content is new.

Each pack prints its text report. To stop, press Ctrl-C. Scratchsmith passes the interrupt to a
running tool or hook, then ends by it. So the exit status is the one your shell gives a process
that Ctrl-C ended.

Only the binary is watched. A change to a library or to an `--add-file` source does not start a
pack. The next pack that the binary starts picks it up. A change to the configuration file is
not picked up at all, because scratchsmith reads that file one time. Stop the watch and start it
again.

If the first pack fails, the command exits with an error, the same as a pack with no `--watch`.
If a later pack fails, scratchsmith prints the error and continues to watch. A build that fails
halfway does not end the watch.

If standard output does not take a report, as with a full disk, scratchsmith prints `error: writing
stdout failed:` with the reason on standard error and continues to watch. The next pack tries to
print its report again. Under GitHub Actions, scratchsmith does not print that line while it watches,
and it drops the reports after the first failed write.

`--watch` works with the default load and with `--oci-archive`. It refuses five things:

- `--push`, and a `push` key from the configuration file unless `--oci-archive` replaces it. A
  registry is not the place for an image from every save.
- `--no-build`. That sink writes into one directory, and a second pack into the same directory
  is an error, because the directory is no longer empty.
- `--format json`. Each pack prints a text report.
- A program from a source (`pack go`, `pack github` or `[fetch]`). It has no file on the host to
  watch.
- [Hooks](#run-your-own-steps-before-and-after-a-pack) from the configuration file, when
  `[hooks]` lists a command to run. A hook that writes the binary would start the next pack.
  Pass `--no-hooks`, or set `enabled = false` in `[hooks]`.

`--watch` is a command-line flag only. It has no key in the configuration file and no input on
the GitHub Action.

## Run your own steps before and after a pack

The `[hooks]` table of the [configuration file](configuration.md#hooks) runs your own
commands around `pack`: `pre-pack` before it, such as a build, and `post-pack` after it, such
as a notice or an upload. Each command is a list that starts with the program, run with no
shell, in the order the list gives:

```toml
binary = "./app"

[hooks]
pre-pack = [["go", "build", "-o", "app", "."]]
post-pack = [["./scripts/notify.sh"]]
```

A config file with hooks makes this host run its commands. Pass `--config` only for a file you
trust. In CI, do not pass it a file from a pull request you have not read.

- **When.** `pre-pack` runs after every check of the flags and the configuration file, before
  the pack reads the binary, so a hook can write the binary. A pack refused for its flags or
  its configuration file runs no hook. Some checks run after `pre-pack`:
    - the checks that read the binary or the `--sysroot` root, such as a dynamic musl binary
      with `--nss`, or `--upx --scan-fail-on` on a Go program
    - the check that the `-o` directory is empty

    So `pre-pack` has already run when one of them refuses the pack. The check that the
    `--sysroot` directory exists comes before `pre-pack`, so a hook cannot create the root.
    The pull for `--sysroot-image` comes after `pre-pack`.
    `post-pack` runs only when the pack succeeded, after every delivery step: the load or push,
    the archive, the signature and the smoke run.

- **Where.** A hook runs in the directory where you run scratchsmith, with scratchsmith's
  environment and the variables in the [table below](#the-variables-that-a-hook-gets).
- **Output.** A hook reads no input. Its output goes to standard error, so standard output stays the report,
  and `--format json` stays one JSON value.
- **Secrets.** Pass a secret to a hook in an environment variable, not in its command. Scratchsmith prints each
  command on standard error before it runs, so the hook cannot mask it in time.
- **In GitHub Actions.** A workflow command in hook output does nothing, except a line that starts with
  `::add-mask::` (see [Workflow commands](#in-ci)). Scratchsmith writes out its own earlier lines before it
  starts a hook, and the whole output of the hook before it goes on, however slow the reader is.
  `timeout-secs` does not count the first wait. If a hook leaves a process running, send the output of that
  process to a file. Otherwise it can delay the pack by 5 to 10 seconds after the hook and, if it writes later,
  [once more at the end](#the-wait-at-the-end-of-a-run-and-a-lost-last-line) or before an archive on the same
  stream.
- **Time.** Each command may run for `timeout-secs` seconds, 600 by default. A command past its
  limit is killed with every process in its process group. A process that left the group, as with
  `setsid`, runs on. A signal to scratchsmith, such as Ctrl-C, acts on a hook as on
  [any running tool](reference.md#how-scratchsmith-passes-a-signal-on-to-a-running-tool).
- **Failures.** A command that fails, cannot start or runs past its limit stops the hooks
  after it, and the pack exits `1`. A failed `pre-pack` hook stops the pack before it starts.
  After a failed `post-pack` hook the image is already delivered (or, with `--no-build`,
  staged): the report still prints, and the error says where the image went.
- **Turning them off.** `--no-hooks` skips the hooks for one pack. `enabled = false` in
  `[hooks]` turns them off in the file, and in a profile it turns off the base's. The values
  are still checked: `timeout-secs = 0` or an empty command exits `2` even with the hooks off.
- **With a program from a source** (`pack go`, `pack github` or `[fetch]`). `post-pack` runs, and
  `pre-pack` does not: it could change the program after its source was checked. If `[hooks]`
  lists a `pre-pack` command, the pack exits `2` before the download, also when it lists
  `post-pack` too. Use a second configuration file without `pre-pack`, or list `pre-pack` only in a
  [profile](configuration.md#profiles) that such a pack does not select. A profile cannot drop the
  `pre-pack` of the base, and `--no-hooks` and `enabled = false` turn off both stages.
- **Not supported.** Hooks run only for `pack`, and not with `--watch`. With `--watch`, the pack exits
  `2` when `[hooks]` lists a command to run, until you pass `--no-hooks` or set
  `enabled = false`.

### The variables that a hook gets

| Variable | Set for | Value |
|---|---|---|
| `SCRATCHSMITH_BINARY` | `pre-pack` and `post-pack` | The absolute path of the binary to pack. |
| `SCRATCHSMITH_REPORT` | `post-pack` only | The path of a file in `$TMPDIR` that holds the pack report, as `--format json` prints it. |

- With a program from a source, `SCRATCHSMITH_BINARY` is the program that was built or downloaded,
  before `--strip` or `--upx`. It is in a temporary folder that is removed when the pack ends, so
  copy it to keep it.
- Someone else may have written such a program. Do not run it in a hook: it would run on this host,
  as you, outside any container, with the tokens in your environment, and `--cgo-confine` does not
  limit a hook. Run the image instead.
- The report of such a pack names the module or the repository, the version and the checks in its `source`
  field.
- The report file is removed when the `post-pack` hooks finish, so copy it to keep it. If
  scratchsmith is killed while a `post-pack` hook runs, the file stays behind.
- With the text report, the `packages` and `apk_packages` fields of that file are `null`, unless
  `--packages` or the `packages` key names `report`. The text report leaves `report` out unless you name it.
- A later minor release can add a variable. Its name starts with `SCRATCHSMITH_`.

<a id="in-ci"></a>

## Workflow commands in GitHub Actions

A workflow command is a line, such as `::error::`, that the GitHub Actions runner acts on. When
`GITHUB_ACTIONS` is `true`, as on every GitHub Actions runner, scratchsmith rewrites the
runner's [workflow
commands](https://docs.github.com/en/actions/reference/workflows-and-actions/workflow-commands) in
its output. It also rewrites them in the output of every program it runs, hooks included. Its
output can hold names from the packed binary and its libraries. Without the rewrite, a line such
as `::error::` there acts on the job.

A `::` at the start of a line, after any leading whitespace, becomes `:\u003a`. `##[` anywhere
becomes `#\u0023[`. In `--format json` the change is inside a string, where it reads back as the
same text. So a JSON parser sees the same values. An OCI archive at `/dev/stdout` or
`/dev/stderr` is one exception: it goes past the filter, as
[An archive on a stream in GitHub Actions](#an-archive-on-a-stream-in-github-actions) explains.

In a hook's output, on standard output or standard error, a line that starts with
`::add-mask::` (in lowercase), after any leading whitespace, passes through unchanged.
Every other workflow command, such as `::group::` and `::notice::`, is rewritten.

scratchsmith's own output, and that of the other programs it runs, keeps no command,
`::add-mask::` included. A mask hides its value inside any text. Without this rule, a name that
printed `::add-mask::sha256:` blanks every job output that holds a digest.

Each line goes out whole, so a hook's line and scratchsmith's never join into one line. A line
longer than 64 KiB is ended there, but not in a JSON report. The other programs that scratchsmith runs
can share its standard error, so a message there over 4096 bytes can mix with their output.

The filter does not stop a [problem
matcher](https://github.com/actions/toolkit/blob/main/docs/problem-matchers.md), which an earlier step
such as `actions/setup-go` can register: it can turn any line of the output into an annotation, so
check the log before you trust an annotation on a scratchsmith step.

If the filter cannot start, scratchsmith prints a warning and goes on without it.

File commands still work: a hook can still write to `$GITHUB_OUTPUT`, `$GITHUB_ENV` and
`$GITHUB_STEP_SUMMARY`.

A failed write to standard output fails the step, as [When output cannot be
written](reference.md#when-output-cannot-be-written) explains. With `| head` or `| grep -q`, the step fails only
where `pipefail` is set, as with `shell: bash`. A step with no `shell:` key and no
`defaults.run.shell` runs `bash -e {0}` (or `sh -e {0}` where there is no bash), which has no
`pipefail`.

A container that a `run:` step starts with `docker run`, such as the [`:toolbox`
image](#run-pack-in-a-container-the-toolbox-image), does not see the runner's variables, so pass
`-e GITHUB_ACTIONS` to it. A job-level `container:` or a `uses: docker://` step gets the variable
from the runner.

At the end, scratchsmith waits for its workflow-command filter to write the rest of the output, for
as long as a slow reader takes. So once the output no longer fits in the pipe, a reader that never
reads holds the run until the step's timeout. When a signal to scratchsmith ends the run,
[the wait is short](reference.md#how-scratchsmith-passes-a-signal-on-to-a-running-tool).

<details markdown="1">
<summary markdown="block">

### The wait at the end of a run, and a lost last line

</summary>

A process that scratchsmith started can outlive the run and keep the stream open.
[The end of the output under GitHub Actions](reference.md#the-end-of-the-output-under-github-actions) says
how long scratchsmith then waits, when text is lost, and what the exit code is. If the process stayed
silent since an earlier wait, such as the one after its hook, there is no second wait.

</details>

<details markdown="1">
<summary markdown="block">

### An archive on a stream in GitHub Actions

</summary>

In GitHub Actions, scratchsmith sends its text output through a filter that changes workflow
commands (see [Workflow commands in GitHub Actions](#in-ci)). An archive at a path that opens the filter's
own pipe does not go through that filter, because a change breaks the archive. Such paths are `/dev/stdout`,
`/dev/stderr`, `/dev/fd/1` and `/dev/fd/2`.

Another path can lead to the real stream too, such as `/dev/fd/3` after `3>&1`. An archive there
skips the check and the wait below. When the stream goes to a file, the archive replaces what the
file held, with `>>` too, and later text on that stream comes after the archive. So with
`--oci-archive /dev/fd/3 > image.tar 3>&1`, the file holds the archive and then the text report.
When the stream goes anywhere but to a file or `/dev/null`, such a path is deprecated (see
[Deprecations](deprecations.md#oci-archive-other-path)), and the pack prints a warning on standard
error after the archive.

When the step sends standard output or standard error to a file, as with `> image.tar`, or to
`/dev/null`, it gets the exact archive. When the stream goes anywhere else, such as a pipe,
scratchsmith checks each part of the archive before it writes it. The runner's log is a pipe too,
and the runner acts on a workflow command there. So scratchsmith stops before the write that holds
the first text that the filter changes. The pack then fails with exit 1 and the error
`error: writing the OCI archive /dev/stdout:`, and the archive on that stream is incomplete.

The compressed layer is random-looking data, so it can hold `##[` or a line that starts with `::` by
chance. For such data, that comes to about one hit in each 5 to 6 MiB of archive. So in GitHub
Actions, an archive on a pipe suits only a very small image. A label that holds `##[` is one more
cause. The dependable choice is a file path for `--oci-archive`. A stream sent to a file also gets
the exact archive, but the wait below still applies to it. A stream sent to `/dev/null` needs no
wait.

Before the archive, scratchsmith waits for the filter to write out the text that came before it, for as
long as the reader takes. A process that scratchsmith started can still hold the stream open. When the
filter gets text from that process, or gets no text and writes none for 5 seconds, scratchsmith prints a
warning on standard error that starts with `warning: before the archive, the output filter`, and then
writes the archive. With the archive at `/dev/stderr`, that warning comes before it on the same stream.

If that process writes to the stream between two parts of the archive, the archive is broken, and
the pack fails with exit 1. The pack also fails when the filter held the start of a line, which can
be scratchsmith's own text, and writes it out at that time. With `2>&1`, both streams are one, so a
process that holds either of them can do this. A redirect to a file does not avoid it, so name a
file path for `--oci-archive`.

</details>

## Run `pack` in a container: the `:toolbox` image

The `FROM scratch` release image carries the binary and nothing else: no shell, no tools, and no
certificate store. It runs every subcommand that needs no external tool. That is `lint`,
`doctor`, `graph`, `diff`, `unpack`, and `index` without `--sign`, plus the `--version` and
`--completions` flags.
`doctor` is the one that looks like an exception: it probes for each external tool and reports
every one as missing, which is the right answer on an image that carries none.

`verify` does not run there, because it needs cosign. `pack` without `--sysroot` or
`--sysroot-image` needs ldconfig for a dynamic glibc binary built for the CPU architecture that it runs on, plus a container engine for the default sink and strip, syft or
grype for the options that use them. So there it works only in simple cases with `--oci-archive` or
`--push`, such as a static program, or a dynamic program (musl from 2.12) with one of these two options. Add
`--tmpfs /tmp` to `docker run`, because the image has no `/tmp`, and let the image's user,
65532, write to the directory of the archive. The `:toolbox` image below runs both.

<details markdown="1">
<summary markdown="block">

### Registry certificates in the `FROM scratch` release image

</summary>

`index` reaches a registry over HTTPS. This image has no certificate store, so scratchsmith uses the
[Mozilla root certificates](reference.md#registry-connections) that are compiled into the binary, and
prints one warning. They change only with a newer scratchsmith release. To use your own certificates,
mount a PEM file and set `SSL_CERT_FILE` to its path. A registry behind a proxy that inspects TLS needs
that.

If `SSL_CERT_FILE` or `SSL_CERT_DIR` is set, scratchsmith never uses the compiled-in
certificates. If the path that you set gives no certificates, the command fails and names the
variable.

</details>

The `:toolbox` image bundles the `pack` toolchain (ldconfig, strip, syft, grype, cosign,
upx, tini, the docker CLI) on a Wolfi base. With it, `pack` itself runs inside a container.
Wolfi is glibc-based and has no musl loader, so without `--sysroot` or `--sysroot-image` the toolbox packs no
dynamic musl program. From 2.12, it can with a [musl root](platforms.md#pack-against-a-sysroot) or a
[musl image](platforms.md#a-root-from-a-distro-image). Also from 2.12, `--packages` reads the apk database of
the toolbox, or of another root such as Alpine's, and the report lists the packages in
[`apk_packages`](check-image.md#apk-packages). The toolbox has no tool for a root with a dpkg or rpm
database, from either option. An `image` output that you set fails there. If `--sbom` or `--scan` is on, a
`sbom` output that you set fails too. With a scan gate, the default gives a
[deprecation](deprecations.md#gate-without-package-records). A `--sysroot` with no database stays quiet.
The toolbox has no Go either, so `pack go` exits `1` there and names the missing `go`. Build the program
on a host with Go and pack its path, or run `pack go` on that host.

The build of the image installs the newest Wolfi packages of syft, grype, cosign, strip, upx, tini
and the docker CLI. So the toolbox images of two releases can hold different versions of a tool.

```sh
# Daemonless — no socket needed; write an OCI archive or push straight to a registry.
docker run --rm -v "$PWD:/w" -w /w ghcr.io/schubydoo/scratchsmith:toolbox \
  pack --oci-archive app.oci.tar ./app
docker run --rm -v "$PWD:/w" -w /w \
  -v "$HOME/.docker:/docker:ro" -e DOCKER_CONFIG=/docker \
  ghcr.io/schubydoo/scratchsmith:toolbox pack --push ghcr.io/you/app:1.0 ./app
```

Inside the container, `pack` reads the program's loader and libraries from the toolbox image, not
from your host. So these examples work as written for a static program, or for one whose
libraries the toolbox also has. A dynamic program built on your host usually needs libraries that
the toolbox lacks, and the pack fails with `unresolved dependencies`. Mount the host's root
read-only and pack against it with [`--sysroot`](platforms.md#pack-against-a-sysroot):

```sh
docker run --rm -v "$PWD:/w" -w /w -v /:/host:ro ghcr.io/schubydoo/scratchsmith:toolbox \
  pack --sysroot /host --oci-archive app.oci.tar ./app
```

The image then gets the host's loader and libraries. To pack a program that is on the host but
not under `/w`, name it under the mount, such as `/host/usr/bin/curl`. If the host has a dpkg or
rpm database, `--packages` names no packages here, because the toolbox has no tool to read it. With a scan
gate, that is [deprecated](deprecations.md#gate-without-package-records), so set `--packages report`. The
mount lets the container read every file on the host, so run only an image that you trust this way, or
mount less, as in [Run it with as few rights as possible](#run-it-with-as-few-rights-as-possible).

`--push` reads the registry login from the Docker config, so mount one that holds the
credentials themselves. A credential helper on the host is not available inside the container.

Prefer the daemonless sinks (`--push` / `--oci-archive`) in CI. The default sink loads into
a container engine on the host, so mount its socket. That socket is **root-equivalent on the
host**, so use it only where you trust the workflow:

```sh
docker run --rm -v /var/run/docker.sock:/var/run/docker.sock -v "$PWD:/w" -w /w \
  ghcr.io/schubydoo/scratchsmith:toolbox pack ./app
```

Tags: `:toolbox` (the latest `vX.Y.Z` release), `:X.Y.Z-toolbox`, `:X.Y-toolbox`. Verify its
signature as the [verifying docs](verifying.md#the-toolbox-image) show for the toolbox tags.

### Run it with as few rights as possible

A pack with `--oci-archive` or `--push` needs no root user, no capability and no container engine. Run
these steps as a normal user, in an empty folder. They pack the host's `id`. For your own program, change
the first line, and read the notes on libraries below.

```sh
program=/usr/bin/id
name=$(basename "$program")
mkdir out cache
cp "$program" "$name"
limited() {
  docker run --rm --read-only --cap-drop ALL --security-opt no-new-privileges \
    --user "$(id -u):$(id -g)" --tmpfs /tmp -v "$PWD/$name:/$name:ro" "$@"
}

# Lint. The small release image has all that this needs.
limited --network none ghcr.io/schubydoo/scratchsmith:latest lint "/$name"

# Pack, write an SBOM and scan. The results are in out/.
limited -v /usr:/host/usr:ro -v /lib:/host/lib:ro -v /lib64:/host/lib64:ro \
  -v "$PWD/out:/out" -w /out -v "$PWD/cache:/cache" -e XDG_CACHE_HOME=/cache \
  ghcr.io/schubydoo/scratchsmith:toolbox \
  pack --sysroot /host --oci-archive app.oci.tar --sbom --scan-fail-on high "/$name"

# Push to a test registry on this host, and run the result.
docker run -d --rm --name test-registry -p 127.0.0.1:5000:5000 registry:3
limited -v /usr:/host/usr:ro -v /lib:/host/lib:ro -v /lib64:/host/lib64:ro \
  --network container:test-registry \
  ghcr.io/schubydoo/scratchsmith:toolbox \
  pack --sysroot /host --push localhost:5000/app:1.0 "/$name"
docker run --rm --pull always localhost:5000/app:1.0
docker stop test-registry
```

| Option | What it takes away |
|---|---|
| `--read-only` | Writes to the container's own files. `--tmpfs /tmp` gives back a `/tmp` in memory, which `pack` needs. |
| `--cap-drop ALL` | Every root capability, such as the one to change the owner of any file. |
| `--security-opt no-new-privileges` | New rights through a setuid program. |
| `--user` | Root in the container, which is the toolbox's default. The files in `out/` belong to you. |
| `--network none` | The network. The scan needs it to download grype's database, and a push needs it too. |
| `:ro` on a mount | Writes to that part of the host. |

- The three `/host` mounts replace the mount of the whole host above, so your home and `/etc` stay out.
  If the host has no `/lib64`, leave that mount out, because Docker would create the folder. If the
  program's `RPATH` or `RUNPATH` names another absolute folder, such as `/opt/foo`, add
  `-v /opt/foo:/host/opt/foo:ro`. If it uses `$ORIGIN`, add that mount too, and pack the program from there:
  `/host/opt/foo/bin/app` in place of `"/$name"`. Otherwise the pack can fail, or take a library of the
  toolbox. If a library is a link through `/etc/alternatives`, mount that folder too.
  A static program needs no `/host` mount and no `--sysroot`.
- `cache/` keeps grype's database, about 4 GB, for the next scan. Without it, the scan fails here.
- The toolbox has no `dpkg-query` or `rpm`, so on a dpkg or rpm host, the SBOM and the scan name only what
  syft and grype find in the files themselves. For `id` that is nothing on Debian. Read
  [what the scan gate can miss](check-image.md#what-the-scan-gate-can-miss) before you trust the gate. If the
  host keeps an rpm database in `/usr/lib/sysimage/rpm`, as Fedora does, add `--packages report`, because
  such a gate is [deprecated](deprecations.md#gate-without-package-records).
- The push packs again and does not scan. To gate it, add `--scan-fail-on high`, the cache mount and
  `-e XDG_CACHE_HOME=/cache` there too.
- `--network container:test-registry` makes `localhost` the registry's own. For a real registry, leave it
  out and mount a login as in the example above.

`--smoke` runs the packed image, so it needs a container engine. Give it the socket and the socket's group.
This command also leaves the image in the engine, here `scratchsmith/id:packed`:

```sh
limited -v /usr:/host/usr:ro -v /lib:/host/lib:ro -v /lib64:/host/lib64:ro --network none \
  -v /var/run/docker.sock:/var/run/docker.sock --group-add "$(stat -c %g /var/run/docker.sock)" \
  ghcr.io/schubydoo/scratchsmith:toolbox pack --sysroot /host --smoke "/$name"
```

⚠️ **The socket gives away all that the options took.** A process that can reach it can start a
privileged container with the host's disk mounted, so with a normal (not rootless) engine it is root on
the host. The engine also runs the smoke test with its own default rights, not with these limits. With
`--oci-archive` or `--push`, and without `--smoke`, you need no socket.
