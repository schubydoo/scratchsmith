# Deprecations

This page says what can break when you upgrade scratchsmith, and what to write instead. The promise
behind it is in
[COMPATIBILITY.md](https://github.com/schubydoo/scratchsmith/blob/main/COMPATIBILITY.md). Only a major
version can break that promise, with two exceptions: a
[security exception](#refused-without-a-deprecation-cycle), and the
[fix of a wrong exit `0`](https://github.com/schubydoo/scratchsmith/blob/main/COMPATIBILITY.md#the-fix-of-a-wrong-exit-0).

| You have | Read |
|---|---|
| An upgrade from one 2.x release to a newer one | [Upgrade within 2.x](#upgrade-within-2x) |
| A deprecation warning | [Deprecated input shapes](#deprecated-input-shapes), or [An exit code that changes in 3.0](#an-exit-code-that-changes-in-30) if it says that 3.0 will exit with code 2. [Tolerances](#tolerances-ending-in-20) would be here too, but there are none now |
| A command that fails or gives another result since an upgrade within 2.x, and the upgrade table does not name the cause | [Refused without a deprecation cycle](#refused-without-a-deprecation-cycle), and the [history of the exit codes](reference.md#history-of-the-exit-codes) for a wrong exit `0` that became `1`. For a gate such as `--max-size` or `--scan-fail-on`, also the [changelog](https://github.com/schubydoo/scratchsmith/blob/main/CHANGELOG.md) |
| An upgrade from 1.x | [Removed in 2.0.0](#removed-in-200), then the upgrade table |

Some sections are closed at first. Select the title of a section to open it. The full text of each
security case is on the page [Security changes](security-changes.md).

## Upgrade within 2.x

First try the new version once in a branch, without `--push` or with a test tag:

- If the job fails or a gate gives another result, search the table for the command or flag, such as `verify`.
- Read the standard error. A deprecation warning names an input that 3.0 refuses or reads in
  another way. [Deprecated input shapes](#deprecated-input-shapes) says what to write instead. If it
  says that 3.0 will exit with code 2, read [An exit code that changes in 3.0](#an-exit-code-that-changes-in-30).

The table lists the changes that are most likely to stop a job or to change its result. Not each
of them fails a job, so **also read each row whose version is newer than the one you use
now.** From 2.6.3, for example, start at the rows for 2.6.4 and read up. Skip a row if its change needs a flag or a
command that you do not use. That holds for most rows, which are about a flag such as `--scan-fail-on`, `--smoke` or
`--sysroot`. But some rows that name such a flag also change a plain `pack`, such as those for 2.9.0 and 2.9.4. A
release with no row has only rarer changes, or none. A command that fails exits `1`, unless the row names another
code.

If no row explains a failure, look for a rarer case:

- [the table of all security changes](security-changes.md#the-cases-by-version), such as for an archive
  that `tar --sparse` wrote
- [History of the exit codes](reference.md#history-of-the-exit-codes)
- the [changelog](https://github.com/schubydoo/scratchsmith/blob/main/CHANGELOG.md)

| New in | What changed | What to do |
|---|---|---|
| 2.12.0 | On a host or `--sysroot` root with an apk database, such as Alpine or the `:toolbox` image, [`--packages`](check-image.md#name-the-packages-behind-the-bundled-files) names the packages. The scan sees them by default, so `--scan-fail-on`, or a limit of grype's own, can find more vulnerabilities, and then the pack exits `1` | Update the packages on that host or in that root. To scan as before, set `--packages report` |
| 2.12.0 | [`--smoke`](check-image.md#smoke-run-the-image) fails in three more cases if the kernel [refused the program](reference.md#up-to-2110-a-smoke-run-whose-program-the-kernel-refused): with podman and crun for a bare or relative `--entrypoint`, with `--init` and a tini built with musl, and on a busy host, if the engine reports a container that ended with an error, but its command did not end | Build the program for the host's architecture, register [an emulator](platforms.md#pack-for-another-architecture), or replace the damaged file. A script needs a `#!` line, and its interpreter in the image |
| 2.12.0 | With `--sysroot` on an x86_64 or arm64 host, a glibc image for the host's own architecture has a new digest if a library that a program needs or `--include` names comes from a `glibc-hwcaps` directory. `pack` now [writes the `ld.so.cache`](platforms.md#pack-against-a-sysroot) of such an image itself too. The image can be a few KB larger, so a tight `--max-size` can fail | Update a digest that you pinned, or raise the limit |
| 2.12.0 | A musl image can have a new digest, because it now searches its library directories in the order of musl's [search path file](platforms.md#pack-a-musl-binary) on the host. 2.11.0 sorted them, or used the default order if it found no library outside the default directories. If your order differs from that, the program can also load the other one of two libraries with one name: the one that it loads on the host | Update a digest that you pinned, and test the image |
| 2.12.0 | With a dynamic tini built with musl, such as on Alpine, [`--init`](configure-image.md#add-an-init) also stages the loader and libraries in three more cases: tini finds a library by its own RUNPATH or RPATH, or in a directory that the program's search path file in the image did not list, or it needs one library file under two names in two directories. So `--max-size`, `--deny` or `--scan-fail-on` can fail | Install `tini-static`, or change the gate |
| 2.11.0 | With `--sysroot` on an x86_64 or arm64 host, a glibc image for the host's own architecture has a new digest, because `pack` writes its `ld.so.cache` itself, [with one exception](platforms.md#pack-against-a-sysroot). The image can be a few KB larger, so a tight `--max-size` can fail | Update a digest that you pinned, or raise the limit |
| 2.11.0 | The image of a program for 32-bit x86, 32-bit ARM, riscv64, ppc64le or s390x is marked with [its own architecture](platforms.md#the-architecture-of-the-image), such as `386`, and not with that of the host. So it has a new digest, and `docker run --platform linux/amd64` refuses a `386` image | Name the new platform, such as `linux/386`, or leave `--platform` out. If you compare the image with a pinned digest, update the digest |
| 2.11.0 | On Linux 7.4 or later, [`pack go --cgo-confine`](pack-go.md#what-the-kernel-adds) and [`--packages-confine`](platforms.md#limit-where-the-package-tools-can-write) also stop namespaces. A build now fails if its compiler needs one, such as a wrapper that runs `unshare`. The package lookup fails if your `rpm` or `dpkg-query` is a script that needs one | Set `CC` to the compiler itself. Leave `--cgo-confine` out only for code that you trust. For such a script, use `--packages-confine off` |
| 2.11.0 | `lint` reports PIE for [a program of an older linker](check-image.md#check-the-hardening-of-a-binary), so `--fail-on no-pie` can pass where it failed. For a [static program](check-image.md#a-static-program), the text report shows `unknown` for the canary and fortify, and `fortify_detectable` is `false`. The gates `no-canary` and `no-fortify` still fail it, unless it has such a symbol itself | In a script that reads `canary` or `fortify`, check `canary_detectable` (new) and `fortify_detectable` first |
| 2.10.0 | `pack`, `graph`, `index`, `verify`, `unpack` and the GitHub Action warn about more inputs that [3.0 refuses or reads in another way](#deprecated-input-shapes), and `verify` about [an exit code that changes in 3.0](#an-exit-code-that-changes-in-30). These warnings do not change the exit code. Only `unpack` refuses something new: [a rare kind of layer](security-changes.md#a-whiteout-or-entry-that-runtimes-place-differently) | Read the warnings |
| 2.9.4 | If the program needs `libresolv` and the glibc is older than 2.34, the image holds that library once and not twice. That is the glibc of the host or of the `--sysroot` root, such as Amazon Linux 2 or Ubuntu 18.04. So the image has a new digest and is about 100 KB smaller, and `--max-size` can now pass. The report lists only the versioned file, such as `libresolv-2.27.so`. With `--nss none` or `--nss files`, nothing changes | If you compare the image with a pinned digest, update the digest |
| 2.9.3 | With `--symlinks skip-unsafe`, an `--add-file` link that `pack` leaves out no longer [blocks the package records](check-image.md#when-the-package-records-cannot-be-written). One example is `/etc/os-release` on Debian, Ubuntu and Fedora. So `--scan-fail-on` also checks the packages of these images | Update the packages, or [handle the finding](check-image.md#list-the-findings) |
| 2.9.2 | With cosign 1.x and `COSIGN_EXPERIMENTAL=1`, `verify` now fails if `--certificate-identity` or `--certificate-oidc-issuer` [is empty](security-changes.md#an-empty-identity-or-issuer), such as from a variable that is not set. Other versions of cosign refused it before | Set both values |
| 2.9.2 | If `--oci-archive` replaces a file and [cannot keep its group or ACL](security-changes.md#an-oci-archive-that-cannot-keep-the-group-or-acl-of-the-old-file), the archive can get fewer permissions, with a warning. So a job of another user can fail to read it | Set the bits with `chmod`. For one group only, first use `chgrp` to give the archive a group that you are in. Later packs normally keep both |
| 2.9.2 | `unpack` gives a directory that no layer lists [the mode `0755`](inspect.md#unpack-an-image). Before, your umask set it. With a umask other than `022`, `diff --exit-code` can now fail against a tree that an older version unpacked, with `002` your group can no longer write to such a directory, and with `077` other users can enter it if they can enter the target | Unpack both images again with one version. Or change the modes with `chmod` |
| 2.9.1 | `--push`, `index` and `verify` can fail if your registry is behind a TLS proxy that still advertises `http`. They now refuse a registry with `https` that [leads to a plain `http` address](security-changes.md#an-https-registry-that-leads-to-a-plain-http-address): by a redirect of an upload, of a manifest push or of a manifest read by its tag, by a redirect of `/v2/` if you have a stored login, or for an anonymous token that the registry needs | Make the registry, or the proxy before it, name `https` addresses |
| 2.9.0 | On Debian and Ubuntu, also in a `--sysroot` root of them, `pack` and `graph` search [the default directories](architecture.md#resolve) in another order: first the multiarch directory, such as `/usr/lib/x86_64-linux-gnu`, then `/usr/lib`, then `/usr/lib64`. Before, `/usr/lib64` came first. If a library is in more than one of them, the image can hold another copy. So `--max-size` or `--scan-fail-on` can give another result | Check the libraries in the pack report. Then change the limit, or [handle the finding](check-image.md#list-the-findings) |
| 2.8.0 | With `--symlinks copy-unsafe` or `skip-unsafe`, more links of an added file stay links, because `pack` now checks if the link [works in the image](configure-image.md#keep-a-symlink-as-a-symlink). Before, `pack` copied the target of such a link, or left the link out. The program can now open another file, and `--scan-fail-on` or `--smoke` can fail | To get the content in place of the link, add the target file itself at that path. Or change the gate |
| 2.8.0 | With the same two values, `--scan-fail-on` fails if a link that is now kept has a `..` part and `pack` [cannot make a second tree](security-changes.md#scan-with-a-dot-dot-link) for the scan | Set `TMPDIR` to a directory with more room |
| 2.8.0 | On Linux 6.10 or later, [`pack go --cgo-confine`](pack-go.md#what-the-kernel-adds) stops more, by the version of the kernel: commands to devices other than `/dev/null`, then signals and Unix sockets to processes outside the build, then UDP. A build now fails if its compiler needs something that your kernel stops. One example is a wrapper with a server on the host | Set `CC` to the compiler itself. Leave `--cgo-confine` out only for code that you trust |
| 2.8.0 | With only a dynamic tini, [`--init`](configure-image.md#add-an-init) also stages the loader and libraries that the image lacks. So `--max-size`, `--deny` or `--scan-fail-on` can fail | Install `tini-static`, or change the gate |
| 2.8.0 | With `--sysroot`, `pack` reads a package database [behind an absolute link to a file or directory in the root](security-changes.md#sysroot-package-database). So `--scan-fail-on` also checks the packages of these roots | Update the packages in the root, or [handle the finding](check-image.md#list-the-findings) |
| 2.8.0 | `--packages image`, and `--packages sbom` with `--sbom` or `--scan`, fail if [the dpkg lookup failed with exit code 1](reference.md#up-to-277-a-dpkg-lookup-that-failed-with-exit-code-1) | Fix what dpkg's message in the error names |
| 2.7.7 | `--scan-fail-on` fails for an image with a Nix database if `$TMPDIR` [is missing or cannot be written](security-changes.md#a-nix-database-that-does-not-fit-in-tmpdir) | Set `TMPDIR` to a writable directory with more room |
| 2.7.7 | With `--sysroot`, `pack` finds [the rpm database of more roots](platforms.md#packages-from-the-database-of-the-root), such as a Rocky Linux 9 root on a Fedora or Ubuntu host. So `--scan-fail-on` also checks the packages of these roots | Update the packages in the root, or [handle the finding](check-image.md#list-the-findings) |
| 2.7.7 | [`--smoke`](check-image.md#smoke-run-the-image) fails in [three more cases](reference.md#up-to-276-a-smoke-run-whose-program-never-started) in which the program never started | Fix what the messages in the error name. If the error cuts them off, run the image yourself |
| 2.7.6 | `--scan-fail-on` fails if a Nix database of the image [does not fit in `$TMPDIR`](security-changes.md#a-nix-database-that-does-not-fit-in-tmpdir), or if grype could not copy a file [for any other reason](security-changes.md#scan-fail-on-file-not-checked) | Set `TMPDIR` to a writable directory with more room, or on another file system |
| 2.7.6 | In a musl image, a library from `--add-binary` can bring [the copies of its libraries that a program in the image leads it to](configure-image.md#an-added-shared-library-its-libc-its-libraries-and-the-smoke-run). So `--max-size` or `--scan-fail-on` can give another result | Check the libraries in the pack report. Then change the limit, or [handle the finding](check-image.md#list-the-findings) |
| 2.7.6 | With `--sysroot`, `pack` and `graph` fail if a library in the root, found through a link outside it, [needs a file outside the root](security-changes.md#sysroot-path-that-leads-out-of-the-root) in a folder that only this library names | Add the folder to the `RUNPATH` of the program as a path from `$ORIGIN`, or copy the file into a directory in the root that the library searches |
| 2.7.5 | In a glibc image, a library from `--add-binary` can bring [another copy of a library that it needs](configure-image.md#an-added-shared-library-its-libc-its-libraries-and-the-smoke-run), or two copies. So `--max-size` or `--scan-fail-on` can give another result | Check the libraries in the pack report. Then change the limit, or [handle the finding](check-image.md#list-the-findings) |
| 2.7.5 | With `--sysroot`, `pack` and `graph` no longer follow [a link in the root to a host file](security-changes.md#sysroot-path-that-leads-out-of-the-root) in three cases: for a relative `--include`, for a library that a program outside the root finds through `$ORIGIN`, and, since 2.7.4, for the path of a program or added file | Use a path to the host file that goes through no link in the root |
| 2.7.4 | `verify` ignores [cosign variables that replace what it checks](security-changes.md#cosign-variable-in-verify), such as `COSIGN_KEY`. A job that set it to check a signature by a key now fails | Run `cosign verify --key` for that image |
| 2.7.3 | `pack --sbom --sign` fails after the push if cosign [cannot read a private folder](security-changes.md#sign-with-a-private-sbom) in `$TMPDIR`. This can happen if your `cosign` is a script that starts a container | Mount `$TMPDIR` in that container at the same path |
| 2.7.3 | `--push`, `index` and `verify` fail if the name of your registry redirects to another address that [redirects again and needs the login](security-changes.md#login-after-a-second-redirect) | Name the real registry in the image reference, and run `docker login` for it |
| 2.7.3 | With cosign 3 before 3.1.6, `verify` now fails for an image that has [an attestation and no signature](security-changes.md#an-image-with-an-attestation-and-no-signature). Other versions of cosign refused it before | Sign the digest of the image with `cosign sign` |
| 2.7.3 | In `verify --certificate-identity-regexp`, each alternative of a pattern with <code>&#124;</code> [matches only at the start of the identity](security-changes.md#an-identity-pattern-with-an-alternative-that-is-not-anchored) | Write what can come before it, as in <code>^(a&#124;.&#42;b)$</code> |
| 2.7.2 | A scan gate can fail on a finding that your project's `.grype.yaml` ignored. syft and grype [ignore a configuration file](security-changes.md#scanner-configuration-in-the-working-directory) in the directory where `pack` runs. Only the `fail-on-severity` value of that grype file still counts | If you trust the project, set `GRYPE_CONFIG=.grype.yaml` or `SYFT_CONFIG=.syft.yaml` |
| 2.7.2 | In a project with such a file, a [mise or asdf shim](security-changes.md#scanner-configuration-in-the-working-directory) of syft or grype can fail | Set the same variable, or put the real program first in `PATH` |
| 2.7.2 | `--scan-fail-on` fails if `pack` [cannot make a file readable](security-changes.md#scan-file-without-owner-read) for the scan | Give the owner read access to the source file |
| 2.7.2 | With `--symlinks preserve`, `copy-unsafe` or `skip-unsafe`, `--scan-fail-on` fails if a kept link has a `..` part and `pack` [cannot make a second tree](security-changes.md#scan-with-a-dot-dot-link) for the scan | Use a link with no `..`, or set `TMPDIR` to a directory with room for two copies of the image |
| 2.7.2 | A link at the default `sbom.json` is [replaced by a file](security-changes.md#link-at-the-default-sbom-path) | To write through the link, pass `--sbom-file sbom.json` |
| 2.7.2 | A file in a `--no-build` directory has [no setuid, setgid or sticky bit](security-changes.md#setuid-file-in-a-no-build-rootfs) | Set the owner and the mode where you deploy the files |
| 2.7.1 | With a stored password, `--push`, `index` and `verify` fail if the registry redirects `/v2/` [through an `http` address](security-changes.md#a-registry-password-sent-to-an-http-realm-or-across-a-redirect), also if the token server has `https` | Make the registry, or the proxy before it, redirect to `https` |
| 2.7.0 | `--scan-fail-on` fails if grype [could not unpack or copy a file](security-changes.md#scan-fail-on-file-not-checked) of the image | Set `TMPDIR` to a writable directory with more room |
| 2.7.0 | `--no-build` fails if another user [adds, replaces or removes files](security-changes.md#output-directory-that-changes-while-pack-runs) in the output directory while `pack` runs | Use a new directory that only you can change |
| 2.7.0 | Each [`--ca-certs`](configure-image.md#add-ca-certificates-or-the-time-zone) image has a new digest | Update a digest that you pinned |
| 2.7.0 | [`--smoke`](check-image.md#smoke-run-the-image) with `--runtime nerdctl` fails if the container never started | Fix what the engine's message names |
| 2.7.0 | `pack go --cgo` no longer finds a library [through the temporary directory of the build](security-changes.md#library-through-the-directory-of-a-go-build), such as `$TMPDIR/lib` | Install the library in a directory that the search path names from `/usr/local/bin`, or in `/usr/lib` |
| 2.6.5 | Outside GitHub Actions, a [failed write to standard output](reference.md#when-output-cannot-be-written) exits `1`. Before, it exited `134`, or `0` for an output that was open only for reading | Do not close the pipe early, as a pipe into `head` does |
| 2.6.5 | In GitHub Actions, `--oci-archive /dev/stdout` into a pipe fails if the archive [holds the text of a workflow command](security-changes.md#an-oci-archive-with-a-workflow-command-written-to-a-stream-in-github-actions). A compressed layer can hold it by chance | Give `--oci-archive` a file path |
| 2.6.5 | `pack` fails if the program or, since 2.6.3, a library [is written while `pack` runs](security-changes.md#a-library-loader-or-included-file-swapped-while-pack-runs). A `touch` is enough | Pack after the build is done |
| 2.6.4 | In GitHub Actions, a [failed write to standard output](reference.md#when-output-cannot-be-written) exits `1`. With `pipefail`, a step that pipes scratchsmith into `head` can fail | Write the output to a file first |
| 2.6.3 | The `push` input of the GitHub Action [refuses `--runtime podman` or `--runtime nerdctl`](github-action.md#inputs) in `args` | Remove `--runtime`, or leave `push` empty and put `--push <ref>` in `args` |
| 2.6.0 | `--upx` with `--scan-fail-on` [exits `2` for a Go program](security-changes.md#upx-with-scan-fail-on-on-a-go-program) | Drop `--upx`, or scan a second pack without it |
| 2.6.0 | `--deny` and `--require` match [the file name and each soname of a library](security-changes.md#denied-library-under-another-name), also of one that `--add-binary` adds | If a pack fails now, the image held a library that you deny. Remove it, or change the list |
| 2.6.0 | `--smoke` fails if the loader [refuses a library version](security-changes.md#smoke-run-whose-loader-refused-a-library-version) | Pack on a host that has the version in the message |
| 2.6.0 | With a stored login, `--push`, `index` and `verify` fail if the token server of your registry [has only `http`, or redirects](security-changes.md#a-registry-password-sent-to-an-http-realm-or-across-a-redirect). A server on `localhost` can use `http` | Give the token server an `https` address that does not redirect |
| 2.6.0 | `pack` fails for a library whose soname [has a `..` part](security-changes.md#soname-with-a-dot-dot-part), such as `../lib/libx.so` | Build the library with a plain soname |
| 2.6.0 | With `--sysroot`, a link in the root that names the program or an added file [by its host path](security-changes.md#sysroot-path-that-leads-out-of-the-root) no longer works | Make the link relative, or name the real file |
| 2.6.0 | With `--sysroot` and an explicit `sbom` or `image` in `--packages`, `pack` fails if the package database [has a link out of the root or a directory that it cannot list](security-changes.md#sysroot-package-database). Through 2.7.7, also for an absolute link inside the root | Put the file in place of the link and make the directory readable, or use `--packages none` |
| 2.6.0 | `unpack` refuses an archive that `docker save` wrote from [two images for one platform](security-changes.md#an-oci-archive-whose-manifestjson-names-another-image) | Save each image to its own archive |
| 2.6.0 | `unpack` refuses a layer with an entry [beneath a symlink of a lower layer](security-changes.md#a-whiteout-or-entry-that-runtimes-place-differently), such as `var/run/app.pid` on Debian. Since 2.7.6, it unpacks again if the layer replaces the link with a directory, as podman writes | Put the file at the target of the link, such as `run/app.pid` |
| 2.6.0 | In GitHub Actions, [workflow commands](ci.md#in-ci) in the output of a hook do nothing, except `::add-mask::` | Write to `$GITHUB_OUTPUT`, `$GITHUB_ENV` or `$GITHUB_STEP_SUMMARY`, or print the command in a step of its own |
| 2.6.0 | The text output of [`graph`](inspect.md#inspect-the-dependency-graph) starts with `binary: ` | Read `graph --format json` |
| 2.5.0 | `--scan` with `--sbom` no longer counts Go vulnerabilities in code that the program does not link, so a `--scan-fail-on` gate can pass where it failed | To count them too, scan the saved SBOM with `grype sbom:sbom.json` |
| 2.4.0 | `podman load` of an `--oci-archive` file names the image `docker.io/scratchsmith/<name>:packed`, not `localhost/scratchsmith/<name>:packed` | Use the short name, `scratchsmith/<name>:packed` |
| 2.1.0 | [`diff --exit-code`](inspect.md#diff-two-builds) also compares modes and empty directories. Two staged trees from builders with different umasks now differ | Stage both builds on one builder, or `unpack` both images and compare those trees |
| 2.0.3 | With a login that is an identity token, `--push` and `index` fail if the token server [has only `http`, or redirects](security-changes.md#an-identity-token-sent-to-an-http-realm-or-across-a-redirect). A server on `localhost` can use `http` | Give the token server an `https` address that does not redirect |
| 2.0.2 | `unpack` refuses an image whose layers hold [more than 16 GiB in all](security-changes.md#an-image-whose-layers-decompress-past-16-gib-in-all) once decompressed | Since 2.12.0, set a higher [`--max-size`](inspect.md#unpack-an-image) for an image that you trust |

To go from 1.x to 2.x, read [Removed in 2.0.0](#removed-in-200) too.

### New in 2.x

The main new features, newest first. The [changelog](https://github.com/schubydoo/scratchsmith/blob/main/CHANGELOG.md)
has all of them.

- **2.12:** `--packages` also names [the packages of an apk host](check-image.md#apk-packages), such as Alpine.
- **2.12:** `pack --sysroot` takes [musl programs](platforms.md#pack-against-a-sysroot) too, also on a host of the
  other architecture. `pack` and `graph` can take the root from
  [a distro image](platforms.md#a-root-from-a-distro-image) with `--sysroot-image`. `verify` can check
  [which repository a signature comes from](verifying.md#the-repository-of-the-signer).
- **2.12:** `pack go` and `pack github` can attach [a signed record of the source](provenance.md) to the pushed image,
  with `--provenance`. `verify --provenance` checks it.
- **2.11:** `pack` takes [musl programs](platforms.md#pack-a-musl-binary) on arm64 too. `post-pack`
  [hooks](ci.md#run-your-own-steps-before-and-after-a-pack) run with `pack go` and `pack github`.
  [`--cgo-confine`](pack-go.md#confine-the-build) also confines a `pack go` build with cgo off.
  [`pack go --platform`](pack-go.md#build-for-another-platform) builds for arm64 on amd64, or the other way round.
  `pack github` can check [GitHub's attestation of the file](pack-go.md#check-githubs-attestation-of-the-file), and
  [which repository a signature comes from](pack-go.md#the-repository-of-a-signature). `unpack` takes
  [a layer of up to 16 GiB](inspect.md#the-limits-of-unpack).
- **2.10:** `unpack` reads the AWS Lambda base images. With a newer cosign, `pack github` takes
  [more signer patterns](pack-go.md#check-who-signed-the-file). The rest are [warnings](#deprecated-input-shapes)
  and fixes.
- **2.9:** the [GitHub Action](github-action.md#inputs) has the input `packages-confine`. The rest are fixes.
- **2.8:** `pack github` can check [who signed the file](pack-go.md#check-who-signed-the-file).
  [`--packages-confine`](platforms.md#limit-where-the-package-tools-can-write) limits where the package
  tools can write with `--sysroot`. `unpack` reports [file capabilities](inspect.md#the-unpack-json-report).
- **2.7:** [`pack github`](pack-go.md#fetch-and-pack-a-github-release-file) packs a file of a GitHub release.
  [`--cgo-confine`](pack-go.md#build-with-cgo) limits what a cgo build can read. The container images are
  also on Docker Hub.
- **2.6:** no large new feature. This version has mostly fixes, also for security.
- **2.5:** [`pack go`](pack-go.md#fetch-and-pack-a-go-module) builds a Go module and packs it, with
  `--cgo` if it needs cgo. [Hooks](ci.md#run-your-own-steps-before-and-after-a-pack) run your commands
  before and after a pack.
- **2.4:** [`--sysroot`](platforms.md#pack-against-a-sysroot) reads the libraries under another root, also
  for another architecture. `unpack --platform` picks one image of a multi-arch archive.
- **2.3:** `pack` takes [musl programs](platforms.md#pack-a-musl-binary) on x86_64.
  [`verify`](verifying.md#with-scratchsmith-verify) checks the signature that `--sign` made.
- **2.1:** [`--add-binary`](configure-image.md#add-a-program-with-its-libraries) adds a second program with
  its libraries, and [`--tmp`](configure-image.md#add-a-writable-tmp) adds a writable `/tmp`.
  [`--push-untagged`](usage.md#push-without-a-tag) pushes without a tag. `lint --format json` prints the
  report as JSON.

## Deprecated input shapes

A deprecated input shape still works. Scratchsmith accepts it, prints a warning to
standard error, and exits with the same code as before. The table says what 3.0 does instead. The
`--packages-confine` row is a changed default, which gives no warning.

| Input | Warned since | In 3.0 | Write this instead |
|---|---|---|---|
| [A digest in the `--push` reference](#push-digest) (or the `push` key), such as `ghcr.io/owner/app@sha256:…` | 2.1.0 | Refused | A tag, such as `ghcr.io/owner/app:1.0`, or the repository alone with `--push-untagged` |
| [A `diff` argument that is not a directory](#diff-file-argument), such as `diff a.tar b.tar` | 2.1.0 | Refused | Two rootfs directories, such as from `pack --no-build --output` or `unpack` |
| [Two trees for `diff --exit-code` that differ only in FIFOs, sockets or devices](#diff-special-files) | 2.11.0 | Exits `1` | Trees without these files, if the gate must not see them |
| [An `index --sign` source named by a tag](#index-sign-tag-source), such as `ghcr.io/owner/app:1.0-amd64` | 2.6.0 | Refused | The source by digest, such as `ghcr.io/owner/app@sha256:…`, which `pack --push --sign` reports as `signed`, or as `pushed` with `--push-untagged` |
| [A registry request that moves no data for 30 minutes](#stalled-registry-request), in `--push`, `index` or `verify` | 2.10.0 | The request ends, and the command exits `1`. 2.x goes on waiting | A registry, proxy or network that answers in time. The earlier warnings alone, such as after 60 seconds, need no change |
| [An empty uid in `--user`](#user-empty-uid) or the `user` key, such as `--user ""` or `--user :1000`, or one of only whitespace, such as `--user " "` | 2.6.0, 2.7.6 (with `--no-build`) | Refused | A uid, such as `65532`, or no `user` at all for the non-root default |
| [A relative `--workdir`](#relative-workdir) or `workdir` key, such as `--workdir data` | 2.10.0 | Refused | An absolute path, such as `/data` |
| [A `--smoke` run that exits with code 125](#smoke-exit-125) when the container did not start, or when the engine gives no clear answer | 2.6.0 | Fails the pack | Read the engine's messages in the warning and fix what kept it from running the image. A program that itself exits 125 needs no change |
| [A `--smoke` run after the pack warned that a file will not or cannot start](#smoke-version-gap), such as an `--add-binary` file, or after any other warning except `no NSS modules staged` if the kernel refused the program in one of three cases | 2.6.0 (glibc version), 2.7.0 (libstdc++ or libgcc_s version, library name with a `$` token), 2.8.0 (a library that the image's loader does not find), 2.12.0 (the kernel refused the program) | Fails the pack | Do what the warning says, or leave out the object that it names. Replace a program that the kernel refused with one built for the host's architecture |
| [`--upx` (or `upx = true`) with `--sbom` or `--scan`](#upx-with-sbom-or-scan) (or the `sbom` and `scan` keys), and with `--scan-fail-on` (or `scan-fail-on`) for a program that is not Go | 2.6.0 | Refused | Drop `--upx`, or write the SBOM and run the scan from a second pack without `--upx`. That SBOM lists the uncompressed program, and the image you ship has another digest |
| [A binary path that is a link to a file of another name](#linked-name-entrypoint), such as `/usr/bin/id` to `/bin/busybox`, with no `--entrypoint` (or `entrypoint` key). Not a versioned name, such as `python3` for `python3.13`, or a link to the same name in another directory | 2.7.0 | The default entrypoint becomes the path you name, not the real path | `--entrypoint` with the real path, such as `--entrypoint /bin/busybox`, to keep the 2.x result |
| [An `--oci-archive` path such as `/dev/fd/3` after `3>&1`](#oci-archive-other-path), in GitHub Actions, that leads to standard output or standard error, when that stream is not a file or `/dev/null` | 2.7.0 | Checked as `/dev/stdout` is, so text that the runner reads as a workflow command fails the pack | A file path |
| [An `--output` directory that another user can change](#output-staged-in-place), when the pack cannot stage in `$TMPDIR` | 2.7.0 | Refused | `TMPDIR` set to a writable directory that syft and grype can read, and [enough room](usage.md#stage-a-rootfs-directory-and-build-no-image) there and in the output directory |
| [A program with a relative loader path](#relative-loader-path) | 2.7.0 | Refused | `-Wl,--dynamic-linker=` with an absolute path |
| [A program with a loader path that the kernel cannot use](#loader-path-that-the-kernel-cannot-use): one with no NUL byte at its end, a relative one that is not UTF-8 (it works only if the image has that loader), or, with `--sysroot`, one that ends in `/` or `/.`. Also a tini from `--init` with such a path | 2.10.0 | Refused by `pack`, and a program also by `graph` | `-Wl,--dynamic-linker=` with the absolute path of the loader, or another tini |
| [A relative `--include` path with `pack go`](#go-relative-include) (or in the `include` key), such as `--include ../../lib/libplugin.so`, which is read from the temporary directory of the build | 2.7.0 | Read from `/usr/local/bin` | The absolute path that the warning names, or with `--sysroot` and a file from outside the root, the absolute path of a copy in the root |
| [An `--add-file` or `--add-binary` source under `--sysroot` with no `DST`](#sysroot-source-no-dst) (or such a config entry), such as `--sysroot /srv/root --add-file /srv/root/etc/app.conf` | 2.7.0 | Lands at `/etc/app.conf` | `/srv/root/etc/app.conf:/etc/app.conf` |
| [`--scan-fail-on` when the scan cannot see the packages](#gate-without-package-records), with the default `--packages`, or for an rpm database that is damaged or beside an unread dpkg one, and names no package, also with `sbom` or `image`. A limit in a project's grype file or in [grype's own configuration](check-image.md#the-configuration-of-syft-and-grype) counts too | 2.8.0, 2.10.0 (a database that an I/O error hides, more kinds of link out of the `--sysroot` root to the only one, or an unread dpkg one beside an rpm one that names no package) | Fails the pack | Fix the cause that the warning names, or set `--packages report` to scan without the packages |
| [A severity limit in grype's own configuration when grype could not read a file of the image](#own-limit-missed-file), such as `GRYPE_FAIL_ON_SEVERITY` with `--scan` | 2.10.0 | Fails the pack, as `--scan-fail-on` does already | Fix the cause that the warning names, such as a `TMPDIR` with too little room |
| [`--sbom` or `--scan` with a file that `pack` cannot make readable](check-image.md#files-without-owner-read-access). The SBOM leaves the file out | 2.8.0 | Fails the pack, as a scan gate does already | Give the owner read access to the source file |
| [`--sbom` or `--scan` with a kept link, when `pack` cannot make the tree that syft and grype read](check-image.md#links-in-the-sbom-and-the-scan) | 2.8.0 | Fails the pack | A shorter path for the file that the warning names, `TMPDIR` set to a writable directory with room for two copies of the image, or no kept link |
| [A library directory whose name holds a line break](security-changes.md#library-directory-with-a-line-break), which `pack` leaves out of the image's list | 2.8.0 | Refused, but not for an image of another architecture | A directory name without a line break, also in the `RPATH` or `RUNPATH` that names it |
| [A library that the program needs to start and that only an `--include` library finds](#start-library-of-an-include) | 2.8.0 | Refused if the program cannot start | A copy in a directory that the loader searches for the object that needs it |
| [A library that musl's loader can miss](architecture.md#the-search-rules-of-musls-loader), because it reads the search path in another way | 2.8.0 | Fails if musl's own search finds no copy | What the warning says: a short absolute directory in place of `$ORIGIN`, or a shorter path |
| [A library that the loader takes from a folder of `ld.so.conf`](#library-of-ld-so-conf), with `--sysroot`, when Scratchsmith finds another file of that name first, such as in a default directory | 2.12.0 | The image gets the file that the loader takes | `--sysroot-image`, which follows the loader now, or only one of the two files in the root |
| [A library of another architecture](#library-of-another-architecture) than the program | 2.8.0 | Refused by `pack` and `graph` | A copy for the program's architecture where the warning says |
| [A library of another byte order, or of the other ARM float type](#library-of-another-byte-order) (hard or soft), than the program. Also a program from `--add-binary` or a tini from `--init` of another byte order or, if it and the program are dynamic, of the other float type | 2.10.0 | Refused by `pack` and `graph` | A copy of the program's byte order and float type where the warning says |
| [A needed name that ends in `/` or `/.` after a file](#needed-name-that-ends-in-a-slash), such as `/opt/lib/libx.so/`, with `--sysroot` | 2.10.0 | Refused by `pack` and `graph` | The name without that end, in the program or library that the warning names |
| [An image with a layer entry of tar type `7` or of an unknown type](#layer-entry-of-an-unknown-type), in `unpack` | 2.10.0 | Refused | An image that is built again without that entry |
| [A `lint` gate that passes only through a symbol that the program defines itself](#lint-gate-own-symbol), with `--fail-on no-canary` or `no-fortify` | 2.8.0 | The gate fails | A build with that protection and without that symbol, or no such gate |
| [A `lint` RELRO gate that a static program without glibc or Android's libc passes](#lint-gate-static-relro), such as a musl one, with `--fail-on no-relro` or `partial-relro` | 2.8.0 | The gate fails | No such gate, or a link that is dynamic or with glibc 2.31 or later. For `partial-relro`, also `-z now`, and a static PIE if static |
| [An upload to a plain `http` address](#https-registry-http-address) that a registry with `https` names, with `--push` | 2.10.0 | Refused | A registry, or a proxy before it, that names `https` addresses |
| [A read by digest that is redirected to plain `http`](#https-registry-http-address) from a registry with `https`: by `index`, or by `verify` of an image given by digest | 2.10.0 | Refused | A registry, or a proxy before it, that redirects to `https` |
| [A signature for `pack github --asset-bundle` that is not from the repository of the release](#asset-bundle-other-repository), with the issuer of GitHub Actions | 2.11.0 | Refused | `--asset-certificate-github-workflow-repository` with the repository that signs the file |
| [A signature for `verify` that is not from the repository that the identity names](#verify-other-repository), with the issuer of GitHub Actions | 2.12.0 | Refused | `--certificate-github-workflow-repository` with the repository that signs the image |
| [A file name pattern in the `args` input of the GitHub Action](github-action.md#args) that matches files on the runner, such as `--config *.toml` | 2.10.0 | Passed as written, not as the file names | The file names themselves |
| <a id="packages-confine-default"></a>`--sysroot` or `--sysroot-image` with no [`--packages-confine`](platforms.md#limit-where-the-package-tools-can-write) (or `packages-confine` key) | Not warned, because `auto` only warns where the limit is not possible | The default becomes `auto`, not `off`. A package tool that is a script can fail under it | `--packages-confine off` to keep the 2.x result, or `auto` to get the 3.0 result now |

Each row links to the text that explains the problem with the input.

<details markdown="1" id="push-digest">
<summary markdown="block">

### A digest in the `--push` reference: the push fails unless it is the image's own digest

</summary>

A registry stores a manifest only under that manifest's own digest. A push to any other digest
fails at the registry, and nobody knows the right digest before the image is built. With
`--sign`, scratchsmith already signs the image by the digest that the push stored. Through
2.0.3, a push to a digest could also crash scratchsmith when the registry answered without a
`Location` header, as AWS ECR does. That crash is fixed, and the push still goes to the digest.

</details>

<details markdown="1" id="diff-file-argument">
<summary markdown="block">

### A `diff` argument that is not a directory: `diff` reads a file as an empty tree

</summary>

`diff` compares two directory trees. It reads a file argument as an empty tree, so
`diff --exit-code a.tar b.tar` prints no changes and exits 0 for two different archives. Through
2.0.3 it did so with no warning. To compare two OCI archives, `unpack` each one into a directory
and compare those.

</details>

<details markdown="1" id="diff-special-files">
<summary markdown="block">

### Trees that differ only in FIFOs, sockets or devices: `diff --exit-code` exits 0

</summary>

Through 2.10.0, `diff` skipped a FIFO, a socket or a device without a word, so it printed `no changes`
for two trees that differ only in such files. 2.11.0 names each one that is in only one tree, or whose
type or device number differs. `--exit-code` still exits `0` for them and prints a warning. 3.0 exits
`1`. If the gate must not see these files, such as a socket that a running program left, delete them
from copies of both trees first, for example with `find tree ! -type f ! -type d ! -type l -delete`.

A directory that holds only such files counts as an empty directory in 2.x, so `--exit-code` already
exits `1` if only one tree has it. 3.0 still exits `1`, but no longer lists it as empty.

</details>

<details markdown="1" id="index-sign-tag-source">
<summary markdown="block">

### An `index --sign` source named by a tag: the signature may vouch for a swapped image

</summary>

`index` reads each source's digest from the registry once, and the index lists that digest, or for
[an index of one image](platforms.md#multi-arch-images) what that index lists. For a tag source, that is whatever image the tag named at that moment, so `index --sign` vouches for an
image that someone with push access to the tag may have swapped in after you pushed it. A source by
digest names the image itself. The warning names the digest each tag resolved to, so you can
compare it with the one your `pack --push` reported.

</details>

<details markdown="1" id="stalled-registry-request">
<summary markdown="block">

### A registry request that moves no data for 30 minutes: the command waits without end

</summary>

A registry or a proxy can keep a connection open and never answer. Then `--push`, `index` or `verify`
can hang until someone stops it, and in CI that can be the time limit of the job. With a stored login, the
command fails after 60 seconds if the registry does not answer the first request, so it hangs only if the
registry goes silent later.

The 30 minutes count for one request, not for the whole push. They start again when the system takes more
of the upload, or when a part of the answer comes. scratchsmith does not see what the system still has to
send. 2.x prints the warning at 30 minutes and goes on waiting.
[Registry connections](reference.md#registry-connections) has the earlier warnings and the other time limits.

</details>

<details markdown="1" id="user-empty-uid">
<summary markdown="block">

### An empty uid in `--user`: the image runs as root, or does not start

</summary>

An empty uid is not the non-root default. The image's config keeps the empty value, and the
container runtime runs it as uid 0. The pack warns that the image runs as root, as for
`--user 0`. A uid of only whitespace is no uid either. Docker looks it up as a user name in the
image's passwd, finds none, and does not start the container, so the pack does not call it root.

</details>

<details markdown="1" id="relative-workdir">
<summary markdown="block">

### A relative `--workdir`: many container runtimes do not start the image

</summary>

`pack` writes the path into the image as you give it. runc, which Docker uses by default, does not start
a container with a relative one. Podman with crun starts it, and reads `data` as `/data`. Only a path
that starts with `/` is absolute, so `.` and a space are relative too. An empty value stays accepted: the
program starts in `/`.

</details>

<details markdown="1" id="smoke-exit-125">
<summary markdown="block">

### A `--smoke` run that exits with code 125: the engine does not say that the program started

</summary>

docker and podman exit with code 125 for most failures of their own. A program can also
exit 125 itself, and the code alone cannot tell the two apart. Since 2.7.0, scratchsmith asks the
engine whether the container started. If it did, the 125 is the program's own: the smoke run
passes with no warning, in 3.0 too. If it did not, or if the engine gives no clear answer,
scratchsmith warns, and 3.0 fails the pack.

</details>

<details markdown="1" id="smoke-version-gap">
<summary markdown="block">

### A `--smoke` run after a warning that a file will not start: the pack only warns

</summary>

`pack` warns that a file will not start when the image lacks one of these:

- a glibc, libstdc++ or libgcc_s version that the file needs, and not only weakly
- every file that the loader can open for a needed name with `$ORIGIN`, `$LIB` or `$PLATFORM`, if
  `pack` found the library at the name as written, for example in a directory that is itself named
  `$ORIGIN`

It warns that a program cannot start when the image's loader does not find a library that the program
needs to start.

If that file is the program that the smoke run starts, or a library that it loads at the start, the
pack [already fails](security-changes.md#smoke-run-whose-loader-refused-a-library-version), because the loader refuses it.
Otherwise, a smoke run that passes only warns until 3.0. That can be an `--add-binary` file, an
`--include` library, or the binary itself when `--entrypoint` starts another program.

Since 2.12.0, scratchsmith also warns if the kernel refused the program in one of
[three cases](reference.md#up-to-2110-a-smoke-run-whose-program-the-kernel-refused), and the pack gave any warning before
the run, other than `no NSS modules staged` for a static program.

</details>

<details markdown="1" id="upx-with-sbom-or-scan">
<summary markdown="block">

### `--upx` with `--sbom` or `--scan`: the SBOM and the scan may miss modules or crates

</summary>

syft and grype read the program that the image ships. After `--upx`, that is the compressed
program, and they may not find what it was built from inside it: a Go program's module list, or
the crate list that `cargo auditable` writes into a Rust program. The SBOM can then leave those
out, and the scan never counts their vulnerabilities. For a Go program the gate pair is already
refused (see
[`--upx` with `--scan-fail-on` on a Go program](security-changes.md#upx-with-scan-fail-on-on-a-go-program)), except for a
`fail-on-severity` in the grype file of a project, which only warns until 3.0. For a
Rust program built with `cargo auditable`, the gate still runs until 3.0, and it may miss crates.
Drop `--upx` for such a program now.

</details>

<details markdown="1" id="linked-name-entrypoint">
<summary markdown="block">

### A binary path that is a link to another name: the program runs as the wrong name

</summary>

In 3.0, the default entrypoint for a link that `pack` warns about becomes the path you name, and the
image keeps that path as a link to the binary. Any other link keeps the real path.
[Configure the image](configure-image.md#image-metadata-and-entrypoint) explains the problem and has the rules of the
warning.

- To keep the 2.x result in 3.0, set the real path: `--entrypoint /bin/busybox`.
- To get the 3.0 result now, set `--symlinks copy-unsafe --entrypoint /usr/bin/id`.

Either one stops the warning.

</details>

<details markdown="1" id="oci-archive-other-path">
<summary markdown="block">

### An `--oci-archive` path such as `/dev/fd/3` in GitHub Actions: the archive skips the check

</summary>

In GitHub Actions, scratchsmith checks an archive that it writes to `/dev/stdout` or `/dev/stderr`
(see [An archive on a stream in GitHub Actions](ci.md#an-archive-on-a-stream-in-github-actions)).
After `3>&1`, `/dev/fd/3` leads to the same stream but skips that check. If the stream is the
runner's log, a workflow command in the archive, for example in a label, acts on the job. Until 3.0,
the pack writes the archive as before, and then prints the warning on standard error. After `3>&2`,
that is the same stream, so it holds the archive and then the warning.

</details>

<details markdown="1" id="output-staged-in-place">
<summary markdown="block">

### An `--output` directory that another user can change: the pack may stage in it

</summary>

When `pack --no-build` cannot use a [private folder](usage.md#stage-a-rootfs-directory-and-build-no-image),
such as when a tool cannot work on the tree there, it stages in the output directory. Then another
user can [change the tree during the pack](security-changes.md#output-directory-that-changes-while-pack-runs), if the
directory belongs to them, its mode or default ACL lets them write there, or they can move it or a
link on the way to it.

A directory of yours that only its group can write to, as with umask `002`, does not count if a directory
above it is yours and closed to all others, such as a home directory of mode `700`. An ACL that the
pack can see on either one makes it count. The pack cannot see a member of the group who reaches the
directory another way, such as through a container that mounts it.

</details>

<details markdown="1" id="relative-loader-path">
<summary markdown="block">

### A relative loader path: the result depends on the current directory

</summary>

The kernel reads such a path (`PT_INTERP`) from the working directory of the program, and
scratchsmith from the directory you run it in. `pack` also warns when `--workdir` keeps the program
from starting.

</details>

<details markdown="1" id="loader-path-that-the-kernel-cannot-use">
<summary markdown="block">

### A loader path that the kernel cannot use: the program may not start by itself

</summary>

A path (`PT_INTERP`) with no NUL byte at its end usually comes from a tool that edited the file. The kernel
refuses it with `Exec format error`. A path that only lost its NUL mostly fails already, because `pack` reads it without its
last letter. The other two usually come from a wrong `-Wl,--dynamic-linker=` value. The kernel opens no file by a path
that ends in `/` or `/.`. Without `--sysroot`, such a program already fails the pack. `pack` and `graph` do not
read a relative path that is not UTF-8, so the image can lack that loader.

In 2.x, an image that starts the loader itself, with the program as its argument, can still work. 3.0 refuses
that too. An `--add-binary` file with such a path gets a plain warning. So does a program whose loader path
leads to a file that names a loader itself, as a program does. That is probably no loader, but a custom one can
work.

</details>

<details markdown="1" id="go-relative-include">
<summary markdown="block">

### A relative `--include` path with `pack go`: it is read from a directory with a random name

</summary>

`--include` reads a relative path from the directory of the binary. `pack go` builds the program in
a new directory under `$TMPDIR`, or `/tmp`, so `../../lib/libplugin.so` is `/tmp/lib/libplugin.so` by
default. Every local user can put a file there. 2.x still reads the path only there, with or without
`--cgo`, and warns when it names a file. A path that names the program itself does nothing. 3.0
reads the path from `/usr/local/bin`, the program's directory in the image, as `pack github` does.

An absolute path has the same meaning in 2.x and 3.0. With `--sysroot`, it is read under the root,
so first copy a file from outside the root into it. For a file that is already in the root, the
absolute path puts the library only at its path in the root. Unless `$TMPDIR` is in the root too, the
relative path also gives the image a link at the library's path on the host.

</details>

<details markdown="1" id="sysroot-source-no-dst">
<summary markdown="block">

### A source under `--sysroot` with no `DST`: the image gets a path of the build host

</summary>

With the command in the table, the file lands at `/srv/root/etc/app.conf` in the image, where no
program looks for it.

One kind of program needs the path with the prefix, for
[its `$ORIGIN`](configure-image.md#add-a-program-with-its-libraries). A library that a program loads from such a
path needs it too. If `pack` sees such a need, the warning says to set the `DST` to that path. Any
other `DST` with the prefix gets a plain warning, and 3.0 does not move the file.

`pack` does not see every use of a file. Examples are a library that a program loads with `dlopen` or
finds through `LD_LIBRARY_PATH`, and a file that a script opens. So any other advice starts with "If
nothing in the image opens it at this path". If something does, set the `DST` to the path with the
prefix.

Otherwise, if the image already holds the path without the prefix, as it holds its own `/etc/passwd`,
choose another `DST` or leave the entry out.

</details>

<details markdown="1" id="gate-without-package-records">
<summary markdown="block">

### A scan gate that cannot see the packages: the gate can pass without them

</summary>

Without the package records, the scan does not see glibc or OpenSSL as packages, so the gate can pass
although they have known vulnerabilities. A limit of grype's own, such as `GRYPE_FAIL_ON_SEVERITY`, is a
gate here too, if grype reports it: it gives the same warning, and 3.0 fails the pack. The warning comes
for a dpkg or rpm database if:

- This host has no `dpkg-query` or `rpm` that works, as in the `:toolbox` image, and `pack` reads no other
  database. Pack on a host that has it.
- The tool fails, or cannot export the records, as the rpm 4.11 of CentOS 7. Set
  `--packages report` to scan without the packages.
- `rpm` finds a package in a damaged database but names none for the bundled files, also with an
  explicit `sbom` or `image`. Restore the database, or pack on another host.
  [Other damage](check-image.md#hosts-with-no-package-database) can give no such warning.
- An I/O error, such as one of the disk, hides the database, with [one exception](check-image.md#what-the-scan-gate-can-miss)
  beside an apk database. Check the disk or the network share.
- A link in a `--sysroot` root leads to the database on this host, and `pack` reads no other one. Put the real
  file or directory in place of the link. If `pack`
  [refuses the link](platforms.md#packages-from-the-database-of-the-root), such as `var/lib/dpkg`, a directory
  above it, or `status` in it, it does not read an apk database in the root either. Without a `dpkg-query`
  that works here, `pack` does not refuse such a link, and it reads the apk database.
- `pack` reads an rpm database and leaves out a dpkg one, which needs `dpkg-query` or is behind such a link,
  and `rpm` names no package, not even for the C library. This also counts with an explicit `sbom` or
  `image`. Install `dpkg-query`, or replace the link. If `rpm` names a package, 3.0 does not fail the pack
  for the dpkg database.
- An `--add-file` or a kept link is at the path of the records. Give it another path in the image. At a
  directory that leads to them, it [fails most of these packs](check-image.md#when-the-package-records-cannot-be-written)
  already.

The warning names any other cause.

</details>

<details markdown="1" id="own-limit-missed-file">
<summary markdown="block">

### A limit of grype's own and a file that grype could not read: the pack passes without it

</summary>

With `--scan-fail-on`, a pack fails if grype
[could not unpack or copy a file of the image](check-image.md#files-that-syft-and-grype-copy-to-tmpdir), or can
miss a Nix database. It also fails if an entry that grype can read as its configuration, or in place of the
image, [came into the directory](security-changes.md#a-project-entry-that-grype-reads-in-place-of-the-image)
where you run `pack` during the scan. With a limit such as `GRYPE_FAIL_ON_SEVERITY`, the pack goes on. In 3.0,
both fail.

The warning comes only if grype reports its limit. A damaged file fails neither of the two, also in 3.0.
Nor does a failed update of grype's database if grype can go on with the one that it has.

</details>

<details markdown="1" id="start-library-of-an-include">
<summary markdown="block">

### A library that only an `--include` library finds: the program cannot start

</summary>

A program loads all that it needs before it opens an `--include` library, so it cannot use the search path
of that library. [An example](configure-image.md#library-only-an-include-finds) is with `--include`. 3.0
still packs a program that starts, as when the image's `/etc/ld.so.cache` leads to the library.

</details>

<details markdown="1" id="library-of-ld-so-conf">
<summary markdown="block">

### A library in a folder of `ld.so.conf`: the image gets another file than the root's loader takes

</summary>

The loader looks in the folders that `/etc/ld.so.conf` names, such as `/usr/local/lib`, before its default
directories. Up to 2.11, `pack` did not read that file. If 2.11 found every library, the image stays the same
in 2.x, so the program in the image can get another file than in the root. That can be one of another
architecture, of a default directory, or of
[an entry that only Scratchsmith searches](architecture.md#entries-that-only-scratchsmith-searches). The
warning names both folders. [The rule](platforms.md#the-folders-of-ld-so-conf) is with `--sysroot`.

</details>

<details markdown="1" id="library-of-another-architecture">
<summary markdown="block">

### A library of another architecture: the program can fail to start or crash

</summary>

The glibc loader does not load such a file. musl can refuse it, crash as it loads it, or load it, and then
the program crashes when it uses the library. This is also true for a library that only an `--include`
library or an added file needs. If the program works without that one, you can leave it out.

</details>

<details markdown="1" id="library-of-another-byte-order">
<summary markdown="block">

### A library of another byte order or ARM float type: the program can fail to start or get wrong values

</summary>

No loader loads a library of another byte order. For a 32-bit ARM program, the loader of Debian and Ubuntu
also refuses a library of the other float type (hard or soft). Another glibc loader can load it, and then
floating-point values can be wrong. If the search for a glibc program finds a copy that fits, `pack` and
`graph` take that one and do not warn. In 2.x, they keep the other one only
[if a library is missing or refused without it](architecture.md#resolve).

`pack` also warns of such a program or library from `--add-binary`, of such a tini from `--init`, and of
such an NSS module beside libc. For an added program or a tini, the float type
counts only if both it and the packed program are dynamic. Beside a static program, `pack` can warn of a
library that does not fit a dynamic tini of the other float type. If that library fits the program, the
warning does not name 3.0.

</details>

<details markdown="1" id="needed-name-that-ends-in-a-slash">
<summary markdown="block">

### A needed name that ends in `/` after a file: the loader cannot open the library

</summary>

The kernel opens a path with that end only if it is a directory. With `--sysroot`, `pack` and `graph` find
the file, so the image holds a library that the program cannot load. Without `--sysroot`, the library is
already missing.

</details>

<details markdown="1" id="layer-entry-of-an-unknown-type">
<summary markdown="block">

### A layer entry of an unknown tar type: Docker and podman refuse the image

</summary>

`unpack` writes a plain file for an entry of tar type `7` (a contiguous file) or of an unknown type, so it
shows an image that Docker and podman do not load. The warning names the first such entry. A whiteout of
such a type gives no warning, because runtimes read it by its name.

</details>

<details markdown="1" id="lint-gate-own-symbol">
<summary markdown="block">

### A `lint` gate and a symbol of the program itself: the gate can pass without the protection

</summary>

`lint` looks for names such as `__stack_chk_fail` and `__printf_chk`. A function of the program itself with
such a name, for example `my_own_chk`, does not show that the compiler added the protection. If
libc has a function of that name, the program also calls its own one instead. So rename or remove it,
and build with `-fstack-protector-strong`, or with `-O2 -D_FORTIFY_SOURCE=2`. On musl, drop `no-fortify`, which cannot be
checked there. For a [static program](check-image.md#a-static-program), drop both gates.

</details>

<details markdown="1" id="lint-gate-static-relro">
<summary markdown="block">

### A RELRO gate and a static musl program: it passes without the protection

</summary>

The loader makes the RELRO range read-only. A static program has none, and musl's start code does not do it.
In 3.0, `hardening.relro` in the JSON report becomes `"none"`. A static glibc program passes
`partial-relro` only as a static PIE: link it with `-static-pie -Wl,-z,relro,-z,now`.

</details>

<details markdown="1" id="https-registry-http-address">
<summary markdown="block">

### An `https` registry that leads to plain `http`: others can read what is sent

</summary>

Anyone on the network path can read what goes over plain `http`. This happens in two cases:

- **An upload:** the registry answers the start or a later step of an upload with the address for the next
  step. If that address has `http`, the layer or the end of the upload goes there. A registry behind a TLS
  proxy can do this if it does not know that its clients use `https`.
- **A read by digest:** the registry redirects the read of a manifest by its digest, or of the image config
  that `index` reads. scratchsmith compares the bytes with the digest, so nobody can swap them unseen.

The login does not go to such an address. The warning names the first address of each case, without its
query. Many registries name `https` addresses if the proxy sends the header `X-Forwarded-Proto: https`.
A registry at `localhost`, `127.0.0.1` or `::1` has `http` itself, so it gives no warning, and 3.0 changes
nothing for it. scratchsmith [already refuses](security-changes.md#an-https-registry-that-leads-to-a-plain-http-address)
the other redirects to plain `http`.

</details>

<details markdown="1" id="asset-bundle-other-repository">
<summary markdown="block">

### A release file that another repository signed: the identity does not say which one

</summary>

With `--asset-bundle`, `pack github` checks the identity and the issuer of the signer. In GitHub Actions, the
identity is the file of the workflow. If repositories share a reusable workflow, it is the same for all of
them, so [it does not say which repository](pack-go.md#the-repository-of-a-signature) the signature comes from.

Since 2.11.0, the pack warns if the issuer is that of GitHub Actions and cosign does not confirm the repository of
the release. 3.0 refuses such a file. That can also be a good file, if a project builds and signs in one
repository and releases in another, or if the repository had another name then.

Find out which repository signs the files of the project, for example from its documentation. If you trust that
repository, name it with `--asset-certificate-github-workflow-repository`, or with
`asset-certificate-github-workflow-repository` in `[fetch]`. Then cosign checks that one, and the warning is gone.
A signature with another issuer, such as Google's, gives no warning, and 3.0 does not change it.

</details>

<details markdown="1" id="verify-other-repository">
<summary markdown="block">

### An image that another repository signed: the identity does not say which one

</summary>

`verify` warns if cosign does not confirm
[the repository that the identity names](verifying.md#the-repository-of-the-signer). With `--sbom` or `--provenance`,
it also checks the attestation for it, if the signature passed that check. With both, it stops at the first that
fails. The image can still be good, if its repository calls a
signing workflow of another one.

If you trust the repository that signs the image, name it with the option or cosign's variable. Then the warning is
gone. 3.0 changes nothing for another issuer, or for a pattern that names no single repository.

</details>

## An exit code that changes in 3.0

`verify` already refuses the input below and exits `1`, the same code as for an image that is not signed.
Since 2.10.0 it also prints a warning with that refusal. 3.0 exits `2`, before any request to the registry.

With `--sbom`, 2.x first looks for cosign and reads the image. If that fails, `verify` exits `1` with that
error and no warning, but 3.0 exits `2` there too. A command that already exits `2` gives no warning.

| Input of `verify` | Write this instead |
|---|---|
| An empty `--certificate-identity` or `--certificate-oidc-issuer`, such as from a variable that is not set | [Both values](verifying.md#with-scratchsmith-verify) |
| A `--certificate-identity-regexp` pattern that starts with `^` and has a `)` that closes no group, such as `^a)` | `\)` for the character itself, or the missing `(` |

If a script reads the exit code, let it also take `2` as a failure. A pattern that only cosign refuses,
such as `^a(`, still exits `1` in 3.0.

<a id="tolerances-ending-in-20"></a>

## Tolerances

A tolerance is different from a deprecated input shape. It is input that Scratchsmith accepts but
cannot use in full, so the result can be an image with a part absent. The next major version
reports it as an error. Until then, each tolerance prints one warning line to standard error, and
the exit code stays the same.

No tolerance is listed now. Version 2.0.0 ended the 1.x tolerances, and the list
[Removed in 2.0.0](#removed-in-200) names each one.

## Refused without a deprecation cycle

Some changes close a security hole, so they do not wait for a major version. The
[security exception](https://github.com/schubydoo/scratchsmith/blob/main/COMPATIBILITY.md#the-security-exception)
in COMPATIBILITY.md lets a minor or patch release refuse input that is the attack itself, that
scratchsmith cannot tell from the attack, or that goes past a limit that stops the attack. It also lets
one fail a gate that would pass what it did not check, stop using a file that the user did not name, or
make a result safe that is itself the hazard. Each case says what the old versions did, and what
scratchsmith does now. If a refusal can also hit rare valid input, the case names that input, and a way
around the refusal if there is one. The cases are in eight groups, by what the case is about:

| Group | Commands |
|---|---|
| [The binary, its libraries and the NSS modules](security-changes.md#the-binary-its-libraries-and-the-nss-modules) | `pack`, `graph`, `lint` |
| [A sysroot](security-changes.md#a-sysroot) | `pack`, `graph` |
| [Other flags of `pack`](security-changes.md#other-flags-of-pack) | `pack` |
| [A registry login](security-changes.md#a-registry-login) | `pack --push`, `index`, `verify` |
| [The checks of `verify`](security-changes.md#the-checks-of-verify) | `verify` |
| [The archive that `unpack` reads](security-changes.md#the-archive-that-unpack-reads) | `unpack` |
| [The layers that `unpack` applies](security-changes.md#the-layers-that-unpack-applies) | `unpack` |
| [A scratchsmith release](security-changes.md#a-scratchsmith-release) | The GitHub Action, `install.sh` |

The cases are on the page [Security changes](security-changes.md), which also lists them
[by version](security-changes.md#the-cases-by-version). [All cases](#all-cases) has one line for each case.

## Removed in 2.0.0

This list shows what version 2.0.0 changed. Most inputs in it now fail, and one gets a new
default.

A row with "Not warned" changed with no warning first.

| Input | Warned since | Now | Write this instead |
|---|---|---|---|
| `--label NAME` with no `=` | 1.5.0 | A usage error, exit code 2 | `--label NAME=value`, or `--label NAME=` for an empty value |
| `--env NAME` with no `=` | 1.5.0 | A usage error, exit code 2 | `--env NAME=value`, or `--env NAME=` for an empty value |
| A `label` or `env` entry with no `=` in `scratchsmith.toml` | 1.5.0 | A usage error, exit code 2 | `"NAME=value"`, or `"NAME="` for an empty value |
| A nested `[profile.a.profile.b]` table | 1.5.0 | An error. `pack` exits `1` | A top-level `[profile.b]` table, with the keys it relied on repeated |
| `--packages` (the `packages` key) with no value | 1.9.0, only when `--sbom` or `--scan` ran on a host with a dpkg or rpm database | The default is `report,sbom`, so `--sbom` and `--scan` see the packages and a `--scan-fail-on` gate can find more. With rpm 4.11, as on CentOS 7 and Amazon Linux 2, [they do not](check-image.md#when-the-package-records-cannot-be-written) | `--packages report` (or `packages = ["report"]`) for the 1.x result |
| [A command line refused after the parse](#a-command-line-refused-after-the-parse-exits-2), such as `--watch --format json` | Not warned | A usage error, exit code 2. 1.x exited 1 | Fix the command line. A script that tests for exactly `1` must also accept `2` |
| `pack --no-build --output DIR` into a `DIR` that is not empty | 1.6.0 | An error before any file is staged. `pack` exits `1` | A new or empty directory, or `rm -rf DIR` first |
| `pack --no-build --output DIR` into [a `DIR` that cannot be listed](#an-output-directory-that-cannot-be-listed) | Not warned | An error. `pack` exits `1` | A directory that you can read, or a new one |
| A library that starts like an ELF and cannot be parsed | 1.6.0 | An error. `pack` and `graph` exit `1` and name the file. 1.x did not warn for a file that is not a regular file, such as a FIFO named with `--include`. `graph` now fails on it with no earlier warning. `pack` already refused it in 1.x | Replace the damaged file with an intact copy |
| A program interpreter (`PT_INTERP`) that starts like an ELF and cannot be parsed | 1.8.0 | An error. `pack` and `graph` exit `1` and name the file | Replace the damaged loader with an intact copy |
| [A library found only through an inherited `RPATH`](#a-library-found-only-through-an-inherited-rpath), by an object that has `RUNPATH` | 1.6.0 | Reported as missing, and `pack` and `graph` fail | Give that object the directory in its own `RUNPATH` |
| [`$PLATFORM` in a search path](#platform-with-no-value), on an architecture with no value for it | 1.6.0 | An error. `pack` and `graph` exit `1` and name the file that holds the search path | Write the directory name in the path |
| A `DT_NEEDED` library only in a directory whose name holds `:`, which [`ldconfig` does not cache](#a-needed-library-in-a-directory-whose-name-holds-a-colon) | Not warned | Missing. `pack` and `graph` exit `1`, and a `note:` line names the directory. 1.x exited 0, and the image exited 127 at start. An `--include` file there still stages | Move the library to a directory with no `:` in its name |
| The program or an `--include` library at a package record path on the host. This applies to an explicit `image` in `--packages`, or an explicit `sbom` with `--sbom` or `--scan` | Not warned | An error. `pack` exits `1` and names the path. 1.x exited 0, and the record replaced the file. With `sbom`, the pack then also deleted it | Remove `sbom` and `image` from `--packages`, or move the file on the host |

Five rows have a section below with more detail.

<details markdown="1">
<summary markdown="block">

### A command line refused after the parse exits 2

</summary>

Scratchsmith refuses some command lines only after the parse, because the refusal needs a
second flag or the config. Examples are `--watch --format json`, `pack` with no binary, and one
`--add-file` image path given twice. The 1.x contract promised only a non-zero code for these
refusals.

</details>

<details markdown="1">
<summary markdown="block">

### An output directory that cannot be listed

</summary>

`pack --no-build --output DIR` checks that `DIR` is empty. In 1.x the check skipped a `DIR`
that it had no permission to list, so it printed no warning and packed into it. Version 2.0.0
refuses that `DIR`, because it cannot prove that the directory is empty. This change had no
warning before 2.0. Give the pack a directory that you can read, or a new one.

</details>

<details markdown="1">
<summary markdown="block">

### A library found only through an inherited `RPATH`

</summary>

An `RPATH` is inherited: a library that the program loads also searches the program's `RPATH`.
A library that has its own `RUNPATH` does not search any inherited `RPATH` for the libraries
that it needs. Scratchsmith now applies that rule with no fallback, so the library is missing,
as it is for the loader. A `note:` line on stderr names the directory and the library that
needs the file. To fix it, link the library that needs the file with a `RUNPATH` that holds the
directory:

```console
$ cc -shared -fPIC -Wl,--enable-new-dtags -Wl,-rpath,/opt/app/lib -o libmid.so mid.c -lleaf
```

</details>

<details markdown="1">
<summary markdown="block">

### `$PLATFORM` with no value

</summary>

A library search path is an `RPATH` or a `RUNPATH` entry in the binary, or in a library that the
binary needs. It can contain the token `$PLATFORM`, and the loader replaces that token with the
name of the processor type. Scratchsmith knows that name for `x86_64` and `aarch64` only.

On any other architecture, the token has no value. Through 1.9, scratchsmith removed the token
and searched what was left, so `/opt/app/lib/$PLATFORM` became the parent directory
`/opt/app/lib/`. A library with the same name in that directory then shipped in place of the
correct one. Now `pack` and `graph` stop with exit `1` where 1.x warned, and the error names the
file that holds the search path. A search path that the loader never reads still passes, for
example an `RPATH` in a file that also has `RUNPATH`. When you link that file, write the
directory name in the search path and do not use the token:

```console
$ cc -Wl,-rpath,/opt/app/lib/riscv64 -o myapp main.c
```

</details>

<details markdown="1">
<summary markdown="block">

### A needed library in a directory whose name holds a colon

</summary>

A library that sits only in such a directory, for example in `x:y` from `RUNPATH` `$ORIGIN/x:y`, is
missing if `ldconfig` does not cache it under the needed name. A name that `ldconfig` skips is still
found, with a warning from `pack`. Architecture has
[the rules of `ldconfig`](architecture.md#empty-entries-and-a-directory-whose-name-holds-a-colon).

</details>

## All cases

This list has one line for each group and each case of
[Refused without a deprecation cycle](#refused-without-a-deprecation-cycle).

<div class="moved" markdown="1">

- <a id="the-cases-by-version"></a>[The cases by version](security-changes.md#the-cases-by-version)
- <a id="the-binary-its-libraries-and-the-nss-modules"></a>[The binary, its libraries and the NSS modules](security-changes.md#the-binary-its-libraries-and-the-nss-modules)
    - <a id="a-library-or-an-nss-module-that-is-not-a-regular-file"></a><a id="a-file-that-is-not-an-elf-named-by-the-binary-a-library-or-an-nss-module"></a><a id="an-elf-that-the-loader-cannot-load-named-by-the-binary-a-library-or-an-nss-module"></a>[A library, loader or NSS module that the image's loader cannot load](security-changes.md#a-library-or-an-nss-module-that-is-not-a-regular-file)
    - <a id="an-elf-whose-names-exceed-what-any-loader-opens"></a>[An ELF whose names exceed what any loader opens](security-changes.md#an-elf-whose-names-exceed-what-any-loader-opens)
    - <a id="soname-with-a-dot-dot-part"></a><a id="a-library-whose-soname-has-a--part"></a><a id="a-library-whose-soname-has-a-part"></a>[A library whose soname has a `..` part](security-changes.md#soname-with-a-dot-dot-part)
    - <a id="library-directory-with-a-line-break"></a><a id="a-library-directory-whose-name-holds-a-line-break"></a>[A library directory whose name holds a line break](security-changes.md#library-directory-with-a-line-break)
    - <a id="an-elf-with-more-than-65536-dt_soname-entries-to-check"></a>[An ELF with more than 65536 `DT_SONAME` entries to check](security-changes.md#an-elf-with-more-than-65536-dt_soname-entries-to-check)
    - <a id="a-library-loader-or-included-file-swapped-while-pack-runs"></a><a id="a-binary-library-loader-or-included-file-swapped-or-written-in-place-while-pack-runs"></a>[A binary, library, loader or included file swapped or written in place while `pack` runs](security-changes.md#a-library-loader-or-included-file-swapped-while-pack-runs)
    - <a id="library-through-the-directory-of-a-go-build"></a><a id="a-library-found-through-the-temporary-directory-of-a-go-build"></a>[A library found through the temporary directory of a Go build](security-changes.md#library-through-the-directory-of-a-go-build)
    - <a id="a-binary-whose-later-pt_gnu_stack-entry-makes-the-stack-executable"></a>[A binary whose later `PT_GNU_STACK` entry makes the stack executable](security-changes.md#a-binary-whose-later-pt_gnu_stack-entry-makes-the-stack-executable)
    - <a id="a-binary-whose-relro-entry-protects-no-page"></a>[A binary whose RELRO entry protects no page](security-changes.md#a-binary-whose-relro-entry-protects-no-page)
    - <a id="a-binary-that-loads-by-another-layout-than-it-declares"></a><a id="an-elf-that-the-loader-can-read-in-another-way"></a>[An ELF that the loader can read in another way](security-changes.md#an-elf-that-the-loader-can-read-in-another-way)
- <a id="a-sysroot"></a>[A sysroot](security-changes.md#a-sysroot)
    - <a id="sysroot-path-that-leads-out-of-the-root"></a><a id="a---sysroot-path-that-leads-out-of-the-root"></a><a id="a-sysroot-path-that-leads-out-of-the-root"></a>[A `--sysroot` path that leads out of the root](security-changes.md#sysroot-path-that-leads-out-of-the-root)
    - <a id="sysroot-package-database"></a><a id="a---sysroot-package-database-that-links-out-of-the-root-or-cannot-be-listed"></a><a id="a-sysroot-package-database-that-links-out-of-the-root-or-cannot-be-listed"></a>[A `--sysroot` package database that links out of the root or cannot be listed](security-changes.md#sysroot-package-database)
    - <a id="sysroot-package-lookup-past-its-limit"></a>[A `--sysroot` package lookup or `os-release` past its limit](security-changes.md#sysroot-package-lookup-past-its-limit)
    - <a id="sysroot-musl-path-file-past-its-limit"></a>[A `--sysroot` search path file of musl's loader past its limit](security-changes.md#sysroot-musl-path-file-past-its-limit)
- <a id="other-flags-of-pack"></a>[Other flags of `pack`](security-changes.md#other-flags-of-pack)
    - <a id="smoke-run-whose-loader-refused-a-library-version"></a><a id="a---smoke-run-whose-loader-refused-a-library-version"></a><a id="a-smoke-run-whose-loader-refused-a-library-version"></a>[A `--smoke` run whose loader refused a library version](security-changes.md#smoke-run-whose-loader-refused-a-library-version)
    - <a id="denied-library-under-another-name"></a><a id="a-library-on---deny-that-ships-under-another-name"></a><a id="a-library-on-deny-that-ships-under-another-name"></a>[A library on `--deny` that ships under another name](security-changes.md#denied-library-under-another-name)
    - <a id="upx-with-scan-fail-on-on-a-go-program"></a><a id="--upx-with---scan-fail-on-on-a-go-program"></a><a id="-upx-with-scan-fail-on-on-a-go-program"></a>[`--upx` with `--scan-fail-on` on a Go program](security-changes.md#upx-with-scan-fail-on-on-a-go-program)
    - <a id="scan-fail-on-file-not-checked"></a><a id="--scan-fail-on-with-a-file-that-grype-could-not-unpack-or-copy"></a><a id="-scan-fail-on-with-a-file-that-grype-could-not-unpack-or-copy"></a>[`--scan-fail-on` with a file that grype could not unpack or copy](security-changes.md#scan-fail-on-file-not-checked)
    - <a id="scan-file-without-owner-read"></a><a id="--sbom-or---scan-with-a-file-that-its-owner-cannot-read"></a><a id="-sbom-or-scan-with-a-file-that-its-owner-cannot-read"></a>[`--sbom` or `--scan` with a file that its owner cannot read](security-changes.md#scan-file-without-owner-read)
    - <a id="a-nix-database-that-does-not-fit-in-tmpdir"></a>[A Nix database that does not fit in `$TMPDIR`](security-changes.md#a-nix-database-that-does-not-fit-in-tmpdir)
    - <a id="nix-database-that-an-io-error-can-hide"></a>[A Nix database that an I/O error can hide](security-changes.md#nix-database-that-an-io-error-can-hide)
    - <a id="scan-with-a-dot-dot-link"></a><a id="--scan-fail-on-with-a-kept-link-that-has-a--in-its-value"></a><a id="-scan-fail-on-with-a-kept-link-that-has-a-in-its-value"></a>[`--scan-fail-on` with a kept link that has a `..` in its value](security-changes.md#scan-with-a-dot-dot-link)
    - <a id="scanner-configuration-in-the-working-directory"></a><a id="a-configuration-of-syft-or-grype-in-the-directory-where-pack-runs"></a>[A configuration of syft or grype in the directory where `pack` runs](security-changes.md#scanner-configuration-in-the-working-directory)
    - <a id="a-project-entry-that-grype-reads-in-place-of-the-image"></a>[A project entry that grype reads in place of the image](security-changes.md#a-project-entry-that-grype-reads-in-place-of-the-image)
    - <a id="link-at-the-default-sbom-path"></a><a id="a-link-at-the-default-sbom-path"></a>[A link at the default SBOM path](security-changes.md#link-at-the-default-sbom-path)
    - <a id="sign-with-a-private-sbom"></a><a id="--sbom---sign-with-a-cosign-that-cannot-read-the-private-folder"></a><a id="-sbom-sign-with-a-cosign-that-cannot-read-the-private-folder"></a>[`--sbom --sign` with a cosign that cannot read the private folder](security-changes.md#sign-with-a-private-sbom)
    - <a id="an-oci-archive-with-a-workflow-command-written-to-a-stream-in-github-actions"></a>[An OCI archive with a workflow command, written to a stream in GitHub Actions](security-changes.md#an-oci-archive-with-a-workflow-command-written-to-a-stream-in-github-actions)
    - <a id="an-oci-archive-that-cannot-keep-the-group-or-acl-of-the-old-file"></a>[An OCI archive that cannot keep the group or ACL of the old file](security-changes.md#an-oci-archive-that-cannot-keep-the-group-or-acl-of-the-old-file)
    - <a id="output-directory-that-changes-while-pack-runs"></a><a id="an---output-directory-that-something-else-changes-while-pack-runs"></a><a id="an-output-directory-that-something-else-changes-while-pack-runs"></a>[An `--output` directory that something else changes while `pack` runs](security-changes.md#output-directory-that-changes-while-pack-runs)
    - <a id="setuid-file-in-a-no-build-rootfs"></a><a id="a-setuid-setgid-or-sticky-file-in-a---no-build-rootfs"></a><a id="a-setuid-setgid-or-sticky-file-in-a-no-build-rootfs"></a>[A setuid, setgid or sticky file in a `--no-build` rootfs](security-changes.md#setuid-file-in-a-no-build-rootfs)
- <a id="a-registry-login"></a>[A registry login](security-changes.md#a-registry-login)
    - <a id="an-identity-token-sent-to-an-http-realm-or-across-a-redirect"></a><a id="a-registry-password-sent-to-an-http-realm-or-across-a-redirect"></a>[A registry login sent to an `http` realm, or across a redirect](security-changes.md#a-registry-password-sent-to-an-http-realm-or-across-a-redirect)
    - <a id="a-registry-login-challenge-with-a-hidden-or-repeated-realm"></a>[A registry login challenge with a hidden or repeated realm](security-changes.md#a-registry-login-challenge-with-a-hidden-or-repeated-realm)
    - <a id="login-after-a-second-redirect"></a><a id="a-login-at-an-address-behind-a-second-redirect"></a>[A login at an address behind a second redirect](security-changes.md#login-after-a-second-redirect)
    - <a id="an-https-registry-that-leads-to-a-plain-http-address"></a>[An `https` registry that leads to a plain `http` address](security-changes.md#an-https-registry-that-leads-to-a-plain-http-address)
    - <a id="a-manifest-or-image-config-over-16-mib-from-a-registry"></a>[A manifest or image config over 16 MiB from a registry](security-changes.md#a-manifest-or-image-config-over-16-mib-from-a-registry)
    - <a id="sign-with-another-digest-in-the-header"></a><a id="--sign-when-the-registrys-header-names-another-digest"></a><a id="-sign-when-the-registrys-header-names-another-digest"></a>[`--sign` when the registry's header names another digest](security-changes.md#sign-with-another-digest-in-the-header)
- <a id="the-checks-of-verify"></a>[The checks of `verify`](security-changes.md#the-checks-of-verify)
    - <a id="an-image-with-an-attestation-and-no-signature"></a>[An image with an attestation and no signature](security-changes.md#an-image-with-an-attestation-and-no-signature)
    - <a id="an-identity-pattern-with-an-alternative-that-is-not-anchored"></a>[An identity pattern with an alternative that is not anchored](security-changes.md#an-identity-pattern-with-an-alternative-that-is-not-anchored)
    - <a id="cosign-variable-in-verify"></a>[A cosign variable that replaces what `verify` checks](security-changes.md#cosign-variable-in-verify)
    - <a id="an-empty-identity-or-issuer"></a>[An empty identity or issuer](security-changes.md#an-empty-identity-or-issuer)
- <a id="the-archive-that-unpack-reads"></a>[The archive that `unpack` reads](security-changes.md#the-archive-that-unpack-reads)
    - <a id="an-oci-archive-with-two-indexjson-files-or-a-name-image-tools-read-another-way"></a>[An OCI archive with two `index.json` files, or a name image tools read another way](security-changes.md#an-oci-archive-with-two-indexjson-files-or-a-name-image-tools-read-another-way)
    - <a id="an-oci-archive-whose-tar-headers-docker-load-reads-another-way"></a>[An OCI archive whose tar headers `docker load` reads another way](security-changes.md#an-oci-archive-whose-tar-headers-docker-load-reads-another-way)
    - <a id="an-archive-whose-first-bytes-are-compressed-data"></a>[An archive whose first bytes are compressed data](security-changes.md#an-archive-whose-first-bytes-are-compressed-data)
    - <a id="an-oci-archive-whose-manifestjson-names-another-image"></a>[An OCI archive whose `manifest.json` names another image](security-changes.md#an-oci-archive-whose-manifestjson-names-another-image)
    - <a id="an-oci-archive-with-two-images-for-one-platform-under-two-names"></a>[An OCI archive with two images for one platform under two names](security-changes.md#an-oci-archive-with-two-images-for-one-platform-under-two-names)
    - <a id="image-json-with-a-key-in-another-case-or-a-key-given-twice"></a>[Image JSON with a key in another case, or a key given twice](security-changes.md#image-json-with-a-key-in-another-case-or-a-key-given-twice)
    - <a id="an-archive-entry-or-a-piped-archive-with-no-size-limit"></a>[An archive entry or a piped archive with no size limit](security-changes.md#an-archive-entry-or-a-piped-archive-with-no-size-limit)
    - <a id="an-image-index-manifest-or-config-over-4-mib"></a>[An image index, manifest or config over 4 MiB](security-changes.md#an-image-index-manifest-or-config-over-4-mib)
    - <a id="an-archive-file-that-changes-while-unpack-runs"></a>[An archive file that changes while `unpack` runs](security-changes.md#an-archive-file-that-changes-while-unpack-runs)
- <a id="the-layers-that-unpack-applies"></a>[The layers that `unpack` applies](security-changes.md#the-layers-that-unpack-applies)
    - <a id="a-layer-whose-bytes-are-compressed-another-way-than-its-media-type-says"></a>[A layer whose bytes are compressed another way than its media type says](security-changes.md#a-layer-whose-bytes-are-compressed-another-way-than-its-media-type-says)
    - <a id="a-layer-that-the-image-config-does-not-name"></a>[A layer that the image config does not name](security-changes.md#a-layer-that-the-image-config-does-not-name)
    - <a id="a-gzip-layer-of-more-than-one-member"></a>[A gzip layer of more than one member](security-changes.md#a-gzip-layer-of-more-than-one-member)
    - <a id="a-layer-with-data-after-its-end-or-cut-short"></a>[A layer with data after its end, or cut short](security-changes.md#a-layer-with-data-after-its-end-or-cut-short)
    - <a id="a-sparse-entry-in-a-layer"></a>[A sparse entry in a layer](security-changes.md#a-sparse-entry-in-a-layer)
    - <a id="a-malformed-repeated-or-empty-pax-record-in-a-layer"></a>[A malformed, repeated or empty PAX record in a layer](security-changes.md#a-malformed-repeated-or-empty-pax-record-in-a-layer)
    - <a id="a-layer-entry-that-a-container-runtime-reads-another-way"></a>[A layer entry that a container runtime reads another way](security-changes.md#a-layer-entry-that-a-container-runtime-reads-another-way)
    - <a id="an-oci-archive-with-a-pax-global-header-after-an-extension-header"></a><a id="a-pax-global-header-between-an-extension-header-and-its-entry"></a>[A PAX global header between an extension header and its entry](security-changes.md#a-pax-global-header-between-an-extension-header-and-its-entry)
    - <a id="a-pax-global-header-whose-name-a-runtime-acts-on"></a>[A PAX global header whose name a runtime acts on](security-changes.md#a-pax-global-header-whose-name-a-runtime-acts-on)
    - <a id="a-hard-link-that-differs-from-its-aufs-file"></a>[A hard link that differs from its AUFS file](security-changes.md#a-hard-link-that-differs-from-its-aufs-file)
    - <a id="a-character-device-with-the-number-00"></a>[A character device with the number 0:0](security-changes.md#a-character-device-with-the-number-00)
    - <a id="a-whiteout-that-climbs-above-the-image-root"></a>[A whiteout that climbs above the image root](security-changes.md#a-whiteout-that-climbs-above-the-image-root)
    - <a id="a-whiteout-or-entry-that-runtimes-place-differently"></a>[A whiteout or entry that runtimes place differently](security-changes.md#a-whiteout-or-entry-that-runtimes-place-differently)
    - <a id="an-image-whose-layers-decompress-past-16-gib-in-all"></a><a id="an-image-whose-layers-decompress-past-16-gib-in-all-or-a-manifest-of-more-than-500-layers"></a>[An image whose layers decompress past 16 GiB in all, or a manifest of more than 500 layers](security-changes.md#an-image-whose-layers-decompress-past-16-gib-in-all)
    - <a id="an-image-that-makes-more-files-or-longer-paths-than-any-image-holds"></a>[An image that makes more files, or longer paths, than any image holds](security-changes.md#an-image-that-makes-more-files-or-longer-paths-than-any-image-holds)
    - <a id="a-target-directory-that-another-user-changes-while-unpack-runs"></a>[A target directory that another user changes while `unpack` runs](security-changes.md#a-target-directory-that-another-user-changes-while-unpack-runs)
    - <a id="a-setuid-file-that-a-later-layer-links-again"></a>[A setuid file that a later layer links again](security-changes.md#a-setuid-file-that-a-later-layer-links-again)
- <a id="a-scratchsmith-release"></a>[A scratchsmith release](security-changes.md#a-scratchsmith-release)
    - <a id="checksums-signed-from-another-branch"></a><a id="a-checksumstxt-signed-from-another-branch-than-main"></a>[A `checksums.txt` signed from another branch than `main`](security-changes.md#checksums-signed-from-another-branch)

</div>
