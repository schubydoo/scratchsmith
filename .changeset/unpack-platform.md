---
default: minor
---

#### `unpack --platform` picks one image of a multi-arch archive

`scratchsmith unpack --platform linux/arm64 app.oci.tar ./rootfs` unpacks the image for that platform from an archive of several, such as a multi-arch image index. The platform is `os/arch` or `os/arch/variant`, read from the index or from each image's config, one nested index deep. With no match, `unpack` names the platforms the archive holds. Without the flag, `unpack` still applies the first image, with a warning, and a nested index now points to `--platform`.
