---
default: security
---

#### `--sign` also checks the digest in the `Docker-Content-Digest` header

Up to 2.7.2, `pack --push --sign` and `index --sign` compared the digest of the pushed manifest only with the one in the registry's `Location` header. Now, as a security exception, they also exit `1` without a signature when the `Docker-Content-Digest` header names another `sha256:` digest. A push without `--sign` only warns, and still exits `0`. A digest of another algorithm, such as a `sha512:` one, still counts as not reported. See [Security changes](https://schubydoo.github.io/scratchsmith/latest/security-changes/#sign-with-another-digest-in-the-header).
