---
default: security
---

#### `--sign` also checks the digest in the `Docker-Content-Digest` header

Up to 2.7.2, `pack --push --sign` and `index --sign` compared the digest of the pushed manifest only with the one in the registry's `Location` header. Now, as a security exception, they also exit `1` without a signature when the `Docker-Content-Digest` header names another `sha256:` digest. A push without `--sign` only warns, and still exits `0`. If the header holds a digest that scratchsmith cannot compare, such as a `sha512:` one, the push warns, compares no digest, and `--sign` signs the digest that `pack` or `index` pushed. See [Deprecations](https://schubydoo.github.io/scratchsmith/latest/deprecations/#sign-with-another-digest-in-the-header).
