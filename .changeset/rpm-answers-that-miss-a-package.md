---
default: patch
---

#### `pack` warns when rpm gives no usable answer for a file

With a damaged rpm database, rpm can skip a package, give no name for it, or find no owner for any file, and still report success. Through 2.7.5, the package could then be missing from the report, the SBOM or the scan with no word about it. Now `pack` prints a warning, and the exit code stays the same.
