---
default: patch
---

#### `pack` warns when syft or grype starts in a private folder

syft and grype start in a private folder if the directory where you run `pack` holds an entry such as `.grype.yaml`, which includes your home directory. A log or another file that your own configuration names by a relative path was then gone after the run, with no message. Now a warning says so, if no other warning names a file that the tool does not read. Write an absolute path there, or name your configuration in `GRYPE_CONFIG` or `SYFT_CONFIG`.
