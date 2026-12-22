---
default: minor
---

#### `--smoke` no longer warns when the program itself exits with code 125

docker and podman exit with code 125 for most failures of their own. So since 2.6.0, every `--smoke` run that exits 125 printed a deprecation warning. Now `pack` asks the engine whether the container started. If it did, the 125 is the program's own, and the run passes with no warning, in 3.0 too. If it did not, or if the engine gives no clear answer, the warning stays, and 3.0 will fail the pack.
