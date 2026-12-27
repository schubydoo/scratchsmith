"""Unit tests of check_binary_dep_pins.py with a made-up release. No network."""

import contextlib
import io
import pathlib
import re
import tempfile
import unittest
from unittest import mock

import check_binary_dep_pins as pins

A, B = "a" * 64, "b" * 64
FILE = "action.yml"
PIN = pins.WorkflowPin(
    path=FILE,
    owner="o",
    repo="tool",
    version_re=re.compile(r'TOOL_VERSION:\s*"([^"]+)"'),
    sha_re=re.compile(r'TOOL_SHA256:\s*"([0-9a-f]{64})" # for (\S+)'),
    tag=lambda v: f"v{v}",
    asset=lambda v: f"tool_{v}.tar.gz",
)


def pinned(version: str, sha: str, sha_for: str) -> str:
    return f'TOOL_VERSION: "{version}"\nTOOL_SHA256: "{sha}" # for {sha_for}\n'


class Check(unittest.TestCase):
    def check(self, text: str, *args: str, assets: list | None = None) -> tuple[int, str, str]:
        """Run main() on a pin file. Return the exit code, the output and the file after it."""
        if assets is None:
            assets = [{"name": "tool_1.1.tar.gz", "digest": f"sha256:{B}", "updated_at": "THEN"}]

        def fetch(owner: str, repo: str, tag: str) -> dict:
            self.assertEqual((owner, repo, tag), ("o", "tool", "v1.1"))
            return {"assets": assets}

        out = io.StringIO()
        with (
            tempfile.TemporaryDirectory() as tmp,
            mock.patch.object(pins, "__file__", f"{tmp}/scripts/check.py"),
            mock.patch.object(pins, "PINS", (PIN,)),
            mock.patch.object(pins, "fetch_release", fetch),
            contextlib.redirect_stdout(out),
        ):
            file = pathlib.Path(tmp, FILE)
            file.write_text(text)
            code = pins.main(list(args))
            return code, out.getvalue(), file.read_text()

    def test_a_right_pin_passes(self):
        code, out, _ = self.check(pinned("1.1", B, "1.1"))
        self.assertEqual(code, 0, out)

    def test_a_bumped_version_is_stale_and_fix_rewrites_it(self):
        bumped = pinned("1.1", A, "1.0")
        code, out, _ = self.check(bumped)
        self.assertEqual(code, 1)
        self.assertIn("stale sha256", out)
        self.assertEqual(self.check(bumped, "--fix")[::2], (0, pinned("1.1", B, "1.1")))

    def test_a_hash_that_is_wrong_for_its_version_is_never_rewritten(self):
        wrong = pinned("1.1", A, "1.1")
        for args in ([], ["--fix"]):
            code, out, after = self.check(wrong, *args)
            self.assertEqual((code, after), (1, wrong))
            self.assertIn("the pin was mistyped", out)
            self.assertIn("upstream replaced the asset", out)
            self.assertIn("asset last changed THEN", out)

    def test_a_right_hash_with_a_stale_comment_names_the_comment(self):
        code, out, _ = self.check(pinned("1.1", B, "1.0"))
        self.assertEqual(code, 1)
        self.assertIn("the hash is right, but not its '# for' comment", out)
        self.assertNotIn("stale sha256", out)

    def test_what_cannot_be_verified_fails(self):
        name = "tool_1.1.tar.gz"
        for assets, text in [
            ([], "has no asset named tool_1.1.tar.gz"),
            ([{"name": name, "digest": None}], "no sha256 is published"),
            ([{"name": name, "digest": "sha256:xyz"}], "is malformed"),
        ]:
            bumped = pinned("1.1", A, "1.0")
            code, out, after = self.check(bumped, "--fix", assets=assets)
            self.assertEqual((code, after), (1, bumped))
            self.assertIn(text, out)

    def test_zigs_index_reads_as_a_release(self):
        file = {"tarball": "https://ziglang.org/download/1.1/tool_1.1.tar.gz", "shasum": B}
        index = {"1.1": {"date": "THEN", "notes": "https://ziglang.org/", "x86_64-linux": file}}
        release = pins.zig_release(index, "1.1")
        expected = {"name": "tool_1.1.tar.gz", "digest": f"sha256:{B}", "updated_at": "THEN"}
        self.assertEqual(release["assets"], [expected])
        fixed = self.check(pinned("1.1", A, "1.0"), "--fix", assets=release["assets"])
        self.assertEqual(fixed[::2], (0, pinned("1.1", B, "1.1")))
        del file["shasum"]
        self.assertIsNone(pins.zig_release(index, "1.1")["assets"][0]["digest"])
        with self.assertRaisesRegex(ValueError, "has no version 1.2"):
            pins.zig_release(index, "1.2")

    def test_the_zig_index_is_read_without_the_github_token(self):
        answer = io.BytesIO(b'{"1.1": {}}')
        with (
            mock.patch.dict(pins.os.environ, {"GITHUB_TOKEN": "t"}),
            mock.patch.object(pins.urllib.request, "urlopen", return_value=answer) as get,
        ):
            self.assertEqual(pins.fetch_release("ziglang", "zig", "1.1"), {"assets": []})
        # A bare URL, so no header goes with it.
        get.assert_called_once_with(pins.ZIG_INDEX, timeout=30)

    def test_each_zig_pin_finds_its_own_hash(self):
        root = pathlib.Path(pins.__file__).parent.parent
        zig = [pin for pin in pins.PINS if pin.repo == "zig"]
        self.assertEqual([pin.path for pin in zig], [".github/actions/install-zig/action.yml"] * 2)
        names = [pin.asset("1.1") for pin in zig]
        self.assertEqual(names, ["zig-x86_64-linux-1.1.tar.xz", "zig-aarch64-linux-1.1.tar.xz"])
        self.assertIn("X86_64", zig[0].sha_re.pattern)
        found = [pin.sha_re.findall((root / pin.path).read_text()) for pin in zig]
        self.assertEqual([len(f) for f in found], [1, 1])
        self.assertNotEqual(*found)


if __name__ == "__main__":
    unittest.main()
