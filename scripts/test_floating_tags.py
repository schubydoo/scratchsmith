"""Unit tests of floating_tags.py with made-up releases. No network."""

import contextlib
import io
import subprocess
import unittest
from unittest import mock

import floating_tags

# GitHub's order is by date, so a late 2.6 release can come before a newer version.
RELEASES = ["v2.6.6", "v2.10.0", "v2.9.1", "v2.9.0", "v2.11.0-rc.1", "v2.6.5", "other"]


class Floating(unittest.TestCase):
    def test_which_tags_move(self) -> None:
        for tag, want in {
            "v2.10.0": (True, True),
            "v2.9.1": (False, True),  # 2.10 is newer than 2.9, so compare numbers and not text
            "v2.9.0": (False, False),
            "v2.6.6": (False, True),
            "v2.6.5": (False, False),
            "v2.11.0-rc.1": (False, False),
        }.items():
            with self.subTest(tag=tag):
                self.assertEqual(floating_tags.floating(tag, RELEASES), want)

    def test_a_pre_release_is_not_the_newest(self) -> None:
        self.assertEqual(floating_tags.floating("v2.10.0", ["v2.10.0", "v3.0.0-rc.1"]), (True, True))

    def test_a_list_without_the_release_proves_nothing(self) -> None:
        for releases in ([], ["v2.9.1"]):
            with self.subTest(releases=releases), self.assertRaises(LookupError):
                floating_tags.floating("v2.10.0", releases)


class Main(unittest.TestCase):
    def run_main(self, tag: str, *answers: object) -> tuple[int, str, int]:
        """Run main() with these answers of `gh`. Return the exit code, stdout and the calls."""
        gh = [
            a if isinstance(a, Exception) else subprocess.CompletedProcess([], 0, "\n".join(a))
            for a in answers
        ]
        out = io.StringIO()
        with (
            mock.patch.dict("os.environ", GH_REPO="o/r"),
            mock.patch("subprocess.run", side_effect=gh) as run,
            mock.patch("time.sleep"),
            contextlib.redirect_stdout(out),
            contextlib.redirect_stderr(io.StringIO()),
        ):
            code = floating_tags.main(tag)
        return code, out.getvalue(), run.call_count

    def test_a_new_release_moves_every_tag(self) -> None:
        self.assertEqual(self.run_main("v2.10.0", RELEASES), (0, "latest=true\nminor=true\n", 1))

    def test_an_older_release_moves_none(self) -> None:
        self.assertEqual(self.run_main("v2.9.0", RELEASES), (0, "latest=false\nminor=false\n", 1))

    def test_a_late_list_is_read_again(self) -> None:
        failed = subprocess.CalledProcessError(1, "gh")
        got = self.run_main("v2.10.0", failed, ["v2.9.1"], RELEASES)
        self.assertEqual(got, (0, "latest=true\nminor=true\n", 3))

    def test_no_good_list_fails_with_no_answer(self) -> None:
        for answer in (subprocess.CalledProcessError(1, "gh"), [], ["v2.9.1"]):
            with self.subTest(answer=answer):
                self.assertEqual(self.run_main("v2.10.0", *[answer] * 5), (1, "", 5))

    def test_a_tag_that_is_no_release_fails(self) -> None:
        self.assertEqual(self.run_main("main", RELEASES), (1, "", 1))


if __name__ == "__main__":
    unittest.main()
