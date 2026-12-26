"""Unit tests of the auto-merge decisions in rustsec_autofix.py. No network and no cargo."""

import contextlib
import datetime
import io
import json
import os
import pathlib
import subprocess
import tempfile
import unittest
from unittest import mock

import rustsec_autofix

BEFORE = {"scratchsmith": "1.0.0", "rustls": "0.23.1", "ring": "0.17.1", "harness-only": "0.4.1"}


def lock(versions: dict[str, str]) -> str:
    """A Cargo.lock in which scratchsmith reaches every crate but harness-only."""
    text = "version = 4\n"
    for name, version in versions.items():
        text += f'\n[[package]]\nname = "{name}"\nversion = "{version}"\n'
        if name == "scratchsmith":
            text += 'dependencies = ["rustls", "ring"]\n'
    return text


def finding(crate: str, advisory: str | None) -> dict:
    return {
        "package": {"name": crate, "version": BEFORE[crate]},
        "advisory": {"id": advisory} if advisory else None,
    }


class AutoMerge(unittest.TestCase):
    def run_update(self, findings: list[dict], after: dict, ages: dict) -> tuple[dict, str]:
        """Run main() on an update to `after`, whose new versions are `ages` days old."""
        now = datetime.datetime.now(datetime.timezone.utc)

        def published(name: str, version: str) -> datetime.datetime | None:
            self.assertEqual(version, after[name])
            return None if ages[name] is None else now - datetime.timedelta(days=ages[name])

        def cargo_update(cmd: list[str], **_) -> subprocess.CompletedProcess:
            pathlib.Path("Cargo.lock").write_text(lock(BEFORE | after))
            return subprocess.CompletedProcess(cmd, 0, "", "")

        with (
            tempfile.TemporaryDirectory() as tmp,
            contextlib.chdir(tmp),
            contextlib.redirect_stdout(io.StringIO()),
            mock.patch.object(rustsec_autofix, "audit", side_effect=[findings, []]),
            mock.patch.object(rustsec_autofix, "published", published),
            mock.patch.object(rustsec_autofix.subprocess, "run", cargo_update),
            mock.patch.object(rustsec_autofix.sys, "argv", ["rustsec_autofix.py", "out"]),
        ):
            pathlib.Path("Cargo.lock").write_text(lock(BEFORE))
            rustsec_autofix.main()
            summary = json.loads(pathlib.Path("out/summary.json").read_text())
            body = pathlib.Path("out/body.md").read_text()
            # The fix is there in every case, so the workflow opens a PR at once.
            moved = pathlib.Path("Cargo.lock").read_text() == lock(BEFORE | after)
            self.assertEqual(moved, not summary["held"])
        return summary, body

    def test_a_young_version_that_comes_along_turns_auto_merge_off(self):
        summary, body = self.run_update(
            [finding("rustls", "RUSTSEC-2026-0001")],
            {"rustls": "0.23.2", "ring": "0.17.2"},
            {"ring": 1},
        )
        self.assertIs(summary["auto_merge"], False)
        self.assertEqual(summary["fixed"], ["RUSTSEC-2026-0001"])
        self.assertEqual(summary["young"], ["ring 0.17.2"])
        self.assertIn("ring 0.17.2", summary["waits"])
        self.assertIn("does not merge by itself yet", body)

    def test_an_unknown_age_counts_as_young(self):
        summary, _ = self.run_update(
            [finding("rustls", "RUSTSEC-2026-0001")],
            {"rustls": "0.23.2", "ring": "0.17.2"},
            {"ring": None},
        )
        self.assertIs(summary["auto_merge"], False)

    def test_old_versions_auto_merge(self):
        # published() fails the test on a crate without an age: the fix itself is not looked up.
        summary, body = self.run_update(
            [finding("rustls", "RUSTSEC-2026-0001")],
            {"rustls": "0.23.2", "ring": "0.17.2"},
            {"ring": 30},
        )
        self.assertIs(summary["auto_merge"], True)
        self.assertEqual((summary["young"], summary["waits"]), ([], ""))
        self.assertNotIn("does not merge by itself", body)

    def test_a_young_yank_fix_beside_an_advisory_turns_auto_merge_off(self):
        summary, _ = self.run_update(
            [finding("rustls", "RUSTSEC-2026-0001"), finding("ring", None)],
            {"rustls": "0.23.2", "ring": "0.17.2"},
            {"ring": 1},
        )
        self.assertIs(summary["auto_merge"], False)

    def test_a_fix_outside_the_program_waits_for_a_person(self):
        summary, _ = self.run_update(
            [finding("harness-only", "RUSTSEC-2026-0002")], {"harness-only": "0.4.2"}, {}
        )
        self.assertIs(summary["auto_merge"], False)
        self.assertIn("yanked or fuzz-only", summary["waits"])

    def test_a_young_yank_fix_alone_is_held(self):
        summary, _ = self.run_update([finding("ring", None)], {"ring": "0.17.2"}, {"ring": 1})
        self.assertIs(summary["auto_merge"], False)
        self.assertEqual(len(summary["held"]), 1)


def event(name: str, login: str | None = None) -> dict:
    return {"event": name, "actor": {"login": login} if login else None}


ON = "auto_squash_enabled"
OFF = "auto_merge_disabled"
BOT = rustsec_autofix.BOT


class HeldBy(unittest.TestCase):
    def test_who_holds_auto_merge_off(self):
        for want, events in [
            (None, []),
            (None, [event("labeled", "person")]),
            (None, [event(ON, BOT)]),
            ("person", [event(ON, BOT), event(OFF, "person")]),
            ("person", [event(OFF, "person"), event("head_ref_force_pushed", BOT)]),
            # Someone turned it on again, so nobody holds it.
            (None, [event(OFF, "person"), event(ON, "person")]),
            (None, [event(OFF, "person"), event("auto_merge_enabled", "person")]),
            (None, [event(ON, BOT), event(OFF, BOT)]),
            # A deleted account has no actor.
            ("unknown", [event(ON, BOT), event(OFF)]),
        ]:
            with self.subTest(events=events):
                self.assertEqual(rustsec_autofix.held_by(events), want)

    def test_the_command_reads_every_page(self):
        with tempfile.TemporaryDirectory() as tmp:
            pages = os.path.join(tmp, "events.json")
            pathlib.Path(pages).write_text(json.dumps([[event(ON, BOT)], [event(OFF, "person")]]))
            out = io.StringIO()
            argv = ["rustsec_autofix.py", "--held-by", pages]
            with mock.patch.object(rustsec_autofix.sys, "argv", argv), contextlib.redirect_stdout(out):
                rustsec_autofix.main()
        self.assertEqual(out.getvalue(), "person\n")


if __name__ == "__main__":
    unittest.main()
