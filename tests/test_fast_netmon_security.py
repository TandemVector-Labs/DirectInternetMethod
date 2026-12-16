#!/usr/bin/env python3
"""Hermetic regression: passive Windows monitor must not delete an existing temp path."""
from __future__ import annotations

import contextlib
import io
import json
import os
import pathlib
import runpy
import stat
import subprocess
import tempfile
import time
import unittest
from unittest import mock

SCRIPT = pathlib.Path(__file__).with_name("fast_netmon.py")


class FastNetmonOutputSafety(unittest.TestCase):
    def _capture(self, folder: pathlib.Path) -> pathlib.Path:
        current = [0]

        def now():
            current[0] += 4
            return current[0]

        def fake_run(args, **_):
            name = args[0].lower()
            if name == "tasklist":
                out = '"ctrld.exe","1234","Console","1","1,024 K"\n'
            elif name == "netstat":
                out = "UDP 127.0.0.1:53 *:* 1234\n"
            else:
                out = "fd53:4444:48::53"
            return subprocess.CompletedProcess(args, 0, out, "")

        captured = io.StringIO()
        with (
            mock.patch.dict(os.environ, {"TEMP": str(folder), "TMP": str(folder), "TMPDIR": str(folder)}),
            mock.patch.object(tempfile, "tempdir", str(folder)),
            mock.patch.object(time, "time", side_effect=now),
            mock.patch.object(time, "monotonic", side_effect=now),
            mock.patch.object(time, "sleep", return_value=None),
            mock.patch.object(subprocess, "run", side_effect=fake_run),
            contextlib.redirect_stdout(captured),
        ):
            runpy.run_path(str(SCRIPT), run_name="__main__")
        result = pathlib.Path(captured.getvalue().strip().splitlines()[-1])
        self.assertTrue(result.is_file())
        self.assertEqual(result.parent.resolve(), folder.resolve())
        self.assertTrue(result.name.endswith(".jsonl"))
        lines = result.read_text(encoding="utf-8").splitlines()
        self.assertGreaterEqual(len(lines), 1)
        self.assertIn("ctrld", json.loads(lines[0]))
        if os.name != "nt":
            self.assertEqual(stat.S_IMODE(result.stat().st_mode) & 0o077, 0)
        return result

    def test_existing_temp_file_is_not_deleted_or_overwritten(self):
        with tempfile.TemporaryDirectory(prefix="dim-netmon-regression-") as dirname:
            root = pathlib.Path(dirname)
            previous = root / "dim-fast-netmon.jsonl"
            previous.write_text("FOREIGN_PREEXISTING_CONTENT", encoding="utf-8")
            first = self._capture(root)
            self.assertEqual(previous.read_text(encoding="utf-8"), "FOREIGN_PREEXISTING_CONTENT")
            self.assertIn("dim-fast-netmon-", first.name)
            original = first.read_bytes()
            second = self._capture(root)
            self.assertNotEqual(first, second)
            self.assertEqual(first.read_bytes(), original)
            self.assertEqual(previous.read_text(encoding="utf-8"), "FOREIGN_PREEXISTING_CONTENT")


if __name__ == "__main__":
    unittest.main()
