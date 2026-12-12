#!/usr/bin/env python3
"""Small fail-closed executable resolver for public release provenance checks.

Only GitHub-hosted Windows/Linux tag jobs may execute gh/git; never PATH-search
a privileged CLI or interpret shell strings. Does not publish any release.
"""
from __future__ import annotations
import os
from pathlib import Path
import stat
import subprocess
from unittest.mock import patch

# Paths belong to the standard official GitHub-hosted runner images; no
# ProgramFiles, ALLUSERSPROFILE, HOME or PATH-derived executable resolution.
TRUSTED_TOOLS = {
    "Windows": {
        "gh": (r"C:\Program Files\GitHub CLI\gh.exe",),
        "git": (r"C:\Program Files\Git\cmd\git.exe", r"C:\Program Files\Git\bin\git.exe"),
    },
    "Linux": {
        "gh": ("/usr/bin/gh", "/usr/local/bin/gh"),
        "git": ("/usr/bin/git", "/usr/local/bin/git"),
    },
}

def hosted_tool_path(name: str) -> str:
    if type(name) is not str or name not in ("gh", "git"):
        raise RuntimeError("PUBLIC_TAG_TOOL_NOT_ALLOWED")
    platform = os.environ.get("RUNNER_OS")
    if (os.environ.get("GITHUB_ACTIONS") != "true"
            or os.environ.get("RUNNER_ENVIRONMENT") != "github-hosted"
            or platform not in TRUSTED_TOOLS):
        raise RuntimeError("PUBLIC_TAG_ONLY_DISPOSABLE_GITHUB_HOSTED_RUNNER")
    for string in TRUSTED_TOOLS[platform][name]:
        path = Path(string)
        try:
            entry = path.lstat()
        except OSError:
            continue
        if not path.is_absolute() or not stat.S_ISREG(entry.st_mode):
            continue
        # On Linux both binary and every system parent must be root-owned and
        # immutable to nonprivileged users. lstat rejects symlinked components.
        if platform == "Linux":
            parents = [path, *path.parents]
            try:
                if any(not stat.S_ISDIR(v.lstat().st_mode) for v in parents[1:]):
                    continue
                if any(v.lstat().st_uid != 0 or v.lstat().st_mode & 0o022
                       for v in parents):
                    continue
            except OSError:
                continue
        else:
            # On the Microsoft-hosted image these live under Program Files;
            # a linked path is not acceptable even if it resolves to a file.
            if any(v.is_symlink() for v in (path, *path.parents)):
                continue
        return str(path)
    raise RuntimeError("PUBLIC_TAG_TRUSTED_EXECUTABLE_MISSING")

def run_hosted_tool(args, *, timeout):
    if not isinstance(args, tuple) or not args:
        raise RuntimeError("PUBLIC_TAG_INVALID_ARGV")
    executable = hosted_tool_path(args[0])
    # No shell, no PATH command lookup, and argument boundaries are preserved.
    return subprocess.run((executable, *args[1:]), capture_output=True,
                          text=True, timeout=timeout, shell=False)

def selftest():
    # Source-only negative coverage; never execute actual GitHub CLI here.
    with patch.object(subprocess, "run",
                      side_effect=AssertionError("unexpected subprocess")):
        try:
            run_hosted_tool(("powershell", "-Command", "whoami"), timeout=1)
        except RuntimeError as ex:
            assert "TOOL_NOT_ALLOWED" in str(ex)
        else:
            raise AssertionError("UNTRUSTED_COMMAND_ACCEPTED")
        previous = os.environ.get("RUNNER_ENVIRONMENT")
        try:
            os.environ["RUNNER_ENVIRONMENT"] = "private"
            try:
                run_hosted_tool(("gh", "api", "user"), timeout=1)
            except RuntimeError as ex:
                assert "ONLY_DISPOSABLE" in str(ex)
            else:
                raise AssertionError("UNTRUSTED_RUNNER_ACCEPTED")
        finally:
            if previous is None:
                os.environ.pop("RUNNER_ENVIRONMENT", None)
            else:
                os.environ["RUNNER_ENVIRONMENT"] = previous
    if os.environ.get("GITHUB_ACTIONS") == "true" and os.environ.get("RUNNER_ENVIRONMENT") == "github-hosted":
        a, b = hosted_tool_path("gh"), hosted_tool_path("git")
        with patch.dict(os.environ, {"PATH": str(Path(os.environ.get("RUNNER_TEMP", "/tmp")) / "poison")}, clear=False):
            assert hosted_tool_path("gh") == a
            assert hosted_tool_path("git") == b
        assert a != b
        print("PASS_HOSTED_RELEASE_TOOL_PATH_PIN_NO_SUBPROCESS")
    else:
        print("PASS_LOCAL_NO_EXECUTION_REJECTS_UNTRUSTED_CONTEXT")

if __name__ == "__main__":
    import argparse
    parser = argparse.ArgumentParser()
    parser.add_argument("--selftest", action="store_true", required=True)
    parser.parse_args()
    selftest()
