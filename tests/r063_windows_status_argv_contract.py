#!/usr/bin/env python3
"""Offline status-process argv regression, including hostile source mutations.

This checks the exact fixed status-only caller and typed ProcessStartInfo argv.
The hosted Windows GUI build checks real C# compilation separately. This
source contract does not execute PowerShell or test installed privilege paths.
"""
from pathlib import Path
import sys

SOURCE = Path(__file__).resolve().parents[1] / "windows/gui/MainWindow.xaml.cs"


def check(source: str) -> None:
    # Selecting a bundled executable from ProgramFiles environment variables
    # is not a trusted process boundary, even with typed argument tokens.
    if source.count("905E63B6-C1BF-494E-B29C-65B732D3D21A") != 1:
        raise AssertionError("MISSING_OFFICIAL_PROGRAMFILES_KNOWNFOLDER_GUID")
    if "SHGetKnownFolderPath(ref folder, 0, IntPtr.Zero, out var pointer)" not in source:
        raise AssertionError("MISSING_OS_KNOWNFOLDER_API")
    if source.count("readonly string bundledPwshPath = Path.Combine(TrustedProgramFilesDirectory(),") != 1:
        raise AssertionError("UNTRUSTED_BUNDLED_PWSH_EXECUTABLE_ROOT")
    signature = "async Task<string> RunPwshCaptureAsync()"
    if source.count(signature) != 1 or source.count("await RunPwshCaptureAsync();") != 1:
        raise AssertionError("STATUS_CALL_MUST_HAVE_NO_DYNAMIC_PARAMETERS")
    start = source.index(signature)
    stop = source.find("\n    static string ReadStringList(", start)
    if stop < 0:
        raise AssertionError("STATUS_METHOD_BOUNDARY_MISSING")
    method = source[start:stop]
    required = (
        "new ProcessStartInfo(bundledPwshPath)",
        "UseShellExecute = false",
        "psi.ArgumentList.Add(argument);",
        'Path.Combine(appDir, "Status.ps1")',
    )
    for fragment in required:
        if fragment not in method:
            raise AssertionError("MISSING_FIXED_STATUS_ARGV:" + fragment)
    sequence = (
        '"-NoLogo"', '"-NoProfile"', '"-NonInteractive"',
        '"-ExecutionPolicy"', '"Bypass"', '"-File"',
        'Path.Combine(appDir, "Status.ps1")', '"-Json"',
    )
    pos = -1
    for fragment in sequence:
        idx = method.find(fragment, pos + 1)
        if idx < 0:
            raise AssertionError("MISSING_OR_REORDERED_STATUS_ARGUMENT:" + fragment)
        pos = idx
    if "new ProcessStartInfo(bundledPwshPath," in source or "psi.Arguments" in method:
        raise AssertionError("UNSAFE_STRING_ARGUMENT_BUILDER")
    if "RunPwshCaptureAsync(string " in source:
        raise AssertionError("CALLER_CONTROLLED_STATUS_SCRIPT")
    # Both redirected streams must be drained before awaiting process exit or
    # either complete stream; large stderr output otherwise deadlocks the GUI.
    drain_sequence = (
        "var outputTask = p.StandardOutput.ReadToEndAsync();",
        "var errorTask = p.StandardError.ReadToEndAsync();",
        "await p.WaitForExitAsync();",
        "var output = await outputTask;",
        "var error = await errorTask;",
    )
    drain_positions = [method.find(fragment) for fragment in drain_sequence]
    if -1 in drain_positions or drain_positions != sorted(drain_positions):
        raise AssertionError("STATUS_REDIRECTED_PIPES_MUST_DRAIN_CONCURRENTLY")
    if "await p.StandardOutput.ReadToEndAsync()" in method or "await p.StandardError.ReadToEndAsync()" in method:
        raise AssertionError("STATUS_SEQUENTIAL_PIPE_READ_DEADLOCK")

    # ProbeAsync also captures curl stderr. Both pipes must be consumed to avoid
    # a child/parent deadlock on sufficiently large diagnostic output.
    probe_signature = "async Task<ProbeResult> ProbeAsync("
    if source.count(probe_signature) != 1:
        raise AssertionError("PROBE_METHOD_MUST_BE_UNIQUE")
    probe_start = source.index(probe_signature)
    probe_end = source.find("\n    static string FmtHttp(", probe_start)
    if probe_end < 0:
        raise AssertionError("PROBE_METHOD_BOUNDARY_MISSING")
    probe = source[probe_start:probe_end]
    probe_drain = (
        "var stdoutTask = p.StandardOutput.ReadToEndAsync();",
        "var stderrTask = p.StandardError.ReadToEndAsync();",
        "await p.WaitForExitAsync();",
        "var stdout = await stdoutTask;",
        "await stderrTask;",
    )
    probe_positions = [probe.find(fragment) for fragment in probe_drain]
    if -1 in probe_positions or probe_positions != sorted(probe_positions):
        raise AssertionError("PROBE_REDIRECTED_PIPES_MUST_DRAIN_CONCURRENTLY")
    if "await p.StandardOutput.ReadToEndAsync()" in probe or "await p.StandardError.ReadToEndAsync()" in probe:
        raise AssertionError("PROBE_SEQUENTIAL_PIPE_READ_DEADLOCK")


def main() -> int:
    source = SOURCE.read_text(encoding="utf-8")
    check(source)
    mutations = (
        source.replace(
            "readonly string bundledPwshPath = Path.Combine(TrustedProgramFilesDirectory(),",
            "readonly string bundledPwshPath = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles),", 1),
        source.replace("psi.ArgumentList.Add(argument);", "psi.Arguments += argument;", 1),
        source.replace('"-File",', '"-Command",', 1),
        source.replace('Path.Combine(appDir, "Status.ps1")', 'Path.Combine(appDir, script)', 1),
        source.replace("await RunPwshCaptureAsync();", 'await RunPwshCaptureAsync("Status.ps1", "-Json");', 1),
        source.replace(
            "var outputTask = p.StandardOutput.ReadToEndAsync();",
            "var output = await p.StandardOutput.ReadToEndAsync();", 1),
        source.replace(
            "var errorTask = p.StandardError.ReadToEndAsync();\n        await p.WaitForExitAsync();",
            "await p.WaitForExitAsync();\n        var errorTask = p.StandardError.ReadToEndAsync();", 1),
        source.replace(
            "var stdoutTask = p.StandardOutput.ReadToEndAsync();",
            "var stdout = await p.StandardOutput.ReadToEndAsync();", 1),
        source.replace(
            "var stderrTask = p.StandardError.ReadToEndAsync();\n            await p.WaitForExitAsync();",
            "await p.WaitForExitAsync();\n            var stderrTask = p.StandardError.ReadToEndAsync();", 1),
    )
    for i, mutated in enumerate(mutations, start=1):
        try:
            check(mutated)
        except AssertionError:
            continue
        raise AssertionError("HOSTILE_MUTATION_UNDETECTED:" + str(i))
    print("R063_STATUS_PWSH_ARGV_STATIC_PASS: 1 positive, 9 expected negative; no process spawned")
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (AssertionError, OSError) as exc:
        print("R063_STATUS_PWSH_ARGV_FAIL:", exc, file=sys.stderr)
        sys.exit(1)
