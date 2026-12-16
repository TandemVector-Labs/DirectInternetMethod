"""Short passive Windows network/process capture; never overwrite existing log files."""
import json
import subprocess
import tempfile
import time

# A unique O_EXCL-created private file prevents deleting or overwriting arbitrary
# paths chosen via TEMP/TMP, including pre-existing symlinks and user data.
with tempfile.NamedTemporaryFile(
    mode="w", encoding="utf-8", prefix="dim-fast-netmon-", suffix=".jsonl", delete=False
) as log:
    out = log.name
    deadline = time.monotonic() + 8
    seen = set()
    while time.monotonic() < deadline:
        ts = time.time()
        try:
            ps = subprocess.run(
                ["tasklist", "/fo", "csv", "/nh"],
                capture_output=True, text=True, timeout=1
            ).stdout
            ctrld = [line for line in ps.splitlines() if line.lower().startswith('"ctrld.exe"')]
            ns = subprocess.run(
                ["netstat", "-ano"], capture_output=True, text=True, timeout=1
            ).stdout
            lines = [line.strip() for line in ns.splitlines() if ":53" in line]
            ip = subprocess.run(
                ["powershell.exe", "-NoProfile", "-Command",
                 "(Get-NetIPAddress -InterfaceIndex 1 -AddressFamily IPv6 -ErrorAction SilentlyContinue|Where-Object IPAddress -eq 'fd53:4444:48::53').IPAddress"],
                capture_output=True, text=True, timeout=1
            ).stdout.strip()
            key = (tuple(ctrld), tuple(lines), ip)
            if key not in seen:
                seen.add(key)
                log.write(json.dumps({"t": ts, "ctrld": ctrld, "netstat": lines, "ula": ip}) + "\n")
                log.flush()
        except Exception:
            pass
        time.sleep(.08)
print(out)
