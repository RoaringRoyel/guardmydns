"""Lists the code that runs in the Windows kernel, and the programs that can add to it.

Programs never run in the kernel themselves; drivers do. So this reports
1. every loaded driver, with its maker and signature;
2. every process that holds SeLoadDriverPrivilege, the right to load a driver;
3. programs whose maker also has a driver loaded (a hint, not proof of a link).
Prints one JSON object. Changes nothing."""
import base64
import ctypes
import json
import os
import re
import struct
import subprocess
from ctypes import wintypes as w

import winproc

advapi32 = ctypes.WinDLL("advapi32", use_last_error=True)
advapi32.OpenProcessToken.argtypes = [w.HANDLE, w.DWORD, ctypes.POINTER(w.HANDLE)]
advapi32.GetTokenInformation.argtypes = [w.HANDLE, ctypes.c_int, ctypes.c_void_p, w.DWORD,
                                         ctypes.POINTER(w.DWORD)]
WINDOWS = os.environ["SystemRoot"]
KERNEL_PROCESSES = {"system", "registry", "memory compression", "secure system"}

INSPECT = r"""
$ErrorActionPreference = 'SilentlyContinue'
[Console]::InputEncoding = [Console]::OutputEncoding = New-Object Text.UTF8Encoding $false
$in = [Console]::In.ReadToEnd() | ConvertFrom-Json
$services = @{}
Get-CimInstance Win32_SystemDriver | Where-Object PathName | ForEach-Object {
    $services[[IO.Path]::GetFileName($_.PathName).ToLower()] = $_.DisplayName }
$files = foreach ($p in $in.drivers) {
    $s = Get-AuthenticodeSignature -LiteralPath $p
    $v = (Get-Item -LiteralPath $p -Force).VersionInfo
    @{ path = $p; found = (Test-Path -LiteralPath $p); company = [string]$v.CompanyName
       signature = [string]$s.Status; windows = [bool]$s.IsOSBinary } }
$programs = foreach ($p in $in.programs) {
    @{ path = $p; company = [string](Get-Item -LiteralPath $p -Force).VersionInfo.CompanyName } }
@{ services = $services; drivers = @($files); programs = @($programs) } | ConvertTo-Json -Depth 4 -Compress
"""

def normal_path(path):
    path = re.sub(r"^\\\?\?\\", "", path)
    path = re.sub(r"^\\SystemRoot", lambda _: WINDOWS, path, flags=re.I)
    return os.environ["SystemDrive"] + path if path.startswith("\\") else path

def loaded_drivers():
    raw, _ = winproc.system_information(11)
    count, = struct.unpack_from("<I", raw)
    paths = (raw[at + 40:at + 296].split(b"\0")[0].decode("mbcs", "replace")
             for at in range(8, 8 + count * 296, 296))
    return [normal_path(p) for p in paths if p]

def can_load_drivers(pid):
    """True or False, or None if Windows does not let us look."""
    wanted = ctypes.c_uint64()
    advapi32.LookupPrivilegeValueW(None, "SeLoadDriverPrivilege", ctypes.byref(wanted))
    handle = winproc.kernel32.OpenProcess(0x1000, False, pid)
    if not handle:
        return None
    token = w.HANDLE()
    try:
        if not advapi32.OpenProcessToken(handle, 8, ctypes.byref(token)):
            return None
        buffer, used = ctypes.create_string_buffer(4096), w.DWORD()
        if not advapi32.GetTokenInformation(token, 3, buffer, 4096, ctypes.byref(used)):
            return None
        count, = struct.unpack_from("<I", buffer.raw)
        return any(struct.unpack_from("<Q", buffer.raw, 4 + i * 12)[0] == wanted.value
                   for i in range(count))
    finally:
        if token:
            winproc.kernel32.CloseHandle(token)
        winproc.kernel32.CloseHandle(handle)

def maker(company):
    """'NVIDIA Corporation' and 'Nvidia Corp.' are the same maker."""
    words = re.sub(r"[^\w\s]", " ", company.lower()).split()
    return " ".join(x for x in words if x not in
                    {"inc", "corp", "corporation", "ltd", "llc", "co", "gmbh", "limited",
                     "company", "ab", "sa", "the"})

def combine(drivers, processes, facts):
    """Pure part: joins what Windows told us into the two lists that are shown."""
    about = {d["path"]: d for d in facts["drivers"] or []}
    company = {p["path"]: p["company"] for p in facts["programs"] or []}
    shown, by_maker = [], {}
    for path in drivers:
        name, d = path.rsplit("\\", 1)[-1], about.get(path, {})
        # Windows keeps memory-only copies of disk drivers for writing crash dumps
        dump = not d.get("found") and name.lower().startswith("dump_")
        third = not (d.get("windows") or dump)
        shown.append({"file": name, "path": path, "third_party": third,
            "title": (facts["services"] or {}).get(name.lower(), ""),
            "company": d.get("company") or ("Windows crash dump copy" if dump else "unknown"),
            "signature": "Memory only" if dump else
                         d.get("signature", "Unknown") if d.get("found") else "File not found"})
        key = maker(d.get("company") or "")
        if third and key and not key.startswith("microsoft"):
            by_maker.setdefault(key, []).append(name)
    people = []
    for p in processes:
        if p["pid"] == 4 or p["name"].lower() in KERNEL_PROCESSES:
            access = "Kernel"
        else:
            access = {True: "Can load drivers", False: "Standard", None: "Unknown"}[p["load"]]
        owner = company.get(p["path"]) or ""
        people.append({"name": p["name"], "pid": p["pid"], "access": access, "company": owner,
                       "drivers": by_maker.get(maker(owner), [])})
    return {"drivers": shown, "processes": people}

def main():
    drivers = loaded_drivers()
    processes = [{"pid": pid, "name": p["name"], "path": winproc.image_path(pid),
                  "load": can_load_drivers(pid)} for pid, p in winproc.processes().items()]
    question = {"drivers": drivers, "programs": sorted({p["path"] for p in processes if p["path"]})}
    answer = subprocess.run(
        ["powershell", "-NoProfile", "-NonInteractive", "-EncodedCommand",
         base64.b64encode(INSPECT.encode("utf-16-le")).decode()],
        input=json.dumps(question).encode(), capture_output=True, timeout=120,
        creationflags=subprocess.CREATE_NO_WINDOW)
    if not answer.stdout.strip():
        raise SystemExit("PowerShell gave no answer: " + answer.stderr.decode(errors="replace"))
    result = combine(drivers, processes, json.loads(answer.stdout))
    result["admin"] = bool(ctypes.windll.shell32.IsUserAnAdmin())
    print(json.dumps(result))

if __name__ == "__main__":
    main()
