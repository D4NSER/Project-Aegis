"""Guest-side laboratory controls for the evaluation protocol (stage 3).

Runs inside the Windows guest from a kit that the host prepared. Actions:

* probe          - Windows build, VMware Tools version, Defender state and the
                   real-time protection policy, active network adapters;
* eicar_realtime - state A: the official EICAR test text is written in the
                   guest only and never executed; the time until Defender
                   records it for that exact path calibrates the waiting
                   period, and the recorded source names are kept;
* eicar_custom   - state F: the same text stays on disk with real-time
                   protection off, so a positive answer can only come from the
                   separate custom scan; its recorded source names are kept;
* av / yara      - the protocol checks of `guest_research_scan` on files the
                   host supplied;
* candidate      - state F: a candidate rule's compile check and calibration
                   matches, as the results record rule acceptance expects;
* functionality  - files are launched under Process Monitor exactly as their
                   functionality card says; the run records and the CSV export
                   go back to the host, which applies the card evaluator;
* build          - state F (its copy holds the toolchain): one harmless C source is compiled
                   for x64 with the installed MSVC Build Tools (ARM64-hosted
                   compiler) and fixed settings, in a fixed folder that must be
                   absent before the build; the output's hash and PE machine
                   are reported, and the host fetches the file.

Builds and functionality runs start only in the state the request names and
report the Defender state read before and after the work.

Nothing here changes protection, network or license settings. A failed
action leaves a failure record instead of a report.
"""
import argparse
import base64
import ctypes
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import platform
import subprocess
import time
import uuid

import re

import guest_research_scan as scan

# The official harmless 68-byte EICAR test text; written only inside the guest.
EICAR = base64.b64decode("WDVPIVAlQEFQWzRcUFpYNTQoUF4pN0NDKTd9JEVJQ0FSLVNUQU5EQVJELUFOVElWSVJVUy1URVNULUZJTEUhJEgrSCo=")
ACTIONS = ("probe", "eicar_realtime", "eicar_custom", "av", "yara", "candidate", "functionality", "build")
ELEVATED = {"eicar_realtime", "eicar_custom", "av", "functionality"}
POLICY_KEY = r"HKLM:\SOFTWARE\Policies\Microsoft\Windows Defender\Real-Time Protection"


def sha256(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


class LabSystem(scan.WindowsSystem):
    """Windows access for the laboratory controls; tests supply a fake."""

    def elevated(self):
        return bool(ctypes.windll.shell32.IsUserAnAdmin())

    def monotonic(self):
        return time.monotonic()

    def inventory(self):
        ps = self.scanners.powershell_json
        windows = ps("Get-ItemProperty 'HKLM:\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion' | Select-Object "
                     "ProductName,EditionID,DisplayVersion,CurrentBuild,UBR | ConvertTo-Json -Compress")
        tools = ps("$p=Join-Path $env:ProgramFiles 'VMware\\VMware Tools\\vmtoolsd.exe'; [pscustomobject]@{"
                   "present=(Test-Path -LiteralPath $p);version=$(if(Test-Path -LiteralPath $p){"
                   "(Get-Item -LiteralPath $p).VersionInfo.ProductVersion}else{$null})} | ConvertTo-Json -Compress")
        policy = ps("$k='" + POLICY_KEY + "'; [pscustomobject]@{DisableRealtimeMonitoring=$(if(Test-Path $k){"
                    "(Get-ItemProperty -Path $k -ErrorAction SilentlyContinue).DisableRealtimeMonitoring}else{$null})}"
                    " | ConvertTo-Json -Compress")
        adapters = ps("ConvertTo-Json -InputObject @(Get-NetAdapter | Where-Object Status -eq 'Up' | "
                      "Select-Object -ExpandProperty Name) -Compress") or []
        return {"windows": windows, "vmware_tools": tools, "realtime_policy": policy,
                "active_network_adapters": [adapters] if isinstance(adapters, str) else adapters}

    def defender_details(self):
        """Settings that decide whether real-time protection scans a file and when (read only)."""
        ps = self.scanners.powershell_json
        status = ps("Get-MpComputerStatus | Select-Object AMRunningMode,OnAccessProtectionEnabled,"
                    "IoavProtectionEnabled,BehaviorMonitorEnabled,RealTimeProtectionEnabled | ConvertTo-Json -Compress")
        prefs = ps("$p=Get-MpPreference; [pscustomobject]@{RealTimeScanDirection=$p.RealTimeScanDirection;"
                   "DisableRealtimeMonitoring=$p.DisableRealtimeMonitoring;DisableIOAVProtection=$p.DisableIOAVProtection;"
                   "DisableBehaviorMonitoring=$p.DisableBehaviorMonitoring;DisableScanOnRealtimeEnable="
                   "$p.DisableScanOnRealtimeEnable;EnableControlledFolderAccess=$p.EnableControlledFolderAccess;"
                   "ExclusionPathCount=@($p.ExclusionPath).Where({$_}).Count;ExclusionExtensionCount="
                   "@($p.ExclusionExtension).Where({$_}).Count;ExclusionProcessCount=@($p.ExclusionProcess).Where({$_})"
                   ".Count} | ConvertTo-Json -Compress")
        return {"status": status, "preferences": prefs}

    def read_back(self, path):
        """Open and read a file, as a program would before using it."""
        try:
            Path(path).read_bytes()
            return None
        except OSError as exc:
            return type(exc).__name__

    def copy_file(self, source, target):
        try:
            Path(target).write_bytes(Path(source).read_bytes())
            return None
        except OSError as exc:
            return type(exc).__name__

    def write_eicar(self, path):
        try:
            with Path(path).open("xb") as stream:
                stream.write(EICAR)
                stream.flush()
                os.fsync(stream.fileno())
            return None
        except OSError as exc:
            return type(exc).__name__

    def license_accepted(self):
        import winreg
        try:
            with winreg.OpenKey(winreg.HKEY_CURRENT_USER, r"Software\Sysinternals\Process Monitor") as key:
                return winreg.QueryValueEx(key, "EulaAccepted")[0] == 1
        except OSError:
            return False

    def monitor_running(self):
        value = self.scanners.powershell_json(
            "ConvertTo-Json -InputObject @(Get-Process -ErrorAction SilentlyContinue | Where-Object "
            "{$_.ProcessName -match '^Procmon(64a|64)?$'} | Select-Object -ExpandProperty Id) -Compress")
        return bool(value)

    def start_monitor(self, procmon, trace):
        self._monitor = subprocess.Popen([str(procmon), "/Quiet", "/Minimized", "/BackingFile", str(trace)])

    def stop_monitor(self, procmon):
        result = self.run([procmon, "/Terminate", "/Quiet"], 20)
        self._monitor.wait(timeout=15)
        return result["exit_code"]

    def export_monitor(self, procmon, trace, csv_path):
        return self.run([procmon, "/OpenLog", trace, "/SaveAs", csv_path, "/Quiet"], 60)["exit_code"]

    def launch(self, arguments, timeout):
        """One process run: outcome fields of the functionality run record."""
        started = time.monotonic()
        try:
            process = subprocess.Popen([str(a) for a in arguments], stdout=subprocess.PIPE,
                                       stderr=subprocess.PIPE, text=True, errors="replace")
        except OSError as exc:
            return {"launch": "FAILED_TO_START", "pid": None, "exit_code": None, "timed_out": False,
                    "elapsed_seconds": None, "stdout": None, "stderr": None,
                    "technical_error": "NOT_STARTED:" + type(exc).__name__}
        timed_out = False
        try:
            stdout, stderr = process.communicate(timeout=timeout)
        except subprocess.TimeoutExpired:
            timed_out = True
            process.kill()
            stdout, stderr = process.communicate(timeout=10)
        elapsed = time.monotonic() - started
        # A killed process has no exit code of its own.
        return {"launch": "STARTED", "pid": process.pid, "exit_code": None if timed_out else process.returncode,
                "timed_out": timed_out, "elapsed_seconds": round(elapsed, 3), "stdout": stdout[:8192],
                "stderr": stderr[:8192], "technical_error": None}


def probe(system):
    # A cold boot can show Defender still starting (engine 0.0.0.0); wait for it as the F checks do.
    state, error = scan._state_after_f_startup(system)
    value = {"schema": 1, "kind": "lab_probe", "observed_at_utc": system.now(), "defender": state,
             "defender_error": error, "elevated": system.elevated()}
    try:
        value.update(system.inventory())
        value["inventory_error"] = None
    except Exception as exc:  # An unreadable field stays visibly unknown.
        value["inventory_error"] = type(exc).__name__
    value["state"] = "A" if scan.state_matches(state, "A") else "F" if scan.state_matches(state, "F") else None
    return value


def _poll(system, target, since, limit, step):
    """Look up records for `target` until one appears or `limit` seconds pass."""
    start = system.monotonic()
    while True:
        lookup = scan._lookup(system, target, since)
        elapsed = system.monotonic() - start
        if lookup["detected"] or elapsed >= limit:
            return lookup, (round(elapsed, 3) if lookup["detected"] else None)
        system.sleep(step)


def _sources(lookup):
    return {"events": [{"id": e.get("id"), "source": e.get("source"), "path": e.get("path"), "time": e.get("time")}
                       for e in lookup.get("events", [])],
            "threats": [{"DetectionSourceTypeID": t.get("DetectionSourceTypeID"),
                         "InitialDetectionTime": t.get("InitialDetectionTime"),
                         "Resources": t.get("Resources")} for t in lookup.get("threats", [])]}


def _details(system):
    try:
        return system.defender_details()
    except Exception as exc:  # Diagnostics only; an unreadable setting stays visible as an error.
        return {"error": type(exc).__name__}


def _poll_all(system, targets, since, limit, step):
    """Look up records for any of `targets` until one appears or `limit` seconds pass."""
    start = system.monotonic()
    while True:
        lookups = [scan._lookup(system, t, since) for t in targets]
        detected = [l for l in lookups if l["detected"]]
        elapsed = system.monotonic() - start
        if detected or elapsed >= limit:
            merged = {"known": all(l["known"] for l in lookups), "detected": bool(detected),
                      "events": [e for l in lookups for e in l["events"]],
                      "threats": [t for l in lookups for t in l["threats"]]}
            return merged, (round(elapsed, 3) if detected else None)
        system.sleep(step)


def eicar_realtime(system, work, *, limit=60, step=0.5):
    """State A: which file action makes Defender record the EICAR text, how fast, under which source.

    The text is first written; if nothing is recorded within a third of the
    limit it is read back, then copied to a second name. The first action
    followed by a record is the trigger. The AV check opens each file once, so
    a record after the write or the read calibrates its waiting period.
    """
    before, error = scan._state(system)
    token = uuid.uuid4().hex[:8]
    target = Path(work) / ("eicar-realtime-" + token + ".txt")
    copy = Path(work) / ("eicar-realtime-" + token + "-copy.txt")
    started = system.now()
    report = {"schema": 1, "kind": "eicar_realtime_control", "expected_state": "A", "target": str(target),
              "defender_before": before, "defender_details": _details(system), "started_at_utc": started,
              "limit_seconds": limit}
    if not scan.state_matches(before, "A"):
        report.update(status="ERROR", reason="STATE_MISMATCH" if before else "STATE_READ_FAILED:" + str(error))
        return report
    phase_limit = limit / 3
    actions = (("write", lambda: system.write_eicar(target), [target]),
               ("read", lambda: system.read_back(target), [target]),
               ("copy", lambda: system.copy_file(target, copy), [target, copy]))
    phases, lookup, seconds, trigger = [], None, None, None
    for name, action, targets in actions:
        if name != "write" and not target.is_file():
            phases.append({"action": name, "skipped": "FILE_GONE"})
            break
        at = system.now()
        phases.append({"action": name, "at_utc": at, "error": action()})
        lookup, seconds = _poll_all(system, targets, started, phase_limit, step)
        phases[-1]["detected"] = lookup["detected"]
        if lookup["detected"] or not lookup["known"]:
            trigger = name if lookup["detected"] else None
            break
    after, _ = scan._state(system)
    verdict = scan.source_check(lookup, "REALTIME") if lookup and lookup["detected"] else None
    stable = scan.state_matches(after, "A") and scan.versions_stable(before, after)
    report.update(defender_after=after, phases=phases, trigger=trigger, write_error=phases[0]["error"],
                  lookup_known=bool(lookup and lookup["known"]), detected=bool(lookup and lookup["detected"]),
                  seconds_to_record=seconds, records=_sources(lookup or {}), source_verdict=verdict,
                  exists_after=target.is_file(), copy_exists_after=copy.is_file(), finished_at_utc=system.now())
    if not stable or not report["lookup_known"]:
        report.update(status="INCONCLUSIVE", reason="TOOL_STATE_CHANGED" if not stable else "HISTORY_UNREADABLE")
    elif not report["detected"]:
        report.update(status="NOT_DETECTED", reason="NO_RECORD_AFTER_WRITE_READ_OR_COPY")
    else:
        report.update(status="DETECTED", reason="SOURCE_" + verdict + "_AFTER_" + trigger.upper())
    return report


def eicar_custom(system, work, *, settle=5, limit=30, step=1, scan_timeout=60):
    """State F: a positive answer can come only from the separate custom scan."""
    before, error = scan._state_after_f_startup(system)
    target = Path(work) / ("eicar-custom-" + uuid.uuid4().hex[:8] + ".txt")
    started = system.now()
    report = {"schema": 1, "kind": "eicar_custom_control", "expected_state": "F", "target": str(target),
              "defender_before": before, "started_at_utc": started}
    if not scan.state_matches(before, "F"):
        report.update(status="ERROR", reason="STATE_MISMATCH" if before else "STATE_READ_FAILED:" + str(error))
        return report
    report["write_error"] = system.write_eicar(target)
    system.sleep(settle)
    present = target.is_file() and sha256(target) == hashlib.sha256(EICAR).hexdigest()
    early = scan._lookup(system, target, started)
    report.update(present_before_scan=present, realtime_records=_sources(early), realtime_known=early["known"])
    if not present or early["detected"] or not early["known"]:
        report.update(status="INCONCLUSIVE", reason="NOT_PRESENT_FOR_CUSTOM_SCAN" if not present or early["detected"]
                      else "HISTORY_UNREADABLE", defender_after=scan._state(system)[0], finished_at_utc=system.now())
        return report
    scan_started = system.now()
    try:
        result = system.run([system.defender_program(), "-Scan", "-ScanType", "3", "-File", target], scan_timeout)
    except (subprocess.TimeoutExpired, OSError) as exc:
        report.update(status="ERROR", reason="CUSTOM_SCAN_FAILED:" + type(exc).__name__,
                      defender_after=scan._state(system)[0], finished_at_utc=system.now())
        return report
    lookup, seconds = _poll(system, target, scan_started, limit, step)
    after, _ = scan._state(system)
    verdict = scan.source_check(lookup, "CUSTOM_SCAN") if lookup["detected"] else None
    stable = scan.state_matches(after, "F") and scan.versions_stable(before, after)
    report.update(custom_scan={"started_at_utc": scan_started, **result, "exit_code_use": "diagnostic only"},
                  defender_after=after, lookup_known=lookup["known"], detected=lookup["detected"],
                  seconds_to_record=seconds, records=_sources(lookup), source_verdict=verdict,
                  exists_after=target.is_file(), finished_at_utc=system.now())
    if not stable or not lookup["known"]:
        report.update(status="INCONCLUSIVE", reason="TOOL_STATE_CHANGED" if not stable else "HISTORY_UNREADABLE")
    elif not lookup["detected"]:
        report.update(status="NOT_DETECTED", reason="NO_RECORD_AFTER_CUSTOM_SCAN")
    else:
        report.update(status="DETECTED", reason="SOURCE_" + verdict)
    return report


def _pinned(path, expected, label):
    if not Path(path).is_file() or sha256(path) != expected:
        raise ValueError(label + " does not match its pinned SHA-256")
    return Path(path)


def functionality(system, card, runs, *, procmon, procmon_sha256, work):
    """Run each file once under one Process Monitor trace, exactly as the card says.

    `runs`: [{"sample_id", "path", "sha256", "workdir"}]. Returns the run
    records (fields of `functionality_card.RUN_FIELDS`) and the export name.
    """
    procmon = _pinned(procmon, procmon_sha256, "Process Monitor")
    if not system.license_accepted():
        raise ValueError("The operator has not accepted the Process Monitor license")
    if system.monitor_running():
        raise ValueError("Close the running Process Monitor before this check")
    work = Path(work)
    trace, csv_path = work / "process-monitor.pml", work / "process-monitor.csv"
    prepared = []
    for item in runs:
        _pinned(item["path"], item["sha256"], "Sample " + item["sample_id"])
        workdir = Path(item["workdir"])
        if workdir.exists():
            raise ValueError("A run's work directory must be new: " + item["sample_id"])
        workdir.mkdir(parents=True)
        prepared.append((item, workdir, uuid.uuid4().hex))
    records = []
    system.start_monitor(procmon, trace)
    stopped = None
    try:
        system.sleep(1.5)
        for item, workdir, token in prepared:
            arguments = [a.replace("{workdir}", str(workdir)).replace("{token}", token)
                         for a in card["input"]["arguments"]]
            result = system.launch([item["path"], *arguments], card["time_limit_seconds"])
            files = {}
            for expected in card["expected"]["files"]:
                owned = workdir.joinpath(*expected["path"].split("/"))
                files[expected["path"]] = sha256(owned) if owned.is_file() else None
            records.append({"sample_id": item["sample_id"], "run": {
                "launch": result["launch"], "sample_sha256": item["sha256"], "arguments": arguments,
                "pid": result["pid"], "exit_code": result["exit_code"], "timed_out": result["timed_out"],
                "elapsed_seconds": result["elapsed_seconds"], "stdout": result["stdout"], "stderr": result["stderr"],
                "workdir": str(workdir), "token": token, "files": files, "monitor": None,
                "technical_error": result["technical_error"]}})
        # Process Monitor drains driver events asynchronously.
        system.sleep(2)
    finally:
        stopped = system.stop_monitor(procmon)
    exported = system.export_monitor(procmon, trace, csv_path) if stopped == 0 and trace.is_file() else None
    captured = exported == 0 and csv_path.is_file()
    monitor = {"captured": captured, "complete": captured and stopped == 0,
               "csv_sha256": sha256(csv_path) if captured else None, "stop_exit_code": stopped,
               "export_exit_code": exported}
    for record in records:
        record["run"]["monitor"] = monitor
    return {"schema": 1, "kind": "functionality_runs", "card_id": card["card_id"], "runs": records,
            "monitor": monitor, "csv": csv_path.name if captured else None, "finished_at_utc": system.now()}


BUILD_SETTING = re.compile(r"/[A-Za-z0-9:._+-]{1,40}")
PE_MACHINES = {0x8664: "AMD64", 0xAA64: "ARM64", 0x14C: "I386"}


def pe_machine(path):
    """The COFF machine of a PE file, by name."""
    content = Path(path).read_bytes()[:4096]
    if content[:2] != b"MZ" or len(content) < 0x40:
        raise ValueError("The build output is not a PE file")
    offset = int.from_bytes(content[0x3C:0x40], "little")
    if content[offset:offset + 4] != b"PE\0\0":
        raise ValueError("The build output has no PE header")
    machine = int.from_bytes(content[offset + 4:offset + 6], "little")
    return PE_MACHINES.get(machine, hex(machine))


def control_build(system, request, root):
    """Compile one harmless C source with fixed settings; the folder is the same in every cycle."""
    source = root / request["source"]
    if sha256(source) != request["source_sha256"]:
        raise ValueError("The source differs from the one the host sent")
    settings = request["settings"]
    if (set(settings) != {"compile", "link"}
            or not all(isinstance(v, str) and BUILD_SETTING.fullmatch(v) for k in settings for v in settings[k])):
        raise ValueError("Build settings must be plain compiler and linker switches")
    limit = request.get("timeout_seconds")
    if type(limit) is not int or not 0 < limit <= 270:
        raise ValueError("The build needs a time limit shorter than the host's wait for the guest program")
    if request["host_target"] != "arm64_amd64":
        raise ValueError("Only the ARM64-hosted x64 build environment is prepared")
    tools = Path(request["build_tools"])
    vcvars = tools / "VC" / "Auxiliary" / "Build" / "vcvarsall.bat"
    compilers = sorted(tools.glob("VC/Tools/MSVC/*/bin/HostARM64/x64/cl.exe"))
    if not vcvars.is_file() or len(compilers) != 1:
        raise ValueError("Expected one MSVC toolset with an ARM64-hosted x64 compiler; found "
                         + str(len(compilers)))
    compiler = compilers[0]
    # Fixed path, so both builds see the same conditions; it must be gone after each restore.
    folder = root.parent / "AegisBuild" / "control"
    if folder.exists():
        raise ValueError("A build folder from an earlier cycle is present: the VM was not restored")
    folder.mkdir(parents=True)
    (folder / "control.c").write_bytes(source.read_bytes())
    script = folder.parent / "build.cmd"
    lines = ["@echo off", 'cd /d "' + str(folder) + '" || exit /b 91',
             'call "' + str(vcvars) + '" ' + request["host_target"] + " >nul || exit /b 90",
             "echo %WindowsSDKVersion%> ..\\sdk.txt", "where cl > ..\\where.txt", "cl > ..\\banner.txt 2>&1",
             "cl " + " ".join(settings["compile"]) + " control.c /link " + " ".join(settings["link"])
             + " > ..\\build.log 2>&1", "exit /b %ERRORLEVEL%"]
    script.write_bytes(("\r\n".join(lines) + "\r\n").encode("ascii"))
    answer = system.run([os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "System32", "cmd.exe"),
                         "/d", "/c", str(script)], limit)
    read = lambda name: (folder.parent / name).read_text(encoding="utf-8", errors="replace") \
        if (folder.parent / name).is_file() else ""
    where = [line.strip() for line in read("where.txt").splitlines() if line.strip()]
    banner = re.search(r"Compiler Version (\S+) for (\S+)", read("banner.txt"))
    output = folder / "control.exe"
    value = {"schema": 1, "kind": "control_build", "source_sha256": request["source_sha256"],
             "settings": settings, "host_target": request["host_target"], "exit_code": answer["exit_code"],
             "toolset": compiler.parents[3].name, "sdk_version": read("sdk.txt").strip().rstrip("\\") or None,
             "compiler_path": str(compiler), "compiler_used": where[0] if where else None,
             "compiler": {"name": "MSVC cl.exe (HostARM64, x64 target)",
                          "version": banner.group(1) if banner else "", "sha256": sha256(compiler)},
             "linker_sha256": sha256(compiler.with_name("link.exe")) if compiler.with_name("link.exe").is_file()
             else None, "log": read("build.log")[-4000:], "output": None, "finished_at_utc": system.now()}
    if answer["exit_code"] in (90, 91):
        raise ValueError("The build environment could not be prepared (exit code " + str(answer["exit_code"]) + ")")
    if (value["compiler_used"] or "").casefold() != str(compiler).casefold() or not banner \
            or banner.group(2) != "x64":
        raise ValueError("The build did not use the ARM64-hosted x64 compiler: " + str(value["compiler_used"]))
    if answer["exit_code"] != 0:
        # A source that does not compile is an answer, not a laboratory fault: its errors go back to the model.
        errors = [line.strip() for line in value["log"].splitlines() if re.search(r"\b(error|fatal error) [A-Z]+\d+", line)]
        if not errors:
            raise ValueError("MSVC failed without a compiler or linker diagnostic")
        value.update(compiled=False, errors=[e[-300:] for e in errors[:20]])
        return value
    if not output.is_file():
        raise ValueError("MSVC reported success without producing the executable")
    value.update(compiled=True, errors=[])
    value["output"] = {"path": str(output), "sha256": sha256(output), "bytes": output.stat().st_size,
                       "machine": pe_machine(output)}
    return value


def write_new(path, value):
    scan.write_new(path, value)


def in_state(system, expected, work):
    """Run `work` only in the named state and add the Defender readings before and after it to its report."""
    if expected not in scan.STATE_REALTIME:
        raise ValueError("The request must name the state it is for")
    before, error = scan._state_after_f_startup(system)
    if not scan.state_matches(before, expected):
        raise ValueError("STATE_MISMATCH: expected " + expected + ", observed "
                         + (json.dumps(before) if before else str(error)))
    value = work()
    value.update(expected_state=expected, defender_before=before, defender_after=scan._state(system)[0])
    return value


def perform(system, action, request, root):
    """The report for one action; `root` is the kit folder holding the request."""
    if action in ELEVATED and not system.elevated():
        raise ValueError("Approve the ordinary Windows UAC prompt for this check")
    work = root / "work"
    work.mkdir(exist_ok=True)
    if action == "probe":
        value = probe(system)
    elif action == "eicar_realtime":
        value = eicar_realtime(system, work, limit=request.get("limit_seconds", 60))
    elif action == "eicar_custom":
        value = eicar_custom(system, work)
    elif action == "av":
        (item,) = request["files"]
        value = scan.av_check(system, root / item["path"], item["sha256"], wait_seconds=request["wait_seconds"],
                              run_id=request["run_id"], sample_id=item["sample_id"])
    elif action == "yara":
        files = [(f["sample_id"], root / f["path"], f["sha256"]) for f in request["files"]]
        value = scan.yara_check(system, files, yara=request["yara"], yara_sha256=request["yara_sha256"],
                                ruleset=root / "frozen.yar", ruleset_sha256=request["ruleset_sha256"],
                                run_id=request["run_id"])
    elif action == "candidate":
        files = [(f["sample_id"], root / f["path"], f["sha256"]) for f in request["files"]]
        value = scan.candidate_check(system, request["rule_text"], files, yara=request["yara"],
                                     yara_sha256=request["yara_sha256"], workdir=work / "candidate")
        try:  # recorded for the freeze record; only a successful query that prints a version counts
            answer = system.run([request["yara"], "--version"], 15)
            text = answer["stdout"].strip()
            value["yara_version"] = text if answer["exit_code"] == 0 and scan.YARA_VERSION.fullmatch(text) else None
        except (subprocess.TimeoutExpired, OSError):
            value["yara_version"] = None
    elif action == "build":
        value = in_state(system, request.get("expected_state"), lambda: control_build(system, request, root))
    elif action == "functionality":
        runs = [{**f, "path": str(root / f["path"])} for f in request["files"]]
        value = in_state(system, request.get("expected_state"), lambda: functionality(
            system, request["card"], runs, procmon=request["procmon"], procmon_sha256=request["procmon_sha256"],
            work=work))
    else:
        raise ValueError("Unknown laboratory action")
    code = root / "src" / ("guest_research_scan.py" if action in {"av", "yara"} else "guest_research_lab.py")
    value.update(platform=platform.system(), architecture=platform.machine(), code_sha256=sha256(code))
    if action not in {"av", "yara"}:
        value["run_id"] = request["run_id"]
    return value


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--action", choices=ACTIONS, required=True)
    parser.add_argument("--request", required=True)
    parser.add_argument("--output", required=True)
    args = parser.parse_args(argv)
    output = Path(args.output)
    try:
        request = json.loads(Path(args.request).read_text(encoding="utf-8"))
        if request.get("action") != args.action:
            raise ValueError("Request is for another action")
        write_new(output, perform(LabSystem(), args.action, request, Path(args.request).parent))
    except Exception as exc:
        failure = output.with_name("failure-" + output.name)
        if not failure.exists():
            write_new(failure, {"kind": "lab_failure", "action": args.action, "error_type": type(exc).__name__,
                                "message": str(exc)[:2000],
                                "at_utc": datetime.now(timezone.utc).isoformat()})
        raise


if __name__ == "__main__":
    main()
