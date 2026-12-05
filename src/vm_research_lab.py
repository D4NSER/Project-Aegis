"""Host side of the stage-3 laboratory controls: one cold VM cycle per check.

Every check starts from a named cold snapshot: state A (real-time protection
on) for AV checks, state F (off, with the MSVC Build Tools) for builds, YARA
and functionality. The host copies a small kit and the selected files into the guest, runs one action of
`guest_research_lab.py`, keeps the report outside the VM, then shuts the
guest down and reverts the snapshot. At the next boot the host proves that
the previous kit is gone before any new work starts. Checks that read
Defender's history or start Process Monitor need ordinary administrator
rights: the operator approves Windows UAC in the VM window.

The operator types both credentials into hidden terminal prompts; they stay
in memory and are never saved, logged or passed to guest programs. Nothing
here changes Defender, network or license settings; state F is prepared by
the operator by hand and only recorded here.
"""
import argparse
import base64
from datetime import datetime, timezone
import getpass
import hashlib
import json
from pathlib import Path, PureWindowsPath
import re
import subprocess
import sys
import time
import uuid

import aegis
import functionality_card
import guest_research_lab
import scan_bridge
from control_workspace import write_json
from fusion_control import ManualBootRequired

SOURCES = ("aegis.py", "control_workspace.py", "guest_control.py", "guest_scanners.py",
           "guest_research_scan.py", "guest_research_lab.py")
STATE_OF = {"eicar_realtime": "A", "av": "A", "eicar_custom": "F", "yara": "F", "candidate": "F",
            "functionality": "F", "build": "F"}
# The one active state F is made from the operator's MSVC copy of state A, so builds, functionality and
# YARA share it. The first state F (states/F.json, without a compiler) stays as earlier runs recorded it.
STATE_RECORDS = {"A": "A", "F": "F-MSVC"}
F_BASE, F_SNAPSHOT = "Aegis-A-MSVC-x64", "Aegis-F-MSVC-x64"
# State A may later be registered again from that same MSVC copy (real-time protection on), so that A and F
# share Windows, VMware Tools and Defender versions. That record (states/A-MSVC.json) is then the active A;
# the first A record stays unchanged as the history of earlier runs.
A_TOOLCHAIN_RECORD = "A-MSVC"
VERSION_KEYS = ("defender_engine", "defender_product", "defender_signatures", "windows", "vmware_tools")
POWERSHELL = r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe"
REPORT_LIMIT = 4 * 1024 * 1024
CSV_LIMIT = 128 * 1024 * 1024
STATE_F_STEPS = """Būsenos F paruošimas (VM lange, AegisLab paskyroje):
 1. Windows Security -> Virus & threat protection -> Manage settings:
    išjunk Tamper Protection.
 2. Win+R -> gpedit.msc -> Computer Configuration -> Administrative Templates ->
    Windows Components -> Microsoft Defender Antivirus -> Real-time Protection ->
    „Turn off real-time protection“ = Enabled. Jei gpedit nėra, registre
    HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows Defender\\Real-Time Protection
    sukurk DWORD DisableRealtimeMonitoring = 1.
 3. Neišjunk pačios antivirusinės ir nekeisk tinklo. Uždaryk Windows Security.
Kai baigsi, spausk Enter: programa patikrins faktinę būseną ir tik tada
sukurs šaltą F kopiją."""


def now():
    return datetime.now(timezone.utc).isoformat()


def digest(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def windows_arguments(*values):
    return subprocess.list2cmdline([str(value) for value in values])


def guest_path(value):
    path = PureWindowsPath(str(value))
    if not path.is_absolute() or ".." in path.parts or len(str(path)) > 240:
        raise ValueError("Expected an absolute guest path without '..': " + str(value))
    return path


# Cold states made by this code, and the operator's toolchain states (MSVC Build Tools, x64 target).
SNAPSHOT = r"Aegis-(Inert|StateA|StateF)-[0-9a-f]{16}|Aegis-[AF]-MSVC-x64"
BUILD_TOOLS = r"C:\Program Files (x86)\Microsoft Visual Studio\2022\BuildTools"
# The guest's build must end well before the host stops waiting for the guest program: an
# unknown outcome would leave the VM unrestored.
RUN_SECONDS = 300
BUILD_GUEST_SECONDS = 240
# Fixed before any build: optimised release build, static runtime, reproducible output (/Brepro).
BUILD_SETTINGS = {"compile": ["/nologo", "/O2", "/MT", "/W3", "/GS", "/Brepro", "/Fecontrol.exe"],
                  "link": ["/Brepro", "/MACHINE:X64", "/INCREMENTAL:NO"]}


def snapshot_name(value):
    if not isinstance(value, str) or not re.fullmatch(SNAPSHOT, value):
        raise ValueError("Expected a managed cold snapshot name")
    return value


def state_record_path(lab_root, name):
    """Where the active record of a state is: A from the MSVC copy once registered, otherwise the first A."""
    states = Path(lab_root) / "states"
    if name == "A" and (states / (A_TOOLCHAIN_RECORD + ".json")).is_file():
        return states / (A_TOOLCHAIN_RECORD + ".json")
    return states / (STATE_RECORDS[name] + ".json")


def load_state(lab_root, name):
    """The active registered state, or None; state F is never replaced by its earlier record."""
    path = state_record_path(lab_root, name)
    if not path.is_file():
        return None
    record = read_json(path)
    if record.get("state") != name or (name == "F" and record.get("snapshot") != F_SNAPSHOT) \
            or (path.stem == A_TOOLCHAIN_RECORD and record.get("snapshot") != F_BASE):
        raise ValueError("State record mismatch: " + name)
    snapshot_name(record["snapshot"])
    return record


def state_identity(record):
    """What a frozen plan keeps of a state, so a later phase cannot use another one."""
    return {key: record[key] for key in ("state", "snapshot", "probe_cycle", "probe_sha256")}


def state_versions(record):
    """The versions that matter for comparing two states of the method."""
    defender, windows = record.get("defender") or {}, record.get("windows") or {}
    return {"defender_engine": defender.get("AMEngineVersion"), "defender_product": defender.get("AMProductVersion"),
            "defender_signatures": defender.get("AntivirusSignatureVersion"),
            "windows": str(windows.get("CurrentBuild")) + "." + str(windows.get("UBR")),
            "vmware_tools": (record.get("vmware_tools") or {}).get("version")}


def check_observed_state(report, state):
    """The guest's own Defender reading, before and after the work, must be the state the cycle was for."""
    scan = guest_research_lab.scan
    before, after = report.get("defender_before"), report.get("defender_after")
    if report.get("expected_state") != state or not scan.state_matches(before, state) \
            or not scan.state_matches(after, state) or not scan.versions_stable(before, after):
        raise ValueError("The guest's observed state is not the requested state " + state + ": "
                         + json.dumps({"before": before, "after": after}))


def restore_verified(cycle):
    """True when a restore proof was taken on a boot of the snapshot this cycle reverted to."""
    reverted = Path(cycle) / "reverted.json"
    if not reverted.is_file():
        return False
    snapshot = read_json(reverted).get("snapshot")
    return any(read_json(path).get("booted_snapshot") == snapshot and read_json(path).get("vm_restore_verified") is True
               for path in sorted(Path(cycle).glob("restored*.json")))


def check_build_cycle(cycle, report, request, *, compiled_only=True):
    """One build cycle's report against its request and the fetched file's own bytes.

    A source that did not compile is a valid answer (no output, the compiler's
    errors) unless `compiled_only` asks for a built file.
    """
    output = report.get("output") or {}
    # Builds of the first toolchain control carried no state: their requests do not name one.
    if "expected_state" in request:
        check_observed_state(report, request["expected_state"])
    # Reports written before failed builds were returned carry no `compiled`: they were built files.
    compiled = report.get("compiled", True if report.get("exit_code") == 0 and report.get("output") else None)
    exit_code = report.get("exit_code")
    if (report.get("kind") != "control_build" or report.get("source_sha256") != request["source_sha256"]
            or report.get("settings") != request["settings"] or report.get("host_target") != request["host_target"]
            or type(compiled) is not bool or type(exit_code) is not int
            or not aegis.SHA256.fullmatch(str((report.get("compiler") or {}).get("sha256")))):
        raise ValueError("The build report does not match the request")
    if compiled is False:
        errors = report.get("errors")
        if (exit_code == 0 or report.get("output") is not None or (Path(cycle) / "control.exe").exists()
                or not isinstance(errors, list) or not errors
                or not all(isinstance(error, str) and error.strip() for error in errors)):
            raise ValueError("A failed build must report its errors and no output")
        if compiled_only:
            raise ValueError("The source did not compile: " + "; ".join(errors)[:300])
        return
    if exit_code != 0:
        raise ValueError("The build report does not match the request")
    fetched = Path(cycle) / "control.exe"
    if not fetched.is_file() or fetched.is_symlink() or digest(fetched) != output.get("sha256"):
        raise ValueError("The fetched output is not the reported file")
    if guest_research_lab.pe_machine(fetched) != "AMD64" or output.get("machine") != "AMD64":
        raise ValueError("The fetched output is not an x64 (AMD64) file")


# Every one of these must match between the two builds: otherwise they were not made under the same conditions.
BUILD_CONDITIONS = ("compiler", "toolset", "sdk_version", "linker_sha256", "compiler_path", "host_target", "settings")


def rebuild_verdict(lab_root, folder, cycle_names):
    """The control recompilation verdict, recomputed from the frozen source and the two cycles' own files."""
    folder = Path(folder)
    expected = read_json(folder / "expected.json")
    if digest(folder / "control.c") != expected["source_sha256"]:
        raise ValueError("The frozen source copy changed")
    if len(cycle_names) != 2 or len(set(cycle_names)) != 2:
        raise ValueError("The comparison needs two different build cycles")
    reports, outputs = [], []
    for name in cycle_names:
        if not re.fullmatch(r"cycle-[0-9a-f]{32}", str(name)):
            raise ValueError("Invalid cycle name")
        cycle = Path(lab_root) / "cycles" / name
        request, record = read_json(cycle / "request.json"), read_json(cycle / "cycle.json")
        if list(cycle.glob("error-*.json")) or not (cycle / "finished.json").is_file():
            raise ValueError("A build cycle did not finish: " + name)
        if read_json(cycle / "finished.json").get("report_sha256") != digest(cycle / "report.json"):
            raise ValueError("A build report changed after it was accepted: " + name)
        if (record.get("action") != "build" or record.get("snapshot") != expected["snapshot"]
                or request.get("rebuild_id") != folder.name or request.get("source_sha256") != expected["source_sha256"]
                or request.get("settings") != expected["settings"] or request.get("build_tools") != expected["build_tools"]
                or request.get("host_target") != expected["host_target"]):
            raise ValueError("A build cycle does not belong to this comparison: " + name)
        report = read_json(cycle / "report.json")
        check_build_cycle(cycle, report, request)
        reports.append(report)
        outputs.append({"sha256": digest(cycle / "control.exe"), "bytes": (cycle / "control.exe").stat().st_size,
                        "machine": guest_research_lab.pe_machine(cycle / "control.exe")})
    # The second build counts only if the restore after the first was proven at the second build's own boot:
    # a proof of the same snapshot, taken after the first cycle's revert and before the second cycle began.
    first, second = (Path(lab_root) / "cycles" / name for name in cycle_names)
    reverted = read_json(first / "reverted.json") if (first / "reverted.json").is_file() else {}
    began = datetime.fromisoformat(read_json(second / "cycle.json")["started_at_utc"])
    proven = False
    for proof in sorted(first.glob("restored*.json")):
        value = read_json(proof)
        try:
            checked = datetime.fromisoformat(value["checked_at_utc"])
            proven = proven or (value.get("vm_restore_verified") is True
                                and value.get("booted_snapshot") == reverted.get("snapshot") == expected["snapshot"]
                                and datetime.fromisoformat(reverted["reverted_at_utc"]) <= checked <= began)
        except (KeyError, TypeError, ValueError):
            continue
    if not proven:
        raise ValueError("The restore between the two builds is not proven")
    for field in BUILD_CONDITIONS:
        if reports[0].get(field) != reports[1].get(field):
            raise ValueError("The two builds were not made under the same conditions: " + field)
    records = [{"source_sha256": r["source_sha256"], "compiler": r["compiler"],
                "settings": r["settings"]["compile"] + ["/link"] + r["settings"]["link"],
                "output_sha256": o["sha256"]} for r, o in zip(reports, outputs)]
    verdict = functionality_card.check_control_build(records[0], records[1])
    machines = {o["machine"] for o in outputs}
    observed = {"machine": outputs[0]["machine"] if len(machines) == 1 else sorted(machines),
                "reproducible": verdict["reproducible"]}
    return {"snapshot": expected["snapshot"], "cycles": list(cycle_names), "builds": records, "outputs": outputs,
            "conditions": {field: reports[0].get(field) for field in BUILD_CONDITIONS},
            "verdict": verdict, "expected": expected["expected"], "observed": observed,
            "same_as_expected": observed == expected["expected"]}


def read_json(path, limit=REPORT_LIMIT):
    path = Path(path)
    if path.is_symlink() or path.stat().st_size > limit:
        raise ValueError("Unexpected record: " + path.name)
    return json.loads(path.read_text(encoding="utf-8"))


class ResearchLab:
    def __init__(self, connection, workspace, *, username, credential, tools, prompt=input,
                 progress=print, poll_seconds=3, wait_limit=1200, start_vm=None, boot_wait_seconds=180, stage=None):
        self.connection = connection
        self.workspace = aegis.external_path(workspace)
        self.root = self.workspace / "research-lab"
        for folder in (self.root, self.root / "states", self.root / "cycles"):
            if folder.is_symlink():
                raise ValueError("Unexpected laboratory folder link")
            folder.mkdir(parents=True, exist_ok=True)
        self.username, self.credential = username, credential
        if set(tools) != {"guest_root", "yara_sha256", "procmon_sha256"}:
            raise ValueError("The prepared tool kit needs its guest folder and pinned hashes")
        self.tools = {**tools, "guest_root": str(guest_path(tools["guest_root"]))}
        self.prompt, self.progress = prompt, progress
        self.poll_seconds, self.wait_limit = poll_seconds, wait_limit
        # Fusion cannot power on this encrypted VM through VIX; opening its bundle in Fusion starts it.
        self.start_vm, self.boot_wait_seconds = start_vm, boot_wait_seconds
        # The cycle's current stage for the app: revert, start, desktop, run, uac, fetch, restore.
        self.stage = stage or (lambda name: None)
        self.source = Path(__file__).resolve().parent
        self.python = None
        self.booted = None
        # The cold snapshot the current cycle works on, from revert to restore (None between cycles).
        self.copy = None

    # --- registry of cold states -------------------------------------------------
    def state(self, name):
        record = load_state(self.root, name)
        if record is None:
            raise ValueError("State " + name + " is not registered yet")
        return record

    def _register(self, name, snapshot, probe_cycle, report, note, *, record=None, **more):
        path = self.root / "states" / ((record or STATE_RECORDS[name]) + ".json")
        if path.exists():
            raise ValueError("A state record is never replaced: " + path.name)
        write_json(path, {"schema": 1, "kind": "lab_state", "state": name, "snapshot": snapshot,
                          "registered_at_utc": now(), "probe_cycle": probe_cycle.name,
                          "probe_sha256": digest(probe_cycle / "report.json"), "defender": report["defender"],
                          "windows": report.get("windows"), "vmware_tools": report.get("vmware_tools"),
                          "realtime_policy": report.get("realtime_policy"), "note": note, **more})
        return read_json(path)

    # --- VM lifecycle ------------------------------------------------------------
    def boot(self, snapshot, *, desktop=False):
        """Revert to a cold snapshot, start it and log in; then prove earlier kits are gone."""
        snapshot_name(snapshot)
        self.copy = snapshot
        self.stage("revert")
        if not self.connection.state()["powered_off"]:
            self.progress("VM įjungta: įprastai išjungiama prieš atkūrimą…")
            self.connection.shutdown()
        self.connection.revert_cold_snapshot(snapshot)
        self.booted = None
        self.stage("start")
        try:
            self.connection.power_on()
        except ManualBootRequired:
            if not self.start_in_fusion():
                while True:
                    self.prompt("Paleisk VM Fusion lange ir spausk Enter… ")
                    if self.connection.reopen()["powered_on"]:
                        break
        self.connection.wait_tools()
        if desktop:
            self.stage("desktop")
            self.prompt("Fusion lange prisijunk prie AegisLab darbalaukio ir spausk Enter… ")
        self.login()
        self.booted = snapshot
        self.verify_restores()

    def start_in_fusion(self):
        """Open the VM in Fusion and wait for it to power on; False leaves the start to the operator."""
        if self.start_vm is None:
            return False
        self.progress("VM paleidžiama per Fusion…")
        try:
            self.start_vm()
        except (OSError, ValueError, subprocess.SubprocessError) as exc:
            self.progress("Fusion nepaleido VM automatiškai: " + str(exc)[:200])
            return False
        deadline = time.monotonic() + self.boot_wait_seconds
        while True:
            if self.connection.reopen()["powered_on"]:
                return True
            if time.monotonic() >= deadline:
                self.progress("VM per " + str(self.boot_wait_seconds) + " s neįsijungė.")
                return False
            time.sleep(self.poll_seconds)

    def login(self):
        self.connection.login(self.username, self.credential)
        base = guest_path(self.connection.environment("LOCALAPPDATA"))
        self.python = str(base / "Programs/Python/Python314-arm64/python.exe")
        if not self.connection.exists(self.python):
            raise ValueError("Prepared Windows ARM Python is absent")
        return base

    def verify_restores(self):
        """A reverted cycle is complete only once a fresh boot of the same snapshot shows its kit gone.

        Booting another snapshot proves nothing about this revert, so such a
        cycle stays pending until its own snapshot is booted again.
        """
        for cycle in sorted(self.root.glob("cycles/cycle-*")):
            if not (cycle / "reverted.json").is_file() or restore_verified(cycle):
                continue
            if read_json(cycle / "reverted.json").get("snapshot") != self.booted:
                continue
            record = read_json(cycle / "cycle.json")
            remaining = [p for p in (record["guest_root"], record["launcher"]) if p and self.connection.exists(p)]
            if remaining:
                raise ValueError("Work from an earlier cycle survived the restore: " + cycle.name)
            write_json(cycle / ("restored-" + uuid.uuid4().hex[:8] + ".json"), {
                "checked_at_utc": now(), "booted_snapshot": self.booted,
                "absent": [p for p in (record["guest_root"], record["launcher"]) if p], "vm_restore_verified": True})

    def abandon(self, snapshot):
        """Leave the VM off and reverted after a cancelled or failed step; nothing of it is kept."""
        if getattr(self.connection, "pending", False):
            raise ValueError("A VM operation has an unknown outcome; restore the VM before continuing")
        if not self.connection.state()["powered_off"]:
            self.connection.shutdown()
        self.connection.revert_cold_snapshot(snapshot)
        self.booted = self.copy = None

    def revert(self, cycle, snapshot):
        self.stage("restore")
        self.connection.shutdown()
        self.connection.revert_cold_snapshot(snapshot)
        self.booted = self.copy = None
        write_json(cycle / "reverted.json", {"reverted_at_utc": now(), "snapshot": snapshot,
                                             "restore_proof": "checked at the next boot"})

    # --- one action in the guest ---------------------------------------------------
    def prepare(self, action, request, files, *, state, snapshot):
        token = uuid.uuid4().hex
        cycle = self.root / "cycles" / ("cycle-" + token)
        cycle.mkdir()
        kit = guest_path(self.connection.environment("LOCALAPPDATA")) / ("AegisResearch-" + token)
        elevated = action in guest_research_lab.ELEVATED
        launcher = (guest_path(self.connection.environment("USERPROFILE")) / "Desktop"
                    / ("Aegis-Research-" + token[:8] + ".cmd")) if elevated else None
        request = {**request, "action": action, "run_id": request.get("run_id") or "lab-" + token}
        write_json(cycle / "request.json", request)
        sources = {"src/" + name: self.source / name for name in SOURCES}
        sources["rules/control-marker.yar"] = self.source.parent / "rules" / "control-marker.yar"
        hashes = {name: digest(path) for name, path in {**sources, **files}.items()}
        # Written before anything reaches the guest, so a later boot can prove its absence.
        write_json(cycle / "cycle.json", {"schema": 1, "kind": "lab_cycle", "action": action, "state": state,
                                          "snapshot": snapshot, "guest_root": str(kit),
                                          "launcher": str(launcher) if launcher else None,
                                          "started_at_utc": now(), "files": hashes,
                                          "request_sha256": digest(cycle / "request.json")})
        return cycle, kit, launcher, request, {**sources, **files, "request.json": cycle / "request.json"}

    def upload(self, kit, uploads):
        for folder in sorted({PureWindowsPath(name).parent for name in uploads}, key=lambda p: len(p.parts)):
            self.connection.mkdir(str(kit / folder) if str(folder) != "." else str(kit))
        for name, path in uploads.items():
            self.connection.copy_to(path, str(kit / PureWindowsPath(name)))

    def execute(self, action, cycle, kit, launcher):
        output = kit / "report.json"
        failure = kit / "failure-report.json"
        arguments = windows_arguments(kit / "src" / "guest_research_lab.py", "--action", action,
                                      "--request", kit / "request.json", "--output", output)
        if launcher is not None:
            self.stage("uac")
        if launcher is None:
            code = self.connection.run(self.python, arguments, timeout=RUN_SECONDS)
            if not (self.connection.exists(str(output)) or self.connection.exists(str(failure))):
                raise ValueError("Guest check left no report (exit code " + str(code) + ")")
        else:
            script = ("Start-Process -FilePath '" + self.python.replace("'", "''") + "' -Verb RunAs -ArgumentList '"
                      + arguments.replace("'", "''") + "' -Wait")
            encoded = base64.b64encode(script.encode("utf-16le")).decode("ascii")
            host_launcher = cycle / "launcher.cmd"
            host_launcher.write_bytes(("@echo off\r\npowershell.exe -NoLogo -NoProfile -EncodedCommand " + encoded
                                       + "\r\n").encode("ascii"))
            self.connection.copy_to(host_launcher, str(launcher))
            # Ordinary UAC stays on: the operator approves it in the VM's desktop session.
            self.connection.login(self.username, self.credential, interactive=True)
            self.connection.run(POWERSHELL, "-NoLogo -NoProfile -EncodedCommand " + encoded, wait=False)
            self.progress("VM lange patvirtink Windows UAC užklausą. Jei jos nėra, darbalaukyje paleisk "
                          + launcher.name + ".")
        deadline = time.monotonic() + self.wait_limit
        while not (self.connection.exists(str(output)) or self.connection.exists(str(failure))):
            if time.monotonic() >= deadline:
                raise TimeoutError("No guest report arrived; the VM will be restored without a result")
            time.sleep(self.poll_seconds)
        self.stage("fetch")
        if self.connection.exists(str(failure)):
            self.connection.copy_from(str(failure), cycle / "failure.json")
            value = read_json(cycle / "failure.json")
            raise ValueError("Guest check failed: " + str(value.get("error_type")) + ": " + str(value.get("message")))
        self.connection.copy_from(str(output), cycle / "report.json")
        report = read_json(cycle / "report.json")
        if report.get("run_id") != read_json(cycle / "request.json")["run_id"]:
            raise ValueError("Guest report belongs to another request")
        return report

    def cycle(self, action, request, files=None, *, state=None, snapshot=None, fetch=None, check=None):
        """Run one action from a cold state and restore; returns (cycle folder, report).

        `fetch` copies further evidence; `check` validates the report. A cycle
        is finished only after both succeed; otherwise its error is recorded.
        """
        state = state or STATE_OF.get(action)
        snapshot = snapshot or self.state(state)["snapshot"]
        files = files or {}
        try:
            self.boot(snapshot, desktop=action in guest_research_lab.ELEVATED)
            cycle, kit, launcher, request, uploads = self.prepare(action, request, files, state=state,
                                                                  snapshot=snapshot)
        except BaseException as exc:
            # A cancelled or failed boot or preparation never leaves the VM running,
            # even when the error record itself cannot be written.
            try:
                failed = [c for c in self.root.glob("cycles/cycle-*") if (c / "cycle.json").is_file()
                          and not (c / "reverted.json").exists() and not (c / "finished.json").exists()
                          and not list(c.glob("error-*.json"))
                          and read_json(c / "cycle.json").get("snapshot") == snapshot]
                for folder in failed:
                    write_json(folder / ("error-" + uuid.uuid4().hex[:8] + ".json"),
                               {"at_utc": now(), "error_type": type(exc).__name__, "message": str(exc)[:2000]})
            finally:
                self.abandon(snapshot)
            raise
        try:
            self.stage("run")
            self.upload(kit, uploads)
            report = self.execute(action, cycle, kit, launcher)
            if fetch:
                fetch(cycle, kit, report)
            if check:
                check(cycle, report)
            write_json(cycle / "finished.json", {"finished_at_utc": now(), "report_sha256": digest(cycle / "report.json")})
            return cycle, report
        except Exception as exc:
            write_json(cycle / ("error-" + uuid.uuid4().hex[:8] + ".json"),
                       {"at_utc": now(), "error_type": type(exc).__name__, "message": str(exc)[:2000]})
            raise
        finally:
            if not getattr(self.connection, "pending", False):
                self.revert(cycle, snapshot)

    # --- states ------------------------------------------------------------------
    def register_a(self, snapshot):
        snapshot_name(snapshot)
        if (self.root / "states" / "A.json").exists():
            raise ValueError("State A is already registered")
        cycle, report = self.cycle("probe", {}, state="A", snapshot=snapshot,
                                   check=lambda _, value: self._check_probe(value, "A"))
        return self._register("A", snapshot, cycle, report, "Existing prepared baseline; real-time protection on")

    def register_a_from_toolchain(self):
        """Register the MSVC copy (real-time protection on) as state A, so that A and F share their versions.

        The copy is the one state F was made from. It is checked in its own cold
        cycle and registered only when it is in state A, has no network and its
        Windows, VMware Tools and Defender engine, product and signature versions
        equal those of the registered state F. The first A record is kept as it
        is and named in the new record, with its hash.
        """
        path = self.root / "states" / (A_TOOLCHAIN_RECORD + ".json")
        if path.exists():
            raise ValueError("State A is already registered from the MSVC copy")
        earlier, f = self.state("A"), self.state("F")
        first = self.root / "states" / (STATE_RECORDS["A"] + ".json")
        cycle, report = self.cycle("probe", {}, state="A", snapshot=F_BASE,
                                   check=lambda _, value: self._check_probe(value, "A"))
        versions = {"A": state_versions(report), "F": state_versions(f), "earlier_A": state_versions(earlier)}
        differences = sorted(key for key in VERSION_KEYS if versions["A"][key] != versions["F"][key])
        if differences or any(versions["A"][key] in (None, "None.None") for key in VERSION_KEYS):
            raise ValueError("The MSVC copy's versions differ from state F or were not read: "
                             + json.dumps({key: [versions["A"][key], versions["F"][key]] for key in VERSION_KEYS}))
        return self._register("A", F_BASE, cycle, report,
                              "MSVC copy that state F was made from; real-time protection on; versions equal to F",
                              record=A_TOOLCHAIN_RECORD, versions=versions, differences_from_f=differences,
                              replaces={"record": "states/" + first.name, "snapshot": earlier["snapshot"],
                                        "sha256": digest(first), "probe_cycle": earlier["probe_cycle"]})

    def make_f(self, attempts=3):
        """Make the active state F from the MSVC copy of state A; earlier states and copies are left as they are."""
        record = self.root / "states" / (STATE_RECORDS["F"] + ".json")
        if record.exists():
            raise ValueError("State F is already registered")
        a = self.state("A")
        try:
            self.boot(F_BASE, desktop=True)
            return self._make_f(a, attempts)
        except BaseException as exc:
            # Until the F snapshot exists, a cancel or failure discards the operator's changes.
            if not record.exists():
                try:
                    for cycle in self.root.glob("cycles/cycle-*"):
                        if not (cycle / "cycle.json").is_file():
                            continue  # a preparation that failed before its record was written
                        probe = read_json(cycle / "cycle.json")
                        if (probe["action"] == "probe" and probe["snapshot"] == F_BASE
                                and not (cycle / "finished.json").exists() and not list(cycle.glob("error-*.json"))):
                            write_json(cycle / ("error-" + uuid.uuid4().hex[:8] + ".json"),
                                       {"at_utc": now(), "error_type": type(exc).__name__,
                                        "message": str(exc)[:2000]})
                finally:
                    # The restore must not depend on the error record being written.
                    self.abandon(F_BASE)
            raise

    def _probe_in_place(self, state):
        """Probe the running copy and remove the probe's kit, so nothing of it reaches a snapshot."""
        cycle, kit, _, _, uploads = self.prepare("probe", {}, {}, state=state, snapshot=F_BASE)
        self.upload(kit, uploads)
        report = self.execute("probe", cycle, kit, None)
        script = "Remove-Item -LiteralPath '" + str(kit).replace("'", "''") + "' -Recurse -Force"
        encoded = base64.b64encode(script.encode("utf-16le")).decode("ascii")
        self.connection.run(POWERSHELL, "-NoLogo -NoProfile -NonInteractive -EncodedCommand " + encoded)
        if self.connection.exists(str(kit)):
            raise ValueError("The probe kit could not be removed before the snapshot")
        return cycle, report

    def _make_f(self, a, attempts):
        # The copy's own state is recorded before anything is changed in it.
        base_cycle, base_report = self._probe_in_place("A")
        self._check_probe(base_report, "A")
        write_json(base_cycle / "finished.json", {"finished_at_utc": now(), "probe_kit_removed": True,
                                                  "report_sha256": digest(base_cycle / "report.json")})
        self.prompt(STATE_F_STEPS + "\n")
        for attempt in range(1, attempts + 1):
            cycle, report = self._probe_in_place("F")
            try:
                self._check_probe(report, "F")
                break
            except ValueError as exc:
                write_json(cycle / ("error-" + uuid.uuid4().hex[:8] + ".json"),
                           {"at_utc": now(), "error_type": "ValueError", "message": str(exc)[:2000]})
                if attempt == attempts:
                    raise
                self.prompt("Realaus laiko apsauga dar įjungta. Patikrink žingsnius ir spausk Enter… ")
        self.connection.shutdown()
        self.connection.create_cold_snapshot(F_SNAPSHOT)
        self.booted = self.copy = None
        write_json(cycle / "finished.json", {"finished_at_utc": now(), "report_sha256": digest(cycle / "report.json"),
                                             "snapshot_created": F_SNAPSHOT, "probe_kit_removed": True})
        versions = {"A": state_versions(a), "base": state_versions(base_report), "F": state_versions(report)}
        return self._register("F", F_SNAPSHOT, cycle, report,
                              "Operator turned off Tamper Protection and real-time protection by policy",
                              base={"snapshot": F_BASE, "state": "A", "probe_cycle": base_cycle.name,
                                    "probe_sha256": digest(base_cycle / "report.json"),
                                    "defender": base_report["defender"]},
                              versions=versions, differences_from_a=sorted(
                                  key for key in versions["A"] if versions["A"][key] != versions["F"][key]))

    @staticmethod
    def _check_probe(report, state):
        defender = report.get("defender") or {}
        if report.get("kind") != "lab_probe" or report.get("state") != state:
            raise ValueError("The guest is not in state " + state + ": " + json.dumps(defender))
        # An unreadable inventory is not evidence of a disconnected network.
        if report.get("inventory_error") is not None or report.get("active_network_adapters") != []:
            raise ValueError("Network adapters must be read and found disconnected")

    # --- checks ------------------------------------------------------------------
    def probe(self, state):
        return self.cycle("probe", {}, state=state)

    def eicar_realtime(self, limit=60):
        return self.cycle("eicar_realtime", {"limit_seconds": limit},
                          check=lambda _, value: self._expect(value, "eicar_realtime_control"))

    def eicar_custom(self):
        return self.cycle("eicar_custom", {}, check=lambda _, value: self._expect(value, "eicar_custom_control"))

    @staticmethod
    def _expect(report, kind):
        if report.get("kind") != kind:
            raise ValueError("Unexpected report kind: " + str(report.get("kind")))

    def _sample(self, sample_id, path, suffix):
        if not re.fullmatch(r"[A-Za-z0-9_.-]{1,64}", str(sample_id)):
            raise ValueError("Invalid sample id")
        path = aegis.external_path(path)
        if path.is_symlink() or not path.is_file():
            raise ValueError("Expected a regular file: " + str(path))
        return {"sample_id": sample_id, "sha256": digest(path), "path": "files/" + sample_id + suffix}, path

    def av(self, sample_id, path, wait_seconds):
        if type(wait_seconds) not in (int, float) or wait_seconds <= 0:
            raise ValueError("The calibrated waiting period must be positive")
        item, source = self._sample(sample_id, path, ".bin")
        def check(_, report):
            scan_bridge.validate_av(report)
            if (report["sha256"] != item["sha256"]
                    or report["code_sha256"] != digest(self.source / "guest_research_scan.py")):
                raise ValueError("AV report does not match the file or scanner that was sent")
        return self.cycle("av", {"kind": "av_check", "wait_seconds": wait_seconds, "files": [item]},
                          {item["path"]: source}, check=check)

    def yara(self, samples, ruleset):
        ruleset = aegis.external_path(ruleset)
        items, files = [], {"frozen.yar": ruleset}
        for sample_id, path in samples:
            item, source = self._sample(sample_id, path, ".bin")
            items.append(item)
            files[item["path"]] = source
        request = {"kind": "yara_check", "files": items, "ruleset_sha256": digest(ruleset),
                   "yara": str(PureWindowsPath(self.tools["guest_root"]) / "yara64.exe"),
                   "yara_sha256": self.tools["yara_sha256"]}
        def check(_, report):
            scan_bridge.validate_yara(report)
            if (report["ruleset_sha256"] != request["ruleset_sha256"] or report["yara_sha256"] != request["yara_sha256"]
                    or [f["sha256"] for f in report["files"]] != [i["sha256"] for i in items]):
                raise ValueError("YARA report does not match what was sent")
        return self.cycle("yara", request, files, check=check)

    # --- control recompilation ----------------------------------------------------
    def build(self, source, *, source_sha256, rebuild_id=None, run_id=None, compiled_only=True):
        """One x64 build of a frozen source copy in state F; the output comes back to the Mac.

        `rebuild_id` ties the cycle to a control recompilation, `run_id` to a
        rehearsal run. With `compiled_only=False` a compile failure is returned
        as a result (for a model's repair) instead of failing the cycle.
        """
        source = aegis.external_path(source)
        if source.is_symlink() or not source.is_file() or digest(source) != source_sha256:
            raise ValueError("The frozen source copy changed after the expectation was written")
        request = {"kind": "control_build", "rebuild_id": rebuild_id, "source": "files/control.c",
                   "source_sha256": source_sha256, "build_tools": BUILD_TOOLS, "host_target": "arm64_amd64",
                   "settings": BUILD_SETTINGS, "timeout_seconds": BUILD_GUEST_SECONDS,
                   "expected_state": STATE_OF["build"]}
        if run_id:
            request["run_id"] = run_id

        def fetch(cycle, kit, report):
            if report.get("compiled") is False:
                return
            expected = PureWindowsPath(kit).parent / "AegisBuild" / "control" / "control.exe"
            if str((report.get("output") or {}).get("path", "")).casefold() != str(expected).casefold():
                raise ValueError("The build output is not in the fixed build folder")
            self.connection.copy_from(str(expected), cycle / "control.exe")

        return self.cycle("build", request, {"files/control.c": source}, fetch=fetch, check=lambda cycle, report:
                          check_build_cycle(cycle, report, request, compiled_only=compiled_only))

    def control_rebuild(self, source):
        """Build the same source twice, each from a fresh restore, and compare the two outputs.

        The source is copied into the comparison folder together with the
        expectation before the first build, and both builds use that copy. The
        folder appears only once both are written. The verdict is recomputed
        from the two cycles by `rebuild_verdict`.
        """
        snapshot = self.state(STATE_OF["build"])["snapshot"]
        source = aegis.external_path(source)
        builds = self.root / "builds"
        builds.mkdir(exist_ok=True)
        name = "build-" + uuid.uuid4().hex
        pending = builds / (".pending-" + name)
        pending.mkdir()
        (pending / "control.c").write_bytes(source.read_bytes())
        write_json(pending / "expected.json", {
            "written_at_utc": now(), "before_any_build": True, "snapshot": snapshot,
            "source_sha256": digest(pending / "control.c"), "build_tools": BUILD_TOOLS,
            "host_target": "arm64_amd64", "settings": BUILD_SETTINGS,
            "expected": {"machine": "AMD64", "reproducible": "IDENTICAL"}})
        folder = builds / name
        pending.rename(folder)
        expected = read_json(folder / "expected.json")
        cycles = [self.build(folder / "control.c", rebuild_id=name,
                             source_sha256=expected["source_sha256"])[0] for _ in range(2)]
        value = rebuild_verdict(self.root, folder, [cycle.name for cycle in cycles])
        write_json(folder / "result.json", {"schema": 1, "kind": "control_rebuild", "recorded_at_utc": now(),
                                            **value})
        return folder, read_json(folder / "result.json")

    # --- requests built by run_guard ---------------------------------------------
    @staticmethod
    def _request_files(request, sources):
        """Upload exactly the request's files; each source must hash to the request's SHA-256."""
        files = {}
        for item in request["files"]:
            source = aegis.external_path(sources[item["sample_id"]])
            if source.is_symlink() or not source.is_file() or digest(source) != item["sha256"]:
                raise ValueError("A requested file is missing or differs from the plan: " + item["sample_id"])
            if item["path"] != "files/" + item["sample_id"] + ".bin":
                raise ValueError("Unexpected guest path in the request: " + item["sample_id"])
            files[item["path"]] = source
        return files

    def av_request(self, request, sources):
        """Run one guarded AV request (`run_guard.prepare_av_request`) unchanged; its run ID is kept."""
        if request.get("kind") != "av_check" or len(request.get("files", [])) != 1 or not request.get("run_id"):
            raise ValueError("Expected one guarded AV request")
        (item,) = request["files"]

        def check(_, report):
            scan_bridge.validate_av(report)
            if (report["run_id"] != request["run_id"] or report["sample_id"] != item["sample_id"]
                    or report["sha256"] != item["sha256"] or report["wait_seconds"] != request["wait_seconds"]
                    or report["code_sha256"] != digest(self.source / "guest_research_scan.py")):
                raise ValueError("AV report does not match its guarded request")
        return self.cycle("av", request, self._request_files(request, sources), check=check)

    def yara_request(self, request, sources, ruleset):
        """Run one guarded YARA request (`run_guard.prepare_yara_request`) with its frozen rule set."""
        ruleset = aegis.external_path(ruleset)
        if request.get("kind") != "yara_check" or digest(ruleset) != request.get("ruleset_sha256"):
            raise ValueError("Expected a guarded YARA request with its frozen rule set")
        if request.get("yara_sha256") != self.tools["yara_sha256"]:
            raise ValueError("The request names another YARA executable than the prepared one")
        files = {**self._request_files(request, sources), "frozen.yar": ruleset}
        guest = {**request, "yara": str(PureWindowsPath(self.tools["guest_root"]) / "yara64.exe")}

        def check(_, report):
            scan_bridge.validate_yara(report)
            if (report["run_id"] != request["run_id"] or report["ruleset_sha256"] != request["ruleset_sha256"]
                    or report["yara_sha256"] != request["yara_sha256"]
                    or [(f["sample_id"], f["sha256"]) for f in report["files"]]
                    != [(f["sample_id"], f["sha256"]) for f in request["files"]]):
                raise ValueError("YARA report does not match its guarded request")
        return self.cycle("yara", guest, files, check=check)

    def candidate(self, rule_text, files, sources, *, run_id):
        """Compile check and calibration matches of one candidate rule (state F)."""
        request = {"kind": "candidate_check", "run_id": run_id, "rule_text": rule_text, "files": files,
                   "yara": str(PureWindowsPath(self.tools["guest_root"]) / "yara64.exe"),
                   "yara_sha256": self.tools["yara_sha256"]}

        def check(_, report):
            results = report.get("results") if report.get("kind") == "candidate_check" else None
            if (not isinstance(results, dict) or results.get("rule_sha256")
                    != hashlib.sha256(rule_text.encode("utf-8")).hexdigest()):
                raise ValueError("Candidate results do not belong to this rule text")
        return self.cycle("candidate", request, self._request_files(request, sources), check=check)

    def functionality(self, card_path, runs):
        """`runs`: [(sample_id, host path, guest work directory)] judged by one card, in state F."""
        card = json.loads(aegis.external_path(card_path).read_text(encoding="utf-8"))
        card_hash = functionality_card.card_sha256(card)
        if not runs:
            raise ValueError("A functionality check needs at least one file")
        items, files = [], {}
        for sample_id, path, workdir in runs:
            item, source = self._sample(sample_id, path, ".exe")
            items.append({**item, "workdir": str(guest_path(workdir))})
            files[item["path"]] = source
        request = {"card": card, "card_sha256": card_hash, "files": items,
                   "procmon": str(PureWindowsPath(self.tools["guest_root"]) / "Procmon64a.exe"),
                   "procmon_sha256": self.tools["procmon_sha256"], "expected_state": STATE_OF["functionality"]}

        def fetch(cycle, kit, report):
            if report.get("csv"):
                target = cycle / "process-monitor.csv"
                self.connection.copy_from(str(kit / "work" / report["csv"]), target, timeout=180)
                if target.stat().st_size > CSV_LIMIT or digest(target) != report["monitor"]["csv_sha256"]:
                    raise ValueError("Process Monitor export changed in transport")

        results = []

        def check(folder, report):
            check_observed_state(report, request["expected_state"])
            results.extend(self.evaluate(folder, card, items, report))
        cycle, _ = self.cycle("functionality", request, files, fetch=fetch, check=check)
        return cycle, results

    @staticmethod
    def evaluate(cycle, card, items, report):
        if report.get("kind") != "functionality_runs" or [r["sample_id"] for r in report["runs"]] != [
                i["sample_id"] for i in items]:
            raise ValueError("Functionality report does not match the request")
        csv_path = cycle / "process-monitor.csv"
        rows = functionality_card.read_monitor_csv(csv_path) if csv_path.is_file() else []
        monitor_sha = digest(csv_path) if csv_path.is_file() else None
        results = []
        for item, entry in zip(items, report["runs"]):
            record, details = functionality_card.evaluate(card, entry["run"], rows, item["sha256"],
                                                          monitor_sha256=monitor_sha, synthetic=True)
            for name, value in (("record", record), ("details", details), ("run", entry["run"])):
                write_json(cycle / (name + "-" + item["sample_id"] + ".json"), value)
            results.append({"sample_id": item["sample_id"], "status": record["status"], "reasons": details["reasons"]})
        return results

    def close(self):
        self.credential = None
        self.connection.close()


def summary(cycle, report):
    keys = ("kind", "state", "status", "reason", "detected_by", "seconds_to_record", "source_verdict", "records",
            "defender", "windows", "vmware_tools", "realtime_policy", "reasons", "files")
    return {"cycle": str(cycle), **{k: report[k] for k in keys if isinstance(report, dict) and k in report}}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--workspace", required=True, help="external laboratory workspace (panel folder)")
    parser.add_argument("--lab-status", required=True, help="lab-status.json with the VM paths and user name")
    parser.add_argument("--tool-kit", required=True, help="pending.json of the prepared tool kit")
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("register-a").add_argument("--snapshot", required=True)
    commands.add_parser("make-f")
    commands.add_parser("probe").add_argument("--state", choices=["A", "F"], required=True)
    commands.add_parser("eicar-realtime").add_argument("--limit", type=float, default=60)
    commands.add_parser("eicar-custom")
    command = commands.add_parser("av")
    command.add_argument("--sample-id", required=True)
    command.add_argument("--file", required=True)
    command.add_argument("--wait", type=float, required=True)
    command = commands.add_parser("yara")
    command.add_argument("--sample", action="append", required=True, help="ID=PATH")
    command.add_argument("--ruleset", required=True)
    command = commands.add_parser("functionality")
    command.add_argument("--job", required=True, help='{"card": path, "runs": [{"sample_id","path","workdir"}]}')
    args = parser.parse_args(argv)
    config = read_json(aegis.external_path(args.lab_status))
    pending = read_json(aegis.external_path(args.tool_kit))
    tools = {"guest_root": pending["guest_root"], "yara_sha256": pending["files"]["yara64.exe"],
             "procmon_sha256": pending["files"]["Procmon64a.exe"]}
    bundle = Path(config["vm_bundle"])
    vmx = bundle / (bundle.stem + ".vmx")
    if not vmx.is_file():
        import control_panel
        control_panel.mount_vm_storage(config)
    from fusion_guest_ops import FusionGuestOps
    connection = FusionGuestOps(timeout=20)
    connection.open(vmx, getpass.getpass("VM šifravimo slaptažodis: "))
    lab = ResearchLab(connection, args.workspace, username=config.get("guest_username", "AegisLab"),
                      credential=getpass.getpass("AegisLab paskyros slaptažodis: "), tools=tools)
    try:
        if args.command == "register-a":
            print(json.dumps(lab.register_a(args.snapshot), indent=2, ensure_ascii=False))
            return 0
        if args.command == "make-f":
            print(json.dumps(lab.make_f(), indent=2, ensure_ascii=False))
            return 0
        if args.command == "probe":
            result = lab.probe(args.state)
        elif args.command == "eicar-realtime":
            result = lab.eicar_realtime(args.limit)
        elif args.command == "eicar-custom":
            result = lab.eicar_custom()
        elif args.command == "av":
            result = lab.av(args.sample_id, args.file, args.wait)
        elif args.command == "yara":
            result = lab.yara([tuple(value.split("=", 1)) for value in args.sample], args.ruleset)
        else:
            job = read_json(aegis.external_path(args.job))
            cycle, results = lab.functionality(job["card"], [(r["sample_id"], r["path"], r["workdir"])
                                                             for r in job["runs"]])
            print(json.dumps({"cycle": str(cycle), "results": results}, indent=2, ensure_ascii=False))
            return 0
        print(json.dumps(summary(*result), indent=2, ensure_ascii=False))
        return 0
    except (ValueError, OSError, TimeoutError) as exc:
        print("Laboratorijos patikra nepavyko: " + str(exc), file=sys.stderr)
        return 1
    finally:
        lab.close()


if __name__ == "__main__":
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    sys.exit(main())
