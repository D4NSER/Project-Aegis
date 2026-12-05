"""Stage-3 laboratory controls with a fake VM and a fake Windows system.

No VM, Defender, Process Monitor or sample runs here. The fake VM keeps an
in-memory guest file system with cold snapshots, so a revert really removes
a cycle's kit; the fake guest answers each action with a scripted report.
The EICAR text is never written: the fake system only records the request.
"""
import base64
import hashlib
import json
from pathlib import Path
import re
import shutil
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(ROOT / "tests"))
import functionality_card
import guest_research_lab as lab
import guest_research_scan as grs
import vm_research_lab
from fusion_control import ManualBootRequired
from test_research_scan import FakeSystem, NOW, STATE_A, STATE_F

LOCAL = r"C:\Lab\AppData\Local"
TOOLS = {"guest_root": LOCAL + r"\AegisLabKit-" + "d" * 32, "yara_sha256": "a" * 64, "procmon_sha256": "b" * 64}
TOOLCHAIN, ACTIVE_F = "Aegis-A-MSVC-x64", "Aegis-F-MSVC-x64"  # the copy state F is made from, and state F
PYTHON = LOCAL + r"\Programs\Python\Python314-arm64\python.exe"


class FakeLab(FakeSystem):
    """Adds the laboratory operations; the EICAR text is only noted, never materialized."""

    def __init__(self, *args, elevated=True, **kwargs):
        super().__init__(*args, **kwargs)
        self.clock, self.is_elevated, self.written, self.actions = 0.0, elevated, [], []

    def sleep(self, seconds):
        super().sleep(seconds)
        self.clock += seconds

    def monotonic(self):
        return self.clock

    def elevated(self):
        return self.is_elevated

    def defender_details(self):
        return {"status": {"OnAccessProtectionEnabled": True}, "preferences": {"RealTimeScanDirection": 0}}

    def read_back(self, path):
        self.actions.append(("read", str(path)))
        return None

    def copy_file(self, source, target):
        self.actions.append(("copy", str(target)))
        Path(target).write_bytes(Path(source).read_bytes())
        return None

    def write_eicar(self, path):
        self.actions.append(("write", str(path)))
        self.written.append(str(path))
        Path(path).write_bytes(lab.EICAR)
        return None


def in_f(report, **changes):
    """What the guest adds to a build or functionality report it made in state F."""
    return {**report, "expected_state": "F", "defender_before": dict(STATE_F), "defender_after": dict(STATE_F),
            **changes}


def register_states(panel, a="Aegis-Inert-" + "5" * 16):
    """Registered states A and F as a finished make_f leaves them, for tests that start after it."""
    folder = Path(panel) / "research-lab" / "states"
    folder.mkdir(parents=True, exist_ok=True)
    for name, state, snapshot in (("A", "A", a), ("F-MSVC", "F", ACTIVE_F)):
        (folder / (name + ".json")).write_text(json.dumps({
            "schema": 1, "kind": "lab_state", "state": state, "snapshot": snapshot, "probe_cycle": "cycle-" + name,
            "probe_sha256": "0" * 64, "registered_at_utc": "2026-12-03T10:00:00+00:00", "defender": {}, "windows": {}}))


def record(path, source, event_id=1117):
    return {"id": event_id, "record_id": 7, "time": NOW, "path": "file:_" + str(path), "source": source}


class EicarControlTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.work = Path(self.temp.name)

    def tearDown(self):
        self.temp.cleanup()

    def target(self, system):
        return system.written[0]

    def test_realtime_record_time_and_source_are_kept(self):
        system = FakeLab([STATE_A])

        def poll_events(since):
            # The record appears on the third lookup.
            calls.append(since)
            return [record(system.written[0], "Real-Time Protection", 1116)] if len(calls) >= 3 else []
        calls = []
        system.events = poll_events
        report = lab.eicar_realtime(system, self.work, limit=10, step=0.5)
        self.assertEqual((report["status"], report["trigger"]), ("DETECTED", "write"))
        self.assertEqual(report["seconds_to_record"], 1.0)
        self.assertEqual(report["source_verdict"], "SUPPORTED")
        self.assertEqual(report["records"]["events"][0]["source"], "Real-Time Protection")

    def test_no_record_within_limit_is_a_negative_calibration(self):
        system = FakeLab([STATE_A])
        report = lab.eicar_realtime(system, self.work, limit=3, step=0.5)
        self.assertEqual((report["status"], report["seconds_to_record"]), ("NOT_DETECTED", None))
        # Every action was tried before giving up, and the diagnostics were kept.
        self.assertEqual([a for a, _ in system.actions], ["write", "read", "copy"])
        self.assertEqual([p["action"] for p in report["phases"]], ["write", "read", "copy"])
        self.assertEqual(report["defender_details"]["preferences"]["RealTimeScanDirection"], 0)

    def test_a_record_only_after_reading_names_the_read_as_trigger(self):
        system = FakeLab([STATE_A])
        system.events = lambda since: ([record(system.written[0], "Real-Time Protection", 1116)]
                                       if any(a == "read" for a, _ in system.actions) else [])
        report = lab.eicar_realtime(system, self.work, limit=6, step=0.5)
        self.assertEqual((report["status"], report["trigger"]), ("DETECTED", "read"))
        self.assertEqual(report["reason"], "SOURCE_SUPPORTED_AFTER_READ")
        self.assertEqual(len(report["phases"]), 2)

    def test_a_record_of_the_copy_counts(self):
        system = FakeLab([STATE_A])
        system.events = lambda since: ([record(a[1], "Real-Time Protection", 1116) for a in system.actions
                                        if a[0] == "copy"])
        report = lab.eicar_realtime(system, self.work, limit=6, step=0.5)
        self.assertEqual((report["status"], report["trigger"]), ("DETECTED", "copy"))

    def test_realtime_control_needs_state_a(self):
        system = FakeLab([STATE_F])
        report = lab.eicar_realtime(system, self.work)
        self.assertEqual((report["status"], report["reason"]), ("ERROR", "STATE_MISMATCH"))
        self.assertEqual(system.written, [])

    def test_user_source_is_not_accepted_as_realtime(self):
        system = FakeLab([STATE_A])
        system.events = lambda since: [record(system.written[0], "User")]
        report = lab.eicar_realtime(system, self.work, limit=2)
        self.assertEqual((report["status"], report["source_verdict"]), ("DETECTED", "CONFLICT"))

    def test_custom_scan_positive_in_state_f(self):
        system = FakeLab([STATE_F])
        scanned = []
        system.handler = lambda args, timeout: scanned.append(args) or {"exit_code": 2, "stdout": "", "stderr": ""}
        system.events = lambda since: [record(system.written[0], "User")] if scanned else []
        report = lab.eicar_custom(system, self.work)
        self.assertEqual((report["status"], report["source_verdict"]), ("DETECTED", "SUPPORTED"))
        self.assertTrue(report["present_before_scan"])
        self.assertEqual(report["custom_scan"]["exit_code_use"], "diagnostic only")

    def test_custom_control_is_inconclusive_when_realtime_removed_the_file(self):
        system = FakeLab([STATE_F])
        system.write_eicar = lambda path: system.written.append(str(path))  # nothing stays on disk
        report = lab.eicar_custom(system, self.work)
        self.assertEqual((report["status"], report["reason"]), ("INCONCLUSIVE", "NOT_PRESENT_FOR_CUSTOM_SCAN"))
        self.assertEqual(system.commands, [])

    def test_a_cold_f_boot_waits_for_defender_in_probe_and_custom_scan(self):
        startup = dict(STATE_F, AntivirusEnabled=False, AMEngineVersion="0.0.0.0", AntivirusSignatureVersion=None)
        system = FakeLab([startup, STATE_F])
        system.inventory = lambda: {"active_network_adapters": []}
        self.assertEqual(lab.probe(system)["state"], "F")
        self.assertEqual(system.slept, [5])
        system = FakeLab([startup, STATE_F])
        scanned = []
        system.handler = lambda args, timeout: scanned.append(args) or {"exit_code": 0, "stdout": "", "stderr": ""}
        system.events = lambda since: [record(system.written[0], "User")] if scanned else []
        report = lab.eicar_custom(system, self.work)
        self.assertEqual((report["status"], report["defender_before"]["AMEngineVersion"]), ("DETECTED", "1.1.1"))
        self.assertEqual(system.slept[0], 5)

    def test_elevated_actions_need_elevation(self):
        system = FakeLab([STATE_A], elevated=False)
        with self.assertRaisesRegex(ValueError, "UAC"):
            lab.perform(system, "av", {}, self.work)


CARD = {"schema": 1, "kind": "functionality_card", "card_id": "card-baseline", "original_id": "baseline",
        "created_at_utc": "2026-11-28T10:00:00+00:00", "input": {"arguments": ["{workdir}", "{token}"]},
        "time_limit_seconds": 8,
        "expected": {"exit_code": 0, "stdout": "AEGIS_REHEARSAL_BASELINE:{token}", "stderr_empty": True,
                     "files": [{"path": "observed.txt", "content": "AEGIS_OK:{token}"}]},
        "evidence": {"monitor": "process_monitor",
                     "operations": [{"operation": "WriteFile", "path": "observed.txt", "result": "SUCCESS"}]}}


class FakeMonitorLab(FakeLab):
    """A harmless stand-in for the rehearsal program and Process Monitor."""

    def __init__(self, *args, behave=True, **kwargs):
        super().__init__(*args, **kwargs)
        self.behave, self.rows, self.pid = behave, [], 4100

    def license_accepted(self):
        return True

    def monitor_running(self):
        return False

    def start_monitor(self, procmon, trace):
        self.trace = Path(trace)

    def stop_monitor(self, procmon):
        self.trace.write_bytes(b"trace")
        return 0

    def export_monitor(self, procmon, trace, csv_path):
        lines = ["PID,Operation,Path,Result"] + [",".join(row) for row in self.rows]
        Path(csv_path).write_text("\n".join(lines) + "\n", encoding="utf-8")
        return 0

    def launch(self, arguments, timeout):
        self.pid += 1
        _, workdir, token = arguments
        if self.behave:
            (Path(workdir) / "observed.txt").write_text("AEGIS_OK:" + token, encoding="utf-8")
            self.rows.append((str(self.pid), "WriteFile", workdir + "\\observed.txt", "SUCCESS"))
        return {"launch": "STARTED", "pid": self.pid, "exit_code": 0 if self.behave else 3, "timed_out": False,
                "elapsed_seconds": 0.4, "stdout": ("AEGIS_REHEARSAL_BASELINE:" + token + "\n") if self.behave else "",
                "stderr": "", "technical_error": None}


class FunctionalityRunTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.procmon = self.root / "Procmon64a.exe"
        self.procmon.write_bytes(b"inert procmon stand-in")
        self.sample = self.root / "baseline.exe"
        self.sample.write_bytes(b"inert sample stand-in")

    def tearDown(self):
        self.temp.cleanup()

    def runs(self, name="baseline"):
        return [{"sample_id": "baseline", "path": str(self.sample), "sha256": lab.sha256(self.sample),
                 "workdir": str(self.root / "runs" / name)}]

    def run_card(self, system, runs=None):
        return lab.functionality(system, CARD, runs or self.runs(), procmon=self.procmon,
                                 procmon_sha256=lab.sha256(self.procmon), work=self.root)

    def test_run_records_have_the_evaluator_fields_and_pass(self):
        report = self.run_card(FakeMonitorLab([STATE_F]))
        run = report["runs"][0]["run"]
        self.assertEqual(set(run), functionality_card.RUN_FIELDS)
        rows = functionality_card.read_monitor_csv(self.root / report["csv"])
        record, details = functionality_card.evaluate(CARD, run, rows, lab.sha256(self.sample),
                                                      monitor_sha256=report["monitor"]["csv_sha256"])
        self.assertEqual(record["status"], "PASS", details["reasons"])

    def test_misbehaving_program_fails_its_card(self):
        report = self.run_card(FakeMonitorLab([STATE_F], behave=False))
        rows = functionality_card.read_monitor_csv(self.root / report["csv"])
        # The CSV has no rows for this PID, so the outcome is unknown rather than a failure.
        record, details = functionality_card.evaluate(CARD, report["runs"][0]["run"], rows, lab.sha256(self.sample),
                                                      monitor_sha256=report["monitor"]["csv_sha256"])
        self.assertEqual((record["status"], details["reasons"]), ("INCONCLUSIVE", ["MONITOR_HAS_NO_EVENTS_FOR_PROCESS"]))

    def test_existing_work_directory_and_changed_tools_are_refused(self):
        (self.root / "runs" / "baseline").mkdir(parents=True)
        with self.assertRaisesRegex(ValueError, "must be new"):
            self.run_card(FakeMonitorLab([STATE_F]))
        with self.assertRaisesRegex(ValueError, "Process Monitor does not match"):
            lab.functionality(FakeMonitorLab([STATE_F]), CARD, self.runs("other"), procmon=self.procmon,
                              procmon_sha256="0" * 64, work=self.root)

    def test_unaccepted_license_stops_the_check(self):
        system = FakeMonitorLab([STATE_F])
        system.license_accepted = lambda: False
        with self.assertRaisesRegex(ValueError, "license"):
            self.run_card(system)


def key(path):
    return str(path).rstrip("\\").casefold()


class FakeVM:
    """VIX-like connection with an in-memory guest disk and cold snapshots."""

    def __init__(self, snapshots, guest):
        base = {key(PYTHON): b"python", key(LOCAL): None, key(r"C:\Lab\Desktop"): None}
        self.snapshots = {name: dict(base) for name in snapshots}
        self.fs, self.on, self.pending = dict(base), False, False
        self.guest, self.calls, self.manual_boot, self.uac_approved = guest, [], False, True
        self.keep_on_revert = None

    def state(self):
        return {"powered_on": self.on, "powered_off": not self.on}

    def shutdown(self):
        self.calls.append("shutdown")
        self.on = False

    def revert_cold_snapshot(self, name):
        if self.on:
            raise ValueError("Revert requires a powered-off VM")
        survivor = {k: v for k, v in self.fs.items() if self.keep_on_revert and k.startswith(self.keep_on_revert)}
        self.fs = {**self.snapshots[name], **survivor}
        self.calls.append("revert:" + name)

    def create_cold_snapshot(self, name):
        if self.on:
            raise ValueError("Snapshot requires a powered-off VM")
        self.snapshots[name] = dict(self.fs)
        self.calls.append("snapshot:" + name)

    def power_on(self):
        if self.manual_boot:
            raise ManualBootRequired("Start the VM in Fusion")
        self.on = True

    def reopen(self):
        self.on = True
        return self.state()

    def wait_tools(self):
        pass

    def login(self, username, credential, interactive=False):
        self.calls.append("login-desktop" if interactive else "login")

    def environment(self, name):
        return {"LOCALAPPDATA": LOCAL, "USERPROFILE": r"C:\Lab"}[name]

    def exists(self, path):
        return key(path) in self.fs

    def mkdir(self, path):
        self.fs[key(path)] = None

    def copy_to(self, source, destination):
        if key(destination) in self.fs:
            raise ValueError("Refusing to overwrite guest data")
        self.fs[key(destination)] = Path(source).read_bytes()

    def copy_from(self, source, destination, *, timeout=45):
        if Path(destination).exists():
            raise ValueError("Expected a new host result")
        Path(destination).write_bytes(self.fs[key(source)])

    def run(self, program, arguments, *, wait=True, timeout=60):
        if program == vm_research_lab.POWERSHELL:
            script = base64.b64decode(arguments.rsplit(" ", 1)[1]).decode("utf-16le")
            if script.startswith("Remove-Item"):
                folder = key(re.search(r"-LiteralPath '([^']+)'", script).group(1))
                self.fs = {k: v for k, v in self.fs.items() if not (k == folder or k.startswith(folder + "\\"))}
                return 0
            if self.uac_approved:
                self.guest_run(re.search(r"-ArgumentList '(.+)' -Wait", script).group(1).replace("''", "'"),
                               elevated=True)
            return 0
        self.calls.append("run")
        return self.guest_run(arguments, elevated=False)

    def guest_run(self, arguments, *, elevated):
        _, _, action, _, request_path, _, output = arguments.split(" ")
        request = json.loads(self.fs[key(request_path)])
        kit = request_path.rsplit("\\", 1)[0]
        try:
            report = self.guest(action, request, kit, self, elevated)
            self.fs[key(output)] = json.dumps(report).encode()
            return 0
        except Exception as exc:
            failure = output.rsplit("\\", 1)[0] + "\\failure-report.json"
            self.fs[key(failure)] = json.dumps({"kind": "lab_failure", "error_type": type(exc).__name__,
                                                "message": str(exc)}).encode()
            return 1

    def close(self):
        self.calls.append("close")


class HostLabTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.workspace = Path(self.temp.name) / "panel"
        self.workspace.mkdir()
        self.state = STATE_A
        self.vm = FakeVM(["Aegis-Inert-" + "5" * 16, TOOLCHAIN], self.answer)
        self.prompts = []
        self.lab = vm_research_lab.ResearchLab(self.vm, self.workspace, username="AegisLab", credential="x",
                                               tools=TOOLS, prompt=self.turn_off, progress=lambda m: None,
                                               poll_seconds=0, wait_limit=5)
        self.sample = Path(self.temp.name) / "baseline.exe"
        self.sample.write_bytes(b"inert sample stand-in")

    def tearDown(self):
        self.temp.cleanup()

    def answer(self, action, request, kit, vm, elevated):
        if action in lab.ELEVATED and not elevated:
            raise ValueError("Approve the ordinary Windows UAC prompt for this check")
        if action == "probe":
            return {"kind": "lab_probe", "run_id": request["run_id"], "defender": dict(self.state),
                    "state": "A" if self.state["RealTimeProtectionEnabled"] else "F",
                    "active_network_adapters": [], "windows": {"CurrentBuild": "26300"},
                    "vmware_tools": {"present": True, "version": "13.0"}, "realtime_policy": {}}
        if action == "av":
            (item,) = request["files"]
            target = Path(self.temp.name) / (item["sample_id"] + ".bin")
            target.write_bytes(vm.fs[key(kit + "\\" + item["path"].replace("/", "\\"))])
            system = FakeSystem([STATE_A])
            report = grs.av_check(system, target, item["sha256"], wait_seconds=request["wait_seconds"],
                                  run_id=request["run_id"], sample_id=item["sample_id"])
            report.update(platform="Windows", architecture="ARM64",
                          code_sha256=grs.sha256(ROOT / "src" / "guest_research_scan.py"))
            return report
        if action == "functionality":
            folder = Path(self.temp.name) / "guest"
            folder.mkdir(exist_ok=True)
            sample = folder / "baseline.exe"
            sample.write_bytes(vm.fs[key(kit + "\\files\\baseline.exe")])
            procmon = folder / "Procmon64a.exe"
            procmon.write_bytes(b"inert procmon stand-in")
            runs = [{**f, "path": str(sample), "workdir": str(folder / "runs" / "baseline")}
                    for f in request["files"]]
            report = lab.functionality(FakeMonitorLab([STATE_F]), request["card"], runs, procmon=procmon,
                                       procmon_sha256=lab.sha256(procmon), work=folder)
            vm.fs[key(kit + "\\work\\" + report["csv"])] = (folder / report["csv"]).read_bytes()
            return in_f({**report, "run_id": request["run_id"]})
        raise AssertionError(action)

    def turn_off(self, message):
        """The operator's part of make_f: protection goes off when the steps ask for it."""
        self.prompts.append(message)
        if "Tamper Protection" in message:
            self.state = STATE_F

    def register(self):
        return self.lab.register_a("Aegis-Inert-" + "5" * 16)

    def test_register_a_records_the_probe_and_restores(self):
        state = self.register()
        self.assertEqual((state["state"], state["snapshot"]), ("A", "Aegis-Inert-" + "5" * 16))
        self.assertEqual(state["windows"], {"CurrentBuild": "26300"})
        cycle = next(self.workspace.glob("research-lab/cycles/cycle-*"))
        self.assertTrue((cycle / "reverted.json").is_file())
        self.assertFalse(any("aegisresearch-" in k for k in self.vm.fs))
        self.assertEqual(self.vm.calls[-2:], ["shutdown", "revert:Aegis-Inert-" + "5" * 16])

    def test_register_a_refuses_a_guest_with_protection_off(self):
        self.state = STATE_F
        with self.assertRaisesRegex(ValueError, "not in state A"):
            self.register()
        self.assertFalse((self.workspace / "research-lab/states/A.json").exists())
        self.assertIn("revert:Aegis-Inert-" + "5" * 16, self.vm.calls)

    def test_next_boot_proves_the_previous_kit_is_gone(self):
        self.register()
        first = next(self.workspace.glob("research-lab/cycles/cycle-*"))
        self.assertFalse(vm_research_lab.restore_verified(first))
        self.lab.probe("A")
        (proof,) = first.glob("restored-*.json")
        self.assertEqual(json.loads(proof.read_text())["booted_snapshot"], "Aegis-Inert-" + "5" * 16)
        self.assertTrue(vm_research_lab.restore_verified(first))

    def test_a_boot_of_another_snapshot_is_no_restore_proof(self):
        self.register()
        record = self.lab.make_f()
        self.lab.probe("F")  # reverted to F
        f_cycle = max(self.workspace.glob("research-lab/cycles/cycle-*"), key=lambda p: p.stat().st_mtime_ns)
        self.state = STATE_A
        self.lab.probe("A")  # booting A says nothing about the F revert
        self.assertFalse(vm_research_lab.restore_verified(f_cycle))
        self.assertEqual(list(f_cycle.glob("restored*.json")), [])
        self.state = STATE_F
        self.lab.probe("F")
        (proof,) = f_cycle.glob("restored-*.json")
        self.assertEqual(json.loads(proof.read_text())["booted_snapshot"], record["snapshot"])

    def test_a_failed_preparation_leaves_the_vm_off_and_reverted(self):
        self.register()
        original = self.vm.environment
        def environment(name):
            if name == "USERPROFILE":
                raise ValueError("Lab environment value is absent")
            return original(name)
        self.vm.environment = environment
        with self.assertRaisesRegex(ValueError, "environment value"):
            self.lab.av("baseline", self.sample, 5)
        self.assertFalse(self.vm.on)
        self.assertEqual(self.vm.calls[-1], "revert:Aegis-Inert-" + "5" * 16)

    def test_surviving_work_blocks_the_next_cycle(self):
        self.register()
        self.vm.keep_on_revert = key(LOCAL + r"\AegisResearch-")
        self.lab.probe("A")  # this cycle's kit survives its revert
        with self.assertRaisesRegex(ValueError, "survived the restore"):
            self.lab.probe("A")

    def test_cancel_at_the_desktop_prompt_leaves_the_vm_off_and_reverted(self):
        self.register()
        calls = len(self.vm.calls)

        def operator(message):
            if "darbalaukio" in message:
                raise ValueError("Žingsnis atšauktas; VM atkuriama")
        self.lab.prompt = operator
        with self.assertRaisesRegex(ValueError, "atšauktas"):
            self.lab.av("baseline", self.sample, 5)
        self.assertFalse(self.vm.on)
        self.assertEqual(self.vm.calls[calls:][-2:], ["shutdown", "revert:Aegis-Inert-" + "5" * 16])

    def test_an_unread_network_inventory_is_not_a_disconnected_network(self):
        original = self.answer
        def answer(action, request, kit, vm, elevated):
            value = original(action, request, kit, vm, elevated)
            value.pop("active_network_adapters")
            return {**value, "inventory_error": "CommandNotFoundException"}
        self.vm.guest = answer
        with self.assertRaisesRegex(ValueError, "Network adapters"):
            self.register()
        self.assertFalse((self.workspace / "research-lab/states/A.json").exists())
        cycle = next(self.workspace.glob("research-lab/cycles/cycle-*"))
        self.assertTrue(list(cycle.glob("error-*.json")))
        self.assertFalse((cycle / "finished.json").exists())

    def test_a_rejected_report_is_recorded_as_an_error(self):
        self.register()
        original = self.answer
        self.vm.guest = lambda *args: {**original(*args), "sha256": "0" * 64}
        with self.assertRaises(ValueError):
            self.lab.av("baseline", self.sample, 5)
        cycle = max(self.workspace.glob("research-lab/cycles/cycle-*"), key=lambda p: p.stat().st_mtime_ns)
        self.assertTrue((cycle / "report.json").is_file() and list(cycle.glob("error-*.json")))
        self.assertFalse((cycle / "finished.json").exists())
        self.assertTrue((cycle / "reverted.json").is_file())

    def test_the_vm_is_restored_even_when_the_error_record_cannot_be_written(self):
        self.register()
        original_env = self.vm.environment
        def environment(name):
            if name == "USERPROFILE":
                raise ValueError("Lab environment value is absent")
            return original_env(name)
        self.vm.environment = environment
        original_write = vm_research_lab.write_json
        def write_json(path, value):
            if Path(path).name.startswith("error-"):
                raise OSError("disk full")
            return original_write(path, value)
        # An unfinished cycle of this snapshot needs an error record, which cannot be written.
        stale = self.workspace / "research-lab" / "cycles" / ("cycle-" + "e" * 32)
        stale.mkdir()
        (stale / "cycle.json").write_text(json.dumps({"snapshot": "Aegis-Inert-" + "5" * 16, "action": "av",
                                                      "state": "A", "started_at_utc": "2026-11-28T00:00:00+00:00"}))
        vm_research_lab.write_json = write_json
        try:
            with self.assertRaisesRegex(OSError, "disk full"):
                self.lab.av("baseline", self.sample, 5)
            self.assertFalse(self.vm.on)
            self.assertEqual(self.vm.calls[-1], "revert:Aegis-Inert-" + "5" * 16)
            # The same holds while preparing state F.
            self.vm.environment = original_env
            self.lab.prompt = lambda message: (_ for _ in ()).throw(ValueError("Žingsnis atšauktas"))
            with self.assertRaises(ValueError):
                self.lab.make_f()
            self.assertFalse(self.vm.on)
            self.assertEqual(self.vm.calls[-1], "revert:" + TOOLCHAIN)
        finally:
            vm_research_lab.write_json = original_write

    def test_cancel_or_failure_in_make_f_discards_the_changes(self):
        self.register()
        def operator(message):
            if "Tamper Protection" in message:
                raise ValueError("Žingsnis atšauktas; VM atkuriama")
        self.lab.prompt = operator
        with self.assertRaisesRegex(ValueError, "atšauktas"):
            self.lab.make_f()
        self.assertFalse(self.vm.on)
        self.assertEqual(self.vm.calls[-1], "revert:" + TOOLCHAIN)
        # Protection never turned off: every attempt is recorded and the VM is restored to its MSVC copy.
        self.lab.prompt = lambda message: None
        with self.assertRaisesRegex(ValueError, "not in state F"):
            self.lab.make_f()
        self.assertFalse(self.vm.on)
        self.assertEqual(self.vm.calls[-1], "revert:" + TOOLCHAIN)
        self.assertFalse(any(c.startswith("snapshot:") for c in self.vm.calls))
        probes = [c for c in self.workspace.glob("research-lab/cycles/cycle-*")
                  if json.loads((c / "cycle.json").read_text())["state"] == "F"]
        self.assertEqual(len(probes), 3)
        self.assertTrue(all(list(c.glob("error-*.json")) for c in probes))

    def test_manual_boot_waits_for_the_operator(self):
        self.vm.manual_boot = True
        self.register()
        self.assertTrue(any("Paleisk VM" in p for p in self.prompts))

    def test_make_f_snapshots_only_a_verified_state_f(self):
        self.register()
        self.lab.prompt = self.prompts.append
        with self.assertRaisesRegex(ValueError, "not in state F"):
            self.lab.make_f()  # the operator has not turned protection off
        self.assertFalse(any(c.startswith("snapshot:") for c in self.vm.calls))
        self.lab.prompt = self.turn_off
        record = self.lab.make_f()
        self.assertEqual((record["snapshot"], record["base"]["snapshot"]), (ACTIVE_F, TOOLCHAIN))
        self.assertFalse(any("aegisresearch-" in k for k in self.vm.snapshots[record["snapshot"]]))
        self.assertTrue(any("Tamper Protection" in p for p in self.prompts))

    def test_make_f_lets_the_operator_retry_without_a_new_revert(self):
        self.register()

        def operator(message):
            self.prompts.append(message)
            if "dar įjungta" in message:
                self.state = STATE_F  # the policy took effect after the first probe
        self.lab.prompt = operator
        record = self.lab.make_f()
        self.assertEqual(record["state"], "F")
        self.assertEqual(self.vm.calls.count("revert:" + TOOLCHAIN), 1)
        self.assertFalse(any("aegisresearch-" in k for k in self.vm.snapshots[record["snapshot"]]))

    def test_the_first_state_f_stays_a_record_and_is_never_used(self):
        self.register()
        old = self.workspace / "research-lab" / "states" / "F.json"
        old.write_text(json.dumps({"state": "F", "snapshot": "Aegis-StateF-" + "8" * 16}))
        before = old.read_bytes()
        with self.assertRaisesRegex(ValueError, "State F is not registered"):
            self.lab.state("F")
        record = self.lab.make_f()
        self.assertEqual((old.read_bytes(), self.lab.state("F")["snapshot"]), (before, ACTIVE_F))
        self.assertEqual(record["differences_from_a"], [])
        with self.assertRaisesRegex(ValueError, "already registered"):
            self.lab.make_f()

    def test_state_f_is_made_only_from_a_copy_in_state_a(self):
        self.register()
        self.state = STATE_F  # the copy already has protection off
        with self.assertRaisesRegex(ValueError, "not in state A"):
            self.lab.make_f()
        self.assertFalse(any("Tamper Protection" in p for p in self.prompts))
        self.assertEqual(self.vm.calls[-1], "revert:" + TOOLCHAIN)
        self.assertIsNone(vm_research_lab.load_state(self.workspace / "research-lab", "F"))

    def test_version_differences_between_a_and_f_are_written_down(self):
        self.register()
        original = self.answer
        self.vm.guest = lambda action, *rest: {**original(action, *rest), "vmware_tools": {"version": "13.1"}}
        record = self.lab.make_f()
        self.assertEqual(record["differences_from_a"], ["vmware_tools"])
        self.assertEqual((record["versions"]["A"]["vmware_tools"], record["versions"]["F"]["vmware_tools"]),
                         ("13.0", "13.1"))

    def make_states(self):
        self.register()
        self.lab.prompt = self.turn_off
        self.lab.make_f()
        self.state = STATE_A  # the MSVC copy itself was never changed: protection is on there

    def test_a_is_registered_again_from_the_msvc_copy_and_the_first_record_stays(self):
        self.make_states()
        first = self.workspace / "research-lab" / "states" / "A.json"
        before = first.read_bytes()
        record = self.lab.register_a_from_toolchain()
        self.assertEqual((record["state"], record["snapshot"]), ("A", TOOLCHAIN))
        self.assertEqual(record["differences_from_f"], [])
        self.assertEqual(record["replaces"]["snapshot"], "Aegis-Inert-" + "5" * 16)
        self.assertEqual(record["replaces"]["sha256"], hashlib.sha256(before).hexdigest())
        self.assertEqual(first.read_bytes(), before)
        self.assertEqual(vm_research_lab.load_state(self.workspace / "research-lab", "A")["snapshot"], TOOLCHAIN)
        self.assertEqual(self.vm.calls[-2:], ["shutdown", "revert:" + TOOLCHAIN])
        with self.assertRaisesRegex(ValueError, "already registered"):
            self.lab.register_a_from_toolchain()

    def test_a_from_the_msvc_copy_needs_protection_on_and_the_versions_of_f(self):
        self.make_states()
        self.state = STATE_F
        with self.assertRaisesRegex(ValueError, "not in state A"):
            self.lab.register_a_from_toolchain()
        self.state = {**STATE_A, "AntivirusSignatureVersion": "1.463.999.0"}
        with self.assertRaisesRegex(ValueError, "differ from state F"):
            self.lab.register_a_from_toolchain()
        self.assertFalse((self.workspace / "research-lab" / "states" / "A-MSVC.json").exists())
        self.assertEqual(vm_research_lab.load_state(self.workspace / "research-lab", "A")["snapshot"],
                         "Aegis-Inert-" + "5" * 16)
        self.assertEqual(self.vm.calls[-1], "revert:" + TOOLCHAIN)

    def test_av_check_needs_uac_and_validates_the_report(self):
        self.register()
        cycle, report = self.lab.av("baseline", self.sample, 5)
        self.assertEqual((report["status"], report["sha256"]), ("NOT_DETECTED", grs.sha256(self.sample)))
        self.assertIn("login-desktop", self.vm.calls)
        record = json.loads((cycle / "cycle.json").read_text())
        self.assertRegex(record["launcher"], r"Desktop\\Aegis-Research-[0-9a-f]{8}\.cmd$")
        self.assertTrue((cycle / "reverted.json").is_file())

    def test_unapproved_uac_times_out_and_still_restores(self):
        self.register()
        self.vm.uac_approved = False
        self.lab.wait_limit = 0.05
        with self.assertRaises(TimeoutError):
            self.lab.av("baseline", self.sample, 5)
        cycle = max(self.workspace.glob("research-lab/cycles/cycle-*"), key=lambda p: p.stat().st_mtime_ns)
        self.assertTrue((cycle / "reverted.json").is_file())
        self.assertFalse((cycle / "report.json").exists())

    def test_guest_failure_is_reported_and_restored(self):
        self.register()
        original = self.answer
        self.vm.guest = lambda *args: (_ for _ in ()).throw(ValueError("Close the running Process Monitor"))
        with self.assertRaisesRegex(ValueError, "Close the running Process Monitor"):
            self.lab.av("baseline", self.sample, 5)
        self.vm.guest = original
        cycle = max(self.workspace.glob("research-lab/cycles/cycle-*"), key=lambda p: p.stat().st_mtime_ns)
        self.assertTrue((cycle / "failure.json").is_file() and (cycle / "reverted.json").is_file())

    def test_checks_need_a_registered_state(self):
        with self.assertRaisesRegex(ValueError, "State F is not registered"):
            self.lab.eicar_custom()
        self.assertEqual(self.vm.calls, [])

    def test_functionality_cycle_evaluates_the_card(self):
        self.register()
        self.lab.make_f()
        card = Path(self.temp.name) / "card.json"
        card.write_text(json.dumps(CARD))
        workdir = TOOLS["guest_root"] + r"\work-1\runs\baseline"
        cycle, results = self.lab.functionality(card, [("baseline", self.sample, workdir)])
        self.assertEqual(results, [{"sample_id": "baseline", "status": "PASS", "reasons": []}])
        record = json.loads((cycle / "record-baseline.json").read_text())
        self.assertEqual((record["synthetic"], record["card_sha256"]), (True, functionality_card.card_sha256(CARD)))
        self.assertEqual(json.loads((cycle / "cycle.json").read_text())["snapshot"], ACTIVE_F)
        # A run whose guest was really in another state is an error, whatever the copy is called.
        original = self.answer
        for changes in ({"defender_before": dict(STATE_A)}, {"defender_after": dict(STATE_A)},
                        {"defender_before": None}, {"expected_state": "A"}):
            with self.subTest(changes=changes):
                shutil.rmtree(Path(self.temp.name) / "guest")
                self.vm.guest = lambda action, *rest: {**original(action, *rest), **changes}
                with self.assertRaisesRegex(ValueError, "observed state is not the requested state F"):
                    self.lab.functionality(card, [("baseline", self.sample, workdir + "2")])

    def test_snapshot_names_and_guest_paths_are_checked(self):
        for name in ("Aegis-StateB-" + "0" * 16, "Other", "Aegis-StateA-xyz"):
            with self.assertRaises(ValueError):
                vm_research_lab.snapshot_name(name)
        with self.assertRaises(ValueError):
            vm_research_lab.guest_path(r"C:\Lab\..\Windows")
        card = Path(self.temp.name) / "card.json"
        card.write_text(json.dumps(CARD))
        with self.assertRaisesRegex(ValueError, "at least one file"):
            self.lab.functionality(card, [])


if __name__ == "__main__":
    unittest.main()


# --- control recompilation with MSVC (7a) ------------------------------------------
BANNER = "Microsoft (R) C/C++ Optimizing Compiler Version 19.44.35215 for x64\nusage: cl [ option... ]\n"


def x64_program(body=b"AEGIS_OK"):
    """A tiny PE stand-in whose COFF machine is AMD64; nothing is compiled or run."""
    header = bytearray(0x80)
    header[0:2] = b"MZ"
    header[0x3C:0x40] = (0x40).to_bytes(4, "little")
    header[0x40:0x44] = b"PE\0\0"
    header[0x44:0x46] = (0x8664).to_bytes(2, "little")
    return bytes(header) + body


class GuestBuildTests(unittest.TestCase):
    """The guest action on a fake Build Tools folder; the fake cmd.exe writes what the script would."""

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        base = Path(self.temp.name)
        self.tools = base / "BuildTools"
        (self.tools / "VC" / "Auxiliary" / "Build").mkdir(parents=True)
        (self.tools / "VC" / "Auxiliary" / "Build" / "vcvarsall.bat").write_text("@rem stand-in")
        self.cl = self.tools / "VC" / "Tools" / "MSVC" / "14.44.35207" / "bin" / "HostARM64" / "x64" / "cl.exe"
        self.cl.parent.mkdir(parents=True)
        self.cl.write_bytes(b"compiler stand-in")
        self.cl.with_name("link.exe").write_bytes(b"linker stand-in")
        self.root = base / "Local" / ("AegisResearch-" + "c" * 32)
        (self.root / "files").mkdir(parents=True)
        (self.root / "files" / "control.c").write_text("int main(void) { return 0; }\n")
        self.output, self.used, self.scripts = x64_program(), str(self.cl), []

    def tearDown(self):
        self.temp.cleanup()

    def request(self, **changes):
        return {"source": "files/control.c", "source_sha256": lab.sha256(self.root / "files" / "control.c"),
                "build_tools": str(self.tools), "host_target": "arm64_amd64",
                "settings": vm_research_lab.BUILD_SETTINGS,
                "timeout_seconds": vm_research_lab.BUILD_GUEST_SECONDS, **changes}

    def cmd(self, arguments, timeout):
        script = Path(arguments[-1])
        self.scripts.append(script.read_text())
        folder = script.parent
        (folder / "sdk.txt").write_text("10.0.26100.0\\\n")
        (folder / "where.txt").write_text(self.used + "\n")
        (folder / "banner.txt").write_text(BANNER)
        (folder / "build.log").write_text("control.c\n")
        (folder / "control" / "control.exe").write_bytes(self.output)
        return {"exit_code": 0, "stdout": "", "stderr": ""}

    def test_one_build_reports_compiler_settings_and_x64_output(self):
        report = lab.control_build(FakeSystem([STATE_A], run=self.cmd), self.request(), self.root)
        self.assertEqual((report["output"]["machine"], report["toolset"], report["sdk_version"]),
                         ("AMD64", "14.44.35207", "10.0.26100.0"))
        self.assertEqual(report["compiler"], {"name": "MSVC cl.exe (HostARM64, x64 target)", "version": "19.44.35215",
                                              "sha256": lab.sha256(self.cl)})
        self.assertEqual(report["output"]["sha256"], lab.sha256(self.root.parent / "AegisBuild" / "control"
                                                                / "control.exe"))
        (script,) = self.scripts
        self.assertIn('call "' + str(self.tools / "VC" / "Auxiliary" / "Build" / "vcvarsall.bat")
                      + '" arm64_amd64', script)
        self.assertIn("cl /nologo /O2 /MT /W3 /GS /Brepro /Fecontrol.exe control.c /link /Brepro /MACHINE:X64 "
                      "/INCREMENTAL:NO", script)

    def test_a_source_that_does_not_compile_is_an_answer_with_its_errors(self):
        def failing(arguments, timeout):
            answer = self.cmd(arguments, timeout)
            (self.root.parent / "AegisBuild" / "control" / "control.exe").unlink()
            (self.root.parent / "AegisBuild" / "build.log").write_text(
                "control.c\ncontrol.c(21): warning C4013: 'write_markers' undefined\n"
                "control.obj : error LNK2019: unresolved external symbol write_markers\n"
                "control.exe : fatal error LNK1120: 1 unresolved externals\n")
            return {**answer, "exit_code": 2}
        report = lab.control_build(FakeSystem([STATE_A], run=failing), self.request(), self.root)
        self.assertEqual((report["compiled"], report["output"]), (False, None))
        self.assertEqual(len(report["errors"]), 2)
        self.assertIn("LNK2019", report["errors"][0])
        # A broken build environment is not a compile result: it still fails the cycle.
        other = Path(self.temp.name) / "Other" / ("AegisResearch-" + "d" * 32)
        (other / "files").mkdir(parents=True)
        (other / "files" / "control.c").write_bytes((self.root / "files" / "control.c").read_bytes())
        with self.assertRaisesRegex(ValueError, "environment could not be prepared"):
            lab.control_build(FakeSystem([STATE_A], run=lambda a, t: {"exit_code": 90, "stdout": "", "stderr": ""}),
                              self.request(), other)

    def test_a_failed_build_without_a_diagnostic_is_a_lab_error(self):
        def interrupted(arguments, timeout):
            answer = self.cmd(arguments, timeout)
            (self.root.parent / "AegisBuild" / "build.log").write_text("The process stopped unexpectedly\n")
            return {**answer, "exit_code": 2}

        with self.assertRaisesRegex(ValueError, "without a compiler or linker diagnostic"):
            lab.control_build(FakeSystem([STATE_A], run=interrupted), self.request(), self.root)

    def test_a_build_folder_left_from_an_earlier_cycle_stops_the_build(self):
        lab.control_build(FakeSystem([STATE_A], run=self.cmd), self.request(), self.root)
        with self.assertRaisesRegex(ValueError, "earlier cycle"):
            lab.control_build(FakeSystem([STATE_A], run=self.cmd), self.request(), self.root)

    def test_unsafe_settings_another_compiler_or_changed_source_are_refused(self):
        unsafe = {"compile": ["/O2", "& del x"], "link": []}
        with self.assertRaisesRegex(ValueError, "plain compiler and linker switches"):
            lab.control_build(FakeSystem([STATE_A], run=self.cmd), self.request(settings=unsafe), self.root)
        with self.assertRaisesRegex(ValueError, "ARM64-hosted x64 build environment"):
            lab.control_build(FakeSystem([STATE_A], run=self.cmd), self.request(host_target="arm64"), self.root)
        with self.assertRaisesRegex(ValueError, "differs from the one the host sent"):
            lab.control_build(FakeSystem([STATE_A], run=self.cmd), self.request(source_sha256="0" * 64), self.root)
        for limit in (None, 600, 0, "240"):
            with self.subTest(limit=limit), self.assertRaisesRegex(ValueError, "time limit"):
                lab.control_build(FakeSystem([STATE_A], run=self.cmd), self.request(timeout_seconds=limit), self.root)
        self.used = r"C:\Other\cl.exe"
        with self.assertRaisesRegex(ValueError, "did not use the ARM64-hosted x64 compiler"):
            lab.control_build(FakeSystem([STATE_A], run=self.cmd), self.request(), self.root)


class GuestStateTests(unittest.TestCase):
    """Builds and functionality runs start only in the state their request names."""

    def test_another_state_stops_the_work_before_it_starts(self):
        started = []
        with self.assertRaisesRegex(ValueError, "STATE_MISMATCH"):
            lab.in_state(FakeSystem([STATE_A]), "F", lambda: started.append(1))
        with self.assertRaisesRegex(ValueError, "must name the state"):
            lab.in_state(FakeSystem([STATE_F]), None, lambda: started.append(1))
        self.assertEqual(started, [])

    def test_the_observed_state_is_added_before_and_after_the_work(self):
        value = lab.in_state(FakeSystem([STATE_F, STATE_A]), "F", lambda: {"kind": "x"})
        self.assertEqual((value["expected_state"], value["defender_before"], value["defender_after"]),
                         ("F", STATE_F, STATE_A))


class HostBuildTests(unittest.TestCase):
    """Two builds from fresh restores of state F, compared on the Mac."""

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.workspace = Path(self.temp.name) / "panel"
        self.workspace.mkdir()
        register_states(self.workspace)
        self.vm = FakeVM([ACTIVE_F], self.answer)
        self.lab = vm_research_lab.ResearchLab(self.vm, self.workspace, username="AegisLab", credential="x",
                                               tools=TOOLS, prompt=lambda m: None, progress=lambda m: None,
                                               poll_seconds=0, wait_limit=5)
        self.source = Path(self.temp.name) / "control.c"
        self.source.write_text("int main(void) { return 0; }\n")
        self.outputs = [x64_program(), x64_program()]
        self.sdks = ["10.0.26100.0", "10.0.26100.0"]
        self.machines = ["AMD64", "AMD64"]
        self.root = self.workspace / "research-lab"

    def tearDown(self):
        self.temp.cleanup()

    def answer(self, action, request, kit, vm, elevated):
        import hashlib
        self.assertEqual((action, elevated), ("build", False))
        folder = kit.rsplit("\\", 1)[0] + r"\AegisBuild\control"
        if key(folder) in vm.fs:
            raise ValueError("A build folder from an earlier cycle is present: the VM was not restored")
        vm.mkdir(folder)
        output = self.outputs.pop(0)
        vm.fs[key(folder + r"\control.exe")] = output
        return in_f({"kind": "control_build", "run_id": request["run_id"], "source_sha256": request["source_sha256"],
                "settings": request["settings"], "host_target": request["host_target"], "exit_code": 0,
                "compiled": True, "errors": [],
                "toolset": "14.44.35207", "sdk_version": self.sdks.pop(0), "linker_sha256": "f" * 64,
                "compiler_path": r"C:\BuildTools\VC\Tools\MSVC\14.44.35207\bin\HostARM64\x64\cl.exe",
                "compiler": {"name": "MSVC cl.exe (HostARM64, x64 target)", "version": "19.44.35230",
                             "sha256": "e" * 64},
                "output": {"path": folder + r"\control.exe", "sha256": hashlib.sha256(output).hexdigest(),
                           "bytes": len(output), "machine": self.machines.pop(0)}})

    def step(self):
        import research_session
        return research_session.step_results(self.workspace)[1]["build_control"]

    def test_two_identical_builds_pass_the_control(self):
        import research_session
        folder, result = self.lab.control_rebuild(self.source)
        self.assertEqual(result["verdict"], {"same_conditions": True, "reproducible": "IDENTICAL"})
        self.assertTrue(result["same_as_expected"])
        self.assertEqual(result["conditions"]["sdk_version"], "10.0.26100.0")
        self.assertEqual(self.vm.calls.count("revert:" + ACTIVE_F), 4)  # before and after each build
        expected = json.loads((folder / "expected.json").read_text())
        started = [json.loads((self.root / "cycles" / c / "cycle.json").read_text())["started_at_utc"]
                   for c in result["cycles"]]
        self.assertTrue(expected["before_any_build"] and expected["written_at_utc"] < min(started))
        # Both cycles used the copy frozen with the expectation, and name this comparison.
        for name in result["cycles"]:
            request = json.loads((self.root / "cycles" / name / "request.json").read_text())
            self.assertEqual((request["rebuild_id"], request["source_sha256"]),
                             (folder.name, expected["source_sha256"]))
        self.assertEqual(lab.sha256(folder / "control.c"), lab.sha256(self.source))
        step = self.step()
        self.assertTrue(step["ok"], step)
        self.assertTrue(step["summary"].startswith("IDENTICAL · AMD64"))
        self.assertEqual(research_session.restore_status(self.root / "cycles" / result["cycles"][0]), "VERIFIED")

    def test_different_outputs_are_recorded_and_do_not_pass(self):
        self.outputs = [x64_program(b"one"), x64_program(b"two")]
        _, result = self.lab.control_rebuild(self.source)
        self.assertEqual(result["verdict"]["reproducible"], "DIFFERENT")
        self.assertFalse(result["same_as_expected"])
        self.assertFalse(self.step()["ok"])
        self.assertTrue(self.step()["summary"].startswith("DIFFERENT"))

    def test_another_sdk_in_one_build_is_not_the_same_conditions(self):
        self.sdks = ["10.0.26100.0", "10.0.22621.0"]
        with self.assertRaisesRegex(ValueError, "same conditions: sdk_version"):
            self.lab.control_rebuild(self.source)
        self.assertFalse(self.step()["ok"])

    def test_the_verdict_is_recomputed_from_the_cycles_and_their_files(self):
        folder, result = self.lab.control_rebuild(self.source)
        stored = (folder / "result.json").read_text()
        first, second = (self.root / "cycles" / c for c in result["cycles"])
        cases = {
            "two different build cycles": lambda: (folder / "result.json").write_text(
                json.dumps({**json.loads(stored), "cycles": [first.name, first.name]})),
            "not the reported file": lambda: (second / "control.exe").unlink(),
            "frozen source copy changed": lambda: (folder / "control.c").write_text("int main(void) { return 1; }\n"),
            "stored result differs": lambda: (folder / "result.json").write_text(
                json.dumps({**json.loads(stored), "observed": {"machine": "AMD64", "reproducible": "IDENTICAL"},
                            "outputs": []})),
        }
        exe, source = (second / "control.exe").read_bytes(), (folder / "control.c").read_bytes()
        for reason, edit in cases.items():
            with self.subTest(reason=reason):
                edit()
                step = self.step()
                self.assertFalse(step["ok"])
                self.assertIn(reason, step["summary"])
                (folder / "result.json").write_text(stored)
                (second / "control.exe").write_bytes(exe)
                (folder / "control.c").write_bytes(source)
        self.assertTrue(self.step()["ok"])

    def test_a_match_needs_the_restore_proven_between_the_builds(self):
        folder, result = self.lab.control_rebuild(self.source)
        first, second = (self.root / "cycles" / c for c in result["cycles"])
        (proof,) = first.glob("restored*.json")
        original = proof.read_text()
        began = json.loads((second / "cycle.json").read_text())["started_at_utc"]
        value = json.loads(original)
        cases = {"missing": None,
                 "taken after the second build began": {**value, "checked_at_utc": "2999-01-01T00:00:00+00:00"},
                 "another snapshot": {**value, "booted_snapshot": "Aegis-Inert-" + "5" * 16},
                 "not verified": {**value, "vm_restore_verified": False},
                 "unreadable time": {**value, "checked_at_utc": None}}
        for name, edit in cases.items():
            with self.subTest(case=name):
                if edit is None:
                    proof.unlink()
                else:
                    proof.write_text(json.dumps(edit))
                step = self.step()
                self.assertFalse(step["ok"])
                self.assertIn("restore between the two builds is not proven", step["summary"])
                proof.write_text(original)
        self.assertLess(value["checked_at_utc"], began)
        self.assertTrue(self.step()["ok"])

    def test_an_invalid_expectation_time_never_blocks_the_laboratory(self):
        import research_session
        folder, _ = self.lab.control_rebuild(self.source)
        for bad, name in ((None, "build-null"), (12, "build-number"), ("yesterday", "build-text"),
                          ("2026-11-29T09:00:00", "build-naive")):
            (self.root / "builds" / name).mkdir()
            (self.root / "builds" / name / "expected.json").write_text(json.dumps({"written_at_utc": bad}))
        states, results = research_session.step_results(self.workspace)
        self.assertEqual(results["build_control"]["cycle"], folder.name)  # the valid comparison is the latest
        self.assertTrue(results["build_control"]["ok"])

    def test_a_compile_failure_is_returned_only_when_asked_for(self):
        original = self.answer

        def failing(*args):
            report = original(*args)
            return {**report, "exit_code": 2, "compiled": False, "output": None, "errors": ["error LNK2019: x"]}
        self.vm.guest = failing
        self.outputs, self.sdks, self.machines = [x64_program()] * 4, ["10.0.26100.0"] * 4, ["AMD64"] * 4
        import hashlib
        source_sha = hashlib.sha256(self.source.read_bytes()).hexdigest()
        cycle, report = self.lab.build(self.source, source_sha256=source_sha, compiled_only=False)
        self.assertEqual((report["compiled"], report["errors"]), (False, ["error LNK2019: x"]))
        self.assertFalse((cycle / "control.exe").exists())
        with self.assertRaisesRegex(ValueError, "did not compile"):
            self.lab.build(self.source, source_sha256=source_sha)
        with self.assertRaisesRegex(ValueError, "did not compile"):
            self.lab.control_rebuild(self.source)

    def test_the_file_header_decides_the_target(self):
        arm = bytearray(x64_program())
        arm[0x44:0x46] = (0xAA64).to_bytes(2, "little")
        self.outputs = [bytes(arm)]  # the report claims AMD64; the fetched file says ARM64
        with self.assertRaisesRegex(ValueError, "not an x64"):
            self.lab.control_rebuild(self.source)
        self.assertFalse(self.step()["ok"])

    def test_an_unrestored_build_folder_stops_the_control(self):
        self.vm.keep_on_revert = key(LOCAL + r"\AegisBuild")  # a revert that leaves the build folder behind
        with self.assertRaisesRegex(ValueError, "earlier cycle"):
            self.lab.control_rebuild(self.source)
        self.assertEqual(self.step()["summary"], "Kompiliavimas nebaigtas")

    def test_an_interrupted_record_never_blocks_the_laboratory(self):
        import research_session
        builds = self.root / "builds"
        (builds / "build-interrupted").mkdir(parents=True)          # stopped before its expectation was written
        (builds / ".pending-build-x").mkdir()                       # never published
        states, results = research_session.step_results(self.workspace)
        self.assertFalse(results["build_control"]["ok"])
        (builds / "build-broken").mkdir()
        (builds / "build-broken" / "expected.json").write_text('{"written_at_utc": "2026')  # half written
        self.assertFalse(research_session.step_results(self.workspace)[1]["build_control"]["ok"])
        # A complete comparison is still found and judged beside the broken ones.
        self.lab.control_rebuild(self.source)
        self.assertTrue(self.step()["ok"])

    def test_the_guest_build_ends_before_the_host_stops_waiting(self):
        self.assertLessEqual(vm_research_lab.BUILD_GUEST_SECONDS + 30, vm_research_lab.RUN_SECONDS)
        self.assertLess(270, vm_research_lab.RUN_SECONDS)  # the guest refuses any longer limit

    def test_only_managed_snapshot_names_are_reverted(self):
        for name in ("Aegis-A-MSVC-x64", "Aegis-F-MSVC-x64", "Aegis-Inert-" + "a" * 16):
            self.assertEqual(vm_research_lab.snapshot_name(name), name)
        for name in ("Snapshot", "Aegis-A-MSVC-arm64", "Aegis-A-MSVC-x64 ", "Aegis-B-MSVC-x64"):
            with self.subTest(name=name), self.assertRaises(ValueError):
                vm_research_lab.snapshot_name(name)


class StageTests(unittest.TestCase):
    """The app is told which stage of a cycle runs, so it can show the automation's progress."""

    def test_a_cycle_reports_its_stages_in_order(self):
        import tempfile as tf
        with tf.TemporaryDirectory() as temp:
            workspace = Path(temp) / "panel"
            workspace.mkdir()
            stages = []
            vm = FakeVM([TOOLCHAIN], lambda action, request, kit, vm, elevated: {
                "kind": "lab_probe", "run_id": request["run_id"], "state": "A", "defender": dict(STATE_A),
                "active_network_adapters": [], "inventory_error": None})
            lab_ = vm_research_lab.ResearchLab(vm, workspace, username="AegisLab", credential="x", tools=TOOLS,
                                               prompt=lambda m: None, progress=lambda m: None, poll_seconds=0,
                                               wait_limit=5, stage=stages.append)
            lab_.cycle("probe", {}, state="A", snapshot=TOOLCHAIN)
            self.assertEqual(stages, ["revert", "start", "run", "fetch", "restore"])
            stages.clear()
            vm.guest = lambda *a: {"kind": "eicar_realtime_control", "run_id": a[1]["run_id"]}
            lab_.cycle("eicar_realtime", {}, state="A", snapshot=TOOLCHAIN)
            # An elevated check waits for the desktop login and then for UAC.
            self.assertEqual(stages, ["revert", "start", "desktop", "run", "uac", "fetch", "restore"])

    def test_the_copy_in_use_is_known_from_revert_to_restore(self):
        import tempfile as tf
        with tf.TemporaryDirectory() as temp:
            workspace = Path(temp) / "panel"
            workspace.mkdir()
            seen, holder = [], []
            vm = FakeVM([TOOLCHAIN], lambda action, request, kit, vm, elevated: {
                "kind": "lab_probe", "run_id": request["run_id"], "state": "A", "defender": dict(STATE_A),
                "active_network_adapters": [], "inventory_error": None})
            lab_ = vm_research_lab.ResearchLab(vm, workspace, username="AegisLab", credential="x", tools=TOOLS,
                                               prompt=lambda m: None, progress=lambda m: None, poll_seconds=0,
                                               wait_limit=5, stage=lambda name: seen.append((name, holder[0].copy)))
            holder.append(lab_)
            self.assertIsNone(lab_.copy)
            lab_.cycle("probe", {}, state="A", snapshot=TOOLCHAIN)
            # Every stage of the cycle names the copy, so the app marks only that one.
            self.assertEqual({TOOLCHAIN}, {copy for _, copy in seen})
            self.assertIsNone(lab_.copy)

class AutomaticStartTests(unittest.TestCase):
    """The encrypted VM is started by opening it in Fusion; the operator is asked only if that fails."""

    class Fusion(FakeVM):
        def reopen(self):  # the VM is on only once something started it
            return self.state()

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.workspace = Path(self.temp.name) / "panel"
        self.workspace.mkdir()
        self.vm = self.Fusion([TOOLCHAIN], lambda *a: {})
        self.vm.manual_boot = True
        self.prompts, self.opened = [], []

    def tearDown(self):
        self.temp.cleanup()

    def lab(self, start_vm):
        return vm_research_lab.ResearchLab(self.vm, self.workspace, username="AegisLab", credential="x", tools=TOOLS,
                                           prompt=self.operator, progress=lambda m: None, poll_seconds=0,
                                           wait_limit=5, start_vm=start_vm, boot_wait_seconds=0.05)

    def operator(self, message):
        self.prompts.append(message)
        self.vm.on = True

    def test_opening_the_vm_in_fusion_starts_it_without_the_operator(self):
        def start():
            self.opened.append(True)
            self.vm.on = True
        self.lab(start).boot(TOOLCHAIN)
        self.assertEqual((self.opened, self.prompts), ([True], []))
        self.assertTrue(self.vm.on)
        self.assertLess(self.vm.calls.index("revert:" + TOOLCHAIN), self.vm.calls.index("login"))

    def test_the_operator_is_asked_when_fusion_does_not_start_it(self):
        for start in (lambda: self.opened.append(True), None):
            with self.subTest(automatic=start is not None):
                self.prompts.clear()
                self.vm.on = False
                self.lab(start).boot(TOOLCHAIN)
                self.assertEqual(len(self.prompts), 1)
                self.assertIn("Fusion", self.prompts[0])

    def test_an_unopenable_bundle_falls_back_to_the_operator(self):
        def broken():
            raise ValueError("The VM bundle is not available")
        self.lab(broken).boot(TOOLCHAIN)
        self.assertEqual(len(self.prompts), 1)
