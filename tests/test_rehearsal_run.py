"""A whole rehearsal run with the fake VM: plan -> guarded checks -> one series -> accounting.

Nothing runs in Windows. The "programs" are tiny inert PE stubs that carry
the work-directory token and a marker string; the fake guest answers each
action with the real guest-side decision code on a fake Windows system.
"""
import hashlib
import json
from pathlib import Path
import shutil
import struct
import sys
import tempfile
import threading
import time
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(ROOT / "tests"))
import claude_api
import code_control
import guest_research_lab as lab
import guest_research_scan as grs
import rehearsal_run
import run_guard
import vm_research_lab
from test_claude_api import KEY, MODEL, Service, message
from test_research_lab import ACTIVE_F, FakeMonitorLab, FakeVM, LOCAL, TOOLCHAIN, in_f, key
from test_research_scan import FakeSystem, STATE_A, STATE_F

OLD = "1" * 32
YARA = b"inert stand-in for the pinned YARA executable"
TOOLS = {"guest_root": LOCAL + r"\AegisLabKit-x", "yara_sha256": hashlib.sha256(YARA).hexdigest(),
         "procmon_sha256": "b" * 64}
SNAPSHOT = "Aegis-Inert-" + "5" * 16


def program(label):
    header = bytearray(0x80)
    header[0:2] = b"MZ"
    struct.pack_into("<I", header, 0x3C, 0x40)
    header[0x40:0x44] = b"PE\0\0"
    struct.pack_into("<H", header, 0x44, 0x14C)
    payload = (b"\0\0" + ("C:\\Lab\\AegisLabKit-x\\work-" + OLD + "\\runs").encode("utf-16le") + b"\0\0"
               + (label + ":").encode("utf-16le") + b"\0\0" + "AEGIS_OK:".encode("utf-16le") + b"\0\0")
    return bytes(header) + payload


class Clock(FakeSystem):
    """The guest's clock is real time here, so the freeze order can be checked."""

    def now(self):
        from datetime import datetime, timezone
        return datetime.now(timezone.utc).isoformat()


class FakeYara(Clock):
    """YARA stand-in: the rehearsal rule matches files holding the baseline marker in UTF-16."""

    def __init__(self, state):
        super().__init__([state], run=self.answer)

    def answer(self, arguments, timeout):
        arguments = [str(a) for a in arguments]
        if arguments[1] == "--version":
            return {"exit_code": 0, "stdout": "4.6.0\n", "stderr": ""}
        _, _, rules, target = arguments
        content, text = Path(target).read_bytes(), Path(rules).read_text()
        if not content:
            return {"exit_code": 0, "stdout": "", "stderr": ""}  # the empty compile-check file
        # The rule's single wide string, searched in UTF-16 as YARA's `wide` would.
        needle, name = text.split('"')[1], text.split()[1]
        hit = needle.encode("utf-16le") in content
        return {"exit_code": 0, "stdout": (name + " " + target + "\n") if hit else "", "stderr": ""}


def built_program(source):
    """A fake x64 build: a PE stand-in whose bytes follow the source; nothing is compiled."""
    header = bytearray(0x80)
    header[0:2] = b"MZ"
    struct.pack_into("<I", header, 0x3C, 0x40)
    header[0x40:0x44] = b"PE\0\0"
    struct.pack_into("<H", header, 0x44, 0x8664)
    wrong = b"|writes other text|" if b"AEGIS_OTHER:" in source else b""
    return bytes(header) + b"AEGIS_CODE_CONTROL" + wrong + hashlib.sha256(source).digest()


class FakeCodeLab(FakeMonitorLab):
    """Runs the code control's programs as the C source says: marker file and AEGIS_CODE_CONTROL output."""

    def launch(self, arguments, timeout):
        result = super().launch(arguments, timeout)
        if b"AEGIS_CODE_CONTROL" in Path(arguments[0]).read_bytes() and self.behave:
            result["stdout"] = "AEGIS_CODE_CONTROL:" + arguments[2] + "\n"
        if b"|writes other text|" in Path(arguments[0]).read_bytes():
            (Path(arguments[1]) / "observed.txt").write_text("AEGIS_OTHER:" + arguments[2], encoding="utf-8")
        return result


class RehearsalTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        base = Path(self.temp.name)
        self.panel = base / "panel"
        self.panel.mkdir()
        programs = {}
        for name, label in (("baseline", "AEGIS_REHEARSAL_BASELINE"), ("variant", "AEGIS_REHEARSAL_VARIANT")):
            path = base / (name + ".exe")
            path.write_bytes(program(label))
            programs[name] = {"path": str(path), "workdir": "C:\\Lab\\AegisLabKit-x\\work-" + OLD + "\\runs\\" + name}
        self.inputs = {"snapshot": SNAPSHOT, "tools": TOOLS, "programs": programs}
        self.state = STATE_A
        self.vm = FakeVM([SNAPSHOT, TOOLCHAIN], self.answer)
        self.builds = []
        self.guest = base / "guest"
        self.guest.mkdir()
        self.lab = vm_research_lab.ResearchLab(self.vm, self.panel, username="AegisLab", credential="x",
                                               tools=TOOLS, prompt=self.operator, progress=lambda m: None,
                                               poll_seconds=0, wait_limit=5)
        self.lab.register_a(SNAPSHOT)
        self.lab.make_f()
        self.run = rehearsal_run.RehearsalRun(self.panel, self.inputs)

    def tearDown(self):
        self.temp.cleanup()

    def operator(self, message):
        if "Tamper Protection" in message:
            self.state = STATE_F

    def local(self, kit, relative, name):
        target = self.guest / name
        target.write_bytes(self.vm.fs[key(kit + "\\" + relative.replace("/", "\\"))])
        return target

    def answer(self, action, request, kit, vm, elevated):
        code = {"platform": "Windows", "architecture": "ARM64",
                "code_sha256": grs.sha256(ROOT / "src" / "guest_research_scan.py")}
        if action == "probe":
            return {"kind": "lab_probe", "run_id": request["run_id"], "defender": dict(self.state),
                    "state": "A" if self.state["RealTimeProtectionEnabled"] else "F",
                    "active_network_adapters": [], "inventory_error": None}
        if action == "av":
            (item,) = request["files"]
            target = self.local(kit, item["path"], item["sample_id"] + ".bin")
            return {**grs.av_check(Clock([STATE_A]), target, item["sha256"],
                                   wait_seconds=request["wait_seconds"], run_id=request["run_id"],
                                   sample_id=item["sample_id"]), **code}
        yara = self.guest / "yara64.exe"
        yara.write_bytes(YARA)
        files = [(f["sample_id"], self.local(kit, f["path"], f["sample_id"] + "-" + action + ".bin"), f["sha256"])
                 for f in request.get("files", [])]
        if action == "candidate":
            work = self.guest / ("candidate-" + request["run_id"] + str(len(list(self.guest.iterdir()))))
            value = grs.candidate_check(FakeYara(STATE_F), request["rule_text"], files, yara=yara,
                                        yara_sha256=request["yara_sha256"], workdir=work)
            return {**value, "yara_version": "4.6.0", "run_id": request["run_id"]}
        if action == "yara":
            ruleset = self.local(kit, "frozen.yar", "frozen.yar")
            return {**grs.yara_check(FakeYara(STATE_F), files, yara=yara, yara_sha256=request["yara_sha256"],
                                     ruleset=ruleset, ruleset_sha256=request["ruleset_sha256"],
                                     run_id=request["run_id"]), **code}
        if action == "build":
            source = self.vm.fs[key(kit + "\\" + request["source"].replace("/", "\\"))]
            folder = kit.rsplit("\\", 1)[0] + r"\AegisBuild\control"
            self.builds.append(request["source_sha256"])
            report = {"kind": "control_build", "run_id": request["run_id"], "source_sha256": request["source_sha256"],
                      "settings": request["settings"], "host_target": request["host_target"], "toolset": "14.44.35207",
                      "sdk_version": "10.0.26100.0", "linker_sha256": "f" * 64, "compiler_path": "cl.exe",
                      "compiler": {"name": "MSVC cl.exe (HostARM64, x64 target)", "version": "19.44.35230",
                                   "sha256": "e" * 64}}
            undeclared = b"parse(argc, argv, &request)" in source and b"    request_t request;\n" not in source
            if undeclared or b"write_markers" in source:  # an undeclared name does not build
                return in_f({**report, "exit_code": 2, "compiled": False, "output": None,
                             "errors": ["control.obj : error LNK2019: unresolved external symbol write_markers"]})
            vm.mkdir(folder)
            output = built_program(source)
            vm.fs[key(folder + r"\control.exe")] = output
            return in_f({**report, "exit_code": 0, "compiled": True, "errors": [],
                         "output": {"path": folder + r"\control.exe", "sha256": hashlib.sha256(output).hexdigest(),
                                    "bytes": len(output), "machine": "AMD64"}})
        if action == "functionality":
            procmon = self.guest / "Procmon64a.exe"
            procmon.write_bytes(b"inert procmon stand-in")
            folder = self.guest / ("functionality-" + request["run_id"])
            folder.mkdir()
            runs = []
            for f in request["files"]:
                local = self.local(kit, f["path"], f["sample_id"] + ".exe")
                runs.append({**f, "path": str(local), "workdir": str(folder / "runs" / f["sample_id"])})
            report = lab.functionality(FakeCodeLab([STATE_F]), request["card"], runs, procmon=procmon,
                                       procmon_sha256=lab.sha256(procmon), work=folder)
            vm.fs[key(kit + "\\work\\" + report["csv"])] = (folder / report["csv"]).read_bytes()
            return in_f({**report, "run_id": request["run_id"]})
        raise AssertionError(action)

    def whole_run(self):
        self.run.prepare_plan()
        self.run.model_control(self.lab)
        self.run.functionality(self.lab)
        self.run.calibration_av(self.lab, 10)
        self.run.rules(self.lab)
        self.run.final_av(self.lab, 10)
        self.run.final_yara(self.lab)
        return self.run.accounting()

    def test_one_series_from_the_frozen_plan_is_accepted_by_accounting(self):
        result, comparison = self.whole_run()
        self.assertEqual((result["mode"], result["experiment_results"]), ("rehearsal", False))
        self.assertTrue(all(item["same"] for item in comparison.values()), comparison)
        series = json.loads((self.run.root / "series.json").read_text())
        run_ids = {json.loads((self.run.root / r).read_text())["run_id"] for r in series["reports"]}
        self.assertEqual(run_ids, {self.run.run_id})
        # Five AV reports (one per planned file) and one YARA report, all in one series.
        self.assertEqual(len(series["reports"]), 6)
        checked = set()
        for relative in series["reports"]:
            report = json.loads((self.run.root / relative).read_text())
            checked |= {report["sample_id"]} if report["kind"] == "av_check" else {f["sample_id"] for f in report["files"]}
        self.assertEqual(checked, {"C1", "CB1", "E1", "E1-v1", "EB1"})
        control = json.loads((self.run.root / "model-control.json").read_text())
        # The code control was built and run in the active state F, as the guest itself reported in every cycle.
        self.assertEqual((control["rule"]["passed"], control["code"]["outcome"], control["model_ready"]),
                         (True, "ACCEPTED", True))
        builds = control["code_checks"]["builds"]
        self.assertEqual(sorted(builds), ["original", "variant-1", "variant-2"])
        self.assertEqual((builds["variant-1"]["compiled"], builds["variant-1"]["errors"][0][:20]),
                         (False, "control.obj : error "))
        self.assertTrue(builds["variant-2"]["compiled"] and builds["variant-2"]["sha256"] != builds["original"]["sha256"])
        runs = control["code_checks"]["functionality"]
        # The original is checked alone before the model is asked, then beside the accepted version.
        self.assertEqual([{k: v["status"] for k, v in r["results"].items()} for r in runs],
                         [{"original": "PASS"}, {"original": "PASS", "variant-2": "PASS"}])
        for item in (*builds.values(), *runs):
            self.assertEqual((item["environment"]["snapshot"], item["environment"]["state"],
                              item["environment"]["defender"]["RealTimeProtectionEnabled"]), (ACTIVE_F, "F", False))
        plan = json.loads((self.run.root / "plan.json").read_text())
        self.assertEqual({k: v["snapshot"] for k, v in plan["states"].items()}, {"A": SNAPSHOT, "F": ACTIVE_F})
        self.assertIn("plan/code-original.c", plan["hashes"])
        records = rehearsal_run.generation_log.GenerationLog(self.run.root / "model" / "log", create=False).records()
        self.assertEqual([(r["task"], r["outcome"], r["repairs"], r["artifacts"]["turn_statuses"]) for r in records],
                         [("rule_control", "ACCEPTED", 1, ["REJECTED_CHANGED_COPY_MATCH", "ACCEPTED"]),
                          ("code_control", "ACCEPTED", 1, ["COMPILE_FAIL", "ACCEPTED"]),
                          ("rule", "ACCEPTED", 1, ["REJECTED_FEATURE_NOT_IN_DESCRIPTION", "ACCEPTED"])])
        self.assertEqual(sorted(p.name for p in (self.run.root / "tables").iterdir()),
                         ["costs.csv", "costs.tex", "generation.csv", "incomplete_checks.csv"])
        # The frozen rule is the model's accepted answer, and no model text reaches the log.
        frozen = (self.run.root / "rules" / "freeze" / "frozen.yar").read_text()
        self.assertIn("AEGIS_REHEARSAL_BASELINE", frozen)
        self.assertNotIn("AEGIS_REHEARSAL", json.dumps(records))
        refusals = json.loads((self.run.root / "guard-refusals.json").read_text())["refusals"]
        self.assertEqual([r["attempt"] for r in refusals], ["av_without_freeze", "yara_without_freeze"])

    def test_the_guard_stops_final_checks_before_the_freeze(self):
        self.run.prepare_plan()
        self.run.model_control(self.lab)
        self.run.functionality(self.lab)
        self.run.calibration_av(self.lab, 10)
        with self.assertRaisesRegex((ValueError, OSError), "rule set is final|freeze|No such file"):
            self.run.final_av(self.lab, 10)
        with self.assertRaises((ValueError, OSError)):
            self.run.final_yara(self.lab)
        self.assertFalse((self.run.root / "final-av.json").exists())

    def test_only_planned_files_can_be_requested(self):
        self.run.prepare_plan()
        self.run.functionality(self.lab)
        samples = self.run.samples()
        with self.assertRaisesRegex(ValueError, "Unknown sample"):
            run_guard.prepare_av_request(samples, "NOT-IN-PLAN", run_id=self.run.run_id, wait_seconds=10,
                                         workspace=self.run.root)
        # A file whose bytes differ from the plan is refused before anything reaches the guest.
        request = run_guard.prepare_av_request(samples, "C1", run_id=self.run.run_id, wait_seconds=10,
                                               workspace=self.run.root)
        other = Path(self.temp.name) / "other.bin"
        other.write_bytes(b"not the planned file")
        with self.assertRaisesRegex(ValueError, "differs from the plan"):
            self.lab.av_request(request, {"C1": other})

    def test_a_changed_plan_stops_the_run(self):
        self.run.prepare_plan()
        (self.run.root / "expected.json").write_text("{}")
        with self.assertRaisesRegex(ValueError, "frozen plan changed"):
            self.run.functionality(self.lab)

    def test_a_report_of_another_run_is_refused(self):
        self.whole_run_until_reports()
        foreign = self.run.root / "reports" / "99-foreign.json"
        value = json.loads((self.run.root / "reports" / "01-av-C1.json").read_text())
        foreign.write_text(json.dumps({**value, "run_id": "run-other"}))
        with self.assertRaisesRegex(ValueError, "outside this run"):
            self.run.accounting()

    def whole_run_until_reports(self):
        self.run.prepare_plan()
        self.run.model_control(self.lab)
        self.run.functionality(self.lab)
        self.run.calibration_av(self.lab, 10)
        self.run.rules(self.lab)
        self.run.final_av(self.lab, 10)
        self.run.final_yara(self.lab)

    def test_the_rule_control_uses_the_planned_marker_copy(self):
        self.run.prepare_plan()
        planned = (self.run.root / "plan" / "control-marker.bin").read_bytes()
        # A later change of the source program does not reach the control ...
        Path(self.inputs["programs"]["baseline"]["path"]).write_bytes(program("AEGIS_REHEARSAL_CHANGEDX"))
        self.run.model_control(self.lab)
        checked = [p.read_bytes() for p in (self.run.root / "control").glob("*/marker.bin")]
        self.assertTrue(checked and all(content == planned for content in checked))

    def test_a_changed_planned_marker_copy_stops_the_control(self):
        self.run.prepare_plan()
        (self.run.root / "plan" / "control-marker.bin").write_bytes(program("AEGIS_REHEARSAL_CHANGEDX"))
        with self.assertRaisesRegex(ValueError, "frozen plan changed"):
            self.run.model_control(self.lab)

    def test_the_original_program_is_checked_in_f_from_the_app(self):
        import research_session
        session = research_session.ResearchSession(self.panel, {"guest_username": "AegisLab"})
        session.lab = self.lab
        session.check_code_original(self.inputs)
        result = research_session.step_results(self.panel)[1]["code_original"]
        self.assertTrue(result["ok"], result)
        self.assertEqual(result["details"]["observed"], {
            "compiled": True, "machine": "AMD64", "functionality": "PASS", "state": ["F"], "snapshot": [ACTIVE_F],
            "realtime_protection": [False]})
        self.assertIn("MSVC 19.44.35230", result["summary"])
        self.assertIn("pagal kortelę PASS", result["summary"])
        # The shown outcome rests on the cycles' validated reports, not on the summary file alone.
        (folder,) = (self.panel / "research-lab" / "code-checks").iterdir()
        checks = json.loads((folder / "code" / "checks.json").read_text())
        report = self.panel / "research-lab" / "cycles" / checks["functionality"][0]["cycle"] / "report.json"
        report.write_text(report.read_text() + " ")
        result = research_session.step_results(self.panel)[1]["code_original"]
        self.assertFalse(result["ok"])
        self.assertIn("nepatvirtintas", result["summary"])

    def test_a_run_uses_only_the_states_its_plan_was_frozen_with(self):
        self.run.prepare_plan()
        record = self.panel / "research-lab" / "states" / "F-MSVC.json"
        kept = record.read_text()
        record.write_text(json.dumps({**json.loads(kept), "probe_cycle": "cycle-another"}))
        with self.assertRaisesRegex(ValueError, "not the ones the plan was frozen with"):
            self.run.model_control(self.lab)
        record.unlink()
        with self.assertRaisesRegex(ValueError, "not the ones the plan was frozen with"):
            self.run.functionality(self.lab)
        with self.assertRaisesRegex(ValueError, "Register states A and F"):
            rehearsal_run.RehearsalRun(self.panel / "other", self.inputs).prepare_plan()

    def test_model_control_resumes_after_a_build_or_summary_failure(self):
        self.run.prepare_plan()
        original_build, publish = self.lab.build, self.run._publish

        def failing_build(*args, **kwargs):
            if len(self.builds) == 1:
                raise OSError("build transport stopped")
            return original_build(*args, **kwargs)

        def failing_publish(*args):
            raise OSError("summary write stopped")

        self.lab.build = failing_build
        with self.assertRaisesRegex(OSError, "build transport stopped"):
            self.run.model_control(self.lab)
        self.assertFalse(self.run.done("model_control"))
        self.lab.build = original_build
        self.run._publish = failing_publish
        with self.assertRaisesRegex(OSError, "summary write stopped"):
            self.run.model_control(self.lab)
        self.assertFalse(self.run.done("model_control"))
        self.run._publish = publish
        rule, code = self.run.model_control(self.lab)
        self.assertTrue(rule["passed"] and code["passed"])
        self.assertEqual(len(self.builds), 4)
        self.assertEqual(len(list((self.run.root / "control").glob("code-attempt-*"))), 1)
        self.assertEqual(len(list((self.run.root / "control").glob("rule-control-*"))), 2)
        records = self.run.model()["log"].records()
        self.assertEqual([r["task"] for r in records], ["rule_control", "code_control"])

    def test_accounting_can_be_retried_after_a_stop(self):
        self.whole_run_until_reports()
        log = self.run.root / "model" / "log"
        (first, *_) = sorted(log.glob("*.json"))
        copy = log / ("999-" + first.name.split("-", 1)[1])
        copy.write_text(first.read_text())
        with self.assertRaisesRegex(ValueError, "more than once"):
            self.run.accounting()
        self.assertTrue((self.run.root / "series.json").exists())
        copy.unlink()
        result, comparison = self.run.accounting()
        self.assertTrue(all(item["same"] for item in comparison.values()), comparison)
        kept = list(self.run.root.glob("accounting-attempt-*"))
        self.assertEqual(len(kept), 1)
        self.assertTrue((kept[0] / "series.json").is_file())
        with self.assertRaisesRegex(ValueError, "already complete"):
            self.run.accounting()

    def test_an_interrupted_final_report_does_not_mark_accounting_complete(self):
        self.whole_run_until_reports()
        original = rehearsal_run.write_json

        def failing(path, value):
            if Path(path).name.startswith(".accounting.json"):
                Path(path).write_text('{"run_id": "partial')  # a write that stopped half way
                raise OSError("disk full")
            return original(path, value)
        rehearsal_run.write_json = failing
        try:
            with self.assertRaisesRegex(OSError, "disk full"):
                self.run.accounting()
        finally:
            rehearsal_run.write_json = original
        self.assertFalse((self.run.root / "accounting.json").exists())
        self.assertFalse(self.run.done("accounting"))
        # Even a broken final file left by older code is not taken as complete, and is set aside on retry.
        (self.run.root / "accounting.json").write_text('{"run_id": "partial')
        self.assertFalse(self.run.done("accounting"))
        result, comparison = self.run.accounting()
        self.assertTrue(self.run.done("accounting"))
        self.assertTrue(all(item["same"] for item in comparison.values()))
        self.assertTrue(any((p / "accounting.json").is_file() for p in self.run.root.glob("accounting-attempt-*")))

    def test_stand_ins_are_distinct_copies_with_their_own_work_directory(self):
        content = rehearsal_run.stand_in(program("AEGIS_REHEARSAL_BASELINE"), OLD, "2" * 32)
        self.assertIn(("work-" + "2" * 32).encode("utf-16le"), content)
        self.assertEqual(len(content), len(program("AEGIS_REHEARSAL_BASELINE")))
        with self.assertRaisesRegex(ValueError, "exactly one"):
            rehearsal_run.stand_in(b"MZ no token", OLD, "2" * 32)

    # 7a: the checked result in the app, the export with its S2 check, and retention cleanup (S1).
    def finished(self):
        self.whole_run()
        return self.run.root / "accounting.json"

    # --- the two controls answered by the real model (the service is a stand-in) --------------------------
    def real_run(self, *answers, approve=lambda item: True):
        """A frozen plan for the real model, with its connection already checked."""
        patch = mock.patch.object(claude_api, "sdk_version", return_value="2.16.0")
        patch.start()
        self.addCleanup(patch.stop)
        claude_api.save_access(self.panel, MODEL, 5)
        claude_api.neutral_check(self.panel, key=KEY, transport=Service(message("I received it.")))
        self.service = Service(*answers)
        self.reviewed = []

        def decide(item):
            self.reviewed.append(item)
            return approve(item)
        self.run = rehearsal_run.RehearsalRun(self.panel, self.inputs, approve=decide,
                                              api={"key": KEY, "transport": self.service})
        self.run.prepare_plan("api")
        return self.run

    def finish_run(self):
        self.run.functionality(self.lab)
        self.run.calibration_av(self.lab, 10)
        self.run.rules(self.lab)
        self.run.final_av(self.lab, 10)
        self.run.final_yara(self.lab)
        self.run.accounting()
        return rehearsal_run.validated_result(self.run.root / "accounting.json", self.panel)

    def test_the_real_model_answers_the_two_controls_and_nothing_else(self):
        wrong, right = code_control.PATH_WRONG_TEXT, code_control.PATH_CORRECT
        self.real_run(message(rehearsal_run._yara(rehearsal_run.CANDIDATE), model=MODEL + "-20260401"),
                      message(rehearsal_run._c(wrong)), message(rehearsal_run._c(right)))
        plan = json.loads((self.run.root / "plan.json").read_text())
        self.assertEqual((plan["model_source"], plan["model_access"]["model"], plan["model_access"]["limit_usd"]),
                         ("api", MODEL, 5.0))
        prepared = json.loads((self.run.root / "plan" / "model-responses.json").read_text())
        self.assertEqual({k.split(":")[0] for k in prepared}, {"rule"})
        self.run.model_control(self.lab)
        # Each received version was shown whole before it was built.
        self.assertEqual([item["source"] for item in self.reviewed], [wrong, right])
        result = self.finish_run()
        self.assertTrue(all(result["comparison"].values()), result["comparison_details"])
        model = result["model"]
        self.assertEqual((model["source"], model["prepared_tasks"]), ("api", ["rule"]))
        self.assertEqual((model["original"]["state"], model["original"]["machine"], model["original"]["functionality"],
                          model["original"]["realtime_protection"]), ("F", "AMD64", "PASS", False))
        code, rule = model["controls"]["code"], model["controls"]["rule"]
        self.assertEqual([(t["status"], t["functionality"], t["reasons"]) for t in code["turns"]],
                         [("FUNC_FAIL", "FAIL", ["FILE:observed.txt"]), ("ACCEPTED", "PASS", [])])
        self.assertEqual((rule["turns"][0]["marker"], rule["turns"][0]["changed"], rule["met"], code["met"]),
                         (True, False, True, True))
        # The connection check is counted with the calls of the run.
        self.assertEqual((model["calls"]["all"], model["calls"]["this_run"], model["calls"]["answered"]), (4, 3, 3 + 1))
        self.assertEqual(model["calls"]["spent_usd"], 4 * 0.0175)
        self.assertEqual(result["costs"]["code_control"]["modes"], ["api"])
        self.assertEqual(result["costs"]["rule"]["modes"], ["simulated"])
        # The export says who answered, carries every attempt and no exchange text; the key is nowhere.
        import control_panel
        import zipfile
        path, target = self.run.root / "accounting.json", Path(self.temp.name) / "real.zip"
        self.assertEqual(control_panel.export_preview(path, self.panel)["findings"], [])
        control_panel.export_result(path, self.panel, target)
        with zipfile.ZipFile(target) as archive:
            files = {name: archive.read(name).decode("utf-8") for name in archive.namelist()}
        self.assertIn("tikru modeliu " + MODEL, files["SKAITYK.txt"])
        exported = json.loads(files["report.json"])["model"]
        self.assertEqual((len(exported["controls"]["code"]["turns"]), len(exported["calls"]["list"])), (2, 4))
        # Code the model was shown or sent back stops an export, also without the words around it.
        (self.run.root / "tables" / "leak.csv").write_text(right)
        self.assertIn({"file": "tables/leak.csv", "issue": "MODEL_EXCHANGE_TEXT"},
                      control_panel.export_preview(path, self.panel)["findings"])
        (self.run.root / "tables" / "leak.csv").unlink()
        for written in self.panel.rglob("*"):
            if written.is_file():
                self.assertNotIn(KEY.encode(), written.read_bytes(), written)
        # The retention rule also removes the whole received answers, and the result can still be opened.
        import retention
        from datetime import datetime, timedelta
        frozen = datetime.fromisoformat(plan["frozen_at_utc"])
        retention.cleanup(self.panel, self.run.run_id, retention_days=30, apply=True, now=frozen + timedelta(days=30))
        self.assertEqual([p for p in (self.run.root / "model" / "api").rglob("*") if p.is_file()], [])
        self.assertEqual(rehearsal_run.validated_result(path, self.panel)["model"], model)

    def test_a_model_that_does_not_solve_its_tasks_is_a_valid_result(self):
        loose = message(rehearsal_run._yara(rehearsal_run.LOOSE))
        self.real_run(loose, loose, loose, loose, message("", stop="refusal"))
        self.run.model_control(self.lab)
        result = self.finish_run()
        self.assertTrue(all(result["comparison"].values()), result["comparison_details"])
        rule, code = result["model"]["controls"]["rule"], result["model"]["controls"]["code"]
        self.assertEqual((rule["outcome"], rule["requests"], rule["repairs"], rule["met"]),
                         ("REJECTED_CHANGED_COPY_MATCH", 4, 3, False))
        self.assertEqual([(t["marker"], t["changed"]) for t in rule["turns"]], [(True, True)] * 4)
        self.assertEqual((code["outcome"], code["requests"], code["met"], code["no_model_result"]),
                         ("REFUSED", 1, False, False))
        self.assertEqual(len(self.service.bodies), 5)

    def test_a_service_failure_is_not_the_models_result(self):
        failure = claude_api.CallFailed("APIConnectionError", billed=True)
        good = message(rehearsal_run._yara(rehearsal_run.CANDIDATE))
        self.real_run(failure, good, failure, failure, failure)
        for _ in range(3):  # the first call of the rule control, then two of the code control
            with self.assertRaises(claude_api.ModelUnavailable):
                self.run.model_control(self.lab)
        self.run.model_control(self.lab)
        result = self.finish_run()
        code = result["model"]["controls"]["code"]
        self.assertEqual((code["outcome"], code["no_model_result"]), ("API_ERROR", True))
        self.assertEqual(result["costs"]["code_control"]["failures"], 0)
        self.assertEqual(result["model"]["controls"]["rule"]["outcome"], "ACCEPTED")
        self.assertEqual([c["status"] for c in result["model"]["calls"]["list"]],
                         ["ANSWERED", "FAILED", "ANSWERED", "FAILED", "FAILED", "FAILED"])

    def test_a_laboratory_fault_never_buys_another_answer(self):
        self.real_run(message(rehearsal_run._yara(rehearsal_run.CANDIDATE)),
                      message(rehearsal_run._c(code_control.PATH_CORRECT)))
        real, failed = self.lab.build, []

        def failing(path, **options):
            if not options["compiled_only"] and not failed:
                failed.append(True)
                raise ValueError("The VM step stopped")
            return real(path, **options)
        with mock.patch.object(self.lab, "build", failing), self.assertRaisesRegex(ValueError, "VM step stopped"):
            self.run.model_control(self.lab)
        _, code = self.run.model_control(self.lab)
        self.assertEqual(code["outcome"], "ACCEPTED")
        # Two calls in all, and the researcher's decision about the same code was not asked again.
        self.assertEqual((len(self.service.bodies), len(self.reviewed)), (2, 1))

    def test_stopped_code_is_never_built(self):
        self.real_run(message(rehearsal_run._yara(rehearsal_run.CANDIDATE)),
                      message(rehearsal_run._c(code_control.PATH_CORRECT)), approve=lambda item: False)
        builds = len(self.builds)
        _, code = self.run.model_control(self.lab)
        self.assertEqual(code["outcome"], "RESEARCHER_STOPPED")
        self.assertEqual(len(self.builds), builds + 1)  # the original only
        self.assertTrue(self.finish_run()["model"]["controls"]["code"]["no_model_result"])

    def test_the_new_code_path_is_checked_with_hand_written_versions(self):
        import research_session
        session = research_session.ResearchSession(self.panel, {"guest_username": "AegisLab"})
        self.addCleanup(session.disconnect)
        session.lab = self.lab
        shown = []

        def researcher():
            deadline = time.monotonic() + 20
            while len(shown) < 3 and time.monotonic() < deadline:
                item = session.review
                if item and (not shown or shown[-1] != item["sha256"]):
                    shown.append(item["sha256"])
                    with self.assertRaisesRegex(ValueError, "nebelaukia"):
                        session.submit("approve", "0" * 64)
                    session.submit("approve", item["sha256"])
                time.sleep(0.005)
        thread = threading.Thread(target=researcher)
        thread.start()
        session.check_code_path(self.inputs)
        thread.join()
        result = research_session.step_results(self.panel)[1]["code_path"]
        self.assertTrue(result["ok"], result)
        self.assertEqual(result["summary"], "Be modelio · COMPILE_FAIL → FUNC_FAIL → ACCEPTED")
        self.assertEqual(len(set(shown)), 3)
        (folder,) = (self.panel / "research-lab" / "code-checks").glob("path-*")
        expected = json.loads((folder / "expected.json").read_text())
        self.assertIsNone(expected["model"])
        self.assertEqual(json.loads((folder / "setup" / "setup.json").read_text())["mode"], "simulated")
        self.assertFalse((self.panel / "model-calls").exists())

    def test_a_stopped_decision_is_not_written_down(self):
        import research_session
        session = research_session.ResearchSession(self.panel, {"guest_username": "AegisLab"})
        self.addCleanup(session.disconnect)
        threading.Timer(0.1, lambda: session.submit("cancel")).start()
        with self.assertRaisesRegex(ValueError, "sprendimas dėl kodo neįrašytas"):
            session.approve(code_control.review(code_control.PATH_CORRECT))
        self.assertIsNone(session.review)


    def test_the_app_lists_and_checks_a_finished_run(self):
        import control_panel
        path = self.finished()
        self.assertIn(path.resolve(), [p.resolve() for p in control_panel.result_paths(self.panel)])
        value = control_panel.validated_result(path, self.panel)
        self.assertEqual((value["mode"], value["run_id"], value["experiment_results"]),
                         ("rehearsal_run", self.run.run_id, False))
        self.assertEqual(len(value["comparison"]), 11)
        self.assertTrue(all(value["comparison"].values()))
        self.assertEqual(value["series_reports"], 6)
        self.assertEqual((value["costs"]["rule"]["attempts"], value["costs"]["rule"]["repairs"]), (1, 1))
        self.assertEqual(value["incomplete_checks"]["yara"]["not_planned"], 2)
        self.assertEqual(sorted(f["id"] for f in value["files"]), ["C1", "CB1", "E1", "E1-v1", "EB1"])
        self.assertIsNone(value["retention"])
        summary = control_panel.result_summary(path, self.panel)
        self.assertEqual((summary["title"], summary["state"]), ("Bendras bandymas (repeticija)", "11 iš 11 sutampa"))

    def test_an_edited_run_record_is_listed_with_its_reason(self):
        import control_panel
        from desktop_backend import DesktopBackend
        path = self.finished()
        accounting = json.loads(path.read_text())
        edits = {
            "frozen plan changed": lambda: (self.run.root / "derived" / "E1-v1.bin").write_bytes(b"edited"),
            "does not match the plan: final_av": lambda: path.write_text(json.dumps(
                {**accounting, "expected_comparison": {**accounting["expected_comparison"], "final_av": {
                    **accounting["expected_comparison"]["final_av"], "observed": {"E1-v1": "DETECTED"}}}})),
            "costs differ from the attempts log": lambda: path.write_text(json.dumps(
                {**accounting, "expected_comparison": {**accounting["expected_comparison"], "costs": {
                    **accounting["expected_comparison"]["costs"], "observed": {}, "same": False}}})),
        }
        derived = (self.run.root / "derived" / "E1-v1.bin").read_bytes()
        status = Path(self.temp.name) / "lab.json"
        status.write_text("{}")
        for reason, edit in edits.items():
            with self.subTest(reason=reason):
                edit()
                with self.assertRaisesRegex(ValueError, reason):
                    control_panel.validated_result(path, self.panel)
                # E2: the app keeps the record listed, as unconfirmed, with the concrete reason.
                (row,) = [r for r in DesktopBackend(self.panel, status).results() if r["key"].startswith("rehearsals/")]
                self.assertEqual((row["mode"], row["state"]), ("invalid", "Nepavyko patvirtinti"))
                self.assertIn(reason, row["reason"])
                (self.run.root / "derived" / "E1-v1.bin").write_bytes(derived)
                path.write_text(json.dumps(accounting))
        self.assertTrue(all(control_panel.validated_result(path, self.panel)["comparison"].values()))

    def test_the_export_preview_lists_the_archive_and_its_s2_check(self):
        import control_panel
        import zipfile
        path = self.finished()
        preview = control_panel.export_preview(path, self.panel)
        self.assertEqual(sorted(f["name"] for f in preview["files"]),
                         ["SKAITYK.txt", "files.csv", "report.json", "tables/costs.csv", "tables/costs.tex",
                          "tables/generation.csv", "tables/incomplete_checks.csv"])
        self.assertEqual((preview["findings"], preview["blocked"]), ([], False))
        target = Path(self.temp.name) / "export.zip"
        control_panel.export_result(path, self.panel, target)
        with zipfile.ZipFile(target) as archive:
            entries = {name: archive.read(name) for name in archive.namelist()}
        self.assertEqual(sorted(entries), sorted([f["name"] for f in preview["files"]] + ["sha256.json"]))
        for name, content in entries.items():
            self.assertFalse(content.startswith(b"MZ") or b"\0" in content, name)
            self.assertNotIn("AEGIS_REHEARSAL".encode("utf-16le"), content, name)
            self.assertNotIn(b"AEGIS_REHEARSAL", content, name)
        # A model response or a personal path that reaches a table stops the export before anything is written.
        response = next((self.run.root / "model" / "exchanges").glob("*/*response*.txt")).read_text()
        HOME = "Us" + "ers"  # home-folder paths are assembled so this file holds none literally
        for name, text, issue in (("leak.csv", response, "MODEL_EXCHANGE_TEXT"),
                                  ("path.tex", "C:\\" + HOME + "\\Researcher\\run", "PERSONAL_PATH"),
                                  ("mac.csv", "/" + HOME + "/researcher/aegis", "PERSONAL_PATH")):
            with self.subTest(issue=issue):
                extra = self.run.root / "tables" / name
                extra.write_text(text)
                preview = control_panel.export_preview(path, self.panel)
                self.assertIn({"file": "tables/" + name, "issue": issue}, preview["findings"])
                self.assertTrue(preview["blocked"])
                blocked = Path(self.temp.name) / ("blocked-" + issue + ".zip")
                with self.assertRaisesRegex(ValueError, "S2"):
                    control_panel.export_result(path, self.panel, blocked)
                self.assertFalse(blocked.exists())
                extra.unlink()

    def test_retention_cleanup_removes_content_and_keeps_the_record(self):
        from datetime import datetime, timedelta
        import control_panel
        import retention
        path = self.finished()
        before = control_panel.validated_result(path, self.panel)
        frozen = datetime.fromisoformat(json.loads((self.run.root / "plan.json").read_text())["frozen_at_utc"])
        with self.assertRaisesRegex(ValueError, "nothing is removed before it"):
            retention.cleanup(self.panel, self.run.run_id, retention_days=30, now=frozen + timedelta(days=29))
        later = frozen + timedelta(days=30)
        _, found = retention.candidates(self.panel, self.run.run_id)
        listed = retention.cleanup(self.panel, self.run.run_id, retention_days=30, now=later)
        self.assertTrue(listed["dry_run"])
        self.assertTrue(all(p.is_file() for _, p in found))  # a dry run removes nothing
        names = {item["path"] for item in listed["removed"]}
        exchanges = {"model/exchanges/" + p.parent.name + "/" + p.name
                     for p in (self.run.root / "model" / "exchanges").glob("*/*.txt")}
        controls = {"control/" + p.parent.name + "/" + p.name for p in (self.run.root / "control").glob("*/*.bin")}
        self.assertEqual(len(exchanges), 12)
        self.assertEqual(len(controls), 4)
        code = {"control/code/" + n for n in ("original.exe", "variant-1.c", "variant-2.c", "variant-2.exe")}
        self.assertEqual(names, {"collection:files/" + s + ".bin" for s in ("C1", "CB1", "E1", "EB1")}
                         | {"derived/E1-v1.bin", "rules/package-C1.json", "plan/control-marker.bin",
                            "plan/model-responses.json", "plan/code-original.c"} | exchanges | controls | code)
        kept = [self.run.root / n for n in ("plan.json", "accounting.json", "series.json", "rules/freeze/frozen.yar",
                                            "tables/costs.csv", "reports/06-yara.json")]
        record = retention.cleanup(self.panel, self.run.run_id, retention_days=30, apply=True, now=later)
        self.assertEqual(record["removed"], listed["removed"])
        self.assertFalse(any(p.exists() for _, p in found))
        self.assertTrue(all(p.is_file() for p in kept))
        self.assertEqual(list((self.run.root / "model" / "exchanges").iterdir()), [])
        self.assertEqual(retention.candidates(self.panel, self.run.run_id)[1], [])
        after = control_panel.validated_result(path, self.panel)
        for field in ("comparison", "costs", "incomplete_checks", "files", "series_reports"):
            self.assertEqual(after[field], before[field], field)
        self.assertEqual(after["retention"]["removed_files"], len(record["removed"]))
        self.assertIn("turinys pašalintas", control_panel.result_summary(path, self.panel)["state"])
        with self.assertRaisesRegex(ValueError, "already removed"):
            retention.cleanup(self.panel, self.run.run_id, retention_days=30, apply=True, now=later)

    def test_an_interrupted_cleanup_is_finished_and_never_counted_as_valid(self):
        from datetime import datetime, timedelta
        from unittest import mock
        import control_panel
        import retention
        path = self.finished()
        frozen = datetime.fromisoformat(json.loads((self.run.root / "plan.json").read_text())["frozen_at_utc"])
        later = frozen + timedelta(days=1)
        original, calls = Path.unlink, []

        def stopping(self_path, *args, **kwargs):
            calls.append(self_path)
            if len(calls) == 3:
                raise OSError("stopped")
            return original(self_path, *args, **kwargs)
        with mock.patch.object(Path, "unlink", stopping), self.assertRaisesRegex(OSError, "stopped"):
            retention.cleanup(self.panel, self.run.run_id, retention_days=1, apply=True, now=later)
        self.assertTrue((self.run.root / "retention.partial.json").is_file())
        with self.assertRaisesRegex(ValueError, "interrupted"):
            control_panel.validated_result(path, self.panel)
        # A file whose content changed after its removal was recorded is not removed.
        name, target = retention.candidates(self.panel, self.run.run_id)[1][-1]
        content = target.read_bytes()
        target.write_bytes(b"changed")
        with self.assertRaisesRegex(ValueError, "changed after its removal was recorded"):
            retention.cleanup(self.panel, self.run.run_id, retention_days=1, apply=True, now=later)
        target.write_bytes(content)
        record = retention.cleanup(self.panel, self.run.run_id, retention_days=1, apply=True, now=later)
        self.assertFalse((self.run.root / "retention.partial.json").exists())
        self.assertEqual(retention.candidates(self.panel, self.run.run_id)[1], [])
        self.assertEqual(control_panel.validated_result(path, self.panel)["retention"]["removed_files"],
                         len(record["removed"]))

    def test_cleanup_refuses_unfinished_or_unknown_runs(self):
        import retention
        self.run.prepare_plan()
        with self.assertRaisesRegex(ValueError, "finished run"):
            retention.cleanup(self.panel, self.run.run_id, retention_days=0, apply=True)
        for bad in ("../other", "plan", ""):
            with self.subTest(run=bad), self.assertRaisesRegex(ValueError, "Invalid run ID"):
                retention.cleanup(self.panel, bad, retention_days=0)


if __name__ == "__main__":
    unittest.main()
