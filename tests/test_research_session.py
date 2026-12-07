"""The desktop laboratory section: fixed inputs, step order, operator prompts.

Uses the fake VM of `test_research_lab`; nothing runs in Windows. The
rehearsal programs are inert byte strings standing in for the two PE files.
"""
import hashlib
import json
from pathlib import Path
import sys
import tempfile
import time
from types import SimpleNamespace
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(ROOT / "tests"))
import claude_api
import research_session
from desktop_backend import DesktopBackend
from test_claude_api import KEY, MODEL, Service, message
from test_research_lab import ACTIVE_F, FakeVM, LOCAL, STATE_A, STATE_F, TOOLCHAIN, register_states

SNAPSHOT = "Aegis-Inert-" + "5" * 16
TOKEN = "c" * 32


def write(path, value):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value) if not isinstance(value, str) else value)


def prepared_workspace(base):
    panel = base / "panel"
    write(panel / "vm-controls" / "active-session.json", {"snapshot": SNAPSHOT})
    prep = panel / "lab-preparation" / ("preparation-" + "d" * 32)
    fixtures = {}
    for key in ("baseline", "variant"):
        content = ("inert " + key + " stand-in").encode()
        path = prep / "artifacts" / ("work-" + TOKEN) / (key + ".exe")
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(content)
        fixtures[key] = {"pe": {"sha256": hashlib.sha256(content).hexdigest()},
                         "run": {"observed_path": LOCAL + "\\AegisLabKit-x\\work-" + TOKEN + "\\runs\\" + key
                                 + "\\observed.txt"}}
    write(prep / "baseline-ready.json", {"snapshot": SNAPSHOT})
    write(prep / "resolved.json", {"all_checks_passed": True})
    write(prep / "report.json", {"run_id": "rehearsal-" + TOKEN, "fixtures": fixtures})
    write(prep / "pending.json", {"guest_root": LOCAL + "\\AegisLabKit-x",
                                  "files": {"yara64.exe": "a" * 64, "Procmon64a.exe": "b" * 64}})
    return panel


class InputTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.panel = prepared_workspace(Path(self.temp.name))

    def tearDown(self):
        self.temp.cleanup()

    def test_inputs_come_from_the_verified_rehearsal(self):
        inputs = research_session.lab_inputs(self.panel)
        self.assertEqual(inputs["snapshot"], SNAPSHOT)
        self.assertTrue(inputs["programs"]["baseline"]["workdir"].endswith("\\runs\\baseline"))
        self.assertEqual(json.loads(Path(inputs["card"]).read_text()), research_session.CARD)
        self.assertIn("AEGIS_REHEARSAL_BASELINE", Path(inputs["ruleset"]).read_text())

    def test_changed_inputs_and_programs_are_refused(self):
        inputs = research_session.lab_inputs(self.panel)
        Path(inputs["ruleset"]).write_text("rule changed { condition: true }\n")
        with self.assertRaisesRegex(ValueError, "input changed"):
            research_session.lab_inputs(self.panel)
        Path(inputs["ruleset"]).write_text(research_session.RULESET)
        Path(inputs["programs"]["variant"]["path"]).write_bytes(b"different")
        with self.assertRaisesRegex(ValueError, "changed or is missing"):
            research_session.lab_inputs(self.panel)

    def test_unverified_tool_kit_is_refused(self):
        write(next(self.panel.glob("lab-preparation/*")) / "resolved.json", {"all_checks_passed": False})
        with self.assertRaisesRegex(ValueError, "No verified tool kit"):
            research_session.lab_inputs(self.panel)


class SessionTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.panel = prepared_workspace(Path(self.temp.name))
        self.state = STATE_A
        self.vm = FakeVM([SNAPSHOT], self.answer)
        self.session = research_session.ResearchSession(self.panel, {"guest_username": "AegisLab"},
                                                        connect=lambda credential: self.vm)

    def tearDown(self):
        if not self.session.busy:
            self.session.disconnect()
        self.temp.cleanup()

    def answer(self, action, request, kit, vm, elevated):
        if action == "probe":
            return {"kind": "lab_probe", "run_id": request["run_id"], "defender": dict(self.state),
                    "state": "A" if self.state["RealTimeProtectionEnabled"] else "F",
                    "active_network_adapters": [], "windows": {"CurrentBuild": "26300", "UBR": 1},
                    "vmware_tools": {"version": "13.1.5"}}
        if action == "eicar_realtime":
            return {"kind": "eicar_realtime_control", "run_id": request["run_id"], "status": "DETECTED",
                    "source_verdict": "SUPPORTED", "seconds_to_record": 1.5,
                    "trigger": getattr(self, "trigger", "read"),
                    "records": {"events": [{"source": "Real-Time Protection"}], "threats": []}}
        raise AssertionError(action)

    def settle(self, waiting=False):
        deadline = time.monotonic() + 5
        while time.monotonic() < deadline:
            if (waiting and self.session.waiting) or (not waiting and not self.session.busy):
                return self.session.snapshot()
            time.sleep(0.01)
        self.fail("session did not settle")

    def allowed(self):
        return [s["id"] for s in self.session.snapshot()["steps"] if s["allowed"]]

    def test_steps_open_in_protocol_order(self):
        self.assertTrue(self.session.snapshot()["session_open"])
        self.assertFalse(self.session.snapshot()["connected"])
        self.session.submit("connect", ("vm-fixture", "lab-fixture"))
        view = self.settle()
        self.assertTrue(view["connected"])
        self.assertNotIn("fixture", json.dumps(view))
        self.assertEqual(self.allowed(), ["register_a"])
        with self.assertRaisesRegex(ValueError, "neprieinamas"):
            self.session.submit("step", "av_control")
        self.session.submit("step", "register_a")
        view = self.settle()
        self.assertTrue(view["steps"][0]["result"]["ok"], view["status"])
        self.assertIn("sutampa su laukiamu", view["status"])
        self.assertEqual(self.allowed(), ["eicar_realtime", "make_f"])
        # The real-time control needs the lab desktop: the session waits for the operator.
        self.session.submit("step", "eicar_realtime")
        view = self.settle(waiting=True)
        self.assertIn("AegisLab darbalaukio", view["waiting"])
        self.assertIn("Atlikau – tęsti", view["waiting"])
        self.assertNotIn("Enter", view["waiting"])
        # The app shows the VM as running and marks the copy this cycle uses.
        self.assertEqual((view["stage"], view["copy"]), ("desktop", SNAPSHOT))
        self.session.submit("continue")
        view = self.settle()
        result = view["steps"][1]["result"]
        self.assertTrue(result["ok"], result)
        self.assertEqual(result["wait_seconds"], 10)
        self.assertIn("av_control", self.allowed())

    def test_a_record_only_after_copying_does_not_calibrate(self):
        self.trigger = "copy"
        self.session.submit("connect", ("vm-fixture", "lab-fixture"))
        self.settle()
        self.session.submit("step", "register_a")
        self.settle()
        self.session.submit("step", "eicar_realtime")
        self.settle(waiting=True)
        self.session.submit("continue")
        view = self.settle()
        result = view["steps"][1]["result"]
        self.assertFalse(result["ok"])
        self.assertIn("tik nukopijavus", result["summary"])
        self.assertNotIn("av_control", self.allowed())

    def test_rehearsal_phases_open_in_order_and_need_a_ready_lab(self):
        self.session.submit("connect", ("vm-fixture", "lab-fixture"))
        view = self.settle()
        phases = {p["id"]: p for p in view["rehearsal"]["phases"]}
        # A plan names both VM states, so it is not offered before they are registered.
        self.assertFalse(any(p["allowed"] for p in phases.values()))
        with self.assertRaisesRegex(ValueError, "užregistruok būsenas"):
            self.session.submit("rehearsal", "plan")
        register_states(self.panel)
        phases = {p["id"]: p for p in self.session.snapshot()["rehearsal"]["phases"]}
        self.assertEqual([key for key, p in phases.items() if p["allowed"]], ["plan"])
        with self.assertRaisesRegex(ValueError, "iš eilės"):
            self.session.submit("rehearsal", "functionality")
        self.assertFalse(self.session.lab_ready())

    def test_a_finished_run_only_offers_a_new_plan(self):
        run = self.panel / "rehearsals" / "run-20261128T000000-aaaaaa"
        run.mkdir(parents=True)
        for name in ("plan.json", "accounting.json"):
            (run / name).write_text(json.dumps({"expected_comparison": {}}))
        phases = {p["id"]: p for p in research_session.rehearsal_view(self.panel)["phases"]}
        self.assertEqual([key for key, p in phases.items() if p["next"]], ["plan"])

    def test_the_connection_check_needs_the_key_and_never_returns_it(self):
        self.session.transport = service = Service(message("I received it."))
        self.session.submit("connect", ("vm-fixture", "lab-fixture"))
        self.settle()
        with mock.patch.object(claude_api, "sdk_version", return_value="2.16.0"):
            with self.assertRaisesRegex(ValueError, "API raktą"):
                self.session.submit("model_check")
            for bad in ("", "short", None, "has space " + "x" * 20):
                with self.assertRaisesRegex(ValueError, "Netinkamas"):
                    self.session.set_model_key(bad)
            self.session.set_model_key(KEY)
            with self.assertRaisesRegex(ValueError, "išlaidų ribą"):
                self.session.submit("model_check")
            claude_api.save_access(self.panel, MODEL, 5)
            register_states(self.panel)
            with self.assertRaisesRegex(ValueError, "Patikrink ryšį"):
                self.session.submit("rehearsal_api", "plan")
            self.session.submit("model_check")
            view = self.settle()
            self.assertIn("Ryšys patvirtintas", view["history"])
            self.assertEqual((view["model"]["key_loaded"], view["model"]["calls"], view["model"]["missing"]), (True, 1, None))
            self.assertNotIn(KEY, json.dumps(view))
            self.assertEqual(len(service.bodies), 1)
            # No VM step belongs to it.
            self.assertEqual(list((self.panel / "research-lab" / "cycles").glob("*")), [])
        self.session.disconnect()
        self.assertIsNone(self.session.model_key)

    def test_a_rehearsal_is_planned_for_the_real_model_only_when_chosen(self):
        claude_api.save_access(self.panel, MODEL, 5)
        register_states(self.panel)
        claude_api.neutral_check(self.panel, key=KEY, transport=Service(message("I received it.")))
        self.session.submit("connect", ("vm-fixture", "lab-fixture"))
        self.settle()
        with mock.patch.object(claude_api, "sdk_version", return_value="2.16.0"), \
                mock.patch.object(research_session.ResearchSession, "run_rehearsal") as planned:
            with self.assertRaisesRegex(ValueError, "neprieinamas"):
                self.session.submit("rehearsal_api", "model_control")
            self.session.submit("rehearsal", "plan")
            self.settle()
            self.session.submit("rehearsal_api", "plan")
            self.settle()
        self.assertEqual([c.args for c in planned.call_args_list], [("plan", "simulated"), ("plan", "api")])

    def test_cancel_stops_the_step_without_a_result(self):
        self.session.submit("connect", ("vm-fixture", "lab-fixture"))
        self.settle()
        self.session.submit("step", "register_a")
        self.settle()
        self.session.submit("step", "eicar_realtime")
        self.settle(waiting=True)
        with self.assertRaisesRegex(ValueError, "Palauk"):
            self.session.submit("step", "make_f")
        self.session.submit("cancel")
        view = self.settle()
        self.assertIn("atšauktas", view["status"])
        self.assertIsNone(view["steps"][1]["result"])
        with self.assertRaisesRegex(ValueError, "nieko nelaukiama"):
            self.session.submit("continue")

    def test_a_from_the_msvc_copy_is_offered_once_and_then_needs_new_a_checks(self):
        """State A registered again from the MSVC copy: the earlier A checks no longer count."""
        register_states(self.panel)
        record = self.panel / "research-lab" / "states" / "F-MSVC.json"
        value = json.loads(record.read_text())
        record.write_text(json.dumps({**value, "defender": dict(STATE_F), "windows": {"CurrentBuild": "26300", "UBR": 1},
                                      "vmware_tools": {"version": "13.1.5"}}))
        self.vm.snapshots.update({name: dict(self.vm.snapshots[SNAPSHOT]) for name in (TOOLCHAIN, ACTIVE_F)})
        self.session.submit("connect", ("vm-fixture", "lab-fixture"))
        self.settle()
        self.assertIn("register_a_toolchain", self.allowed())
        self.session.submit("step", "register_a_toolchain")
        view = self.settle()
        result = next(s for s in view["steps"] if s["id"] == "register_a_toolchain")["result"]
        self.assertTrue(result["ok"], (result, view["status"]))
        self.assertIn("sutampa su F", result["summary"])
        self.assertEqual(view["states"]["A"]["snapshot"], TOOLCHAIN)
        self.assertNotIn("register_a_toolchain", self.allowed())
        self.assertNotIn("av_control", self.allowed())  # the EICAR calibration must be repeated in the new A
        self.assertTrue((self.panel / "research-lab" / "states" / "A.json").is_file())

    def test_a_guest_in_the_wrong_state_is_shown_as_a_mismatch(self):
        self.state = STATE_F
        self.session.submit("connect", ("vm-fixture", "lab-fixture"))
        self.settle()
        self.session.submit("step", "register_a")
        view = self.settle()
        self.assertIn("Nepavyko", view["status"])
        self.assertFalse(view["steps"][0]["result"]["ok"])
        self.assertEqual(self.allowed(), ["register_a"])


class FusionStartTests(unittest.TestCase):
    def test_only_the_configured_vm_bundle_is_opened(self):
        from unittest import mock
        import tempfile
        with tempfile.TemporaryDirectory() as temp:
            base = Path(temp)
            bundle = base / "Lab.vmwarevm"
            bundle.mkdir()
            for config in ({}, {"vm_bundle": str(base / "missing.vmwarevm")}, {"vm_bundle": str(base)}):
                session = research_session.ResearchSession(base / "panel", config)
                with self.subTest(config=config), self.assertRaisesRegex(ValueError, "bundle is not available"):
                    session.start_vm()
            session = research_session.ResearchSession(base / "panel", {"vm_bundle": str(bundle)})
            with mock.patch("control_panel.open_path") as opened:
                session.start_vm()
            opened.assert_called_once_with(str(bundle))

class OutcomeTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.cycle = Path(self.temp.name) / "cycle-x"
        self.cycle.mkdir()
        write(self.cycle / "cycle.json", {"started_at_utc": "2026-11-28T09:00:00+00:00", "action": "av"})
        write(self.cycle / "report.json", {"status": "NOT_DETECTED", "reasons": ["COMPLETE_NEGATIVE"]})

    def tearDown(self):
        self.temp.cleanup()

    def test_only_a_finished_validated_cycle_counts(self):
        report, error = research_session._outcome(self.cycle)
        self.assertEqual((report, error), (None, "Ciklas nebaigtas"))
        write(self.cycle / "finished.json", {"report_sha256": hashlib.sha256(
            (self.cycle / "report.json").read_bytes()).hexdigest()})
        self.assertEqual(research_session._outcome(self.cycle)[0]["status"], "NOT_DETECTED")
        # A rejected report: the error wins even when a report and a finish record exist.
        write(self.cycle / "error-1.json", {"message": "AV report does not match"})
        result = research_session.judge("av_control", self.cycle, *research_session._outcome(self.cycle), {})
        self.assertEqual((result["ok"], result["summary"]), (False, "AV report does not match"))

    def test_a_changed_report_does_not_count(self):
        write(self.cycle / "finished.json", {"report_sha256": "0" * 64})
        self.assertEqual(research_session._outcome(self.cycle), (None, "Ataskaita pasikeitė po patvirtinimo"))

    def test_restore_status_is_shown_separately(self):
        self.assertEqual(research_session.restore_status(self.cycle), "NOT_REVERTED")
        write(self.cycle / "reverted.json", {"snapshot": "Aegis-StateF-" + "8" * 16})
        self.assertEqual(research_session.restore_status(self.cycle), "PENDING")
        # A proof from a boot of another snapshot does not verify this revert.
        write(self.cycle / "restored.json", {"booted_snapshot": SNAPSHOT, "vm_restore_verified": True})
        self.assertEqual(research_session.restore_status(self.cycle), "PENDING")
        write(self.cycle / "restored-1.json", {"booted_snapshot": "Aegis-StateF-" + "8" * 16,
                                               "vm_restore_verified": True})
        self.assertEqual(research_session.restore_status(self.cycle), "VERIFIED")

    def test_a_rejected_registration_is_never_shown_as_a_match(self):
        report = {"kind": "lab_probe", "state": "A", "defender": {}, "windows": {}}
        states = {"A": {"probe_cycle": "cycle-other", "snapshot": SNAPSHOT}, "F": None}
        self.assertFalse(research_session.judge("register_a", self.cycle, report, None, states)["ok"])
        self.assertFalse(research_session.judge("register_a", self.cycle, None, "Network adapters", states)["ok"])
        states["A"]["probe_cycle"] = self.cycle.name
        self.assertTrue(research_session.judge("register_a", self.cycle, report, None, states)["ok"])

    def test_a_rehearsal_cycle_does_not_replace_a_standalone_control(self):
        panel = Path(self.temp.name) / "panel"
        register_states(panel, SNAPSHOT)
        cycles = panel / "research-lab" / "cycles"
        for action, step, request in (
            ("av", "av_control", {"run_id": "run-rehearsal"}),
            ("yara", "yara_control", {"run_id": "run-rehearsal"}),
            ("functionality", "functionality_control",
             {"run_id": "lab-old", "card": {"card_id": "rehearsal-baseline-program"}}),
        ):
            with self.subTest(action=action):
                standalone = cycles / ("cycle-control-" + action)
                rehearsal = cycles / ("cycle-rehearsal-" + action)
                place = {"state": "A", "snapshot": SNAPSHOT} if action == "av" else {"state": "F", "snapshot": ACTIVE_F}
                write(standalone / "cycle.json", {"action": action, "started_at_utc": "2026-11-28T10:00:00Z", **place})
                write(rehearsal / "cycle.json", {"action": action, "started_at_utc": "2026-11-28T11:00:00Z", **place})
                write(rehearsal / "request.json", request)
                _, results = research_session.step_results(panel)
                self.assertEqual(standalone.name, results[step]["cycle"])


    def test_registration_from_the_msvc_copy_replaces_the_plain_registration(self):
        rows = {row["id"]: row for row in research_session.step_rows({"register_a_toolchain": {"ok": True}})}
        self.assertEqual("register_a_toolchain", rows["register_a"]["superseded_by"])
        self.assertIsNone(rows["register_a_toolchain"]["superseded_by"])
        rows = {row["id"]: row for row in research_session.step_rows({"register_a_toolchain": {"ok": False}})}
        self.assertIsNone(rows["register_a"]["superseded_by"])
        self.assertEqual([s["id"] for s in research_session.STEPS], [r["id"] for r in research_session.step_rows({})])

    def test_results_of_an_earlier_state_f_are_not_shown_as_current(self):
        panel = Path(self.temp.name) / "panel"
        root = panel / "research-lab"
        old = "Aegis-StateF-" + "8" * 16
        write(root / "states" / "F.json", {"state": "F", "snapshot": old})
        write(root / "cycles" / "cycle-old" / "cycle.json",
              {"action": "eicar_custom", "started_at_utc": "2026-11-28T10:00:00Z", "state": "F", "snapshot": old})
        write(root / "builds" / "build-old" / "expected.json",
              {"written_at_utc": "2026-11-29T10:00:00+00:00", "snapshot": TOOLCHAIN})
        states, results = research_session.step_results(panel)
        self.assertEqual((states, results), ({"A": None, "F": None}, {}))
        register_states(panel, SNAPSHOT)
        states, results = research_session.step_results(panel)
        self.assertEqual(states["F"]["snapshot"], ACTIVE_F)
        self.assertNotIn("eicar_custom", results)
        self.assertNotIn("build_control", results)
        write(root / "cycles" / "cycle-new" / "cycle.json",
              {"action": "eicar_custom", "started_at_utc": "2026-11-27T10:00:00Z", "state": "F", "snapshot": ACTIVE_F})
        self.assertEqual(research_session.step_results(panel)[1]["eicar_custom"]["cycle"], "cycle-new")

    def test_making_f_is_shown_from_its_own_probe_not_the_base_copys(self):
        panel = Path(self.temp.name) / "panel"
        register_states(panel, SNAPSHOT)
        for name, state, at in (("cycle-base", "A", "12:00"), ("cycle-F-MSVC", "F", "12:05")):
            write(panel / "research-lab" / "cycles" / name / "cycle.json",
                  {"action": "probe", "started_at_utc": "2026-12-03T" + at + ":00Z", "state": state, "snapshot": TOOLCHAIN})
        (panel / "research-lab" / "states" / "F-MSVC.json").unlink()
        self.assertEqual(research_session.step_results(panel)[1]["make_f"]["cycle"], "cycle-F-MSVC")
        (panel / "research-lab" / "states" / "A.json").unlink()
        self.assertNotIn("register_a", research_session.step_results(panel)[1])


class BackendTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        base = Path(self.temp.name)
        self.status = base / "lab.json"
        self.status.write_text("{}")
        self.bridge = DesktopBackend(base / "panel", self.status)

    def tearDown(self):
        self.temp.cleanup()

    def test_overview_and_guards(self):
        view = self.bridge.dispatch("refresh", {})["research"]
        self.assertFalse(view["session_open"])
        self.assertEqual([s["id"] for s in view["steps"]], research_session.STEP_IDS)
        self.assertFalse(any(s["allowed"] for s in view["steps"]))
        with self.assertRaisesRegex(ValueError, "prisijunk"):
            self.bridge.dispatch("research_action", {"action": "step", "step": "register_a"})
        self.bridge.lab = SimpleNamespace(busy=False)
        with self.assertRaisesRegex(ValueError, "kontrolių laboratorijos"):
            self.bridge.dispatch("research_connect", {"vm_credential": "x", "lab_credential": "y"})
        self.bridge.lab = None
        self.bridge.research = SimpleNamespace(busy=False)
        with self.assertRaisesRegex(ValueError, "tyrimo laboratorijos"):
            self.bridge.dispatch("lab_connect", {"vm_credential": "x", "lab_credential": "y"})
        self.bridge.research = None
        with self.assertRaisesRegex(ValueError, "Neatpažintas"):
            self.bridge.research = SimpleNamespace(busy=False, submit=lambda *a: None, snapshot=lambda: {})
            self.bridge.dispatch("research_action", {"action": "run_anything"})

    def test_model_access_is_saved_and_the_key_is_passed_on_without_an_echo(self):
        view = self.bridge.dispatch("model_access", {"model": MODEL, "limit_usd": 5})
        self.assertEqual(view["model"]["access"]["model"], MODEL)
        with self.assertRaisesRegex(ValueError, "palaikomų"):
            self.bridge.dispatch("model_access", {"model": "claude-unknown", "limit_usd": 5})
        with self.assertRaisesRegex(ValueError, "prisijunk"):
            self.bridge.dispatch("model_key", {"api_key": KEY})
        self.bridge.research = session = research_session.ResearchSession(self.bridge.workspace.root, {})
        self.addCleanup(session.disconnect)
        arguments = {"api_key": KEY}
        view = self.bridge.dispatch("model_key", arguments)
        self.assertTrue(view["model"]["key_loaded"])
        self.assertNotIn(KEY, json.dumps([view, arguments]))
        with self.assertRaisesRegex(ValueError, "nebelaukia"):
            self.bridge.dispatch("research_action", {"action": "approve", "sha256": "a" * 64})


if __name__ == "__main__":
    unittest.main()
