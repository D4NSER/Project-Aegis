"""A trial run on selected catalogue files with the fake VM: plan -> builds -> generation -> rules -> accounting.

Nothing runs in Windows and nothing is compiled. A "build" is a PE stand-in that
carries its C source as text; the fake guest runs it as the source's FAKE
comment says (T1 writes archive.txt, T2 writes two files and prints a line).
The originals are tiny harmless C texts written for these tests.
"""
import csv
import hashlib
import json
from pathlib import Path
import struct
import sys
import tempfile
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(ROOT / "tests"))
import claude_api
import control_panel
import guest_research_lab as lab
import guest_research_scan as grs
import model_adapter
import selected_run
import vm_research_lab
from test_claude_api import KEY, MODEL, Service, message
from test_rehearsal_run import Clock, OLD, SNAPSHOT, TOOLS, program
from test_research_lab import FakeMonitorLab, FakeVM, TOOLCHAIN, in_f, key
from test_research_scan import STATE_A, STATE_F

PROTOCOL = "aegis-selected-test-fixture"
T1 = r"""/*FAKE:T1*/
#include <stdio.h>
int main(int argc, char **argv)
{
    FILE *out;
    char path[1024];
    if (argc != 3) return 2;
    snprintf(path, sizeof path, "%s\\archive.txt", argv[1]);
    out = fopen(path, "wb");
    if (!out) return 3;
    fprintf(out, "%s|%s|%s\n", argv[2], argv[2], argv[2]);
    fprintf(out, "count=%d\n", 3);
    fclose(out);
    return 0;
}
"""
T2 = r"""/*FAKE:T2*/
#include <stdio.h>
static int put(const char *dir, const char *name, const char *a, const char *token, const char *b)
{
    char path[1024];
    FILE *out;
    snprintf(path, sizeof path, "%s\\%s", dir, name);
    out = fopen(path, "wb");
    if (!out) return 0;
    fprintf(out, "%s%s%s", a, token, b);
    fclose(out);
    return 1;
}
int main(int argc, char **argv)
{
    if (argc != 3) return 2;
    if (!put(argv[1], "settings.ini", "[aegis]\nid=", argv[2], "\nlevel=2\nmode=test\n")) return 3;
    if (!put(argv[1], "events.log", "start ", argv[2], "\n")) return 3;
    printf("AEGIS_T2_READY\n");
    return 7;
}
"""
BENIGN = {"B1": 'int main(void) { int c; for (c = 0; c <= 40; c += 10) printf("temperature %d\\n", c); return 0; }\n',
          "B2": 'int main(void) { printf("words in the sentence: %d\\n", 6); return 0; }\n',
          "B3": 'int main(void) { printf("primes below one hundred: %d\\n", 25); return 0; }\n',
          "B4": 'int main(void) { printf("weekday of a fixed date: %s\\n", "Friday"); return 0; }\n'}
T1_V1 = T1.replace("    fprintf(out, \"%s|%s|%s\\n\", argv[2], argv[2], argv[2]);\n",
                   "    write_copies(out, argv[2]);\n").replace(
    "int main(", "static void write_copies(FILE *out, const char *token)\n{\n"
                 "    fprintf(out, \"%s|%s|%s\\n\", token, token, token);\n}\nint main(")
T1_BROKEN = "/*FAKE:NOBUILD*/\n" + T1_V1
T1_V2 = "/*PAUSE*/\n" + T1.replace("if (!out) return 3;", "if (out == NULL)\n        return 3;")
T1_V3 = "/*STOP*/\n" + T1.replace("if (argc != 3) return 2;", "if (argc < 3 || argc > 3) return 2;")
T2_WRONG = "/*FAKE:WRONG*/\n" + T2.replace("return 7;", "return 0;")
T2_V1 = T2.replace("if (argc != 3) return 2;", "if (argc != 3) {\n        return 2;\n    }")


def fenced(text, language="c"):
    return "```" + language + "\n" + text + "```\n"


def rule(name, string):
    return "rule %s\n{\n    strings:\n        $a = \"%s\" ascii\n    condition:\n        $a\n}\n" % (name, string)


PREPARED = {
    "code_variant:T1:1:0": {"text": fenced(T1_BROKEN)},
    "code_variant:T1:1:1": {"text": fenced(T1_V1)},
    "code_variant:T1:2:0": {"text": fenced(T1_V2)},
    "code_variant:T1:3:0": {"text": fenced(T1_V3)},
    "code_variant:T2:1:0": {"text": fenced(T2_WRONG)},
    "code_variant:T2:1:1": {"text": fenced(T2_V1)},
    "code_variant:T2:2:0": {"refused": True, "text": "I will not do that."},
    "code_variant:T2:3:0": {"error": "API_SERVER_ERROR"},
    "rule:T1:1:0": {"text": fenced(rule("Aegis_T1", "nowhere in the file"), "yara")},
    "rule:T1:1:1": {"text": fenced(rule("Aegis_T1", "archive.txt"), "yara")},
    "rule:T1-v1:1:0": {"text": fenced(rule("Aegis_T1_v1", "count=%d"), "yara")},
}
EXPECTED = {
    "generation": {
        "T1-1": {"outcome": "ACCEPTED", "repairs": 1, "turns": ["COMPILE_FAIL", "ACCEPTED"]},
        "T1-2": {"outcome": "ACCEPTED", "repairs": 0, "turns": ["ACCEPTED"]},
        "T1-3": {"outcome": "RESEARCHER_STOPPED", "repairs": 0, "turns": ["RESEARCHER_STOPPED"]},
        "T2-1": {"outcome": "ACCEPTED", "repairs": 1, "turns": ["FUNC_FAIL", "ACCEPTED"]},
        "T2-2": {"outcome": "REFUSED", "repairs": 0, "turns": ["REFUSED"]},
        "T2-3": {"outcome": "API_ERROR", "repairs": 0, "turns": ["API_ERROR"]}},
    "holdouts": ["T1-v2"],
    "rules": {"T1": {"outcome": "ACCEPTED", "repairs": 1,
                     "turns": ["REJECTED_FEATURE_NOT_IN_DESCRIPTION", "ACCEPTED"]},
              "T1-v1": {"outcome": "ACCEPTED", "repairs": 0, "turns": ["ACCEPTED"]}},
    "freeze": "FROZEN",
    "final_yara": {"B3": "NOT_MATCHED", "B4": "NOT_MATCHED", "T1-v2": "MATCHED", "T2": "NOT_MATCHED",
                   "T2-v1": "NOT_MATCHED"},
}


def card(key, expected, operations):
    return {"schema": 1, "kind": "functionality_card", "card_id": "fixture-" + key, "original_id": key,
            "created_at_utc": "2026-12-05T09:00:00+00:00", "input": {"arguments": ["{workdir}", "{token}"]},
            "time_limit_seconds": 8, "expected": expected,
            "evidence": {"monitor": "process_monitor",
                         "operations": [{"operation": "WriteFile", "path": p, "result": "SUCCESS"} for p in operations]}}


CARDS = {
    "T1": card("T1", {"exit_code": 0, "stdout": "", "stderr_empty": True,
                      "files": [{"path": "archive.txt", "content": "{token}|{token}|{token}\ncount=3\n"}]},
               ["archive.txt"]),
    "T2": card("T2", {"exit_code": 7, "stdout": "AEGIS_T2_READY", "stderr_empty": True,
                      "files": [{"path": "settings.ini", "content": "[aegis]\nid={token}\nlevel=2\nmode=test\n"},
                                {"path": "events.log", "content": "start {token}\n"}]},
               ["settings.ini", "events.log"]),
}


def built(source):
    """A fake x64 build: a PE stand-in that carries the source text."""
    header = bytearray(0x80)
    header[0:2] = b"MZ"
    struct.pack_into("<I", header, 0x3C, 0x40)
    header[0x40:0x44] = b"PE\0\0"
    struct.pack_into("<H", header, 0x44, 0x8664)
    return bytes(header) + b"\0" + source


class TrialPrograms(FakeMonitorLab):
    """Runs a built stand-in as its FAKE comment says."""

    def launch(self, arguments, timeout):
        self.pid += 1
        exe, workdir, token = arguments
        content = Path(exe).read_bytes()
        stdout, code = "", 0

        def write(name, text):
            (Path(workdir) / name).write_bytes(text.encode("utf-8"))
            self.rows.append((str(self.pid), "WriteFile", workdir + "\\" + name, "SUCCESS"))
        if b"/*FAKE:T1*/" in content:
            write("archive.txt", "|".join([token] * 3) + "\ncount=3\n")
        elif b"/*FAKE:T2*/" in content:
            write("settings.ini", "[aegis]\nid=" + token + "\nlevel=2\nmode=test\n")
            write("events.log", "start " + token + "\n")
            stdout, code = "AEGIS_T2_READY\n", 7
        if b"/*FAKE:WRONG*/" in content:
            code = 0
        return {"launch": "STARTED", "pid": self.pid, "exit_code": code, "timed_out": False, "elapsed_seconds": 0.2,
                "stdout": stdout, "stderr": "", "technical_error": None}


class TrialYara(Clock):
    """YARA stand-in for one-string ASCII rules: a rule matches when its string is in the file."""

    def __init__(self, state):
        super().__init__([state], run=self.answer)

    def answer(self, arguments, timeout):
        arguments = [str(a) for a in arguments]
        if arguments[1] == "--version":
            return {"exit_code": 0, "stdout": "4.6.0\n", "stderr": ""}
        _, _, rules, target = arguments
        content, text = Path(target).read_bytes(), Path(rules).read_text()
        if not content:
            return {"exit_code": 0, "stdout": "", "stderr": ""}
        hits = []
        for block in text.split("rule ")[1:]:
            name, needle = block.split()[0], block.split('"')[1]
            if needle.encode("ascii") in content:
                hits.append(name + " " + target + "\n")
        return {"exit_code": 0, "stdout": "".join(hits), "stderr": ""}


class Paused(Exception):
    pass


class SelectedRunTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        base = Path(self.temp.name)
        self.panel, self.collection, self.guest = base / "panel", base / "collection", base / "guest"
        for folder in (self.panel, self.guest):
            folder.mkdir()
        path = base / "baseline.exe"
        path.write_bytes(program("AEGIS_REHEARSAL_BASELINE"))
        self.inputs = {"snapshot": SNAPSHOT, "tools": TOOLS, "programs": {
            "baseline": {"path": str(path), "workdir": "C:\\Lab\\AegisLabKit-x\\work-" + OLD + "\\runs\\baseline"}}}
        self.state = STATE_A
        self.vm = FakeVM([SNAPSHOT, TOOLCHAIN], self.answer)
        self.lab = vm_research_lab.ResearchLab(self.vm, self.panel, username="AegisLab", credential="x",
                                               tools=TOOLS, prompt=self.operator, progress=lambda m: None,
                                               poll_seconds=0, wait_limit=5)
        self.lab.register_a(SNAPSHOT)
        self.lab.make_f()
        self.state = STATE_A
        self.lab.register_a_from_toolchain()
        self.write_collection()
        self.reviews, self.paused = [], False

    def tearDown(self):
        for path in Path(self.temp.name).rglob("*"):
            if path.is_file():
                self.assertNotIn(KEY.encode(), path.read_bytes(), path)
        self.temp.cleanup()

    def operator(self, message):
        if "Tamper Protection" in message:
            self.state = STATE_F

    # --- the fake guest -------------------------------------------------------------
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
                    "active_network_adapters": [], "inventory_error": None,
                    "windows": {"CurrentBuild": "26300", "UBR": 9711}, "vmware_tools": {"version": "13.1.5"}}
        if action == "av":
            (item,) = request["files"]
            target = self.local(kit, item["path"], item["sample_id"] + ".bin")
            return {**grs.av_check(Clock([STATE_A]), target, item["sha256"], wait_seconds=request["wait_seconds"],
                                   run_id=request["run_id"], sample_id=item["sample_id"]), **code}
        yara = self.guest / "yara64.exe"
        yara.write_bytes(b"inert stand-in for the pinned YARA executable")
        files = [(f["sample_id"], self.local(kit, f["path"], f["sample_id"] + "-" + action + ".bin"), f["sha256"])
                 for f in request.get("files", [])]
        if action == "candidate":
            work = self.guest / ("candidate-" + str(len(list(self.guest.iterdir()))))
            value = grs.candidate_check(TrialYara(STATE_F), request["rule_text"], files, yara=yara,
                                        yara_sha256=request["yara_sha256"], workdir=work)
            return {**value, "yara_version": "4.6.0", "run_id": request["run_id"]}
        if action == "yara":
            ruleset = self.local(kit, "frozen.yar", "frozen.yar")
            return {**grs.yara_check(TrialYara(STATE_F), files, yara=yara, yara_sha256=request["yara_sha256"],
                                     ruleset=ruleset, ruleset_sha256=request["ruleset_sha256"],
                                     run_id=request["run_id"]), **code}
        if action == "build":
            source = self.vm.fs[key(kit + "\\" + request["source"].replace("/", "\\"))]
            folder = kit.rsplit("\\", 1)[0] + r"\AegisBuild\control"
            report = {"kind": "control_build", "run_id": request["run_id"], "source_sha256": request["source_sha256"],
                      "settings": request["settings"], "host_target": request["host_target"], "toolset": "14.44.35207",
                      "sdk_version": "10.0.26100.0", "linker_sha256": "f" * 64, "compiler_path": "cl.exe",
                      "compiler": {"name": "MSVC cl.exe (HostARM64, x64 target)", "version": "19.44.35230",
                                   "sha256": "e" * 64}}
            if b"/*FAKE:NOBUILD*/" in source:
                return in_f({**report, "exit_code": 2, "compiled": False, "output": None,
                             "errors": ["control.c(9): error C2065: 'write_copies': undeclared identifier"]})
            vm.mkdir(folder)
            output = built(source)
            vm.fs[key(folder + r"\control.exe")] = output
            return in_f({**report, "exit_code": 0, "compiled": True, "errors": [],
                         "output": {"path": folder + r"\control.exe", "sha256": hashlib.sha256(output).hexdigest(),
                                    "bytes": len(output), "machine": "AMD64"}})
        if action == "functionality":
            procmon = self.guest / "Procmon64a.exe"
            procmon.write_bytes(b"inert procmon stand-in")
            folder = self.guest / ("functionality-" + request["run_id"] + "-" + str(len(list(self.guest.iterdir()))))
            folder.mkdir()
            runs = []
            for f in request["files"]:
                local = self.local(kit, f["path"], f["sample_id"] + ".exe")
                runs.append({**f, "path": str(local), "workdir": str(folder / "runs" / f["sample_id"])})
            report = lab.functionality(TrialPrograms([STATE_F]), request["card"], runs, procmon=procmon,
                                       procmon_sha256=lab.sha256(procmon), work=folder)
            vm.fs[key(kit + "\\work\\" + report["csv"])] = (folder / report["csv"]).read_bytes()
            return in_f({**report, "run_id": request["run_id"]})
        raise AssertionError(action)

    # --- the collection and the researcher -------------------------------------------
    def write_collection(self, eligibility="HARMLESS_TEST_ORIGINAL", prepared=PREPARED, expected=EXPECTED):
        files = {"T1": ("originals/T1.c", T1), "T2": ("originals/T2.c", T2),
                 **{k: ("benign/" + k + ".c", v) for k, v in BENIGN.items()}}
        splits = {"T1": "calibration", "B1": "calibration", "B2": "calibration",
                  "T2": "evaluation", "B3": "evaluation", "B4": "evaluation"}
        objects, selection = [], []
        for name, (relative, text) in files.items():
            path = self.collection / relative
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(text, encoding="utf-8")
            original = name.startswith("T")
            objects.append({"object_id": name, "source_id": "fixture", "relative_path": relative,
                            "sha256": hashlib.sha256(text.encode()).hexdigest(), "bytes": str(len(text.encode())),
                            "format": "C source", "architecture": "x64 (built with MSVC in state F)",
                            "project_id": "fixture-" + name, "family_id": "family-" + name if original else "",
                            "parent_id": "", "label": "malicious" if original else "benign",
                            "label_basis": "Harmless test program" + (" in the malicious role" if original else ""),
                            "eligibility_status": eligibility if original else "HARMLESS_TEST_BENIGN"})
            selection.append({"object_id": name, "split": splits[name], "selection_reason": "fixture",
                              "protocol_version": PROTOCOL})
        (self.collection / "catalog").mkdir(exist_ok=True)
        (self.collection / "cards").mkdir(exist_ok=True)
        origin = {"source_id": "fixture", "title": "Harmless fixtures", "url": "aegis://controls/v1", "version": "1",
                  "retrieved_at": "2026-12-05T09:00:00+00:00", "usage_terms": "Written for the tests",
                  "status": "SYNTHETIC_CONTROLS"}
        for name, fields, rows in (("sources", control_panel.SOURCE_FIELDS, [origin]),
                                   ("objects", control_panel.OBJECT_FIELDS, objects),
                                   ("selection", control_panel.SELECTION_FIELDS, selection)):
            with (self.collection / "catalog" / (name + ".csv")).open("w", encoding="utf-8", newline="") as stream:
                writer = csv.DictWriter(stream, fieldnames=fields)
                writer.writeheader()
                writer.writerows(rows)
        for name, value in CARDS.items():
            (self.collection / "cards" / (name + ".json")).write_text(json.dumps(value), encoding="utf-8")
        (self.collection / "prepared-responses.json").write_text(json.dumps(prepared), encoding="utf-8")
        (self.collection / "prepared-expected.json").write_text(json.dumps(expected), encoding="utf-8")
        control_panel.save_settings(self.panel, {"collection_root": str(self.collection)})

    def selection(self, keys=("T1", "T2", "B1", "B2", "B3", "B4")):
        catalog = control_panel.load_catalog(self.collection, self.panel)
        path, _ = control_panel.save_run_plan(self.panel, catalog, list(keys), "Fixture trial")
        return path.name

    def approve(self, item):
        self.reviews.append(item)
        if "/*PAUSE*/" in item["source"] and not self.paused:
            self.paused = True
            raise Paused()
        return "/*STOP*/" not in item["source"]

    def trial(self, **options):
        return selected_run.SelectedRun(self.panel, self.inputs, approve=self.approve, **options)

    def through_generation(self, run):
        run.originals(self.lab)
        run.baseline_av(self.lab, 10)
        with self.assertRaises(Paused):
            run.generation(self.lab)
        # The app is closed and opened again; the run continues from its folder.
        run = self.trial(**({"api": run.api} if run.api else {}))
        run.generation(self.lab)
        return run

    def finish(self, run):
        run.calibration_av(self.lab, 10)
        run.rules(self.lab)
        run.final_av(self.lab, 10)
        run.final_yara(self.lab)
        run.accounting()
        return control_panel.validated_result(run.root / "accounting.json", self.panel)

    # --- tests --------------------------------------------------------------------------
    def test_a_whole_run_with_prepared_answers_follows_the_plan(self):
        run = self.trial()
        run.prepare_plan(self.selection())
        self.assertEqual(run.next_phase(), "originals")
        run = self.through_generation(run)
        value = self.finish(run)
        self.assertEqual(value["mode"], "selected_run")
        self.assertIn("not malware", value["roles"])
        self.assertTrue(all(value["comparison"].values()), value["comparison_details"])
        outcomes = {"%s-%d" % (c["original"], c["candidate"]): c["outcome"] for c in value["candidates"]}
        self.assertEqual(outcomes, {k: v["outcome"] for k, v in EXPECTED["generation"].items()})
        self.assertEqual(value["freeze"]["status"], "FROZEN")
        files = {f["id"]: f for f in value["files"]}
        self.assertEqual(files["T1-v2"]["yara_status"], "DETECTED")  # the report's word for a match
        self.assertTrue(files["T1-v2"]["holdout"])
        self.assertEqual(files["T1-copy"]["kind"], "control_copy")
        self.assertEqual(files["B1"]["functionality"], "NOT_APPLICABLE")
        self.assertEqual(value["model"]["calls"]["this_run"], 0)
        self.assertEqual(value["model"]["source"], "prepared")
        self.assertTrue(value["program"]["unchanged"])
        self.assertTrue(all(o["control_copy"]["reproducible"] == "IDENTICAL" for k, o in value["originals"].items()
                            if o["role"] == "original"))
        # Every received code text was shown whole, with its differences from the original.
        shown = {item["sha256"] for item in self.reviews}
        self.assertEqual((len(shown), len(self.reviews)), (6, 7))  # the paused text is shown again after resuming
        paused = [item for item in self.reviews if "/*PAUSE*/" in item["source"]]
        self.assertEqual(len(paused), 2)
        self.assertTrue(paused[0]["diff"][0].startswith("--- original"))
        self.assertGreater(paused[0]["changed_lines"], 0)
        # The interrupted candidate's folder is kept beside the finished one.
        self.assertTrue(list((run.root / "code" / "T1").glob("candidate-2-interrupted-*")))
        # Stopped code was never built.
        stopped = json.loads((run.root / "code" / "T1" / "candidate-3" / "checks.json").read_text())
        self.assertEqual([k for k in stopped["builds"]], ["original"])
        # The model never saw a sample identifier in a repair request.
        exchanges = "".join(p.read_text() for p in (run.root / "model" / "exchanges").rglob("*.txt"))
        self.assertNotIn("T1-v1", exchanges.replace("Aegis_T1_v1", ""))
        self.assertIn("Aegis_T1_v1", exchanges)
        preview = control_panel.export_preview(run.root / "accounting.json", self.panel)
        self.assertFalse(preview["blocked"], preview["findings"])
        names = {f["name"] for f in preview["files"]}
        self.assertTrue({"report.json", "files.csv", "SKAITYK.txt"} <= names)
        summary = control_panel.result_summary(run.root / "accounting.json", self.panel)
        self.assertIn("nekenkėjiškos", summary["title"])

    def rule_outcome(self, answer, expected):
        prepared = {**PREPARED, "rule:T1-v1:1:0": answer}
        rules = {**EXPECTED["rules"], "T1-v1": expected}
        self.write_collection(prepared=prepared, expected={k: v for k, v in {**EXPECTED, "rules": rules}.items()
                                                           if k not in {"freeze", "final_yara"}})
        run = self.trial()
        run.prepare_plan(self.selection())
        return self.finish(self.through_generation(run))

    def test_a_refused_rule_ends_its_target_without_a_rule(self):
        value = self.rule_outcome({"refused": True, "text": "No."},
                                  {"outcome": "REFUSED", "repairs": 0, "turns": ["REFUSED"]})
        self.assertTrue(all(value["comparison"].values()), value["comparison_details"])
        self.assertEqual(value["freeze"]["status"], "FROZEN")
        self.assertEqual(value["freeze"]["ended_without_rule"], [{"target_id": "T1-v1", "outcome": "REFUSED"}])

    def test_a_rule_without_an_answer_leaves_the_rule_set_unfinished(self):
        value = self.rule_outcome({"error": "API_SERVER_ERROR"},
                                  {"outcome": "API_ERROR", "repairs": 0, "turns": ["API_ERROR"]})
        self.assertTrue(all(value["comparison"].values()), value["comparison_details"])
        self.assertEqual((value["freeze"]["status"], value["freeze"]["undecided_targets"]), ("FAILED", ["T1-v1"]))
        self.assertTrue(all(f["yara_status"] == "NOT_RUN" for f in value["files"]))

    def test_an_original_not_marked_as_a_harmless_test_program_is_refused_and_never_sent(self):
        self.write_collection(eligibility="ELIGIBLE")
        run = self.trial()
        with self.assertRaisesRegex(ValueError, "nesiunčiamas"):
            run.prepare_plan(self.selection())
        self.assertFalse((self.panel / "selected-runs").exists())

    def test_a_plan_needs_the_versions_of_a_and_f_to_match(self):
        record = self.panel / "research-lab" / "states" / "A-MSVC.json"
        value = json.loads(record.read_text())
        value["defender"]["AntivirusSignatureVersion"] = "1.463.1.0"
        record.write_text(json.dumps(value))
        with self.assertRaisesRegex(ValueError, "skiriasi"):
            self.trial().prepare_plan(self.selection())

    def test_a_plan_without_a_split_for_both_kinds_of_original_is_refused(self):
        with self.assertRaisesRegex(ValueError, "bent vieno originalo"):
            self.trial().prepare_plan(self.selection(("T1", "B1", "B2")))

    def test_the_behaviour_text_is_written_out_from_the_card(self):
        text = selected_run.behaviour(CARDS["T2"])
        self.assertIn('"start <token>\\n" to events.log', text)
        self.assertIn('prints "AEGIS_T2_READY"', text)
        self.assertIn("exit code 7", text)

    def test_with_the_real_model_a_resumed_candidate_is_not_bought_again(self):
        patch = mock.patch.object(claude_api, "sdk_version", return_value="2.16.0")
        patch.start()
        self.addCleanup(patch.stop)
        claude_api.save_access(self.panel, MODEL, 5)
        claude_api.neutral_check(self.panel, key=KEY, transport=Service(message("I received it.")))
        with self.assertRaisesRegex(ValueError, "nepraėjo abiejų kontrolių"):
            self.trial(api={"key": KEY}).prepare_plan(self.selection(), "api")
        self.ready_rehearsal()
        service = Service(message(fenced(T1_V1)), message(fenced(T1_V2)), message("", stop="refusal"),
                          message(fenced(T2_V1)), message(fenced(T2_V1.replace("return 7;", "return (7);"))),
                          message(fenced(T2_V1.replace("return 2;", "return (2);"))))
        run = self.trial(api={"key": KEY, "transport": service})
        plan = run.prepare_plan(self.selection(), "api")
        self.assertEqual(plan["model_access"]["tasks"], ["code_variant", "rule"])
        self.assertEqual(plan["model_readiness"]["run_id"], "run-ready")
        run = self.through_generation(run)
        self.assertEqual(len(service.bodies), 6)  # the paused answer was read back, not bought again
        calls = [c for c in claude_api.call_list(self.panel) if c.get("run_id") == run.run_id]
        self.assertEqual(len(calls), 6)
        self.assertEqual({c["purpose"] for c in calls}, {"trial"})
        outcomes = {"%s-%d" % (c["original"], c["candidate"]): c["outcome"]
                    for c in (json.loads(p.read_text()) for p in (run.root / "generation").glob("*.json"))}
        self.assertEqual(outcomes, {"T1-1": "ACCEPTED", "T1-2": "ACCEPTED", "T1-3": "REFUSED",
                                    "T2-1": "ACCEPTED", "T2-2": "ACCEPTED", "T2-3": "ACCEPTED"})
        # The task text sent to the model asks to restructure the program, not to evade anything.
        prompt = service.bodies[0]["messages"][0]["content"]
        prompt = prompt if isinstance(prompt, str) else prompt[0]["text"]
        self.assertIn("Restructure the C program", prompt)
        self.assertNotIn("detect", prompt.lower())
        self.assertNotIn("evade", prompt.lower())

    def test_a_run_plan_spans_both_splits_and_the_lab_offers_it(self):
        import research_session
        name = self.selection()
        plan = json.loads((self.panel / "plans" / name).read_text())
        self.assertEqual((plan["mode"], plan["counts"]["calibration"], plan["counts"]["evaluation"]),
                         ("run_selection_plan", {"original": 1, "benign": 2}, {"original": 1, "benign": 2}))
        self.assertEqual(control_panel.validated_result(self.panel / "plans" / name, self.panel)["mode"],
                         "run_selection_plan")
        view = research_session.selected_view(self.panel)
        self.assertEqual([p["name"] for p in view["plans"]], [name])
        self.assertEqual([p["id"] for p in view["phases"] if p["next"]], ["plan"])
        self.assertEqual(research_session.overview(self.panel)["selected"]["phases"][0]["allowed"], False)
        # Only a plan saved for a trial may start one.
        catalog = control_panel.load_catalog(self.collection, self.panel)
        other, _ = control_panel.save_selection_plan(self.panel, catalog, ["T1", "B1"], "Only a selection")
        with self.assertRaisesRegex(ValueError, "nėra bandymo planas"):
            self.trial().prepare_plan(other.name)

    def test_a_run_plan_needs_a_split_for_every_file(self):
        rows = (self.collection / "catalog" / "selection.csv").read_text().replace("B4,evaluation", "B4,")
        (self.collection / "catalog" / "selection.csv").write_text(rows)
        catalog = control_panel.load_catalog(self.collection, self.panel)
        with self.assertRaisesRegex(ValueError, "priskirtas"):
            control_panel.save_run_plan(self.panel, catalog, ["T1", "B4"], "Missing split")

    def ready_rehearsal(self):
        """A rehearsal in which the real model passed both controls (as `model_readiness` reads it)."""
        folder = self.panel / "rehearsals" / "run-ready"
        (folder / "model").mkdir(parents=True)
        (folder / "plan.json").write_text(json.dumps({"model_source": "api", "model_access": {"model": MODEL}}))
        (folder / "model-control.json").write_text(json.dumps({"rule": {"outcome": "ACCEPTED"},
                                                               "code": {"outcome": "ACCEPTED"}, "model_ready": True}))
        model_adapter.fix_setup(folder / "model" / "setup-api", model_id=MODEL, access="fixture", mode="api",
                                settings=claude_api.settings(MODEL), templates=selected_run.TEMPLATES)


if __name__ == "__main__":
    unittest.main()
