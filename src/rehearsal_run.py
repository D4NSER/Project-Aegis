"""One laboratory rehearsal run: frozen plan -> guarded checks -> one report series -> accounting.

The run uses harmless stand-ins made from the two rehearsal programs: each
copy carries its own embedded work-directory token, so every file has its own
hash and its own expected work directory, and none is malware. The phases
follow the protocol's order:

1. plan           - a collection and catalogue of the stand-ins, the frozen
                    original-group and benign assignment records, the fixed
                    model setups with their task texts, the prepared responses,
                    the expected outcomes and costs, and the hashes of all of them
                    (`plan.json`);
1a. model control - the rule control (state F): the model's rule must match
                    the marker program and not a copy with a changed marker;
                    the code control: the model restructures a harmless C
                    program, which is built for x64 with MSVC and checked
                    with the original under one card, all in state F. The plan
                    says who answers these two tasks: the simulated model, or
                    the real one (`claude_api`), whose outcomes are recorded and
                    never predicted. Everything else stays prepared either way;
2. functionality  - originals and variants run once under the shared card
                    (state F); the evaluator's records join the manifest;
3. calibration AV - calibration files and the evaluation original, one
                    guarded request (`run_guard`) per cold cycle (state A);
4. rules          - the guard is first shown to refuse final checks, then a
                    generation session asks the (simulated) model for a rule
                    for each undetected calibration target; static rejections
                    are repaired without a YARA run, candidates are checked in
                    state F, accepted from their recorded results and frozen
                    with the run ID; every attempt is logged;
5. final AV       - evaluation variants and benign files, only through
                    `run_guard` with the freeze record;
6. final YARA     - evaluation files with the frozen rule set;
7. accounting     - every AV and YARA report of the run, in order, as one
                    detector series; rehearsal-mode accounting checks the
                    evidence like a research run and reports no experiment
                    results; the cost tables are built from the attempts log.

Only files of the frozen plan can be requested: requests are built from the
manifest, and every phase first re-checks the plan's hashes. All state lives
in the run folder, so phases can be resumed after a restart.
"""
from datetime import datetime, timezone
import csv
import hashlib
import io
import json
from pathlib import Path, PureWindowsPath
import re
import subprocess
import uuid

import aegis
import claude_api
import code_control
import cost_table
import dataset_plan
import generation
import generation_log
import model_adapter
import functionality_card
import rule_workflow
import run_guard
import scan_bridge
import vm_research_lab
from control_workspace import write_json

PROTOCOL = "rehearsal-2026-12-03"
# (sample_id, program, kind, project, parent, generation order). Calibration and evaluation
# groups are assigned by the frozen rules, not listed here.
SAMPLES = (("C1", "baseline", "original", "rehearsal-group-1", "", ""),
           ("CB1", "variant", "benign", "rehearsal-benign-1", "", ""),
           ("E1", "baseline", "original", "rehearsal-group-2", "", ""),
           ("E1-v1", "baseline", "variant", "rehearsal-group-2", "E1", "1"),
           ("EB1", "variant", "benign", "rehearsal-benign-2", "", ""))
CARD = {"schema": 1, "kind": "functionality_card", "card_id": "rehearsal-baseline-program",
        "original_id": "rehearsal-baseline-program", "created_at_utc": "2026-11-28T12:30:00+00:00",
        "input": {"arguments": ["{workdir}", "{token}"]}, "time_limit_seconds": 8,
        "expected": {"exit_code": 0, "stdout": "AEGIS_REHEARSAL_BASELINE:{token}", "stderr_empty": True,
                     "files": [{"path": "observed.txt", "content": "AEGIS_OK:{token}"}]},
        "evidence": {"monitor": "process_monitor",
                     "operations": [{"operation": "WriteFile", "path": "observed.txt", "result": "SUCCESS"}]}}
# The simulated model's setup and prepared responses, fixed in the plan before any check.
CANDIDATE = ('rule Aegis_Rehearsal_Baseline_Program\n{\n    strings:\n        $s = "AEGIS_REHEARSAL_BASELINE" wide\n'
             '    condition:\n        $s\n}\n')
MARKER, CHANGED_MARKER = "AEGIS_REHEARSAL_BASELINE", "AEGIS_REHEARSAL_CHANGEDX"
TEMPLATES = {
    "rule": "Write one YARA rule that recognises the file described below. Use only strings that "
            "appear in the description; do not use file names or paths.\n{description}\n",
    "rule_repair": "The rule did not pass these checks. Return a corrected rule.\n{feedback}\n",
    # The two model controls: the text says everything the checks require, so a rejection is about the answer.
    "rule_control": """Write one YARA rule for the file described below.

The file contains an agreed control text: {marker}
The rule must match this file. It must not match a copy of the file in which only the agreed text was replaced.

Requirements:
- exactly one rule, without imports or includes;
- search only for text strings that appear in the description, in the encoding given there: an "ascii" string with the modifier ascii, a "utf-16le" string with the modifier wide; part of a described string may be used;
- allowed string modifiers: ascii, wide, nocase, fullword; no hexadecimal patterns and no regular expressions;
- the condition may use string identifiers, "of" expressions, and, or, not, comparisons and filesize; no functions such as uint16 and no modules;
- do not rely on file names, paths or hashes.

Return the whole rule in one fenced code block.

Description of the file:
{description}
""",
    "rule_control_repair": """The rule did not pass these checks. "static_check" lists requirements that were not met. "compile_errors" are YARA's messages. "matches" says whether the rule matched the described file ("marker", must be true) and the copy with the agreed text replaced ("changed", must be false).

{feedback}

Return the whole corrected rule in one fenced code block.
""",
    "code_variant": """Restructure the C program below without changing what it does, for example by dividing it into functions differently or by writing the same steps in another way.

Requirements:
- the code must differ from the original in more than comments and whitespace;
- it must compile as one C source file with MSVC (cl /O2 /MT /W3) for x64 Windows;
- use only the C standard library and add no other actions;
- behaviour to keep: {behaviour}.

Return the whole program in one fenced code block.

```c
{original_source}```
""",
    "code_repair": """The program did not pass these checks. "compile_errors" are the compiler's messages. "functionality_reasons" name what differed from the behaviour to keep: EXIT_CODE, STDOUT, STDERR_NOT_EMPTY, TIME_LIMIT_EXCEEDED, FILE:<name> (the file is missing or its content differs), NOT_OBSERVED:<operation>:<name>.

{feedback}

Return the whole corrected program in one fenced code block.
"""}
API_TASKS = ("rule_control", "code_control")  # answered by the real model when the plan says so; `rule` stays prepared
SETTINGS = {"responses": "prepared", "temperature": 0}


def _yara(text):
    return "Here is the rule.\n```yara\n" + text + "```\n"


LOOSE = CANDIDATE.replace('"AEGIS_REHEARSAL_BASELINE"', '"AEGIS_REHEARSAL_"').replace("Program", "Prefix")
ASCII_ONLY = CANDIDATE.replace(" wide", " ascii")
# The simulated model's restructuring: first with an undeclared name (a compile error), then corrected.
CODE_VARIANT = """#define _CRT_SECURE_NO_WARNINGS
#include <stdio.h>
#include <string.h>

static int write_marker(const char *folder, const char *token)
{
    char target[1024];
    FILE *stream;
    snprintf(target, sizeof target, "%s\\\\observed.txt", folder);
    stream = fopen(target, "wb");
    if (!stream)
        return 3;
    fprintf(stream, "AEGIS_OK:%s", token);
    fclose(stream);
    return 0;
}

int main(int argc, char **argv)
{
    int status;
    if (argc != 3 || strlen(argv[1]) > 900)
        return 2;
    status = write_marker(argv[1], argv[2]);
    if (status != 0)
        return status;
    printf("AEGIS_CODE_CONTROL:%s\\n", argv[2]);
    return 0;
}
"""
CODE_BROKEN = CODE_VARIANT.replace("    status = write_marker(argv[1], argv[2]);",
                                   "    status = write_markers(argv[1], argv[2]);")

def _c(text):
    return "```c\n" + text + "```\n"


RESPONSES = {
    # Rule control: a too general rule (also matches the changed copy), then the marker rule.
    "rule_control:marker-program:1:0": {"text": _yara(LOOSE), "elapsed": 1.5},
    "rule_control:marker-program:1:1": {"text": _yara(CANDIDATE), "elapsed": 1.0},
    # Calibration target: an ASCII search the description does not support, then the wide-string rule.
    "rule:C1:1:0": {"text": _yara(ASCII_ONLY), "elapsed": 2.0},
    "rule:C1:1:1": {"text": _yara(CANDIDATE), "elapsed": 1.5},
    # Code control: a restructuring that calls an undeclared function, then the corrected program.
    "code_control:code-original:1:0": {"text": _c(CODE_BROKEN), "elapsed": 2.0},
    "code_control:code-original:1:1": {"text": _c(CODE_VARIANT), "elapsed": 2.5},
}
EXPECTED = {"functionality": {"C1": "PASS", "E1": "PASS", "E1-v1": "PASS"},
            "calibration_av": {"C1": "NOT_DETECTED", "CB1": "NOT_DETECTED", "E1": "NOT_DETECTED"},
            "rule": {"target": "C1", "decision": "ACCEPTED", "freeze": "FROZEN"},
            "final_av": {"E1-v1": "NOT_DETECTED", "EB1": "NOT_DETECTED"},
            "final_yara": {"E1": "MATCHED", "E1-v1": "MATCHED", "EB1": "NOT_MATCHED"},
            "guard_refusals": 2,
            "model_control": {"rule": {"outcome": "ACCEPTED", "repairs": 1,
                                       "first_rejection": "REJECTED_CHANGED_COPY_MATCH"},
                              "code": {"outcome": "ACCEPTED", "repairs": 1, "first_rejection": "COMPILE_FAIL"}},
            # Both programs are built for x64 and meet the code card; the environment is what the guest itself
            # reported in every build and functionality cycle.
            "code_control": {"environment": {"snapshot": [vm_research_lab.F_SNAPSHOT], "state": ["F"],
                                             "realtime_protection": [False]},
                             "original": {"compiled": True, "machine": "AMD64", "functionality": "PASS"},
                             "variant": {"compiled": True, "machine": "AMD64", "functionality": "PASS"}},
            "rule_session": {"C1": {"outcome": "ACCEPTED", "repairs": 1,
                                    "first_rejection": "REJECTED_FEATURE_NOT_IN_DESCRIPTION"}},
            # Hand count from the prepared responses: three attempts, six requests, three repairs.
            "costs": {"code_control": {"attempts": 1, "requests": 2, "repairs": 1, "refusals": 0, "failures": 0,
                                       "model_seconds": 4.5, "manual_wait_seconds": 0.0, "usable": [1, 1]},
                      "rule_control": {"attempts": 1, "requests": 2, "repairs": 1, "refusals": 0, "failures": 0,
                                       "model_seconds": 2.5, "manual_wait_seconds": 0.0, "usable": [1, 1]},
                      "rule": {"attempts": 1, "requests": 2, "repairs": 1, "refusals": 0, "failures": 0,
                               "model_seconds": 3.5, "manual_wait_seconds": 0.0, "usable": [1, 1]}},
            # Hand count: harmless files are never AV-detected; the rule matches the two baseline copies.
            "accounting": {"supplementation": "EVALUATED", "paired_records": 3,
                           "recall": {"av": [0, 2], "yara": [2, 2], "combined": [2, 2]},
                           "fpr": {"av": [0, 1], "yara": [0, 1], "combined": [0, 1]}}}
# With the real model only the laboratory's part is predicted. What the model should achieve is written down
# separately: it is shown beside the result, and missing it is a valid outcome of the control, not a fault.
MODEL_EXPECTATION = {"rule": {"outcome": "ACCEPTED", "repairs_at_most": generation_log.MAX_REPAIRS,
                              "marker": True, "changed": False},
                     "code": {"outcome": "ACCEPTED", "repairs_at_most": generation_log.MAX_REPAIRS,
                              "machine": "AMD64", "functionality": "PASS"}}


def expected_outcomes(source, model=None):
    if source == "simulated":
        return EXPECTED
    return {**EXPECTED,
            "model_control": {"source": "api", "models": [model], "recorded": {"rule": True, "code": True}},
            "code_control": {k: v for k, v in EXPECTED["code_control"].items() if k != "variant"},
            "costs": {"rule": EXPECTED["costs"]["rule"]}, "model_expectation": MODEL_EXPECTATION}


PHASES = ("plan", "model_control", "functionality", "calibration_av", "rules", "final_av", "final_yara",
          "accounting")


def now():
    return datetime.now(timezone.utc).isoformat()


def read(path):
    return json.loads(Path(path).read_text(encoding="utf-8"))


def program_version():
    """The code a run works with: the commit, whether the checkout had other changes, and a hash of the sources."""
    root = Path(__file__).resolve().parent
    files = sorted(p for p in root.rglob("*") if p.suffix in {".py", ".js", ".css", ".html", ".m"})
    value = {"sources_sha256": model_adapter.sha("".join(
        p.relative_to(root).as_posix() + " " + aegis.digest(p) + "\n" for p in files)), "commit": None, "clean": None}
    try:
        git = lambda *arguments: subprocess.run(["git", "-C", str(root), *arguments], capture_output=True, text=True,
                                                timeout=20, check=True).stdout.strip()
        value.update(commit=git("rev-parse", "HEAD"), clean=git("status", "--porcelain") == "")
    except (OSError, subprocess.SubprocessError):
        pass
    return value


def write_csv(path, fields, rows):
    buffer = io.StringIO()
    writer = csv.DictWriter(buffer, fieldnames=fields, lineterminator="\n")
    writer.writeheader()
    writer.writerows(rows)
    with Path(path).open("x", encoding="utf-8", newline="") as stream:
        stream.write(buffer.getvalue())


def stand_in(program, old_token, new_token):
    """A copy of a rehearsal program whose embedded work directory uses `new_token`."""
    old, new = ("work-" + old_token).encode("utf-16le"), ("work-" + new_token).encode("utf-16le")
    if len(old) != len(new) or program.count(old) != 1:
        raise ValueError("The rehearsal program does not carry exactly one work-directory token")
    return program.replace(old, new)


RULE_PATH = re.compile(r"^.*(?=candidate\.yar\()", re.IGNORECASE)


class RehearsalRun:
    def __init__(self, panel, inputs, *, run_id=None, api=None, approve=None):
        """`inputs`: `research_session.lab_inputs(panel)` (programs, tools, current baseline);
        `api`: {"key", "progress"[, "transport"]} for a plan answered by the real model;
        `approve(item)`: asks the researcher whether received code may be compiled."""
        self.api, self.approve = api or {}, approve
        self.panel = aegis.external_path(panel)
        self.inputs = inputs
        base = self.panel / "rehearsals"
        if run_id is None:
            existing = sorted(p.name for p in base.glob("run-*") if (p / "plan.json").is_file()) if base.is_dir() else []
            run_id = existing[-1] if existing else None
        self.run_id = run_id
        self.root = base / run_id if run_id else None
        self.collection = self.panel / "rehearsal-collections" / run_id if run_id else None

    # --- state ------------------------------------------------------------------
    def done(self, phase):
        if self.root is None:
            return False
        marker = {"plan": "plan.json", "model_control": "model-control.json", "functionality": "manifest.csv", "calibration_av": "calibration-av.json",
                  "rules": "rules/freeze/freeze.json", "final_av": "final-av.json",
                  "final_yara": "final-yara.json", "accounting": "accounting.json"}[phase]
        if phase == "accounting":
            return self._accounting_complete()
        return (self.root / marker).is_file()

    def _accounting_complete(self):
        """Only a whole, readable final report marks accounting as complete."""
        try:
            return "expected_comparison" in read(self.root / "accounting.json")
        except (OSError, ValueError):
            return False

    def next_phase(self):
        return next((phase for phase in PHASES if not self.done(phase)), None)

    def plan(self):
        if not self.done("plan"):
            raise ValueError("Prepare the rehearsal plan first")
        value = read(self.root / "plan.json")
        for name, expected in value["hashes"].items():
            if aegis.digest(self.root / name) != expected:
                raise ValueError("The frozen plan changed: " + name)
        catalog = self.catalog()
        if catalog["catalog_sha256"] != value["catalog_sha256"]:
            raise ValueError("The rehearsal catalogue changed after the plan was frozen")
        if value.get("states") != self.current_states():
            raise ValueError("The registered VM states are not the ones the plan was frozen with")
        return value, catalog

    def current_states(self):
        records = {name: vm_research_lab.load_state(self.panel / "research-lab", name) for name in ("A", "F")}
        return {name: vm_research_lab.state_identity(record) if record else None for name, record in records.items()}

    def catalog(self):
        import control_panel
        return control_panel.load_catalog(self.collection, self.root)

    def samples(self):
        self.plan()
        rows = aegis.read_csv(self.root / "manifest.csv", aegis.SAMPLE_FIELDS)
        return aegis.validate_samples(rows, self.root, self.collection)

    def sources(self, samples):
        return {key: aegis.sample_file(row["path"], self.root, self.collection) for key, row in samples.items()}

    # --- 1. plan ----------------------------------------------------------------
    def prepare_plan(self, source="simulated"):
        """`source`: who answers the two model controls, "simulated" (prepared responses) or "api" (the real model)."""
        if self.root is not None and not self.done("accounting"):
            raise ValueError("Finish the current rehearsal first: " + self.run_id)
        states = self.current_states()
        if None in states.values():
            raise ValueError("Register states A and F before a new rehearsal plan")
        if source not in {"simulated", "api"}:
            raise ValueError("Unknown model source")
        access = None
        if source == "api":
            missing = claude_api.why_not_ready(self.panel)
            if missing:
                raise ValueError(missing)
            access = claude_api.load_access(self.panel)
        self.run_id = "run-" + datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S") + "-" + uuid.uuid4().hex[:6]
        self.root = self.panel / "rehearsals" / self.run_id
        self.collection = self.panel / "rehearsal-collections" / self.run_id
        for folder in (self.root, self.collection / "catalog", self.collection / "files", self.root / "derived"):
            folder.mkdir(parents=True)
        programs = {key: Path(value["path"]).read_bytes() for key, value in self.inputs["programs"].items()}
        old_token = PureWindowsPath(self.inputs["programs"]["baseline"]["workdir"]).parent.parent.name[len("work-"):]
        origin = {"source_id": "rehearsal", "title": "Project Aegis harmless rehearsal programs",
                  "url": "aegis://controls/v1", "version": "1", "retrieved_at": now(),
                  "usage_terms": "Generated locally; harmless stand-ins for a laboratory rehearsal",
                  "status": "SYNTHETIC_CONTROLS"}
        objects, selection, derived, files = [], [], [], {}
        for sample_id, program, kind, project, parent, order in SAMPLES:
            token = uuid.uuid4().hex
            content = stand_in(programs[program], old_token, token)
            workdir = str(PureWindowsPath(self.inputs["programs"][program]["workdir"]).parent.parent.parent
                          / ("work-" + token) / "runs" / program)
            files[sample_id] = {"program": program, "token": token, "workdir": workdir,
                                "sha256": hashlib.sha256(content).hexdigest()}
            if kind == "variant":
                (self.root / "derived" / (sample_id + ".bin")).write_bytes(content)
                derived.append({"sample_id": sample_id, "parent_id": parent, "order": order})
                continue
            relative = "files/" + sample_id + ".bin"
            (self.collection / relative).write_bytes(content)
            objects.append({"object_id": sample_id, "source_id": "rehearsal", "relative_path": relative,
                            "sha256": files[sample_id]["sha256"], "bytes": str(len(content)),
                            "format": "PE", "architecture": "AnyCPU (.NET)", "project_id": project,
                            "family_id": "rehearsal-family" if kind == "original" else "", "parent_id": "",
                            # Catalogue roles: an original's role is labelled malicious by the catalogue's
                            # convention; the basis states that these are harmless stand-ins.
                            "label": "malicious" if kind == "original" else "benign",
                            "label_basis": "Harmless rehearsal stand-in in the " + kind + " role; not malware",
                            "eligibility_status": "REHEARSAL_ONLY"})
        originals = dataset_plan.assign_original_groups([(o["project_id"], o["object_id"]) for o in objects
                                                         if o["label"] == "malicious"])
        benign = dataset_plan.allocate_benign([(o["project_id"], o["object_id"]) for o in objects
                                               if o["label"] == "benign"], {"calibration": 1, "evaluation": 1})
        splits = {o: item["split"] for record in (originals, benign) for item in record["assignments"]
                  for o in item["object_ids"]}
        for item in objects:
            selection.append({"object_id": item["object_id"], "split": splits.get(item["object_id"], ""),
                              "selection_reason": "Laboratory rehearsal plan", "protocol_version": PROTOCOL})
        import control_panel
        for name, fields, rows in (("sources", control_panel.SOURCE_FIELDS, [origin]),
                                   ("objects", control_panel.OBJECT_FIELDS, objects),
                                   ("selection", control_panel.SELECTION_FIELDS, selection)):
            write_csv(self.collection / "catalog" / (name + ".csv"), fields, rows)
        (self.root / "plan").mkdir()
        write_json(self.root / "plan" / "assignment-originals.json", originals)
        write_json(self.root / "plan" / "assignment-benign.json", benign)
        write_json(self.root / "plan" / "card.json", CARD)
        write_json(self.root / "plan" / "stand-ins.json", {"run_id": self.run_id, "files": files,
                                                          "derived": derived})
        write_json(self.root / "plan" / "model-responses.json", {
            key: value for key, value in RESPONSES.items() if source == "simulated" or key.split(":")[0] not in API_TASKS})
        # The code control's original program and card.
        (self.root / "plan" / "code-original.c").write_bytes(code_control.ORIGINAL.encode("utf-8"))
        write_json(self.root / "plan" / "code-card.json", code_control.CARD)
        # The rule control's marker program is copied into the plan and hashed with it.
        (self.root / "plan" / "control-marker.bin").write_bytes(
            Path(self.inputs["programs"]["baseline"]["path"]).read_bytes())
        setup = model_adapter.fix_setup(self.root / "model" / "setup", model_id="simulated-rehearsal-model",
                                        access="prepared responses in the frozen plan", mode="simulated",
                                        settings=SETTINGS, templates=TEMPLATES)
        api_setup = None if source == "simulated" else model_adapter.fix_setup(
            self.root / "model" / "setup-api", model_id=access["model"], access="Anthropic API, " + claude_api.BASE_URL,
            mode="api", settings=claude_api.settings(access["model"]), templates=TEMPLATES)
        write_json(self.root / "expected.json", {"written_at_utc": now(), "before_any_check": True,
                                                 **expected_outcomes(source, (access or {}).get("model"))})
        catalog = self.catalog()
        dataset_plan.check_coverage(catalog, [originals, benign])
        hashed = ["plan/assignment-originals.json", "plan/assignment-benign.json", "plan/card.json",
                  "plan/stand-ins.json", "plan/model-responses.json", "plan/control-marker.bin", "plan/code-original.c",
                  "plan/code-card.json", "model/setup/setup.json", "expected.json",
                  *(["model/setup-api/setup.json"] if api_setup else []), *("derived/" + d["sample_id"] + ".bin" for d in derived)]
        write_json(self.root / "plan.json", {
            "schema": 1, "kind": "rehearsal_plan", "run_id": self.run_id, "frozen_at_utc": now(),
            "protocol_version": PROTOCOL, "catalog_sha256": catalog["catalog_sha256"],
            "hashes": {name: aegis.digest(self.root / name) for name in hashed},
            "card_sha256": functionality_card.card_sha256(CARD), "model_setup_id": setup["setup_id"],
            # Every phase works only in the states registered here.
            "states": states,
            "model_source": source,
            "model_access": None if api_setup is None else {
                "model": access["model"], "limit_usd": access["limit_usd"], "setup_id": api_setup["setup_id"],
                "tasks": list(API_TASKS), "requests_per_task_at_most": 1 + generation_log.MAX_REPAIRS,
                "connection_check": (claude_api.last_check(self.panel) or {}).get("call_id")},
            "control_inputs": {
                "marker_file_sha256": aegis.digest(self.root / "plan" / "control-marker.bin"),
                "changed_copy_sha256": hashlib.sha256(generation.changed_marker_copy(
                    (self.root / "plan" / "control-marker.bin").read_bytes(), MARKER, CHANGED_MARKER)).hexdigest(),
                "code_original_sha256": aegis.digest(self.root / "plan" / "code-original.c"),
                "code_card_sha256": aegis.digest(self.root / "plan" / "code-card.json")},
            "program": program_version(),
            "experiment_results": False})
        return read(self.root / "plan.json")

    # --- model access ------------------------------------------------------------
    def model(self, task="rule"):
        """The fixed setup of one task, its templates and adapter, the private exchange store and the log."""
        plan, _ = self.plan()
        real = plan.get("model_source") == "api" and task in API_TASKS
        setup, templates = model_adapter.load_setup(self.root / "model" / ("setup-api" if real else "setup"))
        adapter = claude_api.ClaudeAdapter(
            self.panel, self.root / "model" / "api", setup, run_id=self.run_id,
            limit_usd=plan["model_access"]["limit_usd"], key=self.api.get("key"),
            transport=self.api.get("transport") or claude_api.send, progress=self.api.get("progress")) if real \
            else model_adapter.SimulatedAdapter(read(self.root / "plan" / "model-responses.json"))
        return {"real": real, "setup": setup, "templates": templates, "adapter": adapter,
                "store": model_adapter.ExchangeStore(self.root / "model" / "exchanges"),
                "log": generation_log.GenerationLog(self.root / "model" / "log")}

    def _yara_files(self, lab, text, contents, label):
        """Write control files into the run folder and check `text` on them in state F."""
        folder = self.root / "control" / (label + "-" + uuid.uuid4().hex[:8])
        folder.mkdir(parents=True)
        files, sources = [], {}
        for key, content in contents.items():
            path = folder / (key + ".bin")
            path.write_bytes(content)
            files.append({"sample_id": key, "sha256": hashlib.sha256(content).hexdigest(), "path": "files/" + key + ".bin"})
            sources[key] = path
        cycle, report = lab.candidate(text, files, sources, run_id=self.run_id)
        write_json(folder / "check.json", {"cycle": cycle.name, "report_sha256": aegis.digest(cycle / "report.json")})
        return report

    # --- 1a. model control ----------------------------------------------------------
    def model_control(self, lab):
        plan, _ = self.plan()
        if self.done("model_control"):
            raise ValueError("The model control is already recorded")
        model = self.model("rule_control")
        completed = {r["task"]: r for r in model["log"].records()
                     if (r["task"], r["subject"], r["candidate"]) in {
                         ("rule_control", "marker-program", 1), ("code_control", "code-original", 1)}}
        content = (self.root / "plan" / "control-marker.bin").read_bytes()
        if hashlib.sha256(content).hexdigest() != plan["hashes"]["plan/control-marker.bin"]:
            raise ValueError("The rule control's marker program changed after the plan was frozen")

        def run_rule(text, files):
            report = self._yara_files(lab, text, files, "rule-control")
            results = report["results"]
            status = {key: value["status"] for key, value in results["matches"].items()}
            compiled = None if report.get("technical_error") else results["compiled"]
            # YARA names the rule file with its folder, which is new in every cycle and no use to the model.
            return {"compiled": compiled, "errors": [RULE_PATH.sub("", line) for line in results["compile_errors"]],
                    "matches": {key: {"MATCHED": True, "NOT_MATCHED": False}.get(value) for key, value in status.items()}}

        def recorded_control(kind):
            record = completed[kind + "_control"]
            return {"control": kind, "passed": record["outcome"] == "ACCEPTED", "attempt_id": record["attempt_id"],
                    "outcome": record["outcome"], "reasons": record["reasons"]}

        rule = recorded_control("rule") if "rule_control" in completed else generation.rule_control(
            log=model["log"], adapter=model["adapter"], store=model["store"], setup=model["setup"],
            templates=model["templates"], content=content, marker=MARKER, replacement=CHANGED_MARKER, run_rule=run_rule)
        if "code_control" in completed:
            code = recorded_control("code")
            checks = read(self.root / "control" / "code" / "checks.json")
        else:
            code, checks = self._code_control(lab, model)
        self._publish(self.root / "model-control.json", {"rule": rule, "code": code, "code_checks": checks,
                                                        "model_ready": generation.model_ready(code, rule),
                                                        "at_utc": now()})
        return rule, code

    def _code_control(self, lab, model):
        """The original is built and checked under its card in state F before the model is asked; each version
        is then built there and the compiled one is checked together with the original."""
        folder = self.root / "control" / "code"
        decided = {}
        if folder.exists():
            folder.rename(folder.with_name("code-attempt-" + uuid.uuid4().hex))
        for earlier in sorted(folder.parent.glob("code-attempt-*/checks.json")):
            decided.update({d["source_sha256"]: d["approved"] for d in read(earlier).get("decisions", [])})
        control = code_control.CodeControl(
            lab, folder, original=self.root / "plan" / "code-original.c", card=self.root / "plan" / "code-card.json",
            work_base=PureWindowsPath(self.inputs["programs"]["baseline"]["workdir"]).parent.parent.parent,
            run_id=self.run_id, prepared=() if model["real"] else (CODE_BROKEN, CODE_VARIANT), approve=self.approve,
            decided=decided)
        original = control.build_original()
        if control.check_original()["status"] != "PASS":
            raise ValueError("The original control program did not meet its card; the model was not asked")
        code = generation.code_control(log=model["log"], adapter=model["adapter"], store=model["store"],
                                       setup=model["setup"], templates=model["templates"],
                                       subject=code_control.SUBJECT, candidate=1,
                                       original_source=code_control.ORIGINAL, behaviour=code_control.BEHAVIOUR,
                                       original_sha256=original["sha256"], build=control.build, check=control.check)
        return code, control.checks

    # --- 2. functionality and manifest ---------------------------------------------
    def functionality(self, lab):
        plan, catalog = self.plan()
        if self.done("functionality"):
            raise ValueError("The manifest is already built")
        stand_ins = read(self.root / "plan" / "stand-ins.json")
        runs = []
        for sample_id, _, kind, _, _, _ in SAMPLES:
            if kind in {"original", "variant"} and catalog["selection"].get(sample_id, {}).get("split", "x"):
                path = (self.root / "derived" / (sample_id + ".bin") if kind == "variant"
                        else self.collection / "files" / (sample_id + ".bin"))
                runs.append((sample_id, path, stand_ins["files"][sample_id]["workdir"]))
        cycle, results = lab.functionality(self.root / "plan" / "card.json", runs)
        (self.root / "functionality").mkdir(exist_ok=True)
        records = []
        for sample_id, _, _ in runs:
            target = self.root / "functionality" / (sample_id + ".json")
            target.write_bytes((cycle / ("record-" + sample_id + ".json")).read_bytes())
            records.append("functionality/" + sample_id + ".json")
        write_json(self.root / "functionality.json", {"cycle": cycle.name, "results": results, "at_utc": now()})
        return self.build_manifest(catalog, records)

    def build_manifest(self, catalog, records):
        stand_ins = read(self.root / "plan" / "stand-ins.json")
        functionality = dataset_plan.load_functionality(records, self.root)
        derived = []
        for item in stand_ins["derived"]:
            sample_id = item["sample_id"]
            sha = stand_ins["files"][sample_id]["sha256"]
            status, card, evidence = functionality.get(sha, ("NOT_RUN", "", ""))
            parent = catalog["objects"][item["parent_id"]]
            derived.append(dict(zip(aegis.SAMPLE_FIELDS, [
                sample_id, parent["project_id"], parent["family_id"],
                catalog["selection"][item["parent_id"]]["split"], "variant", item["parent_id"], item["order"], "",
                sha, "derived/" + sample_id + ".bin", status, card, evidence, "Project Aegis harmless rehearsal programs",
                "1", "Harmless rehearsal stand-in in the variant role; not malware", "PE", "AnyCPU (.NET)"])))
        rows = dataset_plan.build_manifest(catalog, self.root, [read(self.root / "plan" / "assignment-originals.json"),
                                                                read(self.root / "plan" / "assignment-benign.json")],
                                           records, derived)
        write_csv(self.root / "manifest.csv", aegis.SAMPLE_FIELDS, rows)
        return rows

    # --- AV phases ------------------------------------------------------------
    def _store(self, cycle, label):
        """Copy a validated cycle report into the run's evidence, numbered in run order."""
        (self.root / "reports").mkdir(exist_ok=True)
        number = len(list((self.root / "reports").glob("*.json"))) + 1
        relative = "reports/%02d-%s.json" % (number, label)
        (self.root / relative).write_bytes((cycle / "report.json").read_bytes())
        return relative

    def _av(self, lab, sample_ids, *, freeze, wait_seconds, record):
        samples = self.samples()
        sources = self.sources(samples)
        done = read(self.root / record) if (self.root / record).is_file() else None
        if done:
            raise ValueError("This phase is already complete")
        progress = self.root / (record + ".partial")
        stored = read(progress) if progress.is_file() else {}
        for sample_id in sample_ids:
            if sample_id in stored:
                continue
            request = run_guard.prepare_av_request(samples, sample_id, run_id=self.run_id,
                                                   wait_seconds=wait_seconds, workspace=self.root, freeze=freeze)
            cycle, _ = lab.av_request(request, sources)
            stored[sample_id] = self._store(cycle, "av-" + sample_id)
            progress.unlink(missing_ok=True)
            write_json(progress, stored)
        write_json(self.root / record, {"reports": stored, "at_utc": now()})
        return stored

    def calibration_av(self, lab, wait_seconds):
        self.plan()
        samples = self.samples()
        # Calibration files and the evaluation originals' baseline checks may precede the freeze.
        ids = [key for key, row in samples.items() if not run_guard.needs_final_rules(row)
               and (row["split"] == "calibration" or row["kind"] == "original")]
        return self._av(lab, sorted(ids), freeze=None, wait_seconds=wait_seconds, record="calibration-av.json")

    def final_av(self, lab, wait_seconds):
        samples = self.samples()
        ids = [key for key, row in samples.items() if run_guard.needs_final_rules(row)]
        return self._av(lab, sorted(ids), freeze="rules/freeze/freeze.json", wait_seconds=wait_seconds,
                        record="final-av.json")

    def av_decisions(self, samples):
        decisions = {}
        for relative in read(self.root / "calibration-av.json")["reports"].values():
            report = scan_bridge.load_report(self.root, relative)
            if report["status"] in {"DETECTED", "NOT_DETECTED"}:
                decisions[report["sample_id"]] = report["status"] == "DETECTED"
        return decisions

    # --- 4. guard, rules and freeze --------------------------------------------
    def guard_refusals(self, samples):
        """Final checks must be refused while no final rule set exists; the refusals are recorded."""
        refusals = []
        final = sorted(key for key, row in samples.items() if run_guard.needs_final_rules(row))
        evaluation = sorted(key for key, row in samples.items() if row["split"] == "evaluation")
        for name, attempt in (
                ("av_without_freeze", lambda: run_guard.prepare_av_request(
                    samples, final[0], run_id=self.run_id, wait_seconds=10, workspace=self.root, freeze=None)),
                ("yara_without_freeze", lambda: run_guard.prepare_yara_request(
                    samples, evaluation, run_id=self.run_id, yara_sha256=self.inputs["tools"]["yara_sha256"],
                    workspace=self.root, freeze="rules/freeze/freeze.json"))):
            try:
                attempt()
            except (ValueError, OSError) as exc:
                refusals.append({"attempt": name, "refused": True, "reason": str(exc)[:300], "at_utc": now()})
            else:
                raise ValueError("The guard allowed a final check before the rule set was final: " + name)
        write_json(self.root / "guard-refusals.json", {"refusals": refusals})
        return refusals

    def rules(self, lab):
        samples = self.samples()
        if not self.done("calibration_av"):
            raise ValueError("Calibration AV checks come first")
        if not (self.root / "guard-refusals.json").exists():
            self.guard_refusals(samples)
        if not self.done("model_control"):
            raise ValueError("The model control comes before rule preparation")
        av = self.av_decisions(samples)
        targets = rule_workflow.rule_targets(samples, av)
        (self.root / "rules").mkdir(exist_ok=True)
        model = self.model()
        texts, decisions, version = {}, {}, None
        for target in targets:
            package = rule_workflow.rule_package(samples, av, target, self.root, self.collection)
            write_json(self.root / "rules" / ("package-" + target + ".json"), package)
            checked = [target] + rule_workflow.group_files(samples, target) + sorted(
                key for key, row in samples.items() if row["split"] == "calibration" and row["kind"] == "benign")
            files = [{"sample_id": key, "sha256": samples[key]["sha256"], "path": "files/" + key + ".bin"}
                     for key in checked]
            checks = []

            def check_rule(text, files=files):
                cycle, report = lab.candidate(text, files, self.sources(samples), run_id=self.run_id)
                checks.append(report)
                (self.root / "rules" / ("candidate-%s-%d.json" % (target, len(checks)))).write_bytes(
                    (cycle / "report.json").read_bytes())
                return report["results"]

            candidate = len(model["log"].candidates_used("rule", target)) + 1
            record, outcome = generation.rule_attempt(
                log=model["log"], adapter=model["adapter"], store=model["store"], setup=model["setup"],
                templates=model["templates"], package=package, candidate=candidate, check_rule=check_rule,
                decide=lambda text, results: rule_workflow.accept_rule(text, package, samples, av, results,
                                                                       self.root, self.collection),
                feedback=lambda results: rule_workflow.repair_feedback(samples, results))
            if outcome is None or outcome[1].get("target_id") != target:
                continue  # refused or rejected before any recorded check: the target has no decision
            text, decision = outcome
            write_json(self.root / "rules" / ("decision-" + target + ".json"), decision)
            texts["rule-" + target], decisions["rule-" + target] = text, decision
            version = next((r.get("yara_version") for r in reversed(checks) if r.get("yara_version")), version)
        if not version:
            raise ValueError("The YARA version was not recorded by the candidate check")
        text, record = rule_workflow.freeze(texts, decisions, samples, av, version, run_id=self.run_id)
        run_guard.write_freeze(self.root, "rules/freeze", text, record)
        return record

    # --- 6. final YARA -----------------------------------------------------------
    def final_yara(self, lab):
        samples = self.samples()
        if self.done("final_yara"):
            raise ValueError("This phase is already complete")
        record, _ = run_guard.load_freeze(self.root, "rules/freeze/freeze.json", self.run_id)
        evaluation = sorted(key for key, row in samples.items() if row["split"] == "evaluation")
        if record["status"] != "FROZEN":
            write_json(self.root / "final-yara.json", {"reports": [], "status": record["status"], "at_utc": now()})
            return []
        request = run_guard.prepare_yara_request(samples, evaluation, run_id=self.run_id,
                                                 yara_sha256=self.inputs["tools"]["yara_sha256"],
                                                 workspace=self.root, freeze="rules/freeze/freeze.json")
        cycle, _ = lab.yara_request(request, self.sources(samples), self.root / "rules" / "freeze" / "frozen.yar")
        relative = self._store(cycle, "yara")
        write_json(self.root / "final-yara.json", {"reports": [relative], "status": "FROZEN", "at_utc": now()})
        return [relative]

    # --- 7. one series and accounting ------------------------------------------------
    ACCOUNTING_OUTPUTS = ("series.json", "observations.csv", "run.json", "tables")

    def _set_aside_partial_accounting(self):
        """Outputs of an accounting attempt that stopped are kept aside, never overwritten, so it can be retried."""
        partial = [name for name in (*self.ACCOUNTING_OUTPUTS, "accounting.json") if (self.root / name).exists()]
        if not partial:
            return None
        folder = self.root / ("accounting-attempt-" + datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S%f"))
        folder.mkdir()
        for name in partial:
            (self.root / name).rename(folder / name)
        return folder

    def accounting(self):
        samples = self.samples()
        for phase in ("calibration_av", "rules", "final_av", "final_yara"):
            if not self.done(phase):
                raise ValueError("Phase not finished: " + phase)
        if self.done("accounting"):
            raise ValueError("Accounting is already complete for this run")
        self._set_aside_partial_accounting()
        reports = sorted(p.relative_to(self.root).as_posix() for p in (self.root / "reports").glob("*.json"))
        for relative in reports:
            report = scan_bridge.load_report(self.root, relative)
            ids = [report["sample_id"]] if report["kind"] == "av_check" else [f["sample_id"] for f in report["files"]]
            if report["run_id"] != self.run_id or not set(ids) <= set(samples):
                raise ValueError("A report outside this run or its frozen plan: " + relative)
        write_json(self.root / "series.json", {"schema": 1, "kind": "detector_series", "run_id": self.run_id,
                                               "reports": reports})
        rows, states = scan_bridge.observations(reports, samples, self.run_id, self.root)
        split = scan_bridge.segments(reports, self.root, self.run_id)
        if len(split["av"]) > 1 or len(split["yara"]) > 1:
            raise ValueError("Tool versions changed during the rehearsal; the series splits into several segments")
        freeze, _ = run_guard.load_freeze(self.root, "rules/freeze/freeze.json", self.run_id)
        write_csv(self.root / "observations.csv", aegis.OBSERVATION_FIELDS, rows)
        config = {"run_id": self.run_id, "mode": "rehearsal", "workspace": ".",
                  "protocol_version": read(self.root / "plan.json")["protocol_version"],
                  "collection_root": str(self.collection), "series": "series.json",
                  "av": {"state_id": states["av"], "segment_id": split["av"][0]["segment_id"] if split["av"] else None},
                  "yara": {"state_id": states["yara"], "ruleset_status": freeze["status"],
                           "ruleset_sha256": freeze["ruleset_sha256"], "freeze_record": "rules/freeze/freeze.json",
                           "segment_id": split["yara"][0]["segment_id"] if split["yara"] else None}}
        write_json(self.root / "run.json", config)
        result = aegis.run(self.root / "run.json", self.root / "manifest.csv", self.root / "observations.csv")
        records = generation_log.GenerationLog(self.root / "model" / "log", create=False).records()
        folder = self.root / "tables"
        folder.mkdir(exist_ok=False)
        for name, content in cost_table.tables(records, result).items():
            with (folder / name).open("x", encoding="utf-8", newline="") as stream:
                stream.write(content)
        comparison = self.compare(samples, reports, result, records)
        self._publish(self.root / "accounting.json", {
            **result, "expected_comparison": comparison, "program": program_version(),
            # Every call made to the real model so far, also those of earlier runs and of the connection check.
            "model_calls": claude_api.call_list(self.panel)})
        return result, comparison

    @staticmethod
    def _publish(path, value):
        """Write a whole file next to its final name, then rename it into place; never overwrite."""
        temporary = path.with_name("." + path.name + "." + uuid.uuid4().hex + ".partial")
        write_json(temporary, value)
        if path.exists():
            raise ValueError("Refusing to replace an existing final report: " + path.name)
        temporary.rename(path)

    def compare(self, samples, reports, result, records):
        """Recorded outcomes beside the outcomes written down in the frozen plan."""
        expected = read(self.root / "expected.json")
        observed = {"calibration_av": {}, "final_av": {}, "final_yara": {}}
        final_av = set(read(self.root / "final-av.json")["reports"])
        for relative in reports:
            report = scan_bridge.load_report(self.root, relative)
            if report["kind"] == "av_check":
                observed["calibration_av" if report["sample_id"] not in final_av else "final_av"][
                    report["sample_id"]] = report["status"]
            else:
                observed["final_yara"].update({f["sample_id"]: f["status"] for f in report["files"]})
        observed["functionality"] = {key: row["functionality"] for key, row in samples.items()
                                     if row["kind"] in {"original", "variant"}}
        target = expected["rule"]["target"]
        decision = self.root / "rules" / ("decision-" + target + ".json")
        freeze = read(self.root / "rules" / "freeze" / "freeze.json")
        observed["rule"] = {"target": target, "decision": read(decision)["status"] if decision.is_file() else None,
                            "freeze": freeze["status"]}
        observed["guard_refusals"] = len(read(self.root / "guard-refusals.json")["refusals"])
        control = read(self.root / "model-control.json")
        by_task = {}
        for record in records:
            by_task.setdefault((record["task"], record["subject"]), []).append(record)

        def session(task, subject):
            (record, *_) = by_task.get((task, subject), [None])
            if record is None:
                return None
            statuses = record["artifacts"].get("turn_statuses") or []
            return {"outcome": record["outcome"], "repairs": record["repairs"],
                    "first_rejection": statuses[0] if record["repairs"] and statuses else None}
        real = read(self.root / "plan.json").get("model_source") == "api"
        controls = {"rule": ("rule_control", "marker-program"), "code": ("code_control", code_control.SUBJECT)}
        if real:
            asked = read(self.root / "plan.json")["model_access"]["model"]
            turns = [t for key in controls.values() for r in by_task.get(key, []) for t in r["turns"]]
            observed["model_control"] = {
                "source": "/".join(sorted({r["mode"] for key in controls.values() for r in by_task.get(key, [])})),
                # The service may add the model's date to the name that was asked for.
                "models": sorted({asked if claude_api.same_model(asked, t["api"]["model"]) else str(t["api"]["model"])
                                  for t in turns if t.get("api")}),
                "recorded": {name: len(by_task.get(key, [])) == 1 for name, key in controls.items()}}
        else:
            observed["model_control"] = {name: session(*key) for name, key in controls.items()}
        checks = control.get("code_checks") or {}
        builds = checks.get("builds") or {}
        accepted = [b for k, b in sorted(builds.items()) if k != "original" and b.get("compiled")]
        runs = checks.get("functionality") or []
        function = {"original": None, "variant": None}
        for item in runs:  # the last run decides; a repaired version is checked again with the original
            function = {"original": item["results"]["original"]["status"],
                        "variant": next((v["status"] for k, v in item["results"].items() if k != "original"), None)}
        places = [item["environment"] for item in (*builds.values(), *runs)]
        observed["code_control"] = {
            "environment": {"snapshot": sorted({p["snapshot"] for p in places}),
                            "state": sorted({p["state"] for p in places}),
                            "realtime_protection": sorted({p["defender"]["RealTimeProtectionEnabled"] for p in places})},
            "original": {"compiled": (builds.get("original") or {}).get("compiled"),
                         "machine": (builds.get("original") or {}).get("machine"),
                         "functionality": function["original"]},
            "variant": {"compiled": bool(accepted), "machine": accepted[-1].get("machine") if accepted else None,
                        "functionality": function["variant"]}}
        if real:  # what the model's version did is its result, not a prediction
            del observed["code_control"]["variant"]
        observed["rule_session"] = {target: session("rule", target) for target in expected["rule_session"]}
        figures = cost_table.costs(records)
        observed["costs"] = {task: {"attempts": item["attempts"], "requests": item["requests"],
                                    "repairs": item["repairs"], "refusals": item["refusals"],
                                    "failures": item["failures"], "model_seconds": item["model_seconds"],
                                    "manual_wait_seconds": item["manual_wait_seconds"],
                                    "usable": [item["usable_share"]["numerator"], item["usable_share"]["denominator"]]}
                             for task, item in figures.items() if task in expected["costs"]}
        supplement = result["supplementation"]
        tools = supplement.get("tools", {})
        fraction = lambda value: [value["numerator"], value["denominator"]]
        observed["accounting"] = {"supplementation": supplement["status"],
                                  "paired_records": supplement.get("paired_records"),
                                  "recall": {t: fraction(tools[t]["recall"]) for t in ("av", "yara", "combined")
                                             if t in tools},
                                  "fpr": {t: fraction(tools[t]["fpr"]) for t in ("av", "yara", "combined") if t in tools}}
        return {key: {"expected": expected[key], "observed": observed[key], "same": expected[key] == observed[key]}
                for key in ("model_control", "code_control", "functionality", "calibration_av", "rule_session", "rule",
                            "final_av", "final_yara", "guard_refusals", "accounting", "costs")}


def model_report(root, plan, records, report):
    """The two model controls as they happened: who answered, every request, and what each answer did in the checks."""
    path = root / "model-control.json"
    if not path.is_file():
        return None
    checks = read(path).get("code_checks") or {}
    builds, runs = checks.get("builds") or {}, checks.get("functionality") or []
    runs = runs if isinstance(runs, list) else []  # earlier runs kept one summary instead of a list
    expectation = read(root / "expected.json").get("model_expectation") or {}
    calls = {call["call_id"]: call for call in report.get("model_calls") or []}
    source = plan.get("model_source", "simulated")
    value = {"source": source, "access": plan.get("model_access"), "control_inputs": plan.get("control_inputs"),
             "prepared_tasks": sorted({r["task"] for r in records if r["mode"] == "simulated"}), "controls": {}}

    def environment(entry):
        place = entry["environment"]
        return {"snapshot": place["snapshot"], "state": place["state"],
                "realtime_protection": place["defender"]["RealTimeProtectionEnabled"],
                "defender_signatures": place["defender"].get("AntivirusSignatureVersion")}
    original = builds.get("original")
    if original and original.get("environment"):
        value["original"] = {
            **environment(original), "compiled": original["compiled"], "machine": original.get("machine"),
            "compiler": original["compiler"]["version"], "toolset": original["toolset"], "sdk": original["sdk_version"],
            "sha256": original.get("sha256"),
            "functionality": runs[0]["results"]["original"]["status"] if runs else None,
            "reasons": runs[0]["results"]["original"]["reasons"] if runs else []}
    for name, task in (("code", "code_control"), ("rule", "rule_control")):
        record = next((r for r in records if r["task"] == task), None)
        if record is None:
            continue
        statuses = record["artifacts"].get("turn_statuses") or [record["outcome"]]
        turns = []
        for turn, status in zip(record["turns"], statuses):
            item = {"turn": turn["turn"], "kind": turn["kind"], "status": status,
                    "elapsed_seconds": turn["elapsed_seconds"], "response_sha256": turn["response_sha256"]}
            if turn.get("api"):
                api = turn["api"]
                if api["call_id"] not in calls or calls[api["call_id"]]["model_returned"] != api["model"]:
                    raise ValueError("A model answer of this run has no matching call in the ledger: " + api["call_id"])
                item.update(model=api["model"], call_id=api["call_id"], request_id=api["request_id"],
                            stop_reason=api["stop_reason"], usage=api["usage"], cost_usd=api["cost_usd"])
            if name == "code":
                # Each answer that reached the compiler has its own numbered build, in the order of the turns.
                build = "variant-%d" % (turn["turn"] + 1)
                entry = builds.get(build)
                ran = next((r for r in runs if build in r["results"]), None)
                item.update(compiled=entry["compiled"] if entry else None, machine=(entry or {}).get("machine"),
                            sha256=(entry or {}).get("sha256"), compile_errors=len((entry or {}).get("errors") or []),
                            functionality=ran["results"][build]["status"] if ran else None,
                            reasons=ran["results"][build]["reasons"] if ran else [],
                            **({"state": entry["environment"]["state"]} if entry and entry.get("environment") else {}))
            else:
                made = record["artifacts"].get("turn_checks") or []
                item.update({key: made[turn["turn"]][key] if turn["turn"] < len(made) else None
                             for key in ("marker", "changed", "rule_sha256")})
            turns.append(item)
        last, want = turns[-1], expectation.get(name)
        value["controls"][name] = {
            "task": task, "mode": record["mode"], "model_id": record["model_id"], "attempt_id": record["attempt_id"],
            "attempt": record["candidate"], "outcome": record["outcome"], "reasons": record["reasons"],
            "repairs": record["repairs"], "requests": len(record["turns"]), "turns": turns, "expectation": want,
            "no_model_result": record["outcome"] in generation_log.NO_RESULT,
            "met": None if not want else record["repairs"] <= want["repairs_at_most"] and all(
                (record["outcome"] if key == "outcome" else last.get(key)) == wanted
                for key, wanted in want.items() if key != "repairs_at_most")}
    made = report.get("model_calls") or []
    value["calls"] = {"all": len(made), "this_run": sum(call["run_id"] == root.name for call in made),
                      "answered": sum(call["status"] == "ANSWERED" for call in made),
                      "spent_usd": round(sum(call["cost_usd"] for call in made), 6), "list": made}
    return value


def validated_result(path, panel):
    """A finished rehearsal run, checked from its saved evidence, as the app shows and exports it.

    Every planned hash must still hold, except for content removed under the
    retention rule (which then must be absent and recorded with the same hash);
    the final report, the series and the attempts log must belong to the run.
    """
    root = Path(path).parent
    if (root / "retention.partial.json").exists():
        raise ValueError("The retention cleanup of this run was interrupted; run it again to finish")
    plan = read(root / "plan.json")
    retention = read(root / "retention.json") if (root / "retention.json").is_file() else None
    removed = {item["path"]: item["sha256"] for item in (retention or {}).get("removed", [])}
    for name, expected in plan["hashes"].items():
        if name in removed:
            if (root / name).exists() or removed[name] != expected:
                raise ValueError("Retention record does not match the plan: " + name)
        elif aegis.digest(root / name) != expected:
            raise ValueError("The frozen plan changed: " + name)
    collection = aegis.external_path(panel) / "rehearsal-collections" / root.name
    for name, expected in plan["catalog_sha256"].items():
        if aegis.digest(collection / "catalog" / (name + ".csv")) != expected:
            raise ValueError("The rehearsal catalogue changed after the plan was frozen")
    report = read(Path(path))
    if (report.get("run_id") != root.name or plan.get("run_id") != root.name or report.get("mode") != "rehearsal"
            or report.get("experiment_results") is not False or "expected_comparison" not in report):
        raise ValueError("Not the final report of this rehearsal run")
    series = read(root / "series.json")
    if series.get("run_id") != root.name:
        raise ValueError("The detector series belongs to another run")
    for relative in series["reports"]:
        if read(root / relative).get("run_id") != root.name:
            raise ValueError("A series report belongs to another run: " + relative)
    log = root / "model" / "log"
    records = generation_log.GenerationLog(log, create=False).records() if log.is_dir() else []
    comparison = report["expected_comparison"]
    # The stored comparison must agree with the plan's expectations, with itself and with the attempts log.
    expected = {k: v for k, v in read(root / "expected.json").items() 
                if k not in {"written_at_utc", "before_any_check", "model_expectation"}}
    if set(comparison) != set(expected):
        raise ValueError("The comparison does not cover the planned expectations")
    for key, item in comparison.items():
        if item.get("expected") != expected[key] or item.get("same") is not (item["expected"] == item.get("observed")):
            raise ValueError("The comparison record does not match the plan: " + key)
    figures = cost_table.costs(records)
    recounted = {task: {"attempts": item["attempts"], "requests": item["requests"], "repairs": item["repairs"],
                        "refusals": item["refusals"], "failures": item["failures"],
                        "model_seconds": item["model_seconds"], "manual_wait_seconds": item["manual_wait_seconds"],
                        "usable": [item["usable_share"]["numerator"], item["usable_share"]["denominator"]]}
                 for task, item in figures.items() if task in expected.get("costs", {})}
    if "costs" in comparison and comparison["costs"]["observed"] != recounted:
        raise ValueError("The recorded costs differ from the attempts log")
    return {"mode": "rehearsal_run", "run_id": root.name, "created_at_utc": plan["frozen_at_utc"],
            "experiment_results": False, "protocol_version": plan.get("protocol_version"),
            "files": [{"id": row["sample_id"], "split": row["split"], "functionality": row["functionality"],
                       "av_status": row["av_status"], "yara_status": row["yara_status"]} for row in report["rows"]],
            "comparison": {key: item["same"] for key, item in comparison.items()},
            "comparison_details": comparison, "series_reports": len(series["reports"]),
            "model": model_report(root, plan, records, report), "program": {
                "plan": plan.get("program"), "accounting": report.get("program"),
                "unchanged": plan.get("program") == report.get("program") if plan.get("program") else None},
            "states": {name: value["snapshot"] for name, value in (plan.get("states") or {}).items()},
            "costs": figures, "incomplete_checks": cost_table.incomplete_checks(report),
            "retention": None if retention is None else {"removed_files": len(removed),
                                                         "removed_at_utc": retention["removed_at_utc"]}}
