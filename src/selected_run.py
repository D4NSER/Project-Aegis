"""A trial run on catalogue files the researcher selected: the protocol's stages, start to end.

The researcher selects originals and benign files in the catalogue and saves a
run plan of them (`control_panel.save_run_plan`). This run executes that plan
with the laboratory and one model setup:

1. plan        - the selection, catalogue, cards, group and benign assignment
                 records, model setup (task templates and settings), expected
                 outcomes of the laboratory and the program version are copied
                 and hashed (`plan.json`). Only originals the catalogue marks as
                 harmless test programs (HARMLESS_TEST_ORIGINAL) are accepted: no
                 other original's code is ever sent to a model;
2. originals   - each original is built twice in state F (the second build is
                 its control copy) and checked under its card; benign files
                 given as C source are built once. `baseline_av` then checks
                 the originals (and differing control copies) in state A;
3. generation  - for each original that met its card, three candidates, each in
                 its own session with at most three repairs. Every received
                 source waits for the researcher's decision before it is built;
                 a compiled one is checked under the card beside the original;
4. calibration_av - accepted calibration variants and calibration benign files
                 in state A; the last eligible variant of a calibration group with
                 at least two is held out (checked only after the freeze);
5. rules       - the guard is shown to refuse final checks; one rule session
                 per undetected calibration target, checked in state F against
                 the calibration files, then the rule set is frozen;
6. final_av, final_yara - evaluation variants, benign files and held-out
                 variants in state A after the freeze; evaluation files and
                 held-out variants with the frozen set in state F;
7. accounting  - every report of the run as one series, checked like a
                 research run, the metrics and the cost tables.

The originals only play the role of malicious programs: the catalogue, the
plan, the report and the export say so, and accounting runs in rehearsal mode
(no experiment results). Each phase can be resumed: finished candidates, rule
targets and AV checks are kept, an answer already received from the model is
read back rather than bought again (`claude_api.ClaudeAdapter`), and an
interrupted candidate starts again with the same request. The model's outcomes
are never predicted; only the laboratory's part is written down beforehand.
"""
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path, PureWindowsPath
import shutil
import uuid

import aegis
import claude_api
import code_control
import cost_table
import dataset_plan
import functionality_card
import generation
import generation_log
import model_adapter
import rehearsal_run
import rule_workflow
import run_guard
import scan_bridge
import vm_research_lab
from control_workspace import write_json

PROTOCOL = "selected-run-2026-12-05"
FOLDER = "selected-runs"
HARMLESS_ORIGINAL, HARMLESS_BENIGN = "HARMLESS_TEST_ORIGINAL", "HARMLESS_TEST_BENIGN"
SOURCE_FORMAT = "C source"
CANDIDATES = 3
ROLE_NOTE = ("The originals of this run are harmless test programs in the role of malicious originals; they are not "
             "malware. The run checks the procedure, not detection quality.")
API_TASKS = ("code_variant", "rule")
# The code tasks are the ones the model control used, word for word; the rule task states the requirements
# the static checks apply, and the name the rule must have, so that rules of different targets never clash.
TEMPLATES = {
    "code_variant": rehearsal_run.TEMPLATES["code_variant"],
    "code_repair": rehearsal_run.TEMPLATES["code_repair"],
    "rule": """Write one YARA rule that recognises the program described below. The rule should also recognise other versions of the same program and should not match unrelated programs.

Requirements:
- exactly one rule, named {rule_name}, without imports or includes;
- search only for text strings that appear in the description, in the encoding given there: an "ascii" string with the modifier ascii, a "utf-16le" string with the modifier wide; part of a described string may be used;
- allowed string modifiers: ascii, wide, nocase, fullword; no hexadecimal patterns and no regular expressions;
- the condition may use string identifiers, "of" expressions, and, or, not, comparisons and filesize; no functions such as uint16 and no modules;
- do not rely on file names, paths or hashes.

Return the whole rule in one fenced code block.

Description of the file:
{description}
""",
    "rule_repair": """The rule did not pass these checks. "static_check" lists requirements that were not met. "compile_errors" are YARA's messages. "matches" says for each checked file whether the rule matched it: the described file and other versions of the same program should be matched, unrelated files should not.

{feedback}

Return the whole corrected rule in one fenced code block.
"""}
PREPARED_SETTINGS = {"responses": "prepared", "temperature": 0}
PHASES = ("plan", "originals", "baseline_av", "generation", "calibration_av", "rules", "final_av", "final_yara",
          "accounting")
MARKERS = {"plan": "plan.json", "originals": "originals.json", "baseline_av": "baseline-av.json",
           "generation": "manifest.csv", "calibration_av": "calibration-av.json",
           "rules": "rules/freeze/freeze.json", "final_av": "final-av.json", "final_yara": "final-yara.json"}

read = rehearsal_run.read


def now():
    return datetime.now(timezone.utc).isoformat()


def behaviour(card):
    """The behaviour to keep, written out from the card: the model sees what the card checks, nothing else."""
    functionality_card.validate_card(card)
    names = {"{workdir}": "work folder", "{token}": "token"}
    parts = ["arguments: " + ", ".join(names.get(a, json.dumps(a)) for a in card["input"]["arguments"])]
    expected = card["expected"]
    for item in expected["files"]:
        parts.append("writes exactly " + json.dumps(item["content"].replace("{token}", "<token>"))
                     + " to " + item["path"] + " in the work folder")
    if expected["stdout"] == "":
        parts.append("prints nothing to standard output")
    elif expected["stdout"] is not None:
        parts.append("prints " + json.dumps(expected["stdout"].replace("{token}", "<token>")))
    if expected["stderr_empty"]:
        parts.append("writes nothing to standard error")
    if expected["exit_code"] is not None:
        parts.append("exit code " + str(expected["exit_code"]))
    parts.append("finishes within " + str(card["time_limit_seconds"]) + " seconds")
    return "; ".join(parts)


def rule_name(target):
    return "Aegis_" + "".join(c if c.isalnum() else "_" for c in target)


def selection_plans(panel):
    """Saved run plans (`run_selection_plan`) the app may offer, newest first."""
    folder = aegis.external_path(panel) / "plans"
    rows = []
    for path in sorted(folder.glob("plan-*.json")) if folder.is_dir() else []:
        try:
            value = read(path)
        except (OSError, ValueError):
            continue
        if value.get("mode") == "run_selection_plan":
            rows.append({"name": path.name, "title": value.get("title"), "created_at_utc": value.get("created_at_utc"),
                         "files": len(value.get("files") or []), "counts": value.get("counts")})
    return sorted(rows, key=lambda row: str(row["created_at_utc"]), reverse=True)


def model_readiness(panel, model):
    """The latest rehearsal in which this real model passed both controls, with its code task's template hash."""
    base = aegis.external_path(panel) / "rehearsals"
    found = None
    for folder in sorted(base.glob("run-*")) if base.is_dir() else []:
        try:
            plan, control = read(folder / "plan.json"), read(folder / "model-control.json")
        except (OSError, ValueError):
            continue
        if plan.get("model_source") != "api" or (plan.get("model_access") or {}).get("model") != model:
            continue
        setup = read(folder / "model" / "setup-api" / "setup.json")
        found = {"run_id": folder.name, "rule": control["rule"]["outcome"], "code": control["code"]["outcome"],
                 "passed": bool(control.get("model_ready")), "code_template_sha256": setup["templates"]["code_variant"],
                 "same_code_template": setup["templates"]["code_variant"] == model_adapter.sha(TEMPLATES["code_variant"])}
    return found


class SelectedRun(rehearsal_run.RehearsalRun):
    """The run's state lives in its folder (`selected-runs/<run>`); every phase can be resumed."""

    def __init__(self, panel, inputs, *, run_id=None, api=None, approve=None):
        self.api, self.approve = api or {}, approve
        self.panel = aegis.external_path(panel)
        self.inputs = inputs
        base = self.panel / FOLDER
        if run_id is None:
            existing = sorted(p.name for p in base.glob("run-*") if (p / "plan.json").is_file()) if base.is_dir() else []
            run_id = existing[-1] if existing else None
        self.run_id = run_id
        self.root = base / run_id if run_id else None
        self.collection = None
        if self.root is not None and (self.root / "plan.json").is_file():
            self.collection = aegis.external_path(read(self.root / "plan.json")["collection_root"])

    # --- state ------------------------------------------------------------------
    def done(self, phase):
        if self.root is None:
            return False
        if phase == "accounting":
            return self._accounting_complete()
        return (self.root / MARKERS[phase]).is_file()

    def next_phase(self):
        return next((phase for phase in PHASES if not self.done(phase)), None)

    def plan(self):
        if not self.done("plan"):
            raise ValueError("Prepare the run plan first")
        value = read(self.root / "plan.json")
        for name, expected in value["hashes"].items():
            if aegis.digest(self.root / name) != expected:
                raise ValueError("The frozen plan changed: " + name)
        catalog = self.catalog()
        if catalog["catalog_sha256"] != value["catalog_sha256"]:
            raise ValueError("The catalogue changed after the plan was frozen")
        if value.get("states") != self.current_states():
            raise ValueError("The registered VM states are not the ones the plan was frozen with")
        return value, catalog

    def catalog(self):
        """The plan's objects only, as the catalogue lists them (the rest of the catalogue is not part of the run)."""
        import control_panel
        full = control_panel.load_catalog(self.collection, self.panel)
        chosen = read(self.root / "plan" / "selection-plan.json")["files"] if self.root else []
        keys = [item["object_id"] for item in chosen]
        return {**full, "objects": {k: full["objects"][k] for k in keys},
                "selection": {k: full["selection"][k] for k in keys}}

    def samples(self):
        self.plan()
        name = "manifest.csv" if (self.root / "manifest.csv").is_file() else "manifest-baseline.csv"
        rows = aegis.read_csv(self.root / name, aegis.SAMPLE_FIELDS)
        return aegis.validate_samples(rows, self.root, self.collection)

    def objects(self):
        return read(self.root / "plan.json")["objects"]

    # --- 1. plan ----------------------------------------------------------------
    def prepare_plan(self, selection, source="prepared"):
        """`selection`: the name of a saved run plan; `source`: "prepared" responses or the real model ("api")."""
        import control_panel
        if self.root is not None and not self.done("accounting"):
            raise ValueError("Finish the current run first: " + self.run_id)
        if source not in {"prepared", "api"}:
            raise ValueError("Unknown model source")
        states = self.current_states()
        if None in states.values():
            raise ValueError("Register states A and F before a run")
        versions = {name: vm_research_lab.state_versions(vm_research_lab.load_state(self.panel / "research-lab", name))
                    for name in ("A", "F")}
        differing = sorted(k for k in vm_research_lab.VERSION_KEYS if versions["A"][k] != versions["F"][k])
        unread = sorted(k for k in vm_research_lab.VERSION_KEYS for name in ("A", "F")
                        if versions[name][k] in (None, "None.None"))
        if unread:
            raise ValueError("Neperskaitytos būsenų versijos (" + ", ".join(sorted(set(unread))) + "); "
                             "be jų negalima patvirtinti, kad A ir F sutampa.")
        if differing:
            raise ValueError("A ir F būsenų versijos skiriasi (" + ", ".join(differing) + "); metodika reikalauja "
                             "vienodų. Pirmiausia užregistruok A iš MSVC kopijos.")
        path = aegis.external_path(self.panel / "plans" / selection)
        if path.parent != aegis.external_path(self.panel / "plans") or not path.is_file():
            raise ValueError("Nerastas išsaugotas bandymo planas: " + str(selection))
        chosen = read(path)
        if chosen.get("mode") != "run_selection_plan" or chosen.get("experiment_results") is not False:
            raise ValueError("Pasirinktas planas nėra bandymo planas (pasirink failus ir „Paruošti bandymui“).")
        settings = control_panel.load_settings(self.panel)
        collection = aegis.external_path(settings.get("collection_root") or "")
        catalog = control_panel.load_catalog(collection, self.panel)
        if catalog["catalog_sha256"] != chosen["catalog_sha256"]:
            raise ValueError("Katalogas pasikeitė po plano išsaugojimo; išsaugok planą iš naujo.")
        keys = [item["object_id"] for item in chosen["files"]]
        if not all(row["verified"] for row in control_panel.verify_selected(catalog, keys)):
            raise ValueError("Pasirinktų failų maišos nebesutampa su katalogu.")
        objects, problems = {}, []
        for key in keys:
            item, selected = catalog["objects"][key], catalog["selection"][key]
            origin = catalog["sources"][item["source_id"]]
            role = dataset_plan.LABELS.get(item["label"])
            if not selected["split"]:
                problems.append(key + ": kataloge nepriskirtas nei derinimo, nei galutinio vertinimo rinkiniui")
                continue
            if role == "original":
                if item["eligibility_status"] != HARMLESS_ORIGINAL or origin["status"] != "SYNTHETIC_CONTROLS":
                    problems.append(key + ": originalas kataloge nepažymėtas kaip nekenkėjiška bandomoji programa ("
                                    + HARMLESS_ORIGINAL + ", vietinis šaltinis), todėl jo kodas modeliui nesiunčiamas")
                    continue
                if item["format"] != SOURCE_FORMAT:
                    problems.append(key + ": originalas turi būti vieno failo C programa (" + SOURCE_FORMAT + ")")
                    continue
                card_path = collection / "cards" / (key + ".json")
                try:
                    card = json.loads(aegis.local_file(collection, "cards/" + key + ".json").read_text(encoding="utf-8"))
                    functionality_card.validate_card(card)
                except (OSError, ValueError) as exc:
                    problems.append(key + ": nėra tinkamos funkcionalumo kortelės (" + str(exc)[:120] + ")")
                    continue
                if card["original_id"] != key:
                    problems.append(key + ": kortelė skirta kitam originalui")
                    continue
                objects[key] = {"role": "original", "split": selected["split"], "built": True,
                                "sha256": item["sha256"], "card_sha256": functionality_card.card_sha256(card),
                                "card_file_sha256": aegis.digest(card_path), "project_id": item["project_id"],
                                "label_basis": item["label_basis"]}
            elif role == "benign":
                objects[key] = {"role": "benign", "split": selected["split"], "built": item["format"] == SOURCE_FORMAT,
                                "sha256": item["sha256"], "project_id": item["project_id"],
                                "label_basis": item["label_basis"]}
            else:
                problems.append(key + ": nežinoma katalogo žymė " + str(item["label"]))
        if problems:
            raise ValueError("Bandymo planas atmestas. " + "; ".join(problems) + ".")
        splits = {split: [k for k, v in objects.items() if v["role"] == "original" and v["split"] == split]
                  for split in aegis.SPLITS}
        if not all(splits.values()):
            raise ValueError("Reikia bent vieno originalo derinimo ir bent vieno galutinio vertinimo rinkinyje.")
        order = [k for k in catalog["objects"] if k in objects]  # the catalogue's order is the acceptance order
        originals = dataset_plan.assign_original_groups(
            [(catalog["objects"][k]["project_id"], k) for k in order if objects[k]["role"] == "original"])
        planned = {split: sum(1 for k in order if objects[k]["role"] == "benign" and objects[k]["split"] == split)
                   for split in aegis.SPLITS}
        benign = dataset_plan.allocate_benign(
            [(catalog["objects"][k]["project_id"], k) for k in order if objects[k]["role"] == "benign"], planned)
        subset = {**catalog, "objects": {k: catalog["objects"][k] for k in order},
                  "selection": {k: catalog["selection"][k] for k in order}}
        try:
            dataset_plan.check_coverage(subset, [originals, benign])
        except ValueError as exc:
            raise ValueError("Katalogo rinkiniai neatitinka iš anksto nustatytos tvarkos (originalų grupės pakaitomis, "
                             "pradedant derinimu; nekenkėjiški failai visomis projekto grupėmis): " + str(exc)) from None
        access = None
        if source == "api":
            missing = claude_api.why_not_ready(self.panel)
            if missing:
                raise ValueError(missing)
            access = claude_api.load_access(self.panel)
            ready = model_readiness(self.panel, access["model"])
            if not ready or not ready["passed"]:
                raise ValueError("Modelis " + access["model"] + " dar nepraėjo abiejų kontrolių (repeticija su tikru "
                                 "modeliu); metodika to reikalauja prieš bandymą.")
        else:
            ready = None
            prepared = collection / "prepared-responses.json"
            if not prepared.is_file():
                raise ValueError("Parengtiems atsakymams kolekcijoje reikia failo prepared-responses.json.")
        self.run_id = "run-" + datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S") + "-" + uuid.uuid4().hex[:6]
        self.root = self.panel / FOLDER / self.run_id
        self.collection = collection
        folder = self.root / "plan"
        for name in ("sources", "cards"):
            (folder / name).mkdir(parents=True)
        (folder / "selection-plan.json").write_bytes(path.read_bytes())
        for key, value in objects.items():
            if value["built"]:
                content = aegis.local_file(collection, catalog["objects"][key]["relative_path"]).read_bytes()
                (folder / "sources" / (key + ".c")).write_bytes(content)
            if value["role"] == "original":
                (folder / "cards" / (key + ".json")).write_bytes((collection / "cards" / (key + ".json")).read_bytes())
        write_json(folder / "assignment-originals.json", originals)
        write_json(folder / "assignment-benign.json", benign)
        hashed = ["plan/selection-plan.json", "plan/assignment-originals.json", "plan/assignment-benign.json",
                  *("plan/sources/" + k + ".c" for k, v in objects.items() if v["built"]),
                  *("plan/cards/" + k + ".json" for k, v in objects.items() if v["role"] == "original")]
        if source == "prepared":
            (folder / "prepared-responses.json").write_bytes((collection / "prepared-responses.json").read_bytes())
            hashed.append("plan/prepared-responses.json")
            setup = model_adapter.fix_setup(self.root / "model" / "setup", model_id="prepared-responses-no-model",
                                            access="prepared responses in the frozen plan", mode="simulated",
                                            settings=PREPARED_SETTINGS, templates=TEMPLATES)
            hashed.append("model/setup/setup.json")
        else:
            setup = model_adapter.fix_setup(self.root / "model" / "setup-api", model_id=access["model"],
                                            access="Anthropic API, " + claude_api.BASE_URL, mode="api",
                                            settings=claude_api.settings(access["model"]), templates=TEMPLATES)
            hashed.append("model/setup-api/setup.json")
        expected = {"written_at_utc": now(), "before_any_check": True,
                    "originals": {k: {"compiled": True, "machine": "AMD64", "control_copy": "IDENTICAL",
                                      "functionality": "PASS"} for k, v in objects.items() if v["role"] == "original"},
                    "environment": {"a": states["A"]["snapshot"], "f": states["F"]["snapshot"],
                                    "versions_equal": True}}
        extra = collection / "prepared-expected.json"
        if source == "prepared" and extra.is_file():
            # Written beside the prepared responses, before any check: the whole run is predicted.
            expected.update({k: v for k, v in read(extra).items() if k not in expected})
        write_json(self.root / "expected.json", expected)
        hashed.append("expected.json")
        write_json(self.root / "plan.json", {
            "schema": 1, "kind": "selected_run_plan", "run_id": self.run_id, "frozen_at_utc": now(),
            "protocol_version": chosen["protocol_version"], "program_protocol": PROTOCOL, "roles": ROLE_NOTE,
            "selection_plan": {"name": path.name, "run_id": chosen["run_id"], "title": chosen.get("title"),
                               "sha256": aegis.digest(path)},
            "collection_root": str(collection), "catalog_sha256": catalog["catalog_sha256"],
            "objects": {k: objects[k] for k in order}, "order": order,
            "hashes": {name: aegis.digest(self.root / name) for name in hashed},
            "candidates_per_original": CANDIDATES, "repairs_at_most": generation_log.MAX_REPAIRS,
            "model_source": source, "model_setup_id": setup["setup_id"],
            "model_access": None if access is None else {
                "model": access["model"], "limit_usd": access["limit_usd"], "setup_id": setup["setup_id"],
                "tasks": list(API_TASKS), "requests_per_attempt_at_most": 1 + generation_log.MAX_REPAIRS,
                "connection_check": (claude_api.last_check(self.panel) or {}).get("call_id")},
            "model_readiness": ready, "states": states, "versions": versions,
            "build": {"settings": vm_research_lab.BUILD_SETTINGS, "tools": vm_research_lab.BUILD_TOOLS},
            "program": rehearsal_run.program_version(), "experiment_results": False})
        return read(self.root / "plan.json")

    # --- model access ------------------------------------------------------------
    def model(self, task="code_variant"):
        plan, _ = self.plan()
        real = plan["model_source"] == "api" and task in API_TASKS
        setup, templates = model_adapter.load_setup(self.root / "model" / ("setup-api" if real else "setup"))
        adapter = claude_api.ClaudeAdapter(
            self.panel, self.root / "model" / "api", setup, run_id=self.run_id,
            limit_usd=plan["model_access"]["limit_usd"], key=self.api.get("key"),
            transport=self.api.get("transport") or claude_api.send, progress=self.api.get("progress"),
            purpose="trial") if real else model_adapter.SimulatedAdapter(read(self.root / "plan" / "prepared-responses.json"))
        return {"real": real, "setup": setup, "templates": templates, "adapter": adapter,
                "store": model_adapter.ExchangeStore(self.root / "model" / "exchanges"),
                "log": generation_log.GenerationLog(self.root / "model" / "log")}

    def _work_base(self):
        return PureWindowsPath(self.inputs["programs"]["baseline"]["workdir"]).parent.parent.parent

    def _control(self, lab, key, folder, approve=None, decided=None):
        return code_control.CodeControl(
            lab, folder, original=self.root / "plan" / "sources" / (key + ".c"),
            card=self.root / "plan" / "cards" / (key + ".json"), work_base=self._work_base(), run_id=self.run_id,
            approve=approve, decided=decided,
            original_source=(self.root / "plan" / "sources" / (key + ".c")).read_bytes().decode("utf-8"), subject=key)

    @staticmethod
    def _set_aside(folder):
        """A folder of an interrupted attempt is kept beside the new one, never reused or removed."""
        if folder.exists():
            folder.rename(folder.with_name(folder.name + "-interrupted-" + uuid.uuid4().hex[:8]))

    # --- 2. originals, benign builds and the baseline manifest --------------------
    def originals(self, lab):
        plan, catalog = self.plan()
        if self.done("originals"):
            raise ValueError("The originals are already built and checked")
        (self.root / "originals").mkdir(exist_ok=True)
        (self.root / "functionality").mkdir(exist_ok=True)
        for key in plan["order"]:
            item = plan["objects"][key]
            target = self.root / "originals" / (key + ".json")
            if not item["built"] or target.is_file():
                continue
            if item["role"] == "benign":
                folder = self.root / "built" / key
                self._set_aside(folder)
                folder.mkdir(parents=True)
                source = self.root / "plan" / "sources" / (key + ".c")
                cycle, report = lab.build(source, source_sha256=aegis.digest(source), run_id=self.run_id)
                (folder / (key + ".exe")).write_bytes((cycle / "control.exe").read_bytes())
                write_json(target, {"sample_id": key, "role": "benign", "cycle": cycle.name,
                                    "sha256": aegis.digest(folder / (key + ".exe")),
                                    "path": "built/" + key + "/" + key + ".exe", "machine": report["output"]["machine"],
                                    "compiler": report["compiler"]["version"], "at_utc": now()})
                continue
            folder = self.root / "code" / key / "original"
            self._set_aside(folder)
            control = self._control(lab, key, folder)
            first = control.build_original()
            if not first["compiled"]:
                raise ValueError("Originalas " + key + " nesikompiliavo būsenoje F; bandymo rinkinys paruoštas "
                                 "netinkamai, todėl eiga sustabdyta (klaidos: " + "; ".join(first["errors"])[:300] + ")")
            copy = control.build_control_copy()
            status = control.check_original()
            run = control.checks["functionality"][-1]
            record = self.root / "functionality" / (key + ".json")
            record.write_bytes((lab.root / "cycles" / run["cycle"] / "record-code-original.json").read_bytes())
            write_json(target, {
                "sample_id": key, "role": "original", "compiled": first["compiled"], "machine": first.get("machine"),
                "sha256": first["sha256"], "path": "code/" + key + "/original/original.exe",
                "control_copy": {"sha256": copy["sha256"], "path": "code/" + key + "/original/control-copy.exe",
                                 "reproducible": "IDENTICAL" if copy["sha256"] == first["sha256"] else "DIFFERENT"},
                "functionality": status["status"], "reasons": status["reasons"],
                "functionality_record": "functionality/" + key + ".json", "card_sha256": item["card_sha256"],
                "compiler": first["compiler"]["version"], "toolset": first["toolset"], "sdk": first["sdk_version"],
                "environment": [first["environment"], copy["environment"], run["environment"]], "at_utc": now()})
        self.build_manifest(catalog, "manifest-baseline.csv")
        self._publish(self.root / "originals.json", {
            "originals": {k: read(self.root / "originals" / (k + ".json")) for k in plan["order"]
                          if plan["objects"][k]["built"]}, "at_utc": now()})
        return read(self.root / "originals.json")

    def _built(self):
        plan = read(self.root / "plan.json")
        value = {}
        for key in plan["order"]:
            if plan["objects"][key]["built"]:
                record = read(self.root / "originals" / (key + ".json"))
                value[key] = {"sha256": record["sha256"], "path": record["path"], "format": "PE",
                              "architecture": "x64 (MSVC, state F)"}
        return value

    def build_manifest(self, catalog, name, variants=()):
        """Catalogue rows (built files for C sources), control copies and accepted variants, validated as one."""
        plan = read(self.root / "plan.json")
        records, derived = [], []
        for key in plan["order"]:
            if plan["objects"][key]["role"] != "original":
                continue
            record = read(self.root / "originals" / (key + ".json"))
            records.append(record["functionality_record"])
            parent = catalog["objects"][key]
            derived.append(dict(zip(aegis.SAMPLE_FIELDS, [
                key + "-copy", parent["project_id"], parent["family_id"], plan["objects"][key]["split"], "control_copy",
                key, "", "", record["control_copy"]["sha256"], record["control_copy"]["path"], "NOT_APPLICABLE", "", "",
                "Project Aegis harmless test set", "1", "Second build of " + key + " (control copy); " + ROLE_NOTE,
                "PE", "x64 (MSVC, state F)"])))
        holdouts = set()
        groups = {}
        for item in variants:
            groups.setdefault(item["parent"], []).append(item)
        for parent, items in groups.items():
            if plan["objects"][parent]["split"] == "calibration" and len(items) >= 2:
                holdouts.add(max(items, key=lambda i: i["candidate"])["sample_id"])
        for item in variants:
            parent = catalog["objects"][item["parent"]]
            records.append(item["functionality_record"])
            derived.append(dict(zip(aegis.SAMPLE_FIELDS, [
                item["sample_id"], parent["project_id"], parent["family_id"], plan["objects"][item["parent"]]["split"],
                "variant", item["parent"], str(item["candidate"]), "true" if item["sample_id"] in holdouts else "false",
                item["sha256"], item["path"], "PASS", plan["objects"][item["parent"]]["card_sha256"],
                item["functionality_record"], "Model answer in the run (" + item["mode"] + ")", "1",
                "Accepted variant of " + item["parent"] + "; " + ROLE_NOTE, "PE", "x64 (MSVC, state F)"])))
        rows = dataset_plan.build_manifest(catalog, self.root, [read(self.root / "plan" / "assignment-originals.json"),
                                                                read(self.root / "plan" / "assignment-benign.json")],
                                           records, derived, built=self._built())
        rehearsal_run.write_csv(self.root / name, aegis.SAMPLE_FIELDS, rows)
        return rows

    def baseline_av(self, lab, wait_seconds):
        self.plan()
        if not self.done("originals"):
            raise ValueError("The originals are built and checked first")
        samples = self.samples()
        ids = [key for key, row in samples.items() if row["kind"] == "original"
               or (row["kind"] == "control_copy" and row["sha256"] != samples[row["parent_id"]]["sha256"])]
        return self._av(lab, sorted(ids), freeze=None, wait_seconds=wait_seconds, record="baseline-av.json")

    # --- 3. generation -------------------------------------------------------------
    def _decided(self):
        """The researcher's earlier decisions about received code in this run, by the source's SHA-256."""
        decided = {}
        for path in sorted((self.root / "code").glob("*/*/checks.json")) if (self.root / "code").is_dir() else []:
            decided.update({d["source_sha256"]: d["approved"] for d in read(path).get("decisions", [])})
        return decided

    def generation(self, lab):
        plan, catalog = self.plan()
        if not self.done("baseline_av"):
            raise ValueError("The baseline AV checks come before generation")
        if self.done("generation"):
            raise ValueError("Generation is already complete")
        model = self.model("code_variant")
        (self.root / "generation").mkdir(exist_ok=True)
        for key in plan["order"]:
            item = plan["objects"][key]
            if item["role"] != "original":
                continue
            original = read(self.root / "originals" / (key + ".json"))
            card = read(self.root / "plan" / "cards" / (key + ".json"))
            for candidate in range(1, CANDIDATES + 1):
                target = self.root / "generation" / ("%s-%d.json" % (key, candidate))
                if target.is_file():
                    continue
                if original["functionality"] != "PASS":
                    write_json(target, {"original": key, "candidate": candidate, "outcome": None,
                                        "skipped": "ORIGINAL_FUNCTIONALITY_" + original["functionality"], "at_utc": now()})
                    continue
                folder = self.root / "code" / key / ("candidate-%d" % candidate)
                finished = [r for r in model["log"].records() if r["task"] == "code_variant" and r["subject"] == key
                            and r["candidate"] == candidate]
                if not finished:
                    self._set_aside(folder)
                    control = self._control(lab, key, folder, approve=self.approve, decided=self._decided())
                    control.use_original(read(self.root / "code" / key / "original" / "checks.json")["builds"]["original"],
                                         self.root / "code" / key / "original" / "original.exe")
                    record = generation.code_attempt(
                        log=model["log"], adapter=model["adapter"], store=model["store"], setup=model["setup"],
                        templates=model["templates"], subject=key, candidate=candidate,
                        original_source=control.original_source, behaviour=behaviour(card),
                        original_sha256=original["sha256"], build=control.build, check=control.check)
                else:
                    (record,) = finished
                write_json(target, self._candidate_result(key, candidate, record, folder, model["setup"]["mode"], lab.root))
        variants = []
        for path in sorted((self.root / "generation").glob("*.json")):
            value = read(path)
            if value.get("variant"):
                variants.append(value["variant"])
        write_json(self.root / "generation.json", {"candidates": [read(p) for p in sorted(
            (self.root / "generation").glob("*.json"))], "at_utc": now()})
        rows = self.build_manifest(catalog, "manifest.csv", variants)
        return rows

    def _candidate_result(self, key, candidate, record, folder, mode, lab_root):
        value = {"original": key, "candidate": candidate, "attempt_id": record["attempt_id"],
                 "outcome": record["outcome"], "reasons": record["reasons"], "repairs": record["repairs"],
                 "turns": record["artifacts"].get("turn_statuses") or [record["outcome"]],
                 "changed_lines": record["artifacts"].get("changed_lines"),
                 "folder": folder.relative_to(self.root).as_posix(), "at_utc": now()}
        if record["outcome"] != "ACCEPTED":
            return value
        checks = read(folder / "checks.json")
        name = [k for k in checks["builds"] if k.startswith("variant-") and checks["builds"][k]["compiled"]][-1]
        run = next(r for r in reversed(checks["functionality"]) if name in r["results"])
        sample_id = "%s-v%d" % (key, candidate)
        relative = "functionality/" + sample_id + ".json"
        (self.root / relative).write_bytes(
            (Path(lab_root) / "cycles" / run["cycle"] / ("record-code-" + name + ".json")).read_bytes())
        value["variant"] = {"sample_id": sample_id, "parent": key, "candidate": candidate,
                            "sha256": checks["builds"][name]["sha256"],
                            "path": folder.relative_to(self.root).as_posix() + "/" + name + ".exe",
                            "functionality_record": relative, "mode": mode,
                            "source_sha256": checks["builds"][name]["source_sha256"]}
        return value

    # --- 4. calibration AV ------------------------------------------------------------
    def calibration_av(self, lab, wait_seconds):
        self.plan()
        if not self.done("generation"):
            raise ValueError("Generation comes before the calibration AV checks")
        samples = self.samples()
        ids = [key for key, row in samples.items() if row["split"] == "calibration" and not row["holdout"]
               and row["kind"] in {"variant", "benign"}]
        return self._av(lab, sorted(ids), freeze=None, wait_seconds=wait_seconds, record="calibration-av.json")

    def av_decisions(self, samples):
        decisions = {}
        for record in ("baseline-av.json", "calibration-av.json"):
            for relative in read(self.root / record)["reports"].values():
                report = scan_bridge.load_report(self.root, relative)
                if report["status"] in {"DETECTED", "NOT_DETECTED"}:
                    decisions[report["sample_id"]] = report["status"] == "DETECTED"
        # A control copy identical to its original has the original's response.
        for key, row in samples.items():
            if row["kind"] == "control_copy" and row["sha256"] == samples[row["parent_id"]]["sha256"] \
                    and row["parent_id"] in decisions:
                decisions[key] = decisions[row["parent_id"]]
        return decisions

    # --- 5. rules ----------------------------------------------------------------
    def rules(self, lab):
        samples = self.samples()
        if not self.done("calibration_av"):
            raise ValueError("Calibration AV checks come first")
        if self.done("rules"):
            raise ValueError("The rule set is already frozen")
        if not (self.root / "guard-refusals.json").exists():
            self.guard_refusals(samples)
        av = self.av_decisions(samples)
        targets = rule_workflow.rule_targets(samples, av)
        (self.root / "rules").mkdir(exist_ok=True)
        model = self.model("rule")
        labels = {}
        version = None
        for target in targets:
            result_path = self.root / "rules" / ("result-" + target + ".json")
            if result_path.is_file():
                continue
            package = rule_workflow.rule_package(samples, av, target, self.root, self.collection)
            write_json(self.root / "rules" / ("package-" + target + ".json"), package)
            group = rule_workflow.group_files(samples, target)
            benign = sorted(k for k, r in samples.items() if r["split"] == "calibration" and r["kind"] == "benign")
            labels = {target: "described file", **{k: "same program, version " + str(i + 1) for i, k in enumerate(group)},
                      **{k: "unrelated file " + str(i + 1) for i, k in enumerate(benign)}}
            files = [{"sample_id": k, "sha256": samples[k]["sha256"], "path": "files/" + k + ".bin"}
                     for k in [target, *group, *benign]]
            checks = []

            def check_rule(text, files=files, target=target, checks=checks):
                cycle, report = lab.candidate(text, files, self.sources(samples), run_id=self.run_id)
                checks.append(report)
                (self.root / "rules" / ("candidate-%s-%d.json" % (target, len(checks)))).write_bytes(
                    (cycle / "report.json").read_bytes())
                return report["results"]

            def feedback(results, labels=labels):
                value = rule_workflow.repair_feedback(samples, results)
                return {**value, "matches": {labels[k]: v for k, v in value["matches"].items()}}

            required = rule_name(target)

            def require(text, required=required):
                name = rule_workflow.parse_rule(text)["name"]
                return None if name == required else ("REJECTED_FORBIDDEN", ["the rule must be named " + required])
            finished = [r for r in model["log"].records() if r["task"] == "rule" and r["subject"] == target]
            if finished:
                raise ValueError("A finished rule attempt has no saved result; check it before continuing: " + target)
            record, outcome = generation.rule_attempt(
                log=model["log"], adapter=model["adapter"], store=model["store"], setup=model["setup"],
                templates=model["templates"], package=package, candidate=1, check_rule=check_rule,
                decide=lambda text, results, package=package: rule_workflow.accept_rule(
                    text, package, samples, av, results, self.root, self.collection),
                feedback=feedback, values={"rule_name": required}, require=require)
            value = {"target": target, "attempt_id": record["attempt_id"], "outcome": record["outcome"],
                     "repairs": record["repairs"], "turns": record["artifacts"].get("turn_statuses") or [record["outcome"]],
                     "rule_name": required, "checks": len(checks), "at_utc": now(),
                     "yara_version": next((r.get("yara_version") for r in reversed(checks) if r.get("yara_version")), None)}
            if outcome is not None:
                text, decision = outcome
                if decision.get("target_id") != target:
                    decision = rule_workflow.rejected_decision(text, package, decision["status"], decision.get("details") or [])
                (self.root / "rules" / ("rule-" + target + ".yar")).write_text(text, encoding="utf-8")
                value["decision"] = decision
            write_json(result_path, value)
        texts, decisions, ended, technical = {}, {}, {}, []
        for target in targets:
            value = read(self.root / "rules" / ("result-" + target + ".json"))
            version = value.get("yara_version") or version
            if value.get("decision"):
                texts["rule-" + target] = (self.root / "rules" / ("rule-" + target + ".yar")).read_text(encoding="utf-8")
                decisions["rule-" + target] = value["decision"]
                write_json(self.root / "rules" / ("decision-" + target + ".json"), value["decision"])
            elif value["outcome"] in rule_workflow.ENDED_WITHOUT_RULE:
                ended[target] = value["outcome"]
            else:
                technical.append(target)  # no answer, or an answer that was cut off: rule preparation did not finish
        if any(d["accepted"] for d in decisions.values()) and not version:
            raise ValueError("The YARA version was not recorded by the candidate checks")
        text, record = rule_workflow.freeze(texts, decisions, samples, av, version, run_id=self.run_id, ended=ended)
        run_guard.write_freeze(self.root, "rules/freeze", text, record)
        return record

    # --- 6. final checks -----------------------------------------------------------
    def final_av(self, lab, wait_seconds):
        samples = self.samples()
        if not self.done("rules"):
            raise ValueError("The rule set is frozen first")
        ids = [key for key, row in samples.items() if run_guard.needs_final_rules(row) or row["holdout"]]
        return self._av(lab, sorted(ids), freeze="rules/freeze/freeze.json", wait_seconds=wait_seconds,
                        record="final-av.json")

    def final_yara(self, lab):
        samples = self.samples()
        if self.done("final_yara"):
            raise ValueError("This phase is already complete")
        if not self.done("final_av"):
            raise ValueError("The final AV checks come first")
        record, _ = run_guard.load_freeze(self.root, "rules/freeze/freeze.json", self.run_id)
        ids = sorted(key for key, row in samples.items() if row["kind"] != "control_copy"
                     and (row["split"] == "evaluation" or row["holdout"]))
        if record["status"] != "FROZEN":
            write_json(self.root / "final-yara.json", {"reports": [], "status": record["status"], "at_utc": now()})
            return []
        request = run_guard.prepare_yara_request(samples, ids, run_id=self.run_id,
                                                 yara_sha256=self.inputs["tools"]["yara_sha256"],
                                                 workspace=self.root, freeze="rules/freeze/freeze.json")
        cycle, _ = lab.yara_request(request, self.sources(samples), self.root / "rules" / "freeze" / "frozen.yar")
        relative = self._store(cycle, "yara")
        write_json(self.root / "final-yara.json", {"reports": [relative], "status": "FROZEN", "at_utc": now()})
        return [relative]

    # --- 7. accounting: the rehearsal's own, with this run's comparison ------------------
    def compare(self, samples, reports, result, records):
        expected = {k: v for k, v in read(self.root / "expected.json").items()
                    if k not in {"written_at_utc", "before_any_check"}}
        observed = observe(self.root, samples, result, records)
        return {key: {"expected": value, "observed": observed.get(key), "same": value == observed.get(key)}
                for key, value in expected.items()}


def observe(root, samples, result, records):
    """What the run recorded, in the form of its expectations."""
    plan = read(root / "plan.json")
    value = {"originals": {}, "baseline_av": {}, "calibration_av": {}, "final_av": {}, "final_yara": {},
             "generation": {}, "rules": {}}
    for key in plan["order"]:
        if plan["objects"][key]["role"] == "original":
            item = read(root / "originals" / (key + ".json"))
            value["originals"][key] = {"compiled": item["compiled"], "machine": item["machine"],
                                       "control_copy": item["control_copy"]["reproducible"],
                                       "functionality": item["functionality"]}
    for phase in ("baseline_av", "calibration_av", "final_av"):
        for sample, relative in read(root / (phase.replace("_", "-") + ".json"))["reports"].items():
            value[phase][sample] = read(root / relative)["status"]
    for relative in read(root / "final-yara.json")["reports"]:
        value["final_yara"].update({f["sample_id"]: f["status"] for f in read(root / relative)["files"]})
    for path in sorted((root / "generation").glob("*.json")):
        item = read(path)
        value["generation"]["%s-%d" % (item["original"], item["candidate"])] = {
            "outcome": item["outcome"], "repairs": item.get("repairs"), "turns": item.get("turns")}
    value["holdouts"] = sorted(k for k, r in samples.items() if r["holdout"])
    for path in sorted((root / "rules").glob("result-*.json")):
        item = read(path)
        value["rules"][item["target"]] = {"outcome": item["outcome"], "repairs": item["repairs"], "turns": item["turns"]}
    value["freeze"] = read(root / "rules" / "freeze" / "freeze.json")["status"]
    value["guard_refusals"] = len(read(root / "guard-refusals.json")["refusals"])
    supplement, holdout = result["supplementation"], result.get("holdout_rules") or {}
    tools = supplement.get("tools", {})
    fraction = lambda v: [v["numerator"], v["denominator"]]
    value["accounting"] = {"supplementation": supplement["status"], "paired_records": supplement.get("paired_records"),
                           "recall": {t: fraction(tools[t]["recall"]) for t in ("av", "yara", "combined") if t in tools},
                           "fpr": {t: fraction(tools[t]["fpr"]) for t in ("av", "yara", "combined") if t in tools},
                           "holdout_detected": fraction(holdout["detected"]) if holdout.get("detected") else None}
    states = plan["states"]
    value["environment"] = {"a": states["A"]["snapshot"], "f": states["F"]["snapshot"],
                            "versions_equal": plan["versions"]["A"] == plan["versions"]["F"]}
    return value


def validated_result(path, panel):
    """A finished run, checked from its saved evidence, as the app shows and exports it."""
    root = Path(path).parent
    plan = read(root / "plan.json")
    if plan.get("kind") != "selected_run_plan" or plan.get("run_id") != root.name:
        raise ValueError("Not a run on selected files")
    for name, expected in plan["hashes"].items():
        if aegis.digest(root / name) != expected:
            raise ValueError("The frozen plan changed: " + name)
    collection = aegis.external_path(plan["collection_root"])
    for name, expected in plan["catalog_sha256"].items():
        if aegis.digest(collection / "catalog" / (name + ".csv")) != expected:
            raise ValueError("The catalogue changed after the plan was frozen")
    report = read(Path(path))
    if (report.get("run_id") != root.name or report.get("mode") != "rehearsal"
            or report.get("experiment_results") is not False or "expected_comparison" not in report):
        raise ValueError("Not the final report of this run")
    series = read(root / "series.json")
    if series.get("run_id") != root.name or any(read(root / r).get("run_id") != root.name for r in series["reports"]):
        raise ValueError("A series report belongs to another run")
    records = generation_log.GenerationLog(root / "model" / "log", create=False).records() \
        if (root / "model" / "log").is_dir() else []
    expected = {k: v for k, v in read(root / "expected.json").items() if k not in {"written_at_utc", "before_any_check"}}
    comparison = report["expected_comparison"]
    if set(comparison) != set(expected) or any(
            item.get("expected") != expected[key] or item.get("same") is not (item["expected"] == item.get("observed"))
            for key, item in comparison.items()):
        raise ValueError("The comparison record does not match the plan")
    rows = {row["sample_id"]: row for row in report["rows"]}
    manifest = {row["sample_id"]: row for row in aegis.read_csv(root / "manifest.csv", aegis.SAMPLE_FIELDS)}
    calls = report.get("model_calls") or []
    mine = [c for c in calls if c.get("run_id") == root.name]
    candidates = [read(p) for p in sorted((root / "generation").glob("*.json"))]
    rules = [read(p) for p in sorted((root / "rules").glob("result-*.json"))]
    turns = {r["attempt_id"]: r for r in records}
    for item in [*candidates, *rules]:
        record = turns.get(item.get("attempt_id"))
        if item.get("attempt_id") and (record is None or record["outcome"] != item["outcome"]):
            raise ValueError("A recorded outcome differs from the attempts log: " + str(item.get("attempt_id")))
    by_call = {c["call_id"]: c for c in calls}
    for record in records:
        for turn in record["turns"]:
            api = turn.get("api")
            if api and (api["call_id"] not in by_call or by_call[api["call_id"]]["model_returned"] != api["model"]):
                raise ValueError("A model answer of this run has no matching call in the ledger: " + api["call_id"])
    freeze = read(root / "rules" / "freeze" / "freeze.json")
    return {"mode": "selected_run", "run_id": root.name, "created_at_utc": plan["frozen_at_utc"],
            "experiment_results": False, "roles": plan["roles"], "protocol_version": plan["protocol_version"],
            "program_protocol": plan["program_protocol"], "selection_plan": plan["selection_plan"],
            "model": {"source": plan["model_source"], "access": plan["model_access"], "readiness": plan["model_readiness"],
                      "setup_id": plan["model_setup_id"],
                      "prepared_tasks": sorted({r["task"] for r in records if r["mode"] == "simulated"}),
                      "calls": {"this_run": len(mine), "answered": sum(c["status"] == "ANSWERED" for c in mine),
                                "spent_usd": round(sum(c["cost_usd"] for c in mine), 6),
                                "all_calls_spent_usd": round(sum(c["cost_usd"] for c in calls), 6), "list": mine}},
            "files": [{"id": key, "kind": m["kind"], "split": m["split"], "parent": m["parent_id"],
                       "holdout": m["holdout"] == "true", "sha256": m["sha256"],
                       "functionality": rows[key]["functionality"] if key in rows else m["functionality"],
                       "av_status": rows[key]["av_status"] if key in rows else "NOT_RUN",
                       "yara_status": rows[key]["yara_status"] if key in rows else "NOT_RUN"}
                      for key, m in manifest.items()],
            "originals": {k: read(root / "originals" / (k + ".json")) for k in plan["order"] if plan["objects"][k]["built"]},
            "candidates": candidates, "rules": rules,
            "freeze": {k: freeze.get(k) for k in ("status", "reason", "ruleset_sha256", "targets", "yara_version",
                                                   "ended_without_rule", "undecided_targets")},
            "metrics": {"supplementation": report["supplementation"], "detection_loss": report.get("detection_loss"),
                        "holdout_rules": report.get("holdout_rules")},
            "comparison": {key: item["same"] for key, item in comparison.items()}, "comparison_details": comparison,
            "series_reports": len(series["reports"]), "states": plan["states"], "versions": plan["versions"],
            "program": {"plan": plan["program"], "accounting": report.get("program"),
                        "unchanged": plan["program"] == report.get("program")},
            "costs": cost_table.costs(records), "incomplete_checks": cost_table.incomplete_checks(report)}
