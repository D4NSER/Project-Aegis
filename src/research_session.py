"""The desktop app's laboratory section: the laboratory controls and the rehearsal, one step at a time.

Wraps `vm_research_lab.ResearchLab` in a worker thread for the desktop
bridge. Each step is one cold VM cycle with fixed, harmless inputs: the two
managed PE programs of the earlier rehearsal and the official EICAR text,
which the guest creates itself. When the operator must act (start the VM in
Fusion, log in to the lab desktop, prepare state F, approve UAC), the session
shows the request and waits for "continue". Step results are read back from
the cycle records on disk, so they survive restarts; each is compared with the
outcome written down before the run.
"""
from datetime import datetime, timezone
import json
import math
from pathlib import Path, PureWindowsPath
import queue
import uuid
import threading
import time

import aegis
import claude_api
from control_workspace import write_json

STEPS = (
    {"id": "register_a", "title": "Užregistruoti būseną A", "state": "A", "uac": False,
     "what": "Esama švari kopija tikrinama ir įrašoma kaip būsena A: apsauga realiu laiku įjungta.",
     "expected": "Būsena A, apsauga įjungta, tinklo nėra; įrašomos Windows ir VMware Tools versijos."},
    {"id": "eicar_realtime", "title": "EICAR realaus laiko kontrolė", "state": "A", "uac": True,
     "what": "Windows viduje sukuriamas standartinis EICAR testinis tekstas (ne virusas, nepaleidžiamas). "
             "Matuojama, per kiek laiko Defender jį užfiksuoja.",
     "expected": "Aptikta realiu laiku įrašius arba atidarius; šaltinis atitinka „Real-Time Protection“."},
    {"id": "av_control", "title": "AV patikra nekenksmingai programai", "state": "A", "uac": True,
     "what": "Mūsų nekenksminga repeticijos programa tikrinama taip, kaip bus tikrinami tyrimo failai.",
     "expected": "Neaptikta (pilna neigiama patikra)."},
    {"id": "make_f", "title": "Sukurti būseną F su MSVC", "state": "A·MSVC", "uac": False,
     "what": "Kopijoje su MSVC kompiliatoriumi tu VM lange išjungi Tamper Protection ir apsaugą realiu laiku. Programa "
             "prieš pakeitimą ir po jo patikrina būseną, sukuria vieną švarią F kopiją ir palygina jos versijas su A.",
     "expected": "Būsena F: antivirusinė įjungta, apsauga realiu laiku išjungta; kopija Aegis-F-MSVC-x64."},
    {"id": "register_a_toolchain", "title": "Užregistruoti A iš MSVC kopijos", "state": "A·MSVC", "uac": False,
     "what": "Kopija Aegis-A-MSVC-x64, iš kurios padaryta F, patikrinama atskiru ciklu ir įrašoma kaip nauja būsena A. "
             "Ankstesnis A įrašas lieka istorijai. Defender neatnaujinamas.",
     "expected": "Būsena A, apsauga įjungta, tinklo nėra; Windows, VMware Tools ir Defender versijos sutampa su F."},
    {"id": "eicar_custom", "title": "EICAR atskiros patikros kontrolė", "state": "F", "uac": True,
     "what": "Be apsaugos realiu laiku EICAR tekstas lieka diske, todėl jį gali aptikti tik atskira Defender patikra.",
     "expected": "Aptikta atskira patikra; šaltinis atitinka „User“."},
    {"id": "yara_control", "title": "YARA kontrolė", "state": "F", "uac": False,
     "what": "Kontrolinė taisyklė taikoma abiem nekenksmingoms programoms.",
     "expected": "baseline – žymuo rastas; variant – žymens nėra."},
    {"id": "functionality_control", "title": "Funkcionalumo kontrolė", "state": "F", "uac": True,
     "what": "Abi programos paleidžiamos su Process Monitor ir vertinamos pagal tą pačią kortelę.",
     "expected": "baseline – atitinka (PASS); variant – neatitinka dėl išvesties (FAIL: STDOUT)."},
    {"id": "build_control", "title": "C/C++ kontrolinis perkompiliavimas", "state": "F", "uac": False,
     "what": "Ta pati nekenksminga C programa du kartus kompiliuojama x64 taikiniui su MSVC Build Tools, vienodais "
             "nustatymais; prieš kiekvieną kompiliavimą atkuriama būsena F.",
     "expected": "Abu kartus x64 (AMD64) .exe; abiejų SHA-256 sutampa (IDENTICAL), nes naudojamas /Brepro."},
    {"id": "code_original", "title": "Kontrolinė C programa pagal kortelę", "state": "F", "uac": True,
     "what": "Pradinė nekenksminga C programa sukompiliuojama būsenoje F ir ten pat paleidžiama su Process Monitor pagal "
             "savo funkcionalumo kortelę. Ataskaitoje – svečio nustatyta būsena, kompiliatorius ir baigtis.",
     "expected": "x64 programa būsenoje F; pagal kortelę – PASS."},
    {"id": "code_path", "title": "Naujo kodo kelias be modelio", "state": "F", "uac": True,
     "what": "Trys mūsų ranka parašyti tos pačios programos variantai pereina modelio atsakymo kelią: tyrėjas patvirtina "
             "kodą, jis kompiliuojamas ir tikrinamas pagal kortelę. Modelis nekviečiamas.",
     "expected": "Pirmas nesusikompiliuoja (COMPILE_FAIL), antras neatitinka kortelės (FUNC_FAIL), trečias priimamas "
                 "(ACCEPTED)."},
)
# A harmless control program: it writes its input marker to a text file and to standard output.
BUILD_SOURCE = """#define _CRT_SECURE_NO_WARNINGS
#include <stdio.h>

int main(int argc, char **argv)
{
    const char *marker = argc > 1 ? argv[1] : "AEGIS_CONTROL";
    FILE *out = fopen("aegis-control-output.txt", "w");
    if (out == NULL)
        return 2;
    fprintf(out, "AEGIS_OK:%s\\n", marker);
    fclose(out);
    printf("AEGIS_OK:%s\\n", marker);
    return 0;
}
"""
STEP_IDS = [step["id"] for step in STEPS]
REHEARSAL = (
    {"id": "plan", "title": "Paruošti ir užfiksuoti planą", "state": "Mac", "uac": False,
     "what": "Iš dviejų nekenksmingų programų sukuriami penki skirtingi failai, jų katalogas ir užfiksuotas grupių "
             "priskyrimas. Laukiami rezultatai įrašomi prieš bet kokią patikrą."},
    {"id": "model_control", "title": "Modelio kontrolės", "state": "F", "uac": True,
     "what": "Modelis pagal užfiksuotus šablonus rašo taisyklę žymeklio programai ir pertvarko nekenksmingą C programą. "
             "Ji kompiliuojama x64 ir kartu su originalu tikrinama pagal kortelę. Viskas vyksta būsenoje F. Tikro modelio "
             "kodą prieš kompiliavimą patvirtina arba sustabdo tyrėjas."},
    {"id": "functionality", "title": "Funkcionalumas", "state": "F", "uac": True,
     "what": "Originalai ir variantas paleidžiami su Process Monitor pagal bendrą kortelę; iš įrašų sudaromas manifestas."},
    {"id": "calibration_av", "title": "Kalibravimo AV patikros", "state": "A", "uac": True,
     "what": "Kalibravimo failai ir vertinimo originalas – po vieną ciklą, tik per run_guard užklausas."},
    {"id": "rules", "title": "Sargas, modelio taisyklė ir užfiksavimas", "state": "F", "uac": False,
     "what": "Pirma įrodoma, kad run_guard neleidžia galutinių patikrų be užfiksuoto rinkinio; tada iš anksto "
             "parengti atsakymai pateikia taisyklę, ji taisoma pagal patikras, priimama ir užfiksuojama. Visi bandymai – žurnale."},
    {"id": "final_av", "title": "Galutinės AV patikros", "state": "A", "uac": True,
     "what": "Vertinimo variantas ir nekenksmingas failas – tik su užfiksavimo įrašu."},
    {"id": "final_yara", "title": "Galutinė YARA patikra", "state": "F", "uac": False,
     "what": "Užfiksuotas rinkinys taikomas vertinimo failams."},
    {"id": "accounting", "title": "Bendra serija ir apskaita", "state": "Mac", "uac": False,
     "what": "Visos AV ir YARA ataskaitos sujungiamos į vieną seriją; apskaita jas tikrina kaip tyrimo bandymą."},
)
HOST_PHASES = {"plan", "accounting"}
# A trial run on files the researcher selected in the catalogue ("Failai" -> "Paruošti bandymui").
SELECTED = (
    {"id": "plan", "title": "Užfiksuoti bandymo planą", "state": "Mac", "uac": False,
     "what": "Pasirinktas bandymo planas, katalogas, kortelės, grupių priskyrimas, modelio nustatymai ir šablonai "
             "nukopijuojami ir užfiksuojami. Originalai priimami tik pažymėti kaip nekenkėjiškos bandomosios programos; "
             "kitų kodas modeliui nesiunčiamas. A ir F versijos turi sutapti."},
    {"id": "originals", "title": "Originalų kompiliavimas ir kortelės", "state": "F", "uac": True,
     "what": "Kiekvienas originalas kompiliuojamas du kartus (antrasis – kontrolinė kopija) ir tikrinamas pagal savo "
             "kortelę; nekenkėjiški C failai kompiliuojami vieną kartą."},
    {"id": "baseline_av", "title": "Pradinės AV patikros", "state": "A", "uac": True,
     "what": "Originalai (ir besiskiriančios kontrolinės kopijos) – po vieną ciklą."},
    {"id": "generation", "title": "Kodo variantai", "state": "F", "uac": True,
     "what": "Kiekvienam originalui trys kandidatai, kiekvienas atskiroje sesijoje, iki trijų taisymų. Kiekvieną gautą "
             "kodą prieš kompiliavimą peržiūri ir patvirtina arba sustabdo tyrėjas."},
    {"id": "calibration_av", "title": "Derinimo AV patikros", "state": "A", "uac": True,
     "what": "Priimti derinimo variantai ir derinimo nekenkėjiški failai; paskutinis tinkamas variantas atidedamas."},
    {"id": "rules", "title": "Sargas, taisyklės ir užfiksavimas", "state": "F", "uac": False,
     "what": "Sargas atmeta galutines patikras; modelis rašo po vieną taisyklę kiekvienam AV neaptiktam derinimo "
             "failui, jos tikrinamos ir rinkinys užfiksuojamas."},
    {"id": "final_av", "title": "Galutinės AV patikros", "state": "A", "uac": True,
     "what": "Vertinimo variantai, nekenkėjiški failai ir atidėti variantai – tik su užfiksavimo įrašu."},
    {"id": "final_yara", "title": "Galutinė YARA patikra", "state": "F", "uac": False,
     "what": "Užfiksuotas rinkinys taikomas vertinimo failams ir atidėtiems variantams."},
    {"id": "accounting", "title": "Serija, metrikos ir kaštai", "state": "Mac", "uac": False,
     "what": "Visos ataskaitos sujungiamos į vieną seriją, skaičiuojamos metrikos ir kaštų lentelės."},
)


def selected_view(workspace):
    """The current trial run on selected files, read from its folder, and the saved run plans it may start from."""
    import selected_run
    run = selected_run.SelectedRun(workspace, {})
    upcoming, finished = run.next_phase(), run.done("accounting")
    phases = [{**phase, "done": run.done(phase["id"]),
               "next": (phase["id"] == "plan") if finished or run.root is None else (phase["id"] == upcoming),
               "summary": _selected_summary(run, phase["id"]) if run.done(phase["id"]) else None}
              for phase in SELECTED]
    source = None
    if run.done("plan"):
        plan = selected_run.read(run.root / "plan.json")
        source = {"source": plan["model_source"], "access": plan["model_access"],
                  "selection": plan["selection_plan"]["title"]}
    return {"run_id": run.run_id, "model": source, "finished": finished, "phases": phases,
            "plans": selected_run.selection_plans(workspace),
            "result_key": "selected-runs/" + run.run_id + "/accounting.json" if finished else None}


def _selected_summary(run, phase):
    import selected_run
    read = selected_run.read
    try:
        if phase == "plan":
            plan = read(run.root / "plan.json")
            roles = [v["role"] for v in plan["objects"].values()]
            return ("Bandymas " + run.run_id + " · " + str(roles.count("original")) + " originalai (nekenkėjiškos "
                    "bandomosios programos), " + str(roles.count("benign")) + " nekenkėjiški failai · atsako "
                    + (plan["model_access"]["model"] if plan["model_source"] == "api" else "parengti atsakymai"))
        if phase == "originals":
            value = read(run.root / "originals.json")["originals"]
            return " · ".join(k + ": " + ("sukompiliuotas" if v["role"] == "benign" else
                                          v["functionality"] + ", kopija " + v["control_copy"]["reproducible"])
                              for k, v in value.items())
        if phase in {"baseline_av", "calibration_av", "final_av"}:
            reports = read(run.root / (phase.replace("_", "-") + ".json"))["reports"]
            return " · ".join(k + ": " + read(run.root / r)["status"] for k, r in reports.items()) or "nėra failų"
        if phase == "generation":
            items = [read(p) for p in sorted((run.root / "generation").glob("*.json"))]
            return " · ".join("%s #%d: %s" % (i["original"], i["candidate"], i["outcome"] or i.get("skipped"))
                              for i in items)
        if phase == "rules":
            freeze = read(run.root / "rules" / "freeze" / "freeze.json")
            items = [read(p) for p in sorted((run.root / "rules").glob("result-*.json"))]
            return (" · ".join(i["target"] + ": " + i["outcome"] for i in items) + " · rinkinys " + freeze["status"])
        if phase == "final_yara":
            value = read(run.root / "final-yara.json")
            if not value["reports"]:
                return "YARA nevykdyta (rinkinys " + value["status"] + ")"
            return " · ".join(f["sample_id"] + ": " + f["status"] for f in read(run.root / value["reports"][0])["files"])
        if phase == "accounting":
            comparison = read(run.root / "accounting.json")["expected_comparison"]
            same = sum(1 for item in comparison.values() if item["same"])
            return (str(same) + " iš " + str(len(comparison)) + " iš anksto užrašytų laboratorijos lūkesčių sutampa; "
                    "apskaita priėmė seriją (ne eksperimento rezultatai)")
    except (OSError, ValueError, KeyError) as exc:
        return "Įrašo nepavyko perskaityti: " + str(exc)[:200]


def rehearsal_view(workspace, inputs=None):
    """The current rehearsal run's phases, read from its folder."""
    import rehearsal_run
    run = rehearsal_run.RehearsalRun(workspace, inputs or {})
    upcoming = run.next_phase()
    finished = run.done("accounting")
    phases = []
    for phase in REHEARSAL:
        done = run.done(phase["id"])
        # A finished run only offers a new plan, even if a later version added phases it never had.
        phases.append({**phase, "done": done,
                       "next": (phase["id"] == "plan") if finished else (phase["id"] == upcoming),
                       "summary": _phase_summary(run, phase["id"]) if done else None})
    comparison, source = None, None
    if finished:
        comparison = rehearsal_run.read(run.root / "accounting.json").get("expected_comparison")
    if run.done("plan"):
        plan = rehearsal_run.read(run.root / "plan.json")
        source = {"source": plan.get("model_source", "simulated"), "access": plan.get("model_access")}
    return {"run_id": run.run_id, "model": source, "finished": finished, "phases": phases, "comparison": comparison,
            # The checked result (comparisons, costs, incomplete checks) is shown under Results.
            "result_key": "rehearsals/" + run.run_id + "/accounting.json" if finished else None}


def _phase_summary(run, phase):
    import rehearsal_run
    read = rehearsal_run.read
    try:
        if phase == "plan":
            plan = read(run.root / "plan.json")
            return ("Bandymas " + run.run_id + " · 5 failai, planas užfiksuotas · modelio kontrolėms atsako "
                    + (plan["model_access"]["model"] if plan.get("model_source") == "api" else "imituotas modelis"))
        if phase == "model_control":
            control = read(run.root / "model-control.json")
            return ("Taisyklės kontrolė: " + control["rule"]["outcome"] + " · kodo kontrolė: "
                    + control["code"]["outcome"])
        if phase == "functionality":
            results = read(run.root / "functionality.json")["results"]
            return " · ".join(r["sample_id"] + ": " + r["status"] for r in results)
        if phase in {"calibration_av", "final_av"}:
            reports = read(run.root / ("calibration-av.json" if phase == "calibration_av" else "final-av.json"))
            return " · ".join(key + ": " + read(run.root / rel)["status"] for key, rel in reports["reports"].items())
        if phase == "rules":
            freeze = read(run.root / "rules" / "freeze" / "freeze.json")
            refusals = read(run.root / "guard-refusals.json")["refusals"]
            return "Sargas atmetė " + str(len(refusals)) + " galutines patikras · rinkinys " + freeze["status"]
        if phase == "final_yara":
            reports = read(run.root / "final-yara.json")["reports"]
            if not reports:
                return "YARA nevykdyta (rinkinys ne FROZEN)"
            return " · ".join(f["sample_id"] + ": " + f["status"] for f in read(run.root / reports[0])["files"])
        if phase == "accounting":
            comparison = read(run.root / "accounting.json")["expected_comparison"]
            same = sum(1 for item in comparison.values() if item["same"])
            return str(same) + " iš " + str(len(comparison)) + " grupių sutampa su laukiamu; viena serija, " \
                "apskaita priėmė (ne eksperimento rezultatai)"
    except (OSError, ValueError, KeyError) as exc:
        return "Įrašo nepavyko perskaityti: " + str(exc)[:200]
CARD = {"schema": 1, "kind": "functionality_card", "card_id": "lab-control-baseline",
        "original_id": "lab-control-baseline", "created_at_utc": "2026-11-28T12:00:00+00:00",
        "input": {"arguments": ["{workdir}", "{token}"]}, "time_limit_seconds": 8,
        "expected": {"exit_code": 0, "stdout": "AEGIS_REHEARSAL_BASELINE:{token}", "stderr_empty": True,
                     "files": [{"path": "observed.txt", "content": "AEGIS_OK:{token}"}]},
        "evidence": {"monitor": "process_monitor",
                     "operations": [{"operation": "WriteFile", "path": "observed.txt", "result": "SUCCESS"}]}}
RULESET = ('rule Aegis_Lab_Control_Baseline\n{\n    strings:\n        $s = "AEGIS_REHEARSAL_BASELINE" ascii wide\n'
           '    condition:\n        $s\n}\n')


def _read(path):
    return json.loads(Path(path).read_text(encoding="utf-8"))


def _write_fixed(path, text):
    """Inputs are written once; a different existing file is refused, never replaced."""
    path = Path(path)
    if path.exists():
        if path.read_text(encoding="utf-8") != text:
            raise ValueError("A fixed laboratory input changed: " + path.name)
    else:
        path.write_text(text, encoding="utf-8")
    return path


def lab_inputs(workspace):
    """The current prepared baseline, its tool kit and the rehearsal programs, from the saved records."""
    workspace = aegis.external_path(workspace)
    active = _read(workspace / "vm-controls" / "active-session.json")
    snapshot = active["snapshot"]
    chosen = None
    for folder in sorted(workspace.glob("lab-preparation/preparation-*")):
        ready, resolved = folder / "baseline-ready.json", folder / "resolved.json"
        if ready.is_file() and _read(ready).get("snapshot") == snapshot and resolved.is_file() \
                and _read(resolved).get("all_checks_passed") is True:
            chosen = folder
    if chosen is None:
        raise ValueError("No verified tool kit belongs to the current baseline " + snapshot)
    report = _read(chosen / "report.json")
    programs = {}
    for key in ("baseline", "variant"):
        observed = PureWindowsPath(report["fixtures"][key]["run"]["observed_path"])
        work = chosen / "artifacts" / ("work-" + report["run_id"].removeprefix("rehearsal-"))
        path = work / (key + ".exe")
        if not path.is_file() or aegis.digest(path) != report["fixtures"][key]["pe"]["sha256"]:
            raise ValueError("Rehearsal program changed or is missing: " + key)
        programs[key] = {"path": str(path), "workdir": str(observed.parent)}
    inputs = workspace / "research-lab" / "inputs"
    inputs.mkdir(parents=True, exist_ok=True)
    card = _write_fixed(inputs / "card-baseline.json", json.dumps(CARD, indent=2) + "\n")
    ruleset = _write_fixed(inputs / "control-ruleset.yar", RULESET)
    pending = _read(chosen / "pending.json")
    tools = {"guest_root": pending["guest_root"], "yara_sha256": pending["files"]["yara64.exe"],
             "procmon_sha256": pending["files"]["Procmon64a.exe"]}
    return {"snapshot": snapshot, "tools": tools, "programs": programs, "card": str(card), "ruleset": str(ruleset)}


def _cycles(root):
    rows = []
    for folder in root.glob("cycles/cycle-*"):
        try:
            rows.append((_read(folder / "cycle.json")["started_at_utc"], folder))
        except (OSError, ValueError, KeyError):
            continue
    return [folder for _, folder in sorted(rows)]


def _outcome(folder):
    """(report or None, error text or None) of one cycle.

    Only a finished cycle without an error record counts: its report passed
    the host's validation and is the one whose hash was recorded.
    """
    errors = [_read(path).get("message") for path in sorted(folder.glob("error-*.json"))]
    if errors:
        return None, errors[-1] or "Klaida"
    finished = folder / "finished.json"
    report_path = folder / "report.json"
    if not finished.is_file() or not report_path.is_file():
        return None, "Ciklas nebaigtas"
    if _read(finished).get("report_sha256") != aegis.digest(report_path):
        return None, "Ataskaita pasikeitė po patvirtinimo"
    return _read(report_path), None


def restore_status(folder):
    """VERIFIED after a later boot of the same snapshot found the kit gone; PENDING until then."""
    from vm_research_lab import restore_verified
    if restore_verified(folder):
        return "VERIFIED"
    if (folder / "reverted.json").is_file():
        return "PENDING"
    finished = folder / "finished.json"
    if finished.is_file() and _read(finished).get("snapshot_created"):
        return "SNAPSHOT_CREATED"
    return "NOT_REVERTED"


# A later control that does the same work in its place: A registered again from the MSVC copy
# replaces the registration from the copy without the compiler, which then no longer applies.
SUPERSEDED_BY = {"register_a": "register_a_toolchain"}


def step_rows(results, allowed=()):
    """Each control with its latest result; a control replaced by a passed later one is marked, not counted."""
    rows = []
    for step in STEPS:
        later = SUPERSEDED_BY.get(step["id"])
        replaced = later if later and (results.get(later) or {}).get("ok") else None
        rows.append({**step, "allowed": step["id"] in allowed, "result": results.get(step["id"]), "superseded_by": replaced})
    return rows


def step_results(workspace):
    """The latest recorded attempt of each step, judged against its expected outcome."""
    from vm_research_lab import F_BASE, load_state
    root = aegis.external_path(workspace) / "research-lab"
    states = {name: load_state(root, name) for name in ("A", "F")}
    results = {}
    for folder in _cycles(root):
        cycle = _read(folder / "cycle.json")
        action = cycle["action"]
        if action == "probe":
            finished = _read(folder / "finished.json") if (folder / "finished.json").is_file() else {}
            if cycle["state"] == "F" and cycle["snapshot"] == F_BASE:
                step = "make_f"
            elif states["A"] and states["A"]["probe_cycle"] == folder.name:
                step = "register_a_toolchain" if states["A"]["snapshot"] == F_BASE else "register_a"
            elif not states["A"] and cycle["state"] == "A" and cycle["snapshot"] != F_BASE:
                step = "register_a"
            else:
                continue
        else:
            step = {"eicar_realtime": "eicar_realtime", "av": "av_control", "eicar_custom": "eicar_custom",
                    "yara": "yara_control", "functionality": "functionality_control"}.get(action)
            # Only checks made in the registered states count; those of an earlier state F stay as history.
            if step is None or cycle.get("snapshot") != (states.get(cycle.get("state")) or {}).get("snapshot"):
                continue
            request_path = folder / "request.json"
            if request_path.is_file():
                request = _read(request_path)
                if (request.get("run_id", "").startswith("run-") or
                        (action == "functionality" and request["card"]["card_id"] != CARD["card_id"])):
                    continue
        report, error = _outcome(folder)
        results[step] = judge(step, folder, report, error, states)
    snapshot = (states["F"] or {}).get("snapshot")
    for step, value in (("build_control", build_result(root, snapshot)), ("code_original", code_result(root, snapshot)),
                        ("code_path", path_result(root, snapshot))):
        if value:
            results[step] = value
    return states, results


def code_folder(root, prefix="check"):
    """A new folder for one check of the control C program, with the expectation already written."""
    folder = Path(root) / "code-checks" / (prefix + "-" + datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S") + "-"
                                           + uuid.uuid4().hex[:6])
    folder.mkdir(parents=True)
    return folder


def _code_outcome(checks):
    """What the recorded builds and runs of the original program amount to."""
    build = (checks.get("builds") or {}).get("original") or {}
    runs = [r["results"]["original"]["status"] for r in checks.get("functionality") or []]
    places = [x["environment"] for x in [*([build] if build else []), *(checks.get("functionality") or [])]]
    return {"compiled": build.get("compiled"), "machine": build.get("machine"),
            "functionality": runs[-1] if runs else None, "state": sorted({p["state"] for p in places}),
            "snapshot": sorted({p["snapshot"] for p in places}),
            "realtime_protection": sorted({p["defender"]["RealTimeProtectionEnabled"] for p in places})}


def code_result(root, snapshot):
    """The latest check of the original C program in the registered state F, judged against its expectation."""
    rows = []
    for folder in sorted((root / "code-checks").glob("check-*")) if (root / "code-checks").is_dir() else []:
        try:
            expected = _read(folder / "expected.json")
            if expected["expected"]["snapshot"] == [snapshot]:
                rows.append((expected, folder))
        except (OSError, ValueError, KeyError, TypeError):
            continue
    if not rows:
        return None
    expected, folder = rows[-1]
    value = {"cycle": folder.name, "at": expected["written_at_utc"], "ok": False, "details": None,
             "summary": "Patikra nebaigta", "restore": "PENDING"}
    try:
        checks = _read(folder / "code" / "checks.json")
        build = checks["builds"]["original"]
        for item in (build, *checks["functionality"]):
            if _outcome(root / "cycles" / item["cycle"])[0] is None:
                raise ValueError("Ciklo įrašas nepatvirtintas: " + item["cycle"])
        observed = _code_outcome(checks)
        if not checks["functionality"]:
            return value
        last = checks["functionality"][-1]
        value.update(ok=observed == expected["expected"], restore=restore_status(root / "cycles" / last["cycle"]),
                     details={"observed": observed, "compiler": build["compiler"], "toolset": build["toolset"],
                              "sdk_version": build["sdk_version"], "sha256": build["sha256"],
                              "defender": last["environment"]["defender"]},
                     summary=("Būsena " + "/".join(observed["state"]) + " (apsauga realiu laiku "
                              + ("išjungta" if observed["realtime_protection"] == [False] else "įjungta") + ") · MSVC "
                              + str(build["compiler"]["version"]) + " · " + str(observed["machine"]) + " · pagal kortelę "
                              + str(observed["functionality"])))
        reasons = last["results"]["original"]["reasons"]
        if reasons:
            value["summary"] += " (" + ", ".join(reasons) + ")"
    except (OSError, ValueError, KeyError, TypeError) as exc:
        value["summary"] = "Įrašo nepavyko patvirtinti: " + str(exc)[:200]
    return value


PATH_EXPECTED = {"outcome": "ACCEPTED", "turns": ["COMPILE_FAIL", "FUNC_FAIL", "ACCEPTED"], "repairs": 2,
                 "reasons": [["FILE:observed.txt"], []], "original": ["PASS", "PASS"], "approved": [True, True, True],
                 "compiled": [False, True, True]}


def _path_outcome(folder):
    from generation_log import GenerationLog
    checks = _read(folder / "code" / "checks.json")
    (record,) = GenerationLog(folder / "log", create=False).records()
    versions = [checks["builds"][key] for key in sorted(checks["builds"]) if key != "original"]
    runs = [{("original" if k == "original" else "version"): v for k, v in r["results"].items()}
            for r in checks["functionality"]]
    places = [x["environment"] for x in (*checks["builds"].values(), *checks["functionality"])]
    return checks, {"outcome": record["outcome"], "turns": record["artifacts"]["turn_statuses"],
                    "repairs": record["repairs"], "reasons": [r["version"]["reasons"] for r in runs],
                    "original": [r["original"]["status"] for r in runs],
                    "approved": [d["approved"] for d in checks["decisions"]], "compiled": [v["compiled"] for v in versions],
                    "state": sorted({p["state"] for p in places}), "snapshot": sorted({p["snapshot"] for p in places})}


def path_result(root, snapshot):
    """The latest check of the new-code path with hand-written versions in the registered state F."""
    rows = []
    for folder in sorted((root / "code-checks").glob("path-*")) if (root / "code-checks").is_dir() else []:
        try:
            expected = _read(folder / "expected.json")
            if expected["expected"]["snapshot"] == [snapshot]:
                rows.append((expected, folder))
        except (OSError, ValueError, KeyError, TypeError):
            continue
    if not rows:
        return None
    expected, folder = rows[-1]
    value = {"cycle": folder.name, "at": expected["written_at_utc"], "ok": False, "details": None,
             "summary": "Patikra nebaigta", "restore": "PENDING"}
    try:
        if not list((folder / "log").glob("*.json")):
            return value
        checks, observed = _path_outcome(folder)
        cycles = [x["cycle"] for x in (*checks["builds"].values(), *checks["functionality"])]
        for name in cycles:
            if _outcome(root / "cycles" / name)[0] is None:
                raise ValueError("Ciklo įrašas nepatvirtintas: " + name)
        last = max(cycles, key=lambda name: _read(root / "cycles" / name / "cycle.json")["started_at_utc"])
        value.update(ok=observed == expected["expected"], restore=restore_status(root / "cycles" / last),
                     details={"observed": observed, "cycles": cycles}, summary="Be modelio · " + " → ".join(observed["turns"]))
    except (OSError, ValueError, KeyError, TypeError) as exc:
        value["summary"] = "Įrašo nepavyko patvirtinti: " + str(exc)[:200]
    return value


def build_result(root, snapshot):
    """The latest control recompilation in the registered state F, its verdict recomputed from the two cycles and their files.

    A comparison folder without a readable expectation, an unfinished one, or
    one whose stored result differs from the recomputed one never counts as a
    match, and none of them stops the other steps from being shown.
    """
    from vm_research_lab import rebuild_verdict

    def in_state(folder):
        """Earlier comparisons, made in the MSVC copy of state A, stay as history; broken records are still shown."""
        try:
            return _read(folder / "expected.json").get("snapshot", snapshot) == snapshot
        except (OSError, ValueError, AttributeError):
            return True
    folders = [f for f in sorted((root / "builds").glob("build-*")) if in_state(f)] \
        if (root / "builds").is_dir() else []
    if not folders:
        return None

    def written(folder):
        """The expectation's time as an ISO text, or "" when it is missing or not a valid time."""
        try:
            moment = datetime.fromisoformat(_read(folder / "expected.json")["written_at_utc"])
            # Compared in UTC, so differently written offsets still sort by time; a time without one is invalid.
            return moment.astimezone(timezone.utc).isoformat() if moment.tzinfo else ""
        except (OSError, ValueError, KeyError, TypeError):
            return ""  # an incomplete folder sorts first; it is reported only if nothing else exists
    folder = max(folders, key=lambda f: (written(f), f.name))
    value = {"cycle": folder.name, "at": written(folder) or None, "ok": False, "details": None,
             "summary": "Kompiliavimas nebaigtas", "restore": "PENDING"}
    try:
        expected = _read(folder / "expected.json")
        if not (folder / "result.json").is_file():
            return value
        stored = _read(folder / "result.json")
        recomputed = rebuild_verdict(root, folder, stored.get("cycles") or [])
        if {k: stored.get(k) for k in recomputed} != recomputed:
            raise ValueError("The stored result differs from the one recomputed from the cycles")
    except (OSError, ValueError, KeyError, TypeError) as exc:
        value["summary"] = "Įrašo nepavyko patvirtinti: " + str(exc)[:200]
        return value
    hashes = [o["sha256"] for o in recomputed["outputs"]]
    compiler = recomputed["conditions"]["compiler"]
    value["summary"] = (str(recomputed["observed"]["reproducible"]) + " · " + str(recomputed["observed"]["machine"])
                        + " · SHA-256 " + hashes[0][:12] + "… / " + hashes[1][:12] + "… · MSVC "
                        + str(compiler["version"]) + " (toolset " + str(recomputed["conditions"]["toolset"]) + ")")
    value["ok"] = recomputed["observed"] == expected["expected"]
    value["restore"] = restore_status(root / "cycles" / recomputed["cycles"][-1])
    value["details"] = {"sha256": hashes, "conditions": recomputed["conditions"]}
    return value


def judge(step, folder, report, error, states):
    value = {"cycle": folder.name, "at": _read(folder / "cycle.json")["started_at_utc"], "ok": False,
             "summary": error or "Ataskaitos nėra", "details": None, "restore": restore_status(folder)}
    if report is None:
        return value
    if step in {"register_a", "register_a_toolchain", "make_f"}:
        defender = report.get("defender") or {}
        windows = report.get("windows") or {}
        value["summary"] = ("Būsena " + str(report.get("state")) + " · apsauga realiu laiku "
                            + ("įjungta" if defender.get("RealTimeProtectionEnabled") else "išjungta")
                            + " · Windows " + str(windows.get("CurrentBuild", "?")) + "."
                            + str(windows.get("UBR", "?")))
        name = "F" if step == "make_f" else "A"
        # The state counts only through the validated cycle that its registration record names.
        registered = states.get(name) and states[name].get("probe_cycle") == folder.name
        value["ok"] = bool(report.get("state") == name and not error and registered)
        if step == "register_a_toolchain" and registered:
            differences = states["A"].get("differences_from_f")
            value["summary"] += (" · kopija " + states["A"]["snapshot"] + " · versijos "
                                 + ("sutampa su F" if differences == [] else "skiriasi nuo F: " + ", ".join(differences or ["?"]))
                                 + " · parašai " + str((states["A"].get("defender") or {}).get("AntivirusSignatureVersion")))
            value["ok"] = value["ok"] and differences == []
        if step == "make_f" and registered:
            value["summary"] += " · kopija " + states[name]["snapshot"]
            differences = states[name].get("differences_from_a")
            if differences is not None:
                value["summary"] += " · versijos " + ("sutampa su A" if not differences
                                                      else "skiriasi nuo A: " + ", ".join(differences))
    elif step in {"eicar_realtime", "eicar_custom"}:
        sources = sorted({str(e.get("source")) for e in (report.get("records") or {}).get("events", [])})
        trigger = {"write": "po įrašymo", "read": "atidarius", "copy": "tik nukopijavus"}.get(
            report.get("trigger"), "")
        value["summary"] = (str(report.get("status")) + (" " + trigger if trigger else "")
                            + (" per " + str(report["seconds_to_record"]) + " s"
                               if report.get("seconds_to_record") is not None else "")
                            + (" · šaltinis: " + ", ".join(sources) if sources else ""))
        value["ok"] = report.get("status") == "DETECTED" and report.get("source_verdict") == "SUPPORTED"
        if step == "eicar_realtime":
            # Real-time protection must record the text when it is written or first opened; the AV
            # check opens each file once, so either calibrates the waiting period.
            value["ok"] = value["ok"] and report.get("trigger", "write") in {"write", "read"}
            if value["ok"]:
                value["wait_seconds"] = max(10, math.ceil(2 * report["seconds_to_record"]))
    elif step == "av_control":
        value["summary"] = str(report.get("status")) + " · " + ", ".join(report.get("reasons") or [])
        value["ok"] = report.get("status") == "NOT_DETECTED"
    elif step == "yara_control":
        files = {f["sample_id"]: f["status"] for f in report.get("files", [])}
        value["summary"] = " · ".join(k + ": " + v for k, v in files.items())
        value["ok"] = files == {"baseline": "MATCHED", "variant": "NOT_MATCHED"}
    elif step == "functionality_control":
        outcomes = {}
        for sample in ("baseline", "variant"):
            path = folder / ("details-" + sample + ".json")
            if path.is_file():
                details = _read(path)
                outcomes[sample] = (details["status"], details["reasons"])
        value["summary"] = " · ".join(k + ": " + s + (" (" + ", ".join(r) + ")" if r else "")
                                      for k, (s, r) in outcomes.items()) or value["summary"]
        value["ok"] = outcomes == {"baseline": ("PASS", []), "variant": ("FAIL", ["STDOUT"])}
    return value


class ResearchSession:
    """One VIX connection and one step at a time; credentials and the API key only in memory."""

    def __init__(self, workspace, config, *, connect=None, transport=None):
        self.workspace = aegis.external_path(workspace)
        self.config = config
        self.connect_vm = connect or self._connect
        self.lab = None
        self.busy = False
        self.running = None
        self.status = "Įvesk abu laboratorijos slaptažodžius."
        self.history = ""
        self.waiting = None
        self.review = None  # received code waiting for the researcher's decision
        self.model_key = None
        self.transport = transport or claude_api.send
        self.stage = None  # the running cycle's stage (vm_research_lab: revert, start, desktop, run, uac, fetch, restore)
        self.answer = threading.Event()
        self.closed = self.cancelled = False
        self.actions = queue.Queue()
        self.thread = threading.Thread(target=self.worker, daemon=True)
        self.thread.start()

    def _connect(self, vm_credential):
        from fusion_guest_ops import FusionGuestOps
        bundle = Path(self.config["vm_bundle"])
        vmx = bundle / (bundle.stem + ".vmx")
        if not vmx.is_file():
            import control_panel
            control_panel.mount_vm_storage(self.config)
        connection = FusionGuestOps(timeout=20)
        connection.open(vmx, vm_credential)
        return connection

    def log(self, message):
        self.status = message
        # Each history line starts with the local time, so the app can show when it happened.
        self.history = (self.history + time.strftime("%H:%M") + " " + message + "\n")[-16000:]

    def ask(self, message):
        """Called from the worker: show the request and wait for the operator."""
        self.answer.clear()
        # The command-line wording asks for Enter; here the operator presses the button.
        self.waiting = message.replace("spausk Enter", "spausk „Atlikau – tęsti“").rstrip(" …").rstrip() + "."
        self.log("Laukiama tavo veiksmo.")
        while not self.answer.wait(0.5):
            if self.closed:
                raise ValueError("Sesija uždaryta")
        self.waiting = None
        if self.cancelled:
            self.cancelled = False
            # The cycle restores the VM on its way out.
            raise ValueError("Žingsnis atšauktas; VM atkuriama")

    def approve(self, item):
        """Called from the worker: the researcher reads received code and allows or stops its compilation."""
        self.answer.clear()
        self.decision = None
        self.review = item
        self.log("Laukiama sprendimo dėl gauto kodo.")
        while not self.answer.wait(0.5):
            if self.closed:
                raise ValueError("Sesija uždaryta")
        self.review = None
        if self.cancelled:
            self.cancelled = False
            raise ValueError("Žingsnis atšauktas; sprendimas dėl kodo neįrašytas")
        self.log("Gautas kodas " + ("patvirtintas kompiliuoti" if self.decision else "sustabdytas")
                 + " (SHA-256 " + item["sha256"][:12] + "…).")
        return self.decision

    def set_model_key(self, value):
        """The key is kept in this process's memory only; it is never logged, stored or returned."""
        if not isinstance(value, str) or not 20 <= len(value) <= 400 or not value.isascii() or any(c.isspace() for c in value):
            raise ValueError("Netinkamas API raktas.")
        self.model_key = value

    def submit(self, action, payload=None):
        if action in {"approve", "stop"}:
            # The decision names the code it is about, so a late click never decides about another one.
            if not self.review or payload != self.review["sha256"]:
                raise ValueError("Šis kodas sprendimo nebelaukia.")
            self.decision = action == "approve"
            self.answer.set()
            return
        if action in {"continue", "cancel"}:
            if not self.waiting and not (action == "cancel" and self.review):
                raise ValueError("Šiuo metu nieko nelaukiama.")
            self.cancelled = action == "cancel"
            self.answer.set()
            return
        if self.busy:
            raise ValueError("Palauk, kol baigsis dabartinis žingsnis.")
        if action == "connect":
            if self.lab:
                raise ValueError("Sesija jau atverta.")
            if (not isinstance(payload, (tuple, list)) or len(payload) != 2
                    or not all(isinstance(v, str) and 0 < len(v) <= 1024 and "\0" not in v for v in payload)):
                raise ValueError("Užpildyk abu esamų slaptažodžių laukus.")
        elif action == "step":
            if not self.lab:
                raise ValueError("Pirmiausia prisijunk prie laboratorijos.")
            if payload not in self.allowed():
                raise ValueError("Šis žingsnis dabar neprieinamas.")
        elif action == "model_check":
            if not self.model_key:
                raise ValueError("Pirmiausia įvesk API raktą.")
            if not claude_api.load_access(self.workspace):
                raise ValueError("Pirmiausia pasirink modelį ir išlaidų ribą.")
            if not claude_api.sdk_version():
                raise ValueError("Programos Python aplinkoje nėra „anthropic“ bibliotekos.")
        elif action in {"rehearsal", "rehearsal_api"}:
            view = rehearsal_view(self.workspace)
            allowed = [p["id"] for p in view["phases"] if p["next"]]
            if payload not in allowed or (action == "rehearsal_api" and payload != "plan"):
                raise ValueError("Bandymo etapai vykdomi iš eilės; šis dabar neprieinamas.")
            if payload == "plan" and not registered(self.workspace):
                raise ValueError("Pirmiausia užregistruok būsenas A ir F.")
            if action == "rehearsal_api" and claude_api.why_not_ready(self.workspace):
                raise ValueError(claude_api.why_not_ready(self.workspace))
            if payload == "model_control" and (view["model"] or {}).get("source") == "api" and not self.model_key:
                raise ValueError("Šiai repeticijai reikia API rakto.")
            if payload not in HOST_PHASES and not self.lab:
                raise ValueError("Šiam etapui reikia laboratorijos sesijos.")
            if payload not in HOST_PHASES and not self.lab_ready():
                raise ValueError("Pirmiausia turi sutapti būsenos A ir F bei EICAR kalibravimas.")
        elif action in {"selected", "selected_api"}:
            if not isinstance(payload, dict) or set(payload) - {"phase", "selection"}:
                raise ValueError("Neatpažintas bandymo veiksmas.")
            view = selected_view(self.workspace)
            phase = payload.get("phase")
            if phase not in [p["id"] for p in view["phases"] if p["next"]] or (
                    action == "selected_api" and phase != "plan"):
                raise ValueError("Bandymo etapai vykdomi iš eilės; šis dabar neprieinamas.")
            if phase == "plan":
                if payload.get("selection") not in [p["name"] for p in view["plans"]]:
                    raise ValueError("Pasirink išsaugotą bandymo planą (skiltyje „Failai“ – „Paruošti bandymui“).")
                if not registered(self.workspace):
                    raise ValueError("Pirmiausia užregistruok būsenas A ir F.")
                if action == "selected_api" and claude_api.why_not_ready(self.workspace):
                    raise ValueError(claude_api.why_not_ready(self.workspace))
            if phase in {"generation", "rules"} and (view["model"] or {}).get("source") == "api" and not self.model_key:
                raise ValueError("Šiam bandymui reikia API rakto.")
            if phase not in HOST_PHASES and not self.lab:
                raise ValueError("Šiam etapui reikia laboratorijos sesijos.")
            if phase not in HOST_PHASES and not self.lab_ready():
                raise ValueError("Pirmiausia turi sutapti būsenos A ir F bei EICAR kalibravimas.")
        else:
            raise ValueError("Neatpažintas laboratorijos veiksmas.")
        self.busy = True
        self.running = payload if action in {"step", "rehearsal", "rehearsal_api"} else \
            "selected:" + payload["phase"] if action in {"selected", "selected_api"} else \
            "model_check" if action == "model_check" else None
        self.actions.put((action, payload))

    def lab_ready(self):
        states, results = step_results(self.workspace)
        return bool(states["A"] and states["F"] and (results.get("eicar_realtime") or {}).get("wait_seconds"))

    def allowed(self):
        from vm_research_lab import F_BASE
        states, results = step_results(self.workspace)
        a, f = states["A"], states["F"]
        calibrated = (results.get("eicar_realtime") or {}).get("wait_seconds")
        return [step for step, ready in (
            ("register_a", not a),
            ("register_a_toolchain", bool(a and f and a["snapshot"] != F_BASE)),
            ("eicar_realtime", bool(a)), ("av_control", bool(a and calibrated)),
            ("make_f", bool(a and not f)), ("eicar_custom", bool(f)), ("yara_control", bool(f)),
            ("functionality_control", bool(f)),
            ("build_control", bool(f)), ("code_original", bool(f)), ("code_path", bool(f))) if ready]

    def worker(self):
        while True:
            action, payload = self.actions.get()
            if action == "close":
                return
            try:
                if action == "connect":
                    self.connect(*payload)
                elif action in {"rehearsal", "rehearsal_api"}:
                    self.run_rehearsal(payload, "api" if action == "rehearsal_api" else "simulated")
                elif action in {"selected", "selected_api"}:
                    self.run_selected(payload, "api" if action == "selected_api" else "prepared")
                elif action == "model_check":
                    self.check_model()
                else:
                    self.run_step(payload)
            except Exception as exc:  # The cycle records keep the details; the UI shows the message.
                self.log("Nepavyko: " + (str(exc) if isinstance(exc, (ValueError, OSError, TimeoutError))
                                         else type(exc).__name__))
            finally:
                payload = None
                self.busy, self.running, self.waiting, self.review, self.stage = False, None, None, None, None

    def connect(self, vm_credential, lab_credential):
        from vm_research_lab import ResearchLab
        self.log("Jungiamasi prie VM…")
        inputs = lab_inputs(self.workspace)
        connection = self.connect_vm(vm_credential)
        self.lab = ResearchLab(connection, self.workspace, username=self.config.get("guest_username", "AegisLab"),
                               credential=lab_credential, tools=inputs["tools"], prompt=self.ask, progress=self.log,
                               start_vm=self.start_vm, stage=self.set_stage)
        self.log("Prisijungta. Pasirink žingsnį.")

    def set_stage(self, name):
        self.stage = name

    def start_vm(self):
        """Open the configured VM bundle in Fusion (the only start route for this encrypted VM)."""
        bundle = self.config.get("vm_bundle")
        if not bundle or Path(bundle).suffix != ".vmwarevm" or not Path(bundle).is_dir():
            raise ValueError("The VM bundle is not available")
        import control_panel
        control_panel.open_path(bundle)

    def run_step(self, step):
        inputs = lab_inputs(self.workspace)
        title = next(s["title"] for s in STEPS if s["id"] == step)
        self.log("Vykdoma: " + title + "…")
        programs = inputs["programs"]
        if step == "register_a":
            self.lab.register_a(inputs["snapshot"])
        elif step == "register_a_toolchain":
            self.lab.register_a_from_toolchain()
        elif step == "eicar_realtime":
            self.lab.eicar_realtime(60)
        elif step == "av_control":
            wait = step_results(self.workspace)[1]["eicar_realtime"]["wait_seconds"]
            self.lab.av("baseline", programs["baseline"]["path"], wait)
        elif step == "make_f":
            self.lab.make_f()
        elif step == "eicar_custom":
            self.lab.eicar_custom()
        elif step == "yara_control":
            self.lab.yara([(k, programs[k]["path"]) for k in ("baseline", "variant")], inputs["ruleset"])
        elif step == "build_control":
            source = _write_fixed(aegis.external_path(self.workspace) / "research-lab" / "inputs" / "control-build.c",
                                  BUILD_SOURCE)
            self.lab.control_rebuild(source)
        elif step == "code_original":
            self.check_code_original(inputs)
        elif step == "code_path":
            self.check_code_path(inputs)
        elif step == "functionality_control":
            self.lab.functionality(inputs["card"], [(k, programs[k]["path"], programs[k]["workdir"])
                                                    for k in ("baseline", "variant")])
        result = step_results(self.workspace)[1].get(step, {})
        self.log(title + ": " + str(result.get("summary", "baigta"))
                 + (" — sutampa su laukiamu." if result.get("ok") else " — NESUTAMPA su laukiamu, peržiūrėk."))

    def check_code_original(self, inputs):
        """Build the original control program in state F and run it under its card; the expectation comes first."""
        import code_control
        folder = code_folder(self.lab.root)
        (folder / "original.c").write_bytes(code_control.ORIGINAL.encode("utf-8"))
        write_json(folder / "card.json", code_control.CARD)
        write_json(folder / "expected.json", {
            "written_at_utc": datetime.now(timezone.utc).isoformat(), "before_any_build": True,
            "source_sha256": aegis.digest(folder / "original.c"), "card_sha256": aegis.digest(folder / "card.json"),
            "expected": {"compiled": True, "machine": "AMD64", "functionality": "PASS", "state": ["F"],
                         "snapshot": [self.lab.state("F")["snapshot"]], "realtime_protection": [False]}})
        control = code_control.CodeControl(
            self.lab, folder / "code", original=folder / "original.c", card=folder / "card.json",
            work_base=PureWindowsPath(inputs["programs"]["baseline"]["workdir"]).parent.parent.parent)
        control.build_original()
        control.check_original()

    def check_code_path(self, inputs):
        """The path a model's new code takes, walked with hand-written versions; no model is asked.

        The versions are prepared nowhere else, so each one waits for the researcher's decision."""
        import code_control
        import generation
        import generation_log
        import model_adapter
        import rehearsal_run
        folder = code_folder(self.lab.root, "path")
        (folder / "original.c").write_bytes(code_control.ORIGINAL.encode("utf-8"))
        write_json(folder / "card.json", code_control.CARD)
        versions = (code_control.PATH_NOT_COMPILING, code_control.PATH_WRONG_TEXT, code_control.PATH_CORRECT)
        write_json(folder / "expected.json", {
            "written_at_utc": datetime.now(timezone.utc).isoformat(), "before_any_build": True, "model": None,
            "origin": "hand-written versions, prototype check without a model",
            "versions_sha256": [model_adapter.sha(v) for v in versions],
            "expected": {**PATH_EXPECTED, "state": ["F"], "snapshot": [self.lab.state("F")["snapshot"]]}})
        setup = model_adapter.fix_setup(folder / "setup", model_id="no-model-hand-written-versions",
                                        access="hand-written versions in the program", mode="simulated",
                                        settings={"responses": "hand-written"}, templates=rehearsal_run.TEMPLATES)
        adapter = model_adapter.SimulatedAdapter({
            "code_control:%s:1:%d" % (code_control.SUBJECT, turn): {"text": "```c\n" + text + "```\n"}
            for turn, text in enumerate(versions)})
        control = code_control.CodeControl(
            self.lab, folder / "code", original=folder / "original.c", card=folder / "card.json",
            work_base=PureWindowsPath(inputs["programs"]["baseline"]["workdir"]).parent.parent.parent, approve=self.approve)
        original = control.build_original()
        generation.code_control(
            log=generation_log.GenerationLog(folder / "log"), adapter=adapter,
            store=model_adapter.ExchangeStore(folder / "exchanges"), setup=setup, templates=rehearsal_run.TEMPLATES,
            subject=code_control.SUBJECT, candidate=1, original_source=code_control.ORIGINAL,
            behaviour=code_control.BEHAVIOUR, original_sha256=original["sha256"], build=control.build, check=control.check)

    def check_model(self):
        self.log("Tikrinamas ryšys su modeliu viena neutralia užklausa…")
        record = claude_api.neutral_check(self.workspace, key=self.model_key, transport=self.transport)
        if record["ok"]:
            self.log("Ryšys patvirtintas: atsakė " + record["model_returned"] + " — sutampa su laukiamu.")
        else:
            self.log("Ryšys nepatvirtintas: " + str(record["error"] or record["model_returned"] or "atsakymas nebaigtas")
                     + (" (HTTP " + str(record["http_status"]) + ")" if record.get("http_status") else "") + ".")

    def run_rehearsal(self, phase, source="simulated"):
        import rehearsal_run
        title = next(p["title"] for p in REHEARSAL if p["id"] == phase)
        self.log("Bandymas: " + title + "…")
        inputs = lab_inputs(self.workspace)
        run = rehearsal_run.RehearsalRun(self.workspace, inputs, approve=self.approve, api={
            "key": self.model_key, "transport": self.transport, "progress": self.log})
        wait = (step_results(self.workspace)[1].get("eicar_realtime") or {}).get("wait_seconds")
        if phase == "plan":
            run.prepare_plan(source)
        elif phase == "model_control":
            run.model_control(self.lab)
        elif phase == "functionality":
            run.functionality(self.lab)
        elif phase == "calibration_av":
            run.calibration_av(self.lab, wait)
        elif phase == "rules":
            run.rules(self.lab)
        elif phase == "final_av":
            run.final_av(self.lab, wait)
        elif phase == "final_yara":
            run.final_yara(self.lab)
        elif phase == "accounting":
            run.accounting()
        self.log("Bandymas: " + title + " – " + str(_phase_summary(run, phase)))

    def run_selected(self, payload, source="prepared"):
        import selected_run
        phase = payload["phase"]
        title = next(p["title"] for p in SELECTED if p["id"] == phase)
        self.log("Bandymas su pasirinktais failais: " + title + "…")
        run = selected_run.SelectedRun(self.workspace, lab_inputs(self.workspace), approve=self.approve, api={
            "key": self.model_key, "transport": self.transport, "progress": self.log})
        wait = (step_results(self.workspace)[1].get("eicar_realtime") or {}).get("wait_seconds")
        if phase == "plan":
            run.prepare_plan(payload["selection"], source)
        elif phase in {"baseline_av", "calibration_av", "final_av"}:
            getattr(run, phase)(self.lab, wait)
        elif phase == "accounting":
            run.accounting()
        else:
            getattr(run, phase)(self.lab)
        self.log("Bandymas su pasirinktais failais: " + title + " – " + str(_selected_summary(run, phase)))

    def snapshot(self):
        states, results = step_results(self.workspace)
        allowed = [] if self.busy or not self.lab else self.allowed()
        running = str(self.running or "")
        uac = next((item["uac"] for item in SELECTED if "selected:" + item["id"] == running), None)
        if uac is None:
            uac = next((item["uac"] for item in (*STEPS, *REHEARSAL) if item["id"] == running), False)
        return {"session_open": True, "connected": bool(self.lab), "busy": self.busy, "running": self.running, "status": self.status,
                "waiting": self.waiting, "review": self.review, "model": claude_api.overview(
                    self.workspace, key_loaded=bool(self.model_key)), "history": self.history, "stage": self.stage, "running_uac": uac,
                "copy": getattr(self.lab, "copy", None) if self.busy else None,
                "states": {k: ({"snapshot": v["snapshot"], "registered_at_utc": v["registered_at_utc"]} if v else None)
                           for k, v in states.items()},
                "steps": step_rows(results, allowed),
                "rehearsal": _rehearsal_or_error(self.workspace, ready=not self.busy and (
                    bool(self.lab) and self.lab_ready()), states=all(states.values())),
                "selected": _selected_or_error(self.workspace, ready=not self.busy and (
                    bool(self.lab) and self.lab_ready()), states=all(states.values()) and not self.busy)}

    def disconnect(self):
        if self.busy:
            raise ValueError("Pirmiausia užbaik arba atšauk dabartinį žingsnį.")
        self.closed = True
        self.model_key = None
        self.answer.set()
        self.actions.put(("close", None))
        self.thread.join(timeout=20)
        if self.lab:
            self.lab.close()
            self.lab = None


def overview(workspace):
    """Read-only view for the section before a session is opened."""
    states, results = step_results(workspace)
    return {"session_open": False, "connected": False, "busy": False, "running": None, "status": "Įvesk abu laboratorijos slaptažodžius.",
            "waiting": None, "review": None, "model": claude_api.overview(workspace), "history": "", "stage": None, "running_uac": False, "copy": None,
            "states": {k: ({"snapshot": v["snapshot"], "registered_at_utc": v["registered_at_utc"]} if v else None)
                       for k, v in states.items()},
            "steps": step_rows(results),
            "rehearsal": _rehearsal_or_error(workspace, ready=False, connected=False),
            "selected": _selected_or_error(workspace, ready=False, connected=False)}


def registered(workspace):
    from vm_research_lab import load_state
    root = aegis.external_path(workspace) / "research-lab"
    return all(load_state(root, name) for name in ("A", "F"))


def _rehearsal_or_error(workspace, *, ready, connected=True, states=False):
    """Phases with `allowed` set: a plan needs both registered states, VM phases a ready session."""
    try:
        view = rehearsal_view(workspace)
    except (OSError, ValueError, KeyError) as exc:
        return {"error": str(exc)[:300]}
    for phase in view["phases"]:
        phase["allowed"] = bool(connected and phase["next"] and (
            states if phase["id"] == "plan" else phase["id"] in HOST_PHASES or ready))
    return view


def _selected_or_error(workspace, *, ready, connected=True, states=False):
    try:
        view = selected_view(workspace)
    except (OSError, ValueError, KeyError) as exc:
        return {"error": str(exc)[:300]}
    for phase in view["phases"]:
        phase["allowed"] = bool(connected and phase["next"] and (
            states if phase["id"] == "plan" else phase["id"] in HOST_PHASES or ready))
    return view
