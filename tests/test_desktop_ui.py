"""Behaviour of the desktop page's rendering functions, run in Node with a minimal DOM stand-in.

These cover states that are hard to reach by hand: a cycle waiting for the
desktop while the VM status file still says "off", a phase that uses two VM
copies, a failed compiler control and a record that cannot be opened.
"""
import json
import shutil
import subprocess
import unittest
from pathlib import Path

APP = Path(__file__).resolve().parents[1] / "src" / "desktop_ui" / "app.js"

PRELUDE = r"""
const vm = require('vm');
const fs = require('fs');
const elements = new Map(), requests = [];
function element(selector) {
  if (!elements.has(selector)) elements.set(selector, {
    innerHTML: '', textContent: '', addEventListener() {},
    classList: {add() {}, remove() {}, toggle() {}},
    querySelector: child => element(selector + ' ' + child),
  });
  return elements.get(selector);
}
const context = vm.createContext({
  console, setTimeout() {}, clearTimeout() {}, setInterval() {}, Promise, Map, Set, JSON, Number, String, Object, Array, Date, Math, requests,
  window: {webkit: {messageHandlers: {aegis: {postMessage(message) {requests.push(message)}}}}},
  document: {hidden: true, addEventListener() {}, querySelector: element, querySelectorAll: () => [], activeElement: null, body: element()},
});
vm.runInContext(fs.readFileSync(process.argv[process.argv.length - 1], 'utf8'), context);
const run = code => vm.runInContext(code, context);
"""

A_SNAPSHOT = "Aegis-Inert-5f00a4094864a29a"
F_SNAPSHOT = "Aegis-F-MSVC-x64"


def research(**extra):
    value = {"session_open": True, "connected": True, "busy": False, "running": None, "status": "", "waiting": None, "history": "",
             "stage": None, "running_uac": False, "copy": None,
             "states": {"A": {"snapshot": A_SNAPSHOT}, "F": {"snapshot": F_SNAPSHOT}},
             "steps": [{"id": "build_control", "title": "C/C++", "state": "F", "result": {"ok": True}}],
             "rehearsal": {"phases": [{"id": "model_control", "title": "Modelio kontrolės", "state": "F"}]}}
    value.update(extra)
    return value


@unittest.skipUnless(shutil.which("node"), "Node.js is needed to run the desktop page's code")
class DesktopPageTests(unittest.TestCase):
    def render(self, state, expression):
        """Set the page state after startup, evaluate one expression and return its value."""
        state = {"busy": False, **state}  # The initial refresh has no response in this harness.
        script = PRELUDE + "run('Object.assign(S, ' + JSON.stringify(%s) + ')');\nPromise.resolve(run(%s)).then(value => process.stdout.write(JSON.stringify(value)));" % (
            json.dumps(state), json.dumps(expression))
        done = subprocess.run(["node", "-e", script, str(APP)], capture_output=True, text=True, timeout=30)
        self.assertEqual(0, done.returncode, done.stderr)
        return json.loads(done.stdout)

    def meta(self, **research_values):
        return {"meta": {"vm": {"state": "stopped"}, "research": research(**research_values)}}

    def test_a_running_cycle_is_shown_over_a_stale_vm_status(self):
        state = self.meta(busy=True, running="model_control", stage="desktop", copy=F_SNAPSHOT)
        self.assertEqual("Windows veikia", self.render(state, "vmName()"))
        self.assertIn("Windows veikia", self.render(state, "labVm(S.meta.research)"))
        state["meta"]["research"]["stage"] = "restore"
        self.assertEqual("Windows atkuriama", self.render(state, "vmName()"))
        # Without a running cycle the status file is used as it is.
        self.assertEqual("Windows išjungta", self.render(self.meta(), "vmName()"))

    def test_only_the_copy_in_use_is_marked_when_a_phase_uses_two(self):
        for copy, tile in ((F_SNAPSHOT, "Apsauga išjungta"), (A_SNAPSHOT, "Apsauga įjungta")):
            html = self.render(self.meta(busy=True, running="model_control", stage="run", copy=copy),
                               "labVm(S.meta.research)")
            self.assertEqual(1, html.count("Naudojama dabar"), copy)
            active = html[html.index('vm-tile active'):]
            self.assertIn(tile, active[:active.index("</div>")])
        # Between the cycles of a phase no copy is in use.
        html = self.render(self.meta(busy=True, running="model_control", stage=None, copy=None),
                           "labVm(S.meta.research)")
        self.assertNotIn("Naudojama dabar", html)

    def test_research_events_update_the_top_bar_and_vm_card_together(self):
        displays = self.render({**self.meta(), "page": "research"}, """
            (() => {
                return ['start', 'desktop', 'restore', null].map(stage => {
                    window.aegisReceive({event: 'research', data: {...S.meta.research, busy: !!stage, stage}});
                    return [$('#connection').innerHTML.slice(7),
                            $('#main').innerHTML.match(/<strong>(Windows [^<]+)<\\/strong>/)[1]];
                });
            })()
        """)
        self.assertEqual(displays, [[label, label] for label in
                                    ("Windows paleidžiama", "Windows veikia", "Windows atkuriama", "Windows išjungta")])

    def test_a_failed_compiler_control_is_not_a_ready_copy(self):
        failed = [{"id": "build_control", "title": "C/C++", "state": "F",
                   "result": {"ok": False, "summary": "Kompiliavimas nebaigtas"}}]
        state = self.meta(steps=failed)
        html = self.render(state, "labVm(S.meta.research)")
        tile = html[html.index("Apsauga išjungta"):]
        self.assertIn("Kontrolė nepavyko", tile[:tile.index("</div>")])
        self.assertNotIn("Paruošta", tile[:tile.index("</div>")])
        self.assertEqual("2 iš 2 paruoštos", self.render(self.meta(), "readiness(S.meta.research)[0][1]"))
        missing = self.meta(states={"A": {"snapshot": A_SNAPSHOT}, "F": None})
        self.assertEqual("1 iš 2 paruoštos", self.render(missing, "readiness(S.meta.research)[0][1]"))

    def model(self, **extra):
        return {"models": [{"id": "claude-opus-4-8", "title": "Claude Opus 4.8", "usd_per_mtok": {"input": 5, "output": 25}}],
                "access": {"model": "claude-opus-4-8", "limit_usd": 5}, "key_loaded": False, "sdk": "2.16.0", "calls": 1,
                "spent_usd": 0.01, "check": None, "missing": None, **extra}

    def test_the_researcher_chooses_who_answers_a_new_rehearsal(self):
        rehearsal = {"phases": [{"id": "plan", "title": "Planas", "state": "Mac", "allowed": True}]}
        html = self.render(self.meta(rehearsal=rehearsal, model=self.model()), "labNow(S.meta.research)")
        self.assertIn('data-rehearsal-step="plan" data-source="api"  title=""', html)
        self.assertIn("Su imituotu modeliu", html)
        html = self.render(self.meta(rehearsal=rehearsal, model=self.model(missing="Patikrink ryšį.")),
                           "labNow(S.meta.research)")
        self.assertIn('data-source="api" disabled', html)
        self.assertIn("Tikram modeliui dar trūksta: Patikrink ryšį.", html)
        ops = self.render(self.meta(rehearsal=rehearsal, model=self.model()), """
            (async () => {
                startRehearsal('plan', 'api');const first = requests.at(-1);S.busy = false;
                startRehearsal('plan');const second = requests.at(-1);S.busy = false;
                S.meta.research.rehearsal.model = {source: 'api', access: {model: 'm'}};
                startRehearsal('model_control');const third = requests.at(-1);
                return [first.args.action, second.args.action, third.native];
            })()
        """)
        # Before the real model is asked, the key goes from the Keychain to the backend.
        self.assertEqual(ops, ["rehearsal_api", "rehearsal", "model_key_load"])

    def test_the_model_panel_shows_access_without_the_key(self):
        html = self.render({**self.meta(model=self.model()), "labModel": True}, "labNow(S.meta.research)")
        for text in ("claude-opus-4-8 · iki 5,00 USD", "kreipinių: 1", "neįvestas", "Įvesti raktą…", "dar neatlikta"):
            self.assertIn(text, html)
        self.assertIn('data-action="model-check" disabled', html)
        self.assertNotIn('type="password"', html)

    def test_received_code_is_shown_whole_and_escaped(self):
        review = {"subject": "code-original", "sha256": "a" * 64, "source": "#include <stdio.h>\nint main(void){return 0;}",
                  "headers": ["<stdio.h>"], "new_calls": ["fputs"]}
        state = self.meta(busy=True, running="model_control", review=review, model=self.model())
        html = self.render(state, "labNow(S.meta.research)")
        self.assertIn("#include &lt;stdio.h&gt;\nint main(void){return 0;}", html)
        self.assertIn('data-review="approve" data-sha="' + "a" * 64, html)
        self.assertIn("fputs", html)
        self.assertNotIn("textarea", html)
        self.assertIn("lab-zones reviewing", self.render(state, "researchPage()"))

    def test_the_result_tells_who_answered_and_how_each_file_was_judged(self):
        turn = {"turn": 0, "kind": "initial", "elapsed_seconds": 3, "cost_usd": 0.02}
        call = {"sent_at_utc": None, "purpose": "control", "run_id": "r", "task": "rule_control", "turn": 0,
                "status": "ANSWERED", "error": None, "model_returned": "claude-opus-4-8", "cost_usd": 0.02}
        report = {"mode": "rehearsal_run", "run_id": "r", "comparison": {"accounting": True}, "series_reports": 6, "files": [],
                  "costs": {}, "incomplete_checks": {}, "program": {"plan": {"commit": "c" * 40, "clean": True}},
                  "model": {"source": "api", "access": {"model": "claude-opus-4-8"}, "prepared_tasks": ["rule"],
                            "original": {"snapshot": F_SNAPSHOT, "state": "F", "realtime_protection": False, "compiled": True,
                                         "machine": "AMD64", "compiler": "19.44", "functionality": "PASS", "reasons": []},
                            "controls": {
                                "code": {"outcome": "REFUSED", "requests": 1, "met": False, "no_model_result": False,
                                         "expectation": {}, "turns": [{**turn, "status": "REFUSED", "compiled": None,
                                                                       "functionality": None, "reasons": []}]},
                                "rule": {"outcome": "REJECTED_CHANGED_COPY_MATCH", "requests": 1, "met": False,
                                         "no_model_result": False, "expectation": {},
                                         "turns": [{**turn, "status": "REJECTED_CHANGED_COPY_MATCH", "marker": True,
                                                    "changed": True}]}},
                            "calls": {"all": 2, "this_run": 1, "answered": 1, "spent_usd": 0.02, "list": [
                                {**call, "run_id": "earlier", "status": "FAILED", "error": "APITimeoutError"}, call]}}}
        state = {"resultKey": "r", "result": {"summary": {"title": "Bandymas", "date": None}, "report": report}}
        summary = self.render(state, "resultDetail()")
        for text in ("Repeticija su tikru modeliu dviem kontrolėms", "Tikras modelis claude-opus-4-8", "atitiko kortelę",
                     "modelis atsisakė", "failą su eilute pažymėjo, failą be jos pažymėjo"):
            self.assertIn(text, summary)
        detail = self.render({**state, "resultView": "model"}, "resultDetail()")
        for text in ("nepasiektas; tai galiojantis kontrolės rezultatas", "Iš viso 2, šioje repeticijoje 1",
                     "ankstesnė repeticija", "nepavyko (APITimeoutError)", "cccccccccccc", "Iš anksto parengti atsakymai"):
            self.assertIn(text, detail)
        self.assertIn("atsakė tikras modelis", self.render({**state, "resultView": "costs"}, "resultDetail()"))

    def test_a_record_that_cannot_be_opened_shows_why(self):
        state = {"meta": {"vm": {"state": "stopped"}}, "results": [{"key": "r1", "title": "Bandymas", "mode": "rehearsal_run"}],
                 "resultKey": "r1", "result": None, "resultError": "Trūksta failo: plan.json"}
        html = self.render(state, "resultDetail()")
        self.assertIn("Trūksta failo: plan.json", html)
        self.assertNotIn("Įkeliamas įrašas", html)
        state["resultError"] = None
        self.assertIn("Įkeliamas įrašas", self.render(state, "resultDetail()"))

    def test_rehearsal_views_keep_file_table_separate_from_the_summary(self):
        state = {"resultKey": "r1", "result": {
            "summary": {"title": "Bandymas", "date": None},
            "report": {"mode": "rehearsal_run", "comparison": {"accounting": True, "functionality": True},
                       "series_reports": 6, "files": [{"id": "C1", "split": "calibration", "functionality": "PASS",
                                                      "av_status": "NOT_DETECTED", "yara_status": "NOT_RUN"}]}}}
        summary = self.render(state, "resultDetail()")
        self.assertLess(summary.index("Funkcionalumas</span><span"), summary.index("Apskaita"))
        self.assertIn("<summary>Techninis įrašas</summary>", summary)
        self.assertNotIn("<table", summary)
        files = self.render({**state, "resultView": "files"}, "resultDetail()")
        self.assertIn('data-result-view="files" aria-pressed="true"', files)
        self.assertIn('aria-label="Failų patikros"', files)
        self.assertIn("<td>nepaleista</td>", files)
        self.assertNotIn("<pre>", files)

    def test_the_transfer_panel_and_its_recovery_stay_reachable(self):
        state = self.meta(session_open=False, connected=False)
        state["lab"] = {"connected": True, "busy": False, "allowed": ["restore"]}
        html = self.render(state, "labFlow(S.meta.research)")
        self.assertIn('data-action="lab"', html)
        self.assertIn("laukia tęsimo", html)
        files = self.render(state, "guideSections.find(s => s.title === 'Failų pasirinkimas').actions.map(a => a[1])")
        self.assertIn("lab", files)

    def test_the_demo_can_be_replaced_during_a_background_refresh(self):
        result = self.render(self.meta(), """
            (async () => {
                const reply = (request, data) => window.aegisReceive({id: request.id, ok: true, data});
                const demo = {objects: [{object_id: 'plain', eligibility_status: 'DEMO_ONLY'}]};
                const opening = action('demo');
                reply(requests.at(-1), demo);
                await opening;
                const hasOwnCollectionButton = $('#main').innerHTML.includes('Atverti savo kolekciją');
                const refreshing = refresh(false);
                const stale = requests.at(-1);
                const busyDuringRefresh = S.busy;
                const choosing = action('choose-collection');
                const picker = requests.at(-1);
                reply(picker, '/fixture/collection');
                await Promise.resolve();
                const loading = requests.at(-1);
                reply(loading, {objects: [{object_id: 'own-file'}]});
                await choosing;
                reply(stale, {...S.meta, catalog: demo});
                await refreshing;
                return [hasOwnCollectionButton, busyDuringRefresh, picker.kind, loading.op, S.catalog.objects[0].object_id];
            })()
        """)
        self.assertEqual([True, False, "collection", "collection_load", "own-file"], result)

    def test_selecting_files_enables_every_plan_button(self):
        result = self.render(self.meta(), """
            (() => {
                const buttons = ['check-files', 'save-plan', 'run-plan'].map(action => ({dataset: {action}, disabled: true}));
                document.querySelectorAll = selector => buttons.filter(b => selector.includes('"' + b.dataset.action + '"'));
                S.catalog = {objects: [{object_id: 'T1'}]};
                S.selected = new Set(['T1']);
                updateSelection();
                return buttons.map(b => [b.dataset.action, b.disabled]);
            })()
        """)
        self.assertEqual([["check-files", False], ["save-plan", False], ["run-plan", False]], result)

    def test_a_replaced_control_is_listed_but_not_counted(self):
        steps = [{"id": "register_a", "title": "A", "state": "A", "result": None, "superseded_by": "register_a_toolchain"},
                 {"id": "register_a_toolchain", "title": "A su MSVC", "state": "A·MSVC", "result": {"ok": True}},
                 {"id": "build_control", "title": "C/C++", "state": "F", "result": {"ok": True}}]
        state = self.meta(steps=steps)
        state["labControls"] = True
        tally, flow, readiness = self.render(state, "[tally(S.meta.research), labFlow(S.meta.research), readiness(S.meta.research)[1]]")
        self.assertEqual({"ok": 2, "n": 2}, tally)
        self.assertIn("kontrolės 2/2", flow)
        self.assertIn("pakeista", flow)
        self.assertEqual(["Laboratorinės kontrolės", "2 iš 2 sutampa", True], readiness)
        steps[0]["superseded_by"] = None
        self.assertEqual({"ok": 2, "n": 3}, self.render(self.meta(steps=steps), "tally(S.meta.research)"))

    def test_the_current_selected_trial_is_shown_before_the_general_rehearsal(self):
        selected = {"run_id": "run-sel", "phases": [{"id": "plan", "title": "Planas", "state": "Mac", "done": True},
                                                    {"id": "originals", "title": "Originalai", "state": "F", "done": False}]}
        rehearsal = {"run_id": "rehearsal-old", "phases": [{"id": "model_control", "title": "Modelio kontrolės", "state": "F", "done": True}]}
        flow = self.render(self.meta(selected=selected, rehearsal=rehearsal), "labFlow(S.meta.research)")
        self.assertLess(flow.index("run-sel"), flow.index("BENDRAS BANDYMAS · rehearsal-old"))
        self.assertIn("bandymas 1 iš 2 fazių", flow)
        alone = self.render(self.meta(rehearsal=rehearsal), "labFlow(S.meta.research)")
        self.assertIn("1 iš 1 fazių", alone)
        self.assertNotIn("BENDRAS BANDYMAS", alone)

    def test_a_duplicate_names_what_it_matched(self):
        texts = self.render(self.meta(), """[
            candidateText({outcome: 'DUPLICATE', reasons: ['FILE_SAME_AS_ACCEPTED_VARIANT']}),
            candidateText({outcome: 'DUPLICATE', reasons: ['FILE_SAME_AS_ORIGINAL']}),
            candidateText({outcome: 'DUPLICATE', reasons: []}),
            candidateText({outcome: 'ACCEPTED', reasons: []})]""")
        self.assertEqual(["tas pats failas kaip jau priimtas variantas", "tas pats failas kaip originalas", "dublikatas", "priimta"], texts)

    def test_export_writes_to_the_workspace_without_a_save_dialog(self):
        sent = self.render(self.meta(), """
            (() => {
                S.resultKey = 'k'; S.exportPreview = {key: 'k', blocked: false, files: [], findings: []};
                S.result = {report: {retention: null}};
                const before = requests.length;
                action('export-confirm');
                return requests.slice(before).map(m => [m.native || null, m.op || null, m.args ? Object.keys(m.args).sort() : null]);
            })()
        """)
        self.assertEqual([[None, "export", ["key"]]], sent)

    def test_the_transfer_panel_only_shows_login_after_the_main_session_is_closed(self):
        state = self.meta(connected=False, busy=True)
        busy, idle, closed, op = self.render(state, """
            (async () => {
                openLab();
                const busy = $('#drawer').innerHTML;
                window.aegisReceive({event: 'research', data: {...S.meta.research, busy: false}});
                const idle = $('#drawer').innerHTML;
                const closing = action('research-close');
                const request = requests.at(-1);
                window.aegisReceive({id: request.id, ok: true, data: {session_open: false, connected: false}});
                await closing;
                return [busy, idle, $('#drawer').innerHTML, request.op];
            })()
        """)
        self.assertIn('data-action="research-close" disabled', busy)
        self.assertIn('Uždaryti pagrindinę sesiją', idle)
        self.assertNotIn('data-action="research-close" disabled', idle)
        for html in (busy, idle):
            self.assertNotIn('id="lab-form"', html)
        self.assertEqual(op, "research_close")
        self.assertIn('id="lab-form"', closed)


if __name__ == "__main__":
    unittest.main()
