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
