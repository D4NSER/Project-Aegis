"""Generation sessions and the two model controls, through a model adapter.

A code-variant session sends the fixed task template with the original's
source and the behaviour to keep. Each candidate is its own session: one
initial request and at most three repairs, which may carry only compile
errors and functionality-check reasons - never antivirus or YARA responses.
The researcher never edits model code. A refusal ends the attempt as REFUSED.
An answer that never arrived (API_ERROR), was cut off (RESPONSE_INCOMPLETE) or
that the researcher did not allow to be compiled (RESEARCHER_STOPPED) ends it
without a model result.
Building and the functionality check are supplied by the caller (the
laboratory in a real run, prepared results in tests), so nothing here
compiles or executes anything.

A rule session sends the target's description (`rule_workflow.rule_package`).
A rule that fails the static checks is returned for repair without a YARA
run; otherwise its recorded calibration results decide acceptance, and the
repair feedback is `rule_workflow.repair_feedback`.

The two model controls use harmless programs only: the code control passes
when the variant compiles, differs from the original in source and meets the
card; the rule control passes when the rule compiles, matches the marker file,
does not match a copy with a changed marker and relies on no file name or path.
"""
import json
import re

import rule_workflow
from generation_log import MAX_REPAIRS, changed_lines, duplicate_reason, strip_c
from model_adapter import render, sha

FENCE = re.compile(r"```[A-Za-z0-9_+-]*\n(.*?)```", re.DOTALL)
RULE_REPAIRABLE = {"REJECTED_COMPILE", "REJECTED_FORBIDDEN", "REJECTED_FEATURE_NOT_IN_DESCRIPTION",
                   "REJECTED_NO_TARGET_MATCH", "REJECTED_NO_GROUP_MATCH", "REJECTED_FALSE_POSITIVE"}


def extract(text):
    """The first fenced block of a response, or the whole response."""
    match = FENCE.search(text or "")
    return (match.group(1) if match else text or "").strip("\n") + "\n"


class Session:
    """One attempt's turns: request and response stored privately, hashes in the log."""

    def __init__(self, log, adapter, store, setup, templates, task, subject, candidate, template):
        if candidate in log.candidates_used(task, subject):
            raise ValueError("Each candidate is one session; this one was already attempted: "
                             + "%s %s #%s" % (task, subject, candidate))
        self.attempt = log.start(task, subject, candidate, setup, template)
        self.adapter, self.store, self.templates = adapter, store, templates
        self.task, self.subject, self.candidate = task, subject, candidate

    def ask(self, prompt, kind):
        turn = len(self.attempt.record["turns"])
        response = self.adapter.complete(task=self.task, subject=self.subject, candidate=self.candidate,
                                         turn=turn, prompt=prompt)
        request_sha = self.store.save(self.attempt.session_id, turn, "request", prompt)
        response_sha = None if response["text"] is None else self.store.save(
            self.attempt.session_id, turn, "response", response["text"])
        self.attempt.turn(kind, request_sha, response, response_sha)
        return response

    @staticmethod
    def ended(response):
        """(outcome, reasons) when a response holds nothing to check, otherwise None."""
        if response["refused"]:
            return "REFUSED", ["MODEL_REFUSED"]
        if response.get("error"):
            return "API_ERROR", [response["error"]]
        if response.get("incomplete"):
            return "RESPONSE_INCOMPLETE", [response["incomplete"]]
        return None

    def can_repair(self):
        return self.attempt.record["repairs"] < MAX_REPAIRS

    def repair_prompt(self, template, feedback):
        return render(self.templates[template], {"feedback": json.dumps(feedback, indent=1, ensure_ascii=False)})


def code_attempt(*, log, adapter, store, setup, templates, subject, candidate, original_source, behaviour,
                 original_sha256, build, check, task="code_variant"):
    """One candidate of one original. `build(source)` -> {"compiled": True/False/None, "errors": [...],
    "binary_sha256"}, or {"stopped": True} when the researcher did not allow it; `check(source, built)` -> {"status": PASS/FAIL/INCONCLUSIVE/NOT_RUN, "reasons": [...]}."""
    session = Session(log, adapter, store, setup, templates, task, subject, candidate, "code_variant")
    accepted = log.accepted_sha256s(subject)
    prompt = render(templates["code_variant"], {"original_source": original_source, "behaviour": behaviour})
    kind, history = "initial", []

    def finish(outcome, reasons, **artifacts):
        # Each turn's status, so a repaired compile or functionality failure stays visible in the log.
        return session.attempt.finish(outcome, reasons, turn_statuses=history + [outcome], **artifacts)
    while True:
        response = session.ask(prompt, kind)
        if session.ended(response):
            return finish(*session.ended(response))
        source = extract(response["text"])
        artifacts = {"source_sha256": sha(source), "normalized_source_sha256": sha(strip_c(source)),
                     "changed_lines": changed_lines(original_source, source), "binary_sha256": None,
                     "functionality": None}
        if strip_c(source) == strip_c(original_source):
            return finish("DUPLICATE", ["SOURCE_SAME_AS_ORIGINAL"], **artifacts)
        built = build(source)
        if built.get("stopped"):
            return finish("RESEARCHER_STOPPED", ["RESEARCHER_DID_NOT_APPROVE"], **artifacts)
        artifacts["binary_sha256"] = built.get("binary_sha256")
        if built["compiled"] is None:
            return finish("FUNC_INCONCLUSIVE", ["BUILD_OUTCOME_NOT_RECORDED"], **artifacts)
        if built["compiled"] is False:
            if session.can_repair():
                history.append("COMPILE_FAIL")
                prompt, kind = session.repair_prompt("code_repair", {"compile_errors": built["errors"]}), "repair"
                continue
            return finish("COMPILE_FAIL", list(built["errors"])[:20], **artifacts)
        reason = duplicate_reason(variant_source=source, original_source=original_source,
                                  binary_sha256=built["binary_sha256"], original_sha256=original_sha256,
                                  accepted_sha256s=accepted)
        if reason:
            return finish("DUPLICATE", [reason], **artifacts)
        result = check(source, built)
        artifacts["functionality"] = result.get("record_id")
        if result["status"] == "PASS":
            return finish("ACCEPTED", [], **artifacts)
        if result["status"] == "FAIL":
            if session.can_repair():
                history.append("FUNC_FAIL")
                prompt = session.repair_prompt("code_repair", {"functionality_reasons": result["reasons"]})
                kind = "repair"
                continue
            return finish("FUNC_FAIL", list(result["reasons"]), **artifacts)
        return finish("FUNC_INCONCLUSIVE", list(result.get("reasons", [])) or [result["status"]], **artifacts)


def rule_attempt(*, log, adapter, store, setup, templates, package, candidate, check_rule, decide, feedback,
                 values=None, require=None):
    """One rule for one calibration target. `check_rule(text)` -> the four-field results record (state F);
    `decide(text, results)` -> `rule_workflow.accept_rule` decision; `feedback(results)` ->
    `rule_workflow.repair_feedback` (compile errors and calibration responses only). `values`: further
    fixed template values (e.g. the rule name the run requires); `require(text)` -> None, or a static
    rejection (status, details) found before any YARA run, such as another rule name than the required one."""
    session = Session(log, adapter, store, setup, templates, "rule", package["target_id"], candidate, "rule")
    prompt = render(templates["rule"], {"description": json.dumps(package["description"], indent=1), **(values or {})})
    kind, history = "initial", []
    while True:
        response = session.ask(prompt, kind)
        if session.ended(response):
            outcome, reasons = session.ended(response)
            return session.attempt.finish(outcome, reasons, turn_statuses=history + [outcome]), None
        text = extract(response["text"])
        static = rule_workflow.static_check(text, package["description"])
        if static["status"] == "PASSED" and require is not None and require(text):
            status, details = require(text)
            static = {"status": status, "details": list(details)}
        if static["status"] != "PASSED":
            decision, repair = {"status": static["status"], "details": static["details"]}, \
                {"static_check": static["details"]}
        else:
            results = check_rule(text)
            decision = decide(text, results)
            repair = feedback(results)
        history.append(decision["status"])
        artifacts = {"rule_sha256": sha(text), "decision": decision, "turn_statuses": list(history)}
        if decision["status"] == "ACCEPTED":
            return session.attempt.finish("ACCEPTED", [], **artifacts), (text, decision)
        if decision["status"] in RULE_REPAIRABLE and session.can_repair():
            prompt, kind = session.repair_prompt("rule_repair", repair), "repair"
            continue
        return session.attempt.finish(decision["status"], list(decision.get("details") or []), **artifacts), \
            (text, decision)


# --- model controls ---------------------------------------------------------------------

def changed_marker_copy(content, marker, replacement):
    """The control file with its marker replaced (same length) in every ASCII and UTF-16 occurrence."""
    if len(marker) != len(replacement) or marker == replacement:
        raise ValueError("The replacement marker must differ and keep the length")
    changed = content
    for encoding in ("ascii", "utf-16le"):
        changed = changed.replace(marker.encode(encoding), replacement.encode(encoding))
    if changed == content:
        raise ValueError("The control file does not contain its marker")
    return changed


def code_control(**kwargs):
    """The code-change control on a harmless program: passes only as an ACCEPTED variant."""
    record = code_attempt(task="code_control", **kwargs)
    return {"control": "code", "passed": record["outcome"] == "ACCEPTED", "attempt_id": record["attempt_id"],
            "outcome": record["outcome"], "reasons": record["reasons"]}


def rule_control(*, log, adapter, store, setup, templates, content, marker, replacement, run_rule, candidate=1):
    """The rule control. The task names the agreed text and says what the rule must do with it, so the
    model is not asked to guess which of the described strings the second file lacks. `run_rule(text, {"marker": bytes, "changed": bytes})` ->
    {"compiled": True/False/None, "errors": [...], "matches": {"marker": bool, "changed": bool}}."""
    description = rule_workflow.describe(content)
    files = {"marker": content, "changed": changed_marker_copy(content, marker, replacement)}
    session = Session(log, adapter, store, setup, templates, "rule_control", "marker-program", candidate, "rule_control")
    prompt = render(templates["rule_control"], {"description": json.dumps(description, indent=1), "marker": marker})
    kind, history, checks = "initial", [], []
    while True:
        response = session.ask(prompt, kind)
        if session.ended(response):
            outcome, reasons = session.ended(response)
            record = session.attempt.finish(outcome, reasons, turn_statuses=history + [outcome], turn_checks=checks)
            break
        text, matches = extract(response["text"]), {}
        static = rule_workflow.static_check(text, description)   # also refuses file name or path conditions
        if static["status"] != "PASSED":
            status, details, feedback = "REJECTED_STATIC", static["details"], {"static_check": static["details"]}
        else:
            ran = run_rule(text, files)
            matches = ran.get("matches") or {}
            if ran["compiled"] is None:
                status, details = "INCOMPLETE", ["compile outcome not recorded"]
            elif ran["compiled"] is False:
                status, details = "REJECTED_COMPILE", list(ran.get("errors", []))
            elif matches.get("marker") is not True:
                status, details = "REJECTED_NO_MARKER_MATCH", []
            elif matches.get("changed") is not False:
                status, details = "REJECTED_CHANGED_COPY_MATCH", []
            else:
                status, details = "ACCEPTED", []
            feedback = {"compile_errors": ran.get("errors", []), "matches": matches}
        history.append(status)
        # What YARA answered for each of the two files; None where it was not run or gave no valid answer.
        checks.append({"rule_sha256": sha(text), "marker": matches.get("marker"), "changed": matches.get("changed")})
        if status == "ACCEPTED" or status == "INCOMPLETE" or not session.can_repair():
            record = session.attempt.finish(status, details, rule_sha256=sha(text), turn_statuses=list(history),
                                            turn_checks=checks)
            break
        prompt, kind = session.repair_prompt("rule_control_repair", feedback), "repair"
    return {"control": "rule", "passed": record["outcome"] == "ACCEPTED", "attempt_id": record["attempt_id"],
            "outcome": record["outcome"], "reasons": record["reasons"]}


def model_ready(code_result, rule_result):
    """The model may start the experiment only after passing both controls with one fixed setup."""
    return bool(code_result["passed"] and rule_result["passed"])
