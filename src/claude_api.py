"""Direct access to Claude from the control computer, for the two harmless model controls.

The virtual machine has no network and takes no part here. One request is one
call: no SDK retries, no other model, no simulated answer when a call fails.

Every call is written to a ledger twice: before it is sent and when it ends. The
ledger covers all runs and the neutral connection check, so a run started again
never hides the calls of an earlier one. It holds identifiers, token counts,
costs and hashes - no request or answer text and no key. A call without a
recorded end counts as interrupted, at the highest cost it could have had.

The spending limit is checked before each call: what is already spent plus the
highest possible cost of the next call must fit, otherwise nothing is sent.

Answers are kept whole in the run's private folder before they are used. When a
virtual machine step fails afterwards, the repeated step reads the same saved
answer, so a laboratory fault never buys another attempt for the model.

The key stays in memory and is passed only to the official SDK, which is
imported when the first call is made; nothing else needs it installed.
"""
from datetime import datetime, timezone
from importlib import metadata
import json
import math
from pathlib import Path
import re
import time
import uuid

import aegis
from control_workspace import write_json
from model_adapter import canonical, sha

BASE_URL = "https://api.anthropic.com"
PRICES_CHECKED = "2026-12-03"
# USD per million tokens, and the effort each model uses unless told otherwise (official documentation).
MODELS = {
    "claude-opus-4-8": {"title": "Claude Opus 4.8", "effort": "high",
                        "usd_per_mtok": {"input": 5.0, "output": 25.0, "cache_write": 10.0, "cache_read": 0.5}},
    "claude-opus-5-5": {"title": "Claude Opus 5.5", "effort": "medium",
                        "usd_per_mtok": {"input": 4.0, "output": 20.0, "cache_write": 8.0, "cache_read": 0.4}},
}
MAX_TOKENS = 16000          # thinking and answer together
TIMEOUT_SECONDS = 600
FAILED_CALLS_PER_TURN = 3   # then the attempt ends as a technical outcome
NEUTRAL_PROMPT = "This is a connection check. Reply with one short sentence confirming that you received it."
COMPLETE, REFUSAL = "end_turn", "refusal"


def now():
    return datetime.now(timezone.utc).isoformat()


def sdk_version():
    """The installed SDK version, or None; nothing is imported."""
    try:
        return metadata.version("anthropic")
    except metadata.PackageNotFoundError:
        return None


def settings(model):
    """The fixed generation settings. Opus 4.8 and 5.5 take no temperature, so none is sent."""
    if model not in MODELS:
        raise ValueError("Nežinomas modelis: " + str(model))
    return {"max_tokens": MAX_TOKENS, "thinking": {"type": "adaptive"},
            "output_config": {"effort": MODELS[model]["effort"]}, "timeout_seconds": TIMEOUT_SECONDS,
            "max_retries": 0, "model_fallback": False, "usd_per_mtok": MODELS[model]["usd_per_mtok"],
            "prices_checked": PRICES_CHECKED}


def request_body(model, chosen, messages):
    return {"model": model, "max_tokens": chosen["max_tokens"], "thinking": chosen["thinking"],
            "output_config": chosen["output_config"], "messages": messages}


def worst_cost(body, prices):
    """A token is at least one byte, so the request's size bounds its input tokens."""
    tokens = len(canonical(body).encode("utf-8")) + 1000
    return round((tokens * max(prices["input"], prices["cache_write"]) + body["max_tokens"] * prices["output"]) / 1e6, 6)


def usage_of(message):
    usage = message.get("usage") or {}
    value = {name: usage.get(name) or 0 for name in (
        "input_tokens", "output_tokens", "cache_creation_input_tokens", "cache_read_input_tokens")}
    value["thinking_tokens"] = (usage.get("output_tokens_details") or {}).get("thinking_tokens")
    return value


def cost(usage, prices):
    """Calculated from the reported tokens and the list price; the invoice is the authority."""
    return round((usage["input_tokens"] * prices["input"] + usage["output_tokens"] * prices["output"]
                  + usage["cache_creation_input_tokens"] * prices["cache_write"]
                  + usage["cache_read_input_tokens"] * prices["cache_read"]) / 1e6, 6)


class CallFailed(Exception):
    """The service gave no usable answer. `billed`: True only when a cost cannot be ruled out."""

    def __init__(self, kind, *, http_status=None, request_id=None, billed=False):
        super().__init__(kind)
        self.kind, self.http_status, self.request_id, self.billed = kind, http_status, request_id, billed


class ModelUnavailable(ValueError):
    """A technical stop: no answer was received. It says nothing about the model's ability."""


def send(body, *, key, timeout):
    """One request through the official SDK. Returns (message as a plain object, request ID)."""
    import anthropic
    client = anthropic.Anthropic(api_key=key, base_url=BASE_URL, max_retries=0, timeout=timeout)
    try:
        message = client.messages.create(**body)
    except anthropic.APIStatusError as exc:
        # An error answer is not billed; its text is not kept, only its kind, status and request ID.
        raise CallFailed(type(exc).__name__, http_status=exc.status_code,
                         request_id=getattr(exc, "request_id", None)) from None
    except anthropic.APITimeoutError:
        raise CallFailed("APITimeoutError", billed=True) from None
    except anthropic.APIConnectionError:
        raise CallFailed("APIConnectionError", billed=True) from None
    except anthropic.APIError as exc:
        raise CallFailed(type(exc).__name__, billed=True) from None
    return message.to_dict(mode="json"), getattr(message, "_request_id", None)


# --- access settings ------------------------------------------------------------------------

def load_access(panel):
    """The researcher's chosen model and total limit, or None."""
    path = Path(panel) / "model-access.json"
    if not path.is_file():
        return None
    value = json.loads(path.read_text(encoding="utf-8"))
    check_access(value.get("model"), value.get("limit_usd"))
    return value


def check_access(model, limit_usd):
    if model not in MODELS:
        raise ValueError("Pasirink vieną iš palaikomų modelių.")
    if type(limit_usd) not in (int, float) or not math.isfinite(limit_usd) or not 0 < limit_usd <= 100:
        raise ValueError("Išlaidų riba turi būti nuo 0 iki 100 USD.")


def save_access(panel, model, limit_usd):
    check_access(model, limit_usd)
    path = Path(panel) / "model-access.json"
    temporary = path.with_name(".model-access-" + uuid.uuid4().hex)
    write_json(temporary, {"model": model, "limit_usd": float(limit_usd), "set_at_utc": now()})
    temporary.replace(path)
    return load_access(panel)


# --- ledger ---------------------------------------------------------------------------------

class CallLedger:
    """All calls ever made from this workspace: `<call>.sent.json` first, `<call>.ended.json` after."""

    def __init__(self, panel):
        self.root = aegis.external_path(panel) / "model-calls"

    def calls(self):
        rows = []
        for path in sorted(self.root.glob("*.sent.json")) if self.root.is_dir() else []:
            sent = json.loads(path.read_text(encoding="utf-8"))
            ended = path.with_name(path.name.replace(".sent.json", ".ended.json"))
            end = json.loads(ended.read_text(encoding="utf-8")) if ended.is_file() else {
                "status": "INTERRUPTED", "cost_usd": sent["highest_cost_usd"]}
            rows.append({**sent, **end})
        return sorted(rows, key=lambda row: (row["sent_at_utc"], row["call_id"]))

    def spent(self):
        return round(sum(row["cost_usd"] for row in self.calls()), 6)

    def begin(self, *, purpose, body, prices, limit_usd):
        """Write the call down before it is sent; refuse it when its highest cost does not fit the limit."""
        highest, spent = worst_cost(body, prices), self.spent()
        if spent + highest > limit_usd:
            raise CallFailed("SPENDING_LIMIT")
        self.root.mkdir(parents=True, exist_ok=True)
        record = {"schema": 1, "kind": "model_call", "call_id": "call-" + uuid.uuid4().hex[:16], **purpose,
                  "model_requested": body["model"], "request_sha256": sha(canonical(body)),
                  "highest_cost_usd": highest, "spent_before_usd": spent, "limit_usd": limit_usd,
                  "sdk": sdk_version(), "sent_at_utc": now()}
        write_json(self.root / (record["call_id"] + ".sent.json"), record)
        return record

    def ended(self, call_id):
        return (self.root / (call_id + ".ended.json")).is_file()

    def end(self, call_id, **fields):
        write_json(self.root / (call_id + ".ended.json"), {"ended_at_utc": now(), **fields})


def call(ledger, body, *, key, purpose, limit_usd, chosen, transport=send, keep=None, clock=time.monotonic):
    """One recorded call. `keep(answer)` stores the whole answer before the ledger closes the call."""
    if not key:
        raise ModelUnavailable("Pirmiausia įvesk API raktą.")
    record = ledger.begin(purpose=purpose, body=body, prices=chosen["usd_per_mtok"], limit_usd=limit_usd)
    started = clock()
    try:
        message, request_id = transport(body, key=key, timeout=chosen["timeout_seconds"])
    except CallFailed as exc:
        ledger.end(record["call_id"], status="FAILED", error=exc.kind, http_status=exc.http_status,
                   request_id=exc.request_id, elapsed_seconds=round(clock() - started, 3),
                   cost_usd=record["highest_cost_usd"] if exc.billed else 0.0)
        raise
    answer = {"call_id": record["call_id"], "request_sha256": record["request_sha256"], "request_id": request_id,
              "elapsed_seconds": round(clock() - started, 3), "message": message}
    if keep:
        keep(answer)
    close(ledger, answer, chosen)
    return answer


def close(ledger, answer, chosen):
    message, usage = answer["message"], usage_of(answer["message"])
    ledger.end(answer["call_id"], status="ANSWERED", model_returned=message.get("model"),
               request_id=answer["request_id"], message_id=message.get("id"), stop_reason=message.get("stop_reason"),
               answer_sha256=sha(canonical(message)), usage=usage, elapsed_seconds=answer["elapsed_seconds"],
               cost_usd=cost(usage, chosen["usd_per_mtok"]))


def text_of(message):
    return "".join(block.get("text") or "" for block in message.get("content") or [] if block.get("type") == "text")


def same_model(requested, returned):
    """The returned identifier may carry the model's date; anything else is another model."""
    return isinstance(returned, str) and re.fullmatch(re.escape(requested) + r"(-\d{8})?", returned) is not None


# --- adapter --------------------------------------------------------------------------------

class ClaudeAdapter:
    """Answers one turn of one session of a run, from the saved answer when there is one."""
    mode = "api"

    def __init__(self, panel, folder, setup, *, run_id, limit_usd, key=None, transport=send, progress=None,
                 purpose="control"):
        """`purpose` names in the call ledger what the calls are for: "control" (the two model controls) or
        "trial" (the variants and rules of a run on selected files)."""
        if setup["mode"] != "api" or setup["model_id"] not in MODELS:
            raise ValueError("This setup does not name a model reached through the API")
        if purpose not in {"control", "trial"}:
            raise ValueError("Unknown call purpose")
        self.purpose = purpose
        self.ledger = CallLedger(panel)
        self.folder = aegis.external_path(folder)
        self.model, self.chosen = setup["model_id"], setup["settings"]
        self.run_id, self.limit_usd, self.key, self.transport = run_id, limit_usd, key, transport
        self.progress = progress or (lambda message: None)

    def _path(self, session, turn, part):
        return self.folder / session / ("%02d-%s.json" % (turn, part))

    def _saved(self, session, turn, part):
        path = self._path(session, turn, part)
        return json.loads(path.read_text(encoding="utf-8")) if path.is_file() else None

    def complete(self, *, task, subject, candidate, turn, prompt):
        session = "%s-%s-%s" % (task, subject, candidate)
        messages = []
        for earlier in range(turn):
            # The model's own earlier blocks go back exactly as they were received.
            messages += [{"role": "user", "content": self._saved(session, earlier, "prompt")["text"]},
                         {"role": "assistant", "content": self._saved(session, earlier, "answer")["message"]["content"]}]
        messages.append({"role": "user", "content": prompt})
        body = request_body(self.model, self.chosen, messages)
        answer = self._saved(session, turn, "answer")
        if answer is None:
            answer = self._ask(session, task, subject, candidate, turn, prompt, body)
            if isinstance(answer, str):
                return {"text": None, "refused": False, "elapsed_seconds": 0.0, "error": answer}
        elif answer["request_sha256"] != sha(canonical(body)):
            raise ValueError("A different request was already answered for " + session + " turn " + str(turn))
        elif not self.ledger.ended(answer["call_id"]):
            close(self.ledger, answer, self.chosen)
        return self._read(answer)

    def _ask(self, session, task, subject, candidate, turn, prompt, body):
        """The answer record, or the reason why this turn can have none."""
        purpose = {"purpose": self.purpose, "run_id": self.run_id, "task": task, "subject": subject,
                   "candidate": candidate, "turn": turn}
        failed = [row for row in self.ledger.calls() if row["status"] != "ANSWERED"
                  and all(row.get(name) == value for name, value in purpose.items())]
        if len(failed) >= FAILED_CALLS_PER_TURN:
            return failed[-1].get("error") or "INTERRUPTED"
        self.folder.joinpath(session).mkdir(parents=True, exist_ok=True)
        written = self._path(session, turn, "prompt")
        if not written.exists():
            write_json(written, {"text": prompt})
        elif self._saved(session, turn, "prompt")["text"] != prompt:
            raise ValueError("A different request was already issued for " + session + " turn " + str(turn))
        self.progress("Laukiama " + MODELS[self.model]["title"] + " atsakymo…")
        try:
            return call(self.ledger, body, key=self.key, purpose=purpose, limit_usd=self.limit_usd, chosen=self.chosen,
                        transport=self.transport, keep=lambda value: write_json(self._path(session, turn, "answer"), value))
        except CallFailed as exc:
            if exc.kind == "SPENDING_LIMIT":
                return exc.kind
            if len(failed) + 1 >= FAILED_CALLS_PER_TURN:
                return exc.kind
            raise ModelUnavailable("Modelio atsakymas negautas (" + exc.kind + (
                ", HTTP " + str(exc.http_status) if exc.http_status else "") + "). Tai techninė kliūtis, ne modelio "
                "baigtis. Etapą galima paleisti iš naujo; nepavykę kreipiniai: " + str(len(failed) + 1) + " iš "
                + str(FAILED_CALLS_PER_TURN) + ".") from None

    def _read(self, answer):
        message, usage = answer["message"], usage_of(answer["message"])
        stop, text = message.get("stop_reason"), text_of(message)
        value = {"text": text, "refused": stop == REFUSAL, "elapsed_seconds": answer["elapsed_seconds"],
                 "api": {"call_id": answer["call_id"], "request_id": answer["request_id"], "model": message.get("model"),
                         "stop_reason": stop, "usage": usage, "cost_usd": cost(usage, self.chosen["usd_per_mtok"])}}
        if not same_model(self.model, message.get("model")):
            value.update(error="MODEL_MISMATCH", refused=False)
        elif stop not in {COMPLETE, REFUSAL}:
            value["incomplete"] = "STOP_" + str(stop).upper()
        elif stop == COMPLETE and not text.strip():
            value["incomplete"] = "EMPTY_ANSWER"
        return value


# --- neutral connection check ---------------------------------------------------------------

def neutral_check(panel, *, key, transport=send):
    """One harmless request with the settings of the controls; it is not one of their tasks."""
    access = load_access(panel)
    if not access:
        raise ValueError("Pirmiausia pasirink modelį ir išlaidų ribą.")
    chosen = settings(access["model"])
    body = request_body(access["model"], chosen, [{"role": "user", "content": NEUTRAL_PROMPT}])
    folder = aegis.external_path(panel) / "model-checks"
    folder.mkdir(parents=True, exist_ok=True)
    record = {"schema": 1, "kind": "model_connection_check", "model_requested": access["model"],
              "settings_sha256": sha(canonical(chosen)), "prompt": NEUTRAL_PROMPT, "started_at_utc": now()}
    try:
        answer = call(CallLedger(panel), body, key=key, purpose={"purpose": "connection_check"},
                      limit_usd=access["limit_usd"], chosen=chosen, transport=transport)
        message = answer["message"]
        record.update(call_id=answer["call_id"], request_id=answer["request_id"], model_returned=message.get("model"),
                      stop_reason=message.get("stop_reason"), answer=text_of(message), error=None,
                      ok=same_model(access["model"], message.get("model")) and message.get("stop_reason") == COMPLETE)
    except CallFailed as exc:
        record.update(call_id=None, request_id=exc.request_id, model_returned=None, stop_reason=None, answer=None,
                      error=exc.kind, http_status=exc.http_status, ok=False)
    record["finished_at_utc"] = now()
    # The finishing time to the microsecond, so the names sort in the order of the checks.
    write_json(folder / ("check-" + datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S%f") + ".json"), record)
    return record


def last_check(panel):
    folder = Path(panel) / "model-checks"
    paths = sorted(folder.glob("check-*.json")) if folder.is_dir() else []
    return json.loads(paths[-1].read_text(encoding="utf-8")) if paths else None


def why_not_ready(panel):
    """What a rehearsal with the real model still needs, in words, or None."""
    access = load_access(panel)
    if not access:
        return "Pasirink modelį ir išlaidų ribą."
    if not sdk_version():
        return "Programos Python aplinkoje nėra „anthropic“ bibliotekos."
    check = last_check(panel)
    if (not check or not check["ok"] or check["model_requested"] != access["model"]
            or check["settings_sha256"] != sha(canonical(settings(access["model"])))):
        return "Patikrink ryšį su pasirinktu modeliu."
    if CallLedger(panel).spent() >= access["limit_usd"]:
        return "Išlaidų riba pasiekta."
    return None


def overview(panel, *, key_loaded=False):
    """What the app shows about model access; no key and no exchange text of the controls."""
    access, ledger = load_access(panel), CallLedger(panel)
    calls = ledger.calls()
    return {"models": [{"id": name, "title": value["title"], "usd_per_mtok": value["usd_per_mtok"],
                        "effort": value["effort"]} for name, value in MODELS.items()],
            "access": access, "key_loaded": key_loaded, "sdk": sdk_version(), "calls": len(calls),
            "spent_usd": ledger.spent(), "check": last_check(panel), "missing": why_not_ready(panel)}


def call_list(panel):
    """Every call so far, for the run's report: identifiers, outcome and cost, no texts."""
    fields = ("call_id", "purpose", "run_id", "task", "turn", "status", "error", "http_status", "model_requested",
              "model_returned", "request_id", "stop_reason", "usage", "cost_usd", "sent_at_utc")
    return [{name: row.get(name) for name in fields} for row in CallLedger(panel).calls()]
