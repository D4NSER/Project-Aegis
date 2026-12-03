"""The real model's access, calls and ledger, with a stand-in for the service.

No network, no key and no SDK are needed: the transport is replaced, and the
one test of the SDK call uses a stand-in module.
"""
import json
from pathlib import Path
import sys
import tempfile
import types
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
import claude_api
import model_adapter

KEY = "fixture-key-" + "0" * 24
MODEL = "claude-opus-4-8"


def message(text, *, stop="end_turn", model=MODEL, tokens=(1000, 500)):
    return {"id": "msg_fixture", "type": "message", "role": "assistant", "model": model, "stop_reason": stop,
            "content": [{"type": "thinking", "thinking": "", "signature": "sig-" + str(len(text))}]
            + ([{"type": "text", "text": text}] if text else []),
            "usage": {"input_tokens": tokens[0], "output_tokens": tokens[1], "cache_creation_input_tokens": 0,
                      "cache_read_input_tokens": 0, "output_tokens_details": {"thinking_tokens": 100}}}


class Service:
    """Answers the calls in order; an exception in the list is raised instead."""

    def __init__(self, *answers):
        self.answers, self.bodies = list(answers), []

    def __call__(self, body, *, key, timeout):
        assert key == KEY
        self.bodies.append(json.loads(json.dumps(body)))
        answer = self.answers.pop(0)
        if isinstance(answer, BaseException):
            raise answer
        return answer, "req_fixture_%d" % len(self.bodies)


class ClaudeApiTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.panel = Path(self.temp.name) / "panel"
        self.panel.mkdir()
        self.setup = model_adapter.fix_setup(Path(self.temp.name) / "setup", model_id=MODEL, access="fixture", mode="api",
                                             settings=claude_api.settings(MODEL), templates={"t": "text {x}"})

    def tearDown(self):
        # The key is never in anything that was written.
        for path in Path(self.temp.name).rglob("*"):
            if path.is_file():
                self.assertNotIn(KEY, path.read_text(encoding="utf-8"), path)
        self.temp.cleanup()

    def adapter(self, service, *, limit=5.0, run_id="run-1", key=KEY):
        return claude_api.ClaudeAdapter(self.panel, Path(self.temp.name) / run_id, self.setup, run_id=run_id,
                                        limit_usd=limit, key=key, transport=service)

    def ask(self, adapter, turn=0, prompt="first"):
        return adapter.complete(task="rule_control", subject="marker-program", candidate=1, turn=turn, prompt=prompt)

    def calls(self):
        return claude_api.CallLedger(self.panel).calls()

    def test_an_answer_is_returned_with_its_origin_and_cost(self):
        service = Service(message("rule text"))
        answer = self.ask(self.adapter(service))
        self.assertEqual((answer["text"], answer["refused"]), ("rule text", False))
        self.assertEqual((answer["api"]["model"], answer["api"]["request_id"], answer["api"]["stop_reason"]),
                         (MODEL, "req_fixture_1", "end_turn"))
        # 1000 input tokens at 5 USD and 500 output tokens at 25 USD per million.
        self.assertEqual(answer["api"]["cost_usd"], 0.0175)
        (call,) = self.calls()
        self.assertEqual((call["status"], call["model_returned"], call["run_id"], call["task"], call["turn"]),
                         ("ANSWERED", MODEL, "run-1", "rule_control", 0))
        self.assertNotIn("rule text", json.dumps(call))

    def test_the_request_has_no_sampling_parameters_and_no_other_model(self):
        service = Service(message("x"))
        self.ask(self.adapter(service))
        self.assertEqual(service.bodies, [{"model": MODEL, "max_tokens": 16000, "thinking": {"type": "adaptive"},
                                           "output_config": {"effort": "high"},
                                           "messages": [{"role": "user", "content": "first"}]}])

    def test_a_repair_sends_back_the_models_own_blocks_unchanged(self):
        first = message("first answer")
        service = Service(first, message("second answer"))
        adapter = self.adapter(service)
        self.ask(adapter)
        self.ask(adapter, 1, "feedback")
        self.assertEqual(service.bodies[1]["messages"], [
            {"role": "user", "content": "first"}, {"role": "assistant", "content": first["content"]},
            {"role": "user", "content": "feedback"}])

    def test_a_repeated_step_reads_the_saved_answer_instead_of_asking_again(self):
        service = Service(message("only answer"))
        first = self.ask(self.adapter(service))
        again = self.ask(self.adapter(service, key=None))
        self.assertEqual(first, again)
        self.assertEqual(len(service.bodies), 1)
        with self.assertRaisesRegex(ValueError, "different request"):
            self.ask(self.adapter(service), prompt="another question")

    def test_an_answer_saved_before_a_stop_is_closed_in_the_ledger_later(self):
        service = Service(message("kept"))
        with mock.patch.object(claude_api, "close", side_effect=KeyboardInterrupt), self.assertRaises(KeyboardInterrupt):
            self.ask(self.adapter(service))
        self.assertEqual(self.calls()[0]["status"], "INTERRUPTED")
        self.assertEqual(self.ask(self.adapter(service))["text"], "kept")
        self.assertEqual(self.calls()[0]["status"], "ANSWERED")

    def test_refusal_cut_answer_and_another_model_are_separate_outcomes(self):
        refused = self.ask(self.adapter(Service(message("", stop="refusal")), run_id="r1"))
        self.assertTrue(refused["refused"])
        cut = self.ask(self.adapter(Service(message("half", stop="max_tokens")), run_id="r2"))
        self.assertEqual((cut["refused"], cut["incomplete"]), (False, "STOP_MAX_TOKENS"))
        empty = self.ask(self.adapter(Service(message("")), run_id="r3"))
        self.assertEqual(empty["incomplete"], "EMPTY_ANSWER")
        other = self.ask(self.adapter(Service(message("text", model="claude-other")), run_id="r4"))
        self.assertEqual(other["error"], "MODEL_MISMATCH")
        dated = self.ask(self.adapter(Service(message("text", model=MODEL + "-20260401")), run_id="r5"))
        self.assertNotIn("error", dated)

    def test_a_failed_call_stops_the_step_and_three_end_the_attempt(self):
        failures = [claude_api.CallFailed("APIStatusError", http_status=529, request_id="req_x"),
                    claude_api.CallFailed("APITimeoutError", billed=True),
                    claude_api.CallFailed("APIConnectionError", billed=True)]
        service = Service(*failures)
        for expected in ("HTTP 529.*1 iš 3", "APITimeoutError.*2 iš 3"):
            with self.assertRaisesRegex(claude_api.ModelUnavailable, expected):
                self.ask(self.adapter(service))
        self.assertEqual(self.ask(self.adapter(service)),
                         {"text": None, "refused": False, "elapsed_seconds": 0.0, "error": "APIConnectionError"})
        # A fourth attempt is not sent, and nobody else answered instead.
        self.assertEqual(self.ask(self.adapter(service))["error"], "APIConnectionError")
        self.assertEqual(len(service.bodies), 3)
        calls = self.calls()
        self.assertEqual([c["status"] for c in calls], ["FAILED"] * 3)
        # An error answer costs nothing; where the service may have answered, the highest cost is counted.
        self.assertEqual(calls[0]["cost_usd"], 0.0)
        self.assertEqual([c["cost_usd"] for c in calls[1:]], [c["highest_cost_usd"] for c in calls[1:]])

    def test_an_interrupted_call_counts_at_its_highest_cost(self):
        with self.assertRaises(KeyboardInterrupt):
            self.ask(self.adapter(Service(KeyboardInterrupt())))
        (call,) = self.calls()
        self.assertEqual((call["status"], call["cost_usd"]), ("INTERRUPTED", call["highest_cost_usd"]))

    def test_nothing_is_sent_when_the_next_call_could_pass_the_limit(self):
        service = Service(message("never"))
        answer = self.ask(self.adapter(service, limit=0.1))
        self.assertEqual(answer["error"], "SPENDING_LIMIT")
        self.assertEqual((service.bodies, self.calls()), ([], []))
        # 16 000 output tokens alone can cost 0.40 USD; what was spent in another run counts too.
        self.ask(self.adapter(Service(message("a", tokens=(0, 16000))), run_id="r1"))
        self.assertEqual(self.ask(self.adapter(service, limit=0.75, run_id="r2"))["error"], "SPENDING_LIMIT")

    def test_without_a_key_nothing_is_sent_or_recorded(self):
        with self.assertRaisesRegex(claude_api.ModelUnavailable, "API raktą"):
            self.ask(self.adapter(Service(), key=None))
        self.assertEqual(self.calls(), [])

    def test_the_connection_check_opens_the_real_model(self):
        with mock.patch.object(claude_api, "sdk_version", return_value="2.16.0"):
            self.assertIn("Pasirink modelį", claude_api.why_not_ready(self.panel))
            for model, limit in (("claude-unknown", 5), (MODEL, 0), (MODEL, 1000), (MODEL, float("nan")), (MODEL, "5")):
                with self.assertRaises(ValueError):
                    claude_api.save_access(self.panel, model, limit)
            claude_api.save_access(self.panel, MODEL, 5)
            self.assertIn("Patikrink ryšį", claude_api.why_not_ready(self.panel))
            failed = claude_api.neutral_check(self.panel, key=KEY, transport=Service(
                claude_api.CallFailed("AuthenticationError", http_status=401)))
            self.assertEqual((failed["ok"], failed["error"], failed["http_status"]), (False, "AuthenticationError", 401))
            self.assertIn("Patikrink ryšį", claude_api.why_not_ready(self.panel))
            service = Service(message("I received it."))
            self.assertTrue(claude_api.neutral_check(self.panel, key=KEY, transport=service)["ok"])
            self.assertEqual(service.bodies[0]["messages"][0]["content"], claude_api.NEUTRAL_PROMPT)
            self.assertIsNone(claude_api.why_not_ready(self.panel))
            # Another model has not been checked.
            claude_api.save_access(self.panel, "claude-opus-5-5", 5)
            self.assertIn("Patikrink ryšį", claude_api.why_not_ready(self.panel))
            self.assertEqual([c["purpose"] for c in claude_api.call_list(self.panel)], ["connection_check"] * 2)

    def test_the_sdk_is_used_without_retries_and_its_errors_keep_only_their_kind(self):
        seen = {}

        class APIError(Exception):
            pass

        class APIConnectionError(APIError):
            pass

        class APITimeoutError(APIConnectionError):
            pass

        class APIStatusError(APIError):
            status_code, request_id = 400, "req_bad"

        class Messages:
            def create(self, **body):
                seen["body"] = body
                if body["model"] == "bad":
                    raise APIStatusError("text with the request in it")
                if body["model"] == "slow":
                    raise APITimeoutError("slow")
                return types.SimpleNamespace(to_dict=lambda mode: {"mode": mode}, _request_id="req_ok")

        def client(**options):
            seen["options"] = options
            return types.SimpleNamespace(messages=Messages())
        module = types.SimpleNamespace(Anthropic=client, APIError=APIError, APIConnectionError=APIConnectionError,
                                       APITimeoutError=APITimeoutError, APIStatusError=APIStatusError)
        with mock.patch.dict(sys.modules, {"anthropic": module}):
            self.assertEqual(claude_api.send({"model": MODEL}, key=KEY, timeout=600), ({"mode": "json"}, "req_ok"))
            self.assertEqual(seen["options"], {"api_key": KEY, "base_url": "https://api.anthropic.com", "max_retries": 0,
                                               "timeout": 600})
            with self.assertRaises(claude_api.CallFailed) as caught:
                claude_api.send({"model": "bad"}, key=KEY, timeout=600)
            self.assertEqual((str(caught.exception), caught.exception.http_status, caught.exception.billed),
                             ("APIStatusError", 400, False))
            with self.assertRaises(claude_api.CallFailed) as caught:
                claude_api.send({"model": "slow"}, key=KEY, timeout=600)
            self.assertTrue(caught.exception.billed)


if __name__ == "__main__":
    unittest.main()
