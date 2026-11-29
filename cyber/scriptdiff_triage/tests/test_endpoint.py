"""The endpoint client against a local stand-in for an OpenAI-compatible server."""

import json
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest

from scriptdiff_triage import evaluate
from scriptdiff_triage.baseline import verdict_reply
from scriptdiff_triage.prompts import SYSTEM_PROMPT
from scriptdiff_triage.schema import GoldLabel

ITEMS = [
    {
        "id": "sdt-000000000001",
        "family": "a",
        "prompt": "diff one",
        "answer": json.dumps(GoldLabel("benign").to_dict()),
    },
    {
        "id": "sdt-000000000002",
        "family": "b",
        "prompt": "diff two",
        "answer": json.dumps(GoldLabel("benign").to_dict()),
    },
]


class _Server(BaseHTTPRequestHandler):
    requests: list[dict] = []

    def do_POST(self):  # noqa: N802 - the name http.server calls
        body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        type(self).requests.append({"path": self.path, "auth": self.headers.get("Authorization"), **body})
        if body["messages"][1]["content"] == "diff two":
            self.send_response(500)
            self.end_headers()
            return
        reply = {
            "choices": [{"message": {"role": "assistant", "content": verdict_reply("benign")}}],
            "usage": {"prompt_tokens": 11, "completion_tokens": 7},
        }
        payload = json.dumps(reply).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    def log_message(self, *args):
        pass


@pytest.fixture
def endpoint():
    _Server.requests = []
    server = HTTPServer(("127.0.0.1", 0), _Server)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    yield f"http://127.0.0.1:{server.server_port}/v1"
    server.shutdown()
    thread.join()


def test_endpoint_replies_are_collected_and_failures_count_as_unanswered(endpoint, monkeypatch):
    monkeypatch.setenv("SDT_TEST_KEY", "secret-token")
    replies, record = evaluate.query_endpoint(
        ITEMS, endpoint, "stub-model", votes=2, api_key_env="SDT_TEST_KEY", concurrency=2, timeout=5, retries=0
    )
    assert (record["requests"], record["failed_requests"]) == (4, 2)
    assert (record["prompt_tokens"], record["completion_tokens"]) == (22, 14)  # two answered requests
    assert (record["votes"], record["temperature"], record["vote_temperature"]) == (2, 0.0, 0.7)
    assert replies["sdt-000000000001"] == [verdict_reply("benign")] * 2
    assert replies["sdt-000000000002"] == ["", ""]

    sent = [request for request in _Server.requests if request["messages"][1]["content"] == "diff one"]
    assert {request["path"] for request in sent} == {"/v1/chat/completions"}
    assert {request["auth"] for request in sent} == {"Bearer secret-token"}
    assert sent[0]["messages"][0] == {"role": "system", "content": SYSTEM_PROMPT} and sent[0]["model"] == "stub-model"
    assert sorted(request["temperature"] for request in sent) == [0.0, 0.7]

    result = evaluate.evaluate(ITEMS, replies, resamples=0)
    assert result["metrics"]["answer_parsed_rate"]["value"] == 0.5
    assert [record["reward"] for record in result["per_item"]] == [pytest.approx(1.0), 0.0]
    assert result["vote_consistency"] == {
        "votes": 2,
        "right_call_first": 0.5,
        "right_call_any": 0.5,
        "right_call_all": 0.5,
    }


def test_unanswered_as_escalation_rewrites_only_blank_replies():
    answered = verdict_reply("benign")
    replies = {"a": [answered], "b": [""], "c": ["  ", answered]}
    rewritten, changed = evaluate.unanswered_as_escalation(replies)
    assert changed == 2
    assert rewritten["a"] == [answered]
    assert rewritten["c"][1] == answered
    for reply in (rewritten["b"][0], rewritten["c"][0]):
        answer = json.loads(reply)
        assert (answer["verdict"], answer["action"]) == ("suspicious", "escalate_to_human")
        assert answer["evidence_hunks"] == []
    assert replies["b"] == [""]
