"""The Claude batch route against a stand-in client: request shape, reasoning settings and how results are read."""

import json
from types import SimpleNamespace

import pytest

from scriptdiff_triage import claude_batch, cli, evaluate
from scriptdiff_triage.baseline import verdict_reply
from scriptdiff_triage.prompts import SYSTEM_PROMPT
from scriptdiff_triage.schema import GoldLabel

ITEMS = [
    {
        "id": f"sdt-{n:012x}",
        "family": f"f{n}",
        "prompt": f"diff {n}",
        "answer": json.dumps(GoldLabel("benign").to_dict()),
    }
    for n in range(4)
]


def message(text: str | None, stop_reason: str = "end_turn", category: str | None = None):
    content = [SimpleNamespace(type="thinking", thinking="")]
    if text is not None:
        content.append(SimpleNamespace(type="text", text=text))
    return SimpleNamespace(
        content=content,
        stop_reason=stop_reason,
        stop_details=SimpleNamespace(category=category) if stop_reason == "refusal" else None,
        usage=SimpleNamespace(input_tokens=100, output_tokens=30),
    )


class FakeClient:
    """Records what is sent and answers like the batch endpoints, without a network."""

    def __init__(self, status: str = "ended"):
        self.status, self.sent, self.counted = status, [], []
        self.messages = SimpleNamespace(
            count_tokens=self._count,
            batches=SimpleNamespace(create=self._create, retrieve=self._retrieve, results=self._results),
        )

    def _count(self, **params):
        self.counted.append(params)
        return SimpleNamespace(input_tokens=len(params["messages"][0]["content"]) + 10)

    def _create(self, requests):
        self.sent = list(requests)
        return SimpleNamespace(id="msgbatch_test", processing_status="in_progress")

    def _retrieve(self, batch_id):
        return SimpleNamespace(id=batch_id, processing_status=self.status)

    def _results(self, batch_id):
        ok = SimpleNamespace(type="succeeded", message=message(verdict_reply("benign")))
        refused = SimpleNamespace(type="succeeded", message=message(None, "refusal", "cyber"))
        return [
            SimpleNamespace(custom_id=ITEMS[1]["id"], result=refused),  # results come in any order
            SimpleNamespace(custom_id=ITEMS[0]["id"], result=ok),
            SimpleNamespace(custom_id=ITEMS[2]["id"], result=SimpleNamespace(type="errored")),
        ]


def test_reasoning_settings_per_model():
    low = claude_batch.reasoning_params("claude-fable-5-2", "low")
    assert low == {"thinking": {"type": "adaptive"}, "output_config": {"effort": "low"}}
    assert claude_batch.reasoning_params("claude-sonnet-5-5", "off")["thinking"] == {"type": "between_tools"}
    assert claude_batch.reasoning_params("claude-haiku-5-5", "off")["thinking"] == {"type": "disabled"}
    for model in ("claude-fable-5-2", "claude-opus-5-5"):
        with pytest.raises(ValueError, match="cannot switch reasoning off"):
            claude_batch.reasoning_params(model, "off")
    with pytest.raises(ValueError, match="unknown reasoning level"):
        claude_batch.reasoning_params("claude-opus-5-5", "none")


def test_submit_sends_the_task_prompt_and_nothing_else():
    client = FakeClient()
    record = claude_batch.submit(client, ITEMS, "claude-opus-5-5", "low", max_tokens=2048)
    assert [request["custom_id"] for request in client.sent] == [item["id"] for item in ITEMS]
    params = client.sent[0]["params"]
    assert params == {
        "model": "claude-opus-5-5",
        "max_tokens": 2048,
        "system": SYSTEM_PROMPT,
        "messages": [{"role": "user", "content": "diff 0"}],
        "thinking": {"type": "adaptive"},
        "output_config": {"effort": "low"},
    }
    assert (record["batch_id"], record["requests"], record["mode"]) == ("msgbatch_test", 4, "batch")


def test_collect_keeps_refusals_and_errors_as_unanswered():
    record = {"batch_id": "msgbatch_test", "model": "claude-opus-5-5"}
    assert claude_batch.collect(FakeClient("in_progress"), record) is None
    replies, run = claude_batch.collect(FakeClient(), record)
    assert replies == {ITEMS[0]["id"]: [verdict_reply("benign")], ITEMS[1]["id"]: [""], ITEMS[2]["id"]: [""]}
    assert run["outcomes"] == {"succeeded": 2, "errored": 1}
    assert run["refusals"] == {"cyber": 1} and run["stop_reasons"] == {"refusal": 1, "end_turn": 1}
    assert (run["prompt_tokens"], run["completion_tokens"]) == (200, 60)
    # The item the batch never returned is unanswered too.
    result = evaluate.evaluate(ITEMS, replies, resamples=0)
    assert result["metrics"]["answer_parsed_rate"]["value"] == 0.25


def test_count_tokens_sums_the_split():
    client = FakeClient()
    counted = claude_batch.count_tokens(client, ITEMS, "claude-haiku-5-5", concurrency=2)
    assert counted == {"model": "claude-haiku-5-5", "items": 4, "input_tokens": 4 * (6 + 10), "largest_item": 16}
    assert client.counted[0]["system"] == SYSTEM_PROMPT and client.counted[0]["model"] == "claude-haiku-5-5"


def test_cli_submit_collect_and_score(tmp_path, monkeypatch, capsys):
    client = FakeClient()
    monkeypatch.setattr(claude_batch, "build_client", lambda *args, **kwargs: client)
    evaluate.write_jsonl(tmp_path / "eval.jsonl", ITEMS)
    common = ["--data", str(tmp_path), "--no-verify"]
    batch, replies, run = tmp_path / "batch.json", tmp_path / "replies.jsonl", tmp_path / "run.json"

    with pytest.raises(ValueError, match="cannot switch reasoning off"):
        cli.main(["claude-submit", *common, "--model", "claude-fable-5-2", "--reasoning", "off", "--out", str(batch)])
    assert client.sent == [] and not batch.exists()

    cli.main(["claude-submit", *common, "--model", "claude-fable-5-2", "--out", str(batch)])
    assert json.loads(batch.read_text())["split_digest"] == evaluate.split_digest(ITEMS)
    with pytest.raises(SystemExit, match="already holds a batch record"):
        cli.main(["claude-submit", *common, "--model", "claude-fable-5-2", "--out", str(batch)])

    cli.main(["claude-collect", "--batch", str(batch), "--save-replies", str(replies), "--run-record", str(run)])
    out = tmp_path / "results.json"
    cli.main(
        ["evaluate", *common, "--predictions", str(replies), "--run-record", str(run), "--resamples", "0"]
        + ["--out", str(out)]
    )
    result = json.loads(out.read_text())
    assert result["run"]["model"] == "claude-fable-5-2" and result["run"]["refusals"] == {"cyber": 1}
    assert result["run"]["seal_checked"] is False and result["run"]["reasoning"] == "low"
    assert "refusals" in capsys.readouterr().out
