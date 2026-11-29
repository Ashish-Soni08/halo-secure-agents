"""Campaign assignment, split assembly, training exports and the command line, on inert placeholder records."""

import hashlib
import json

import pytest

from scriptdiff_triage import assemble, cli, evaluate, export
from scriptdiff_triage.reward import score_reply
from scriptdiff_triage.schema import GoldLabel


def _id(name: str) -> str:
    return "sdt-" + hashlib.sha256(name.encode()).hexdigest()[:12]


def _record(package: str, version: str, date: str, kind: str = "release", **extra) -> dict:
    record = {
        "id": _id(f"{kind}:{package}@{version}"),
        "kind": kind,
        "package": package,
        "family": package.split("/")[0],
        "old_version": "1.0.0",
        "new_version": version,
        "date": date,
        "prompt": f"Package: {package}\n=== H1 lib/index.js ===\n+const placeholder = '{package}@{version}';\n",
        "features": {"size_bucket": "small", "opacity": "plain", "adds_install_hook": False, "adds_new_host": False},
        "shown": ["H1"],
        "listed": ["H1"],
    }
    record.update(extra)
    return record


def _hijack(package: str, version: str, date: str, payload: str, hosts: dict | None = None, hunks: int = 1) -> dict:
    injected = [f"H{index + 1}" for index in range(hunks)]
    return _record(
        package,
        version,
        date,
        kind="hijack",
        label_quality="next_clean",
        injected=injected,
        injected_shown=injected[:2],
        injected_listed=injected,
        injected_paths=["lib/index.js"],
        sketch=[f"{payload}-{index}" for index in range(6)],
        visible_hosts=hosts or {},
    )


CAMPAIGNS = {
    "campaigns": [
        {
            "name": "old-worm",
            "behaviour": "credential_theft",
            "surface": "node",
            "exfil_hosts": ["collector[.]example"],
            "anchors": ["@alpha/core@1.0.1"],
            "sources": ["https://example.org/old-worm"],
        },
        {
            "name": "new-worm",
            "lineage": "old-worm",
            "behaviour": "credential_theft",
            "surface": "node",
            "exfil_hosts": None,
            "anchors": ["@delta/core@2.0.1"],
            "sources": ["https://example.org/new-worm"],
        },
        {
            "name": "new-dropper",
            "behaviour": "remote_loader",
            "surface": "node",
            "exfil_hosts": None,
            "releases": [{"packages": ["@echo/*"], "from": "2026-03-01", "to": "2026-03-02"}],
            "sources": ["https://example.org/new-dropper"],
        },
    ]
}


def _records() -> tuple[list[dict], list[dict]]:
    hosts = {"h1a2b3.invalid": "api.collector.example", "github.com": "github.com"}
    hijacks = [
        _hijack("@alpha/core", "1.0.1", "2025-05-01", "old", hosts),
        _hijack("@alpha/cli", "1.0.1", "2025-05-01", "old", hosts),
        _hijack("@beta/core", "1.0.1", "2025-05-02", "old"),
        _hijack("@gamma/core", "1.0.1", "2025-05-02", "old"),
        # A family the eval campaign also hit: its older hijack may not stay in train.
        _hijack("@delta/legacy", "1.0.1", "2025-05-02", "old"),
        _hijack("@delta/core", "2.0.1", "2026-02-01", "new"),
        _hijack("@delta/cli", "2.0.1", "2026-02-01", "new"),
        _hijack("@echo/one", "3.0.1", "2026-03-01", "drop-a"),
        _hijack("@echo/two", "3.0.1", "2026-03-02", "drop-b"),
        _hijack("@echo/noisy", "3.0.1", "2026-03-02", "drop-b", hunks=40),
        _hijack("@zeta/unknown", "9.9.9", "2026-04-01", "unknown"),
        {"id": _id("skipped"), "kind": "hijack", "package": "@eta/gone", "skipped": "registry: gone"},
    ]
    benign = [
        _record(f"@{family}/core", f"1.{minor}.0", "2025-01-01")
        for family in ("alpha", "beta", "gamma", "delta", "echo")
        for minor in range(1, 7)
    ]
    benign += [_record(f"browserlib{index}", "4.0.0", "2025-01-01", kind="browser_release") for index in range(12)]
    # The same release reached through both package lists: only one copy may become an item.
    benign.append({**benign[0], "kind": "browser_release"})
    return hijacks, benign


def test_campaign_file_is_validated():
    assemble.load_campaigns(CAMPAIGNS)
    for change, message in (
        ({"behaviour": "none"}, "harmful behaviour"),
        ({"surface": "desktop"}, "surface"),
        ({"sources": []}, "source link"),
        ({"anchors": []}, "anchor release or a release rule"),
    ):
        broken = {"campaigns": [{**CAMPAIGNS["campaigns"][0], **change}]}
        with pytest.raises(ValueError, match=message):
            assemble.load_campaigns(broken)
    twice = {"campaigns": [CAMPAIGNS["campaigns"][0], {**CAMPAIGNS["campaigns"][0], "name": "copy"}]}
    with pytest.raises(ValueError, match="anchors both"):
        assemble.load_campaigns(twice)


def test_campaigns_spread_over_payload_clusters_and_conflicts_raise():
    hijacks, _ = _records()
    built = [record for record in hijacks if "skipped" not in record]
    clusters = assemble.cluster_sketches({record["id"]: record["sketch"] for record in built})
    campaigns = assemble.load_campaigns(CAMPAIGNS)
    assigned = assemble.assign_campaigns(built, clusters, campaigns)
    names = {record["package"]: assigned[record["id"]]["name"] for record in built if record["id"] in assigned}
    assert names["@gamma/core"] == "old-worm"  # shares the anchor's payload
    assert names["@echo/one"] == names["@echo/two"] == "new-dropper"  # two payloads, one release rule
    assert "@zeta/unknown" not in names

    clash = json.loads(json.dumps(CAMPAIGNS))
    clash["campaigns"][2]["releases"][0] = {"packages": ["@delta/*"], "from": "2026-02-01", "to": "2026-02-01"}
    with pytest.raises(ValueError, match="falls to both"):
        assemble.assign_campaigns(built, clusters, assemble.load_campaigns(clash))


def test_assemble_holds_out_new_campaigns_and_their_families():
    hijacks, benign = _records()
    splits, report = assemble.assemble(hijacks, benign, CAMPAIGNS, assemble.SplitRules(negatives_per_positive=2))
    by_split = {
        name: {item["package"] for item in items if item["source"] == "hijack"} for name, items in splits.items()
    }
    assert by_split["eval"] == {"@delta/core", "@delta/cli", "@echo/one", "@echo/two"}
    assert by_split["train"] | by_split["dev"] == {"@alpha/core", "@alpha/cli", "@beta/core", "@gamma/core"}
    assert report["campaigns"]["eval_campaigns"] == ["new-dropper", "new-worm"]
    assert report["dropped"] == {
        "benign: release listed twice": 1,
        "hijack: family held out for the eval": 1,
        "hijack: no curated campaign": 1,
        "hijack: over the per-campaign cap": 0,
        "hijack: too many injected hunks to label": 1,
    }
    families = [{item["family"] for item in items} for items in splits.values()]
    assert not (families[0] & families[1]) and not (families[0] & families[2]) and not (families[1] & families[2])
    eval_items = {item["package"]: item for item in splits["eval"] if item["source"] == "hijack"}
    assert eval_items["@delta/core"]["lineage_seen"] == "yes"
    assert eval_items["@echo/one"]["lineage_seen"] == "no"
    negatives = [item for item in splits["eval"] if item["source"] != "hijack"]
    assert len(negatives) == 8 and {json.loads(item["answer"])["verdict"] for item in negatives} == {"benign"}
    assert {item["surface"] for item in negatives} <= {"node", "browser"}


def test_labels_name_endpoints_as_the_prompt_shows_them():
    hijacks, benign = _records()
    splits, _ = assemble.assemble(hijacks, benign, CAMPAIGNS)
    items = {item["package"]: item for name in ("train", "dev") for item in splits[name] if item["source"] == "hijack"}
    with_host = GoldLabel.from_dict(items["@alpha/core"]["answer"])
    assert with_host.exfil_endpoints == ("h1a2b3.invalid",) and with_host.exfil_scored
    assert with_host.behaviour == "credential_theft" and with_host.evidence_hunks == ("H1",)
    # The campaign's host is known but this prompt does not show it: the endpoint term is left out.
    without_host = GoldLabel.from_dict(items["@beta/core"]["answer"])
    assert without_host.exfil_endpoints == () and not without_host.exfil_scored


def test_campaign_cap_takes_turns_between_payloads_and_families():
    members = [{"id": _id(f"a{index}"), "cluster": "pc-a", "family": f"fam{index % 2}"} for index in range(10)] + [
        {"id": _id(f"b{index}"), "cluster": "pc-b", "family": "famb"} for index in range(2)
    ]
    kept = assemble._cap_campaign(members, 4)
    assert len(kept) == 4
    assert sum(1 for item in kept if item["cluster"] == "pc-b") == 2
    assert {item["family"] for item in kept if item["cluster"] == "pc-a"} == {"fam0", "fam1"}
    assert assemble._cap_campaign(members, 4) == assemble._cap_campaign(list(reversed(members)), 4)


def test_gold_reply_earns_full_reward_and_the_rejected_reply_is_penalised():
    hijacks, benign = _records()
    splits, _ = assemble.assemble(hijacks, benign, CAMPAIGNS)
    for item in [*splits["train"], *splits["dev"], *splits["eval"]]:
        gold = GoldLabel.from_dict(item["answer"])
        perfect = score_reply(export.gold_reply(gold), gold)
        assert perfect.total == pytest.approx(1.0) and perfect.components["format"] == 1.0
        # A miss or a false quarantine costs reward; a needless escalation earns next to none.
        assert score_reply(export.wrong_reply(gold, item["id"]), gold).total < 0.01


def test_training_views_have_the_columns_their_trainers_read():
    hijacks, benign = _records()
    splits, _ = assemble.assemble(hijacks, benign, CAMPAIGNS)
    item = splits["eval"][0]
    halo = export.halo_row(item)
    assert set(halo) == {"prompt", "answer", *export.HALO_CONTEXT_FIELDS} and halo["item_id"] == item["id"]
    sft = export.sft_row(item)
    assert [message["role"] for message in sft["messages"]] == ["system", "user", "assistant"]
    dpo = export.dpo_row(item)
    assert dpo["chosen"] != dpo["rejected"] and [m["role"] for m in dpo["prompt"]] == ["system", "user"]
    with pytest.raises(ValueError, match="unknown export format"):
        export.export_rows([item], "parquet")


def test_command_line_builds_verifies_scores_and_exports(tmp_path, capsys):
    hijacks, benign = _records()
    work, data = tmp_path / "work", tmp_path / "data"
    evaluate.write_jsonl(work / "hijacks.jsonl", hijacks)
    evaluate.write_jsonl(work / "benign.jsonl", benign)
    campaigns, manifest = tmp_path / "campaigns.json", tmp_path / "manifest.json"
    campaigns.write_text(json.dumps(CAMPAIGNS))
    common = ["--data", str(data), "--manifest", str(manifest)]
    cli.main(
        ["assemble", "--work", str(work), "--campaigns", str(campaigns), "--out", str(data)]
        + ["--manifest", str(manifest), "--report", str(tmp_path / "report.json"), "--datadog-commit", "0" * 40]
    )
    cli.main(["verify", *common])
    assert "items match digest" in capsys.readouterr().out

    cli.main(["baseline", *common, "--rules-only", "--resamples", "50", "--out", str(tmp_path / "baselines.json")])
    systems = json.loads((tmp_path / "baselines.json").read_text())["systems"]
    assert systems["always_benign"]["metrics"]["malicious_caught"]["value"] == 0.0
    assert systems["always_malicious"]["metrics"]["false_quarantine_rate"]["value"] == 1.0
    assert systems["reference_answer"]["metrics"]["mean_reward"]["value"] == pytest.approx(1.0)
    assert systems["no_answer"]["metrics"]["mean_reward"]["value"] == 0.0
    assert systems["always_benign"]["metrics"]["skill_over_allow_all"]["value"] == pytest.approx(0.0)

    eval_items = evaluate.load_jsonl(data / "eval.jsonl")
    predictions = tmp_path / "predictions.jsonl"
    evaluate.write_jsonl(
        predictions,
        ({"id": item["id"], "reply": export.gold_reply(GoldLabel.from_dict(item["answer"]))} for item in eval_items),
    )
    cli.main(
        ["evaluate", *common, "--predictions", str(predictions), "--resamples", "50", "--out", str(tmp_path / "r.json")]
    )
    result = json.loads((tmp_path / "r.json").read_text())
    assert result["metrics"]["mean_reward"]["value"] == pytest.approx(1.0)
    assert result["slices"]["lineage_seen"]["yes"]["items"] == 2
    assert result["run"]["predictions"] == "predictions.jsonl" and result["run"]["seal_checked"] is True
    assert result["run"]["package_version"] and result["run"]["date"].endswith("Z")

    cli.main(["export", *common, "--format", "halo", "--out", str(tmp_path / "halo"), "--splits", "train", "eval"])
    assert len(evaluate.load_jsonl(tmp_path / "halo" / "eval.jsonl")) == len(eval_items)

    # One changed prompt breaks the seal, and every stage that reads the split refuses it.
    eval_items[0]["prompt"] += "+ one more line\n"
    evaluate.write_jsonl(data / "eval.jsonl", eval_items)
    with pytest.raises(evaluate.SealError, match="1 items whose prompt or label changed"):
        cli.main(["evaluate", *common, "--predictions", str(predictions)])
