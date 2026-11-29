"""Command line: ``scriptdiff <stage>``. Collection stages need network access; the rest run offline."""

import argparse
import json
import logging
import platform
import shutil
from datetime import datetime, timezone
from pathlib import Path

from scriptdiff_triage import __version__, assemble, baseline, claude_batch, collect, evaluate, export
from scriptdiff_triage.cluster import cluster_report, cluster_sketches
from scriptdiff_triage.sources import datadog

DEFAULT_MANIFEST = "data/manifest.json"
HEADLINE_METRICS = (
    "mean_reward",
    "skill_over_allow_all",
    "macro_f1",
    "malicious_caught",
    "malicious_recall",
    "false_quarantine_rate",
    "false_escalation_rate",
    "recall_at_1pct_false_quarantine",
)


def _collect_hijacks(args: argparse.Namespace) -> None:
    checkout, cache, work = Path(args.datadog), Path(args.cache), Path(args.work)
    collect.prefetch_packuments((sample.package for sample in datadog.iter_samples(checkout)), cache)
    pairs = list(collect.hijack_pairs(checkout, cache))
    if args.limit:
        pairs = pairs[: args.limit]
    counts = collect.run_pairs(pairs, cache, work / "hijacks.jsonl", args.workers, work / "hunks")
    print(json.dumps(counts, indent=2, sort_keys=True))


def _collect_benign(args: argparse.Namespace) -> None:
    checkout, cache, work = Path(args.datadog), Path(args.cache), Path(args.work)
    compromised = datadog.load_compromised_versions(checkout)
    hijacked = sorted(
        {json.loads(line)["package"] for line in (work / "hijacks.jsonl").read_text().splitlines() if line}
    )
    listed = [line.strip() for line in Path(args.browser_libs).read_text().splitlines() if line.strip()]
    # A listed library that was itself hijacked is already covered as an ordinary package.
    browser = [package for package in listed if package not in set(hijacked)]
    collect.prefetch_packuments([*hijacked, *browser], cache)
    pairs = [
        *collect.benign_pairs(hijacked, compromised, cache, "release"),
        *collect.benign_pairs(browser, compromised, cache, "browser_release"),
    ]
    if args.limit:
        pairs = pairs[: args.limit]
    counts = collect.run_pairs(pairs, cache, work / "benign.jsonl", args.workers, work / "hunks")
    print(json.dumps(counts, indent=2, sort_keys=True))


def _built(path: Path) -> list[dict]:
    return [record for record in evaluate.load_jsonl(path) if "skipped" not in record]


def _cluster(args: argparse.Namespace) -> None:
    records = _built(Path(args.work) / "hijacks.jsonl")
    assignment = cluster_sketches({record["id"]: record["sketch"] for record in records})
    rows = cluster_report(records, assignment)
    if args.out:
        Path(args.out).write_text(json.dumps(rows, indent=1) + "\n")
    print(f"{len(records)} hijacked releases in {len(rows)} payload clusters")
    for row in rows[: args.top]:
        print(
            f"{row['size']:5d}  {row['first_date']}..{row['last_date']}  {row['cluster']}  "
            f"{', '.join(row['examples'][:2])}  [{', '.join(row['injected_paths'][:3])}]"
        )


def _assemble(args: argparse.Namespace) -> None:
    work, out = Path(args.work), Path(args.out)
    defaults = assemble.SplitRules()
    rules = assemble.SplitRules(
        eval_from=args.eval_from or defaults.eval_from,
        campaign_cap_train=args.cap_train or defaults.campaign_cap_train,
        campaign_cap_eval=args.cap_eval or defaults.campaign_cap_eval,
        negatives_per_positive=args.negatives or defaults.negatives_per_positive,
    )
    campaigns = json.loads(Path(args.campaigns).read_text())
    splits, report = assemble.assemble(
        evaluate.load_jsonl(work / "hijacks.jsonl"), evaluate.load_jsonl(work / "benign.jsonl"), campaigns, rules
    )
    for name, items in splits.items():
        evaluate.write_jsonl(out / f"{name}.jsonl", items)
    if (work / "hunks").is_dir():
        (out / "hunks").mkdir(parents=True, exist_ok=True)
        for items in splits.values():
            for item in items:
                source = work / "hunks" / f"{item['id']}.json.gz"
                if source.exists():
                    shutil.copyfile(source, out / "hunks" / source.name)
    sources = {
        "malicious": {
            "dataset": datadog.DATASET_URL,
            "commit": args.datadog_commit,
            "licence": "Apache-2.0",
            "subset": "samples/npm/compromised_lib",
        },
        "benign": {"registry": "https://registry.npmjs.org", "note": "releases keep their own licences"},
        "campaigns": Path(args.campaigns).name,
    }
    manifest = assemble.seal(splits, sources)
    manifest["rules"] = report["rules"]
    Path(args.manifest).parent.mkdir(parents=True, exist_ok=True)
    Path(args.manifest).write_text(json.dumps(manifest, indent=1, sort_keys=True) + "\n")
    Path(args.report).write_text(json.dumps(report, indent=1) + "\n")
    for name, items in splits.items():
        stats = report["splits"][name]
        print(f"{name}: {len(items)} items {stats['verdicts']} from {stats['families']} families")
    print(f"dropped: {json.dumps(report['dropped'], indent=1)}")


def _load_split(args: argparse.Namespace, split: str | None = None) -> list[dict]:
    """A split's rows, checked against the manifest unless ``--no-verify`` is given."""
    split = split or args.split
    items = evaluate.load_jsonl(Path(args.data) / f"{split}.jsonl")
    if not args.no_verify:
        evaluate.verify_seal(items, json.loads(Path(args.manifest).read_text()), split)
    return items


def _verify(args: argparse.Namespace) -> None:
    manifest = json.loads(Path(args.manifest).read_text())
    for split in manifest["splits"]:
        path = Path(args.data) / f"{split}.jsonl"
        if not path.exists():
            print(f"{split}: no file at {path}")
            continue
        evaluate.verify_seal(evaluate.load_jsonl(path), manifest, split)
        print(f"{split}: {manifest['splits'][split]['count']} items match digest {manifest['splits'][split]['digest']}")


def _headline(result: dict) -> dict:
    return {name: result["metrics"][name] for name in HEADLINE_METRICS}


def _baseline(args: argparse.Namespace) -> None:
    items = _load_split(args)
    results = {}
    for check in baseline.GRADER_CHECKS:
        replies = baseline.grader_check_replies(items, check)
        results[check] = evaluate.evaluate(items, replies, resamples=args.resamples)
    reference = results["reference_answer"]["metrics"]["mean_reward"]["value"]
    if abs(reference - 1.0) > 1e-9:
        raise SystemExit(f"the reference answers earn {reference:.6f}, not 1: the labels and the reward disagree")
    for rule in baseline.RULES:
        results[rule] = evaluate.evaluate(items, baseline.rule_replies(items, rule), resamples=args.resamples)
    if not args.rules_only:
        train = _load_split(args, "train")
        for kind in ("metadata", "tokens"):
            replies, scores = baseline.fit_predict(train, items, kind)
            results[f"logistic_{kind}"] = evaluate.evaluate(items, replies, scores, resamples=args.resamples)
    document = {
        "split": args.split,
        "split_digest": evaluate.split_digest(items),
        "systems": {
            name: {"metrics": _headline(result), "slices": result["slices"]} for name, result in results.items()
        },
    }
    if args.out:
        Path(args.out).write_text(json.dumps(document, indent=1) + "\n")
    for name, result in results.items():
        row = "  ".join(
            f"{metric}={entry['value']:.3f}"
            for metric, entry in _headline(result).items()
            if entry["value"] is not None
        )
        print(f"{name:22s} {row}")


def _evaluate(args: argparse.Namespace) -> None:
    items = _load_split(args)
    scores: dict[str, float] = {}
    run: dict = {
        "package_version": __version__,
        "python": platform.python_version(),
        "date": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "seal_checked": not args.no_verify,
    }
    if args.predictions:
        replies, scores = evaluate.load_predictions(Path(args.predictions))
        run["predictions"] = Path(args.predictions).name
        if args.run_record:
            run.update(json.loads(Path(args.run_record).read_text()))
    elif args.base_url and args.model:
        replies, record = evaluate.query_endpoint(
            items,
            args.base_url,
            args.model,
            votes=args.votes,
            max_tokens=args.max_tokens,
            api_key_env=args.api_key_env,
            concurrency=args.concurrency,
        )
        run.update(record, endpoint=args.base_url)
        if args.save_replies:
            evaluate.write_jsonl(
                Path(args.save_replies), ({"id": item_id, "replies": votes} for item_id, votes in replies.items())
            )
    else:
        raise SystemExit("give --predictions, or --base-url and --model")
    if args.unanswered_as_escalation:
        if scores:
            raise SystemExit("--unanswered-as-escalation cannot be combined with a score column in the predictions")
        replies, run["unanswered_counted_as_escalation"] = evaluate.unanswered_as_escalation(replies)
    result = evaluate.evaluate(items, replies, scores or None, resamples=args.resamples)
    result = {"split": args.split, "system": args.model or Path(args.predictions).name, "run": run, **result}
    if args.out:
        Path(args.out).write_text(json.dumps(result, indent=1) + "\n")
    shown = {name: result[name] for name in ("items", "metrics", "vote_consistency") if name in result}
    print(json.dumps(shown, indent=1))


def _claude_count(args: argparse.Namespace) -> None:
    items = _load_split(args)
    client = claude_batch.build_client(args.api_key_env)
    for model in args.models:
        print(json.dumps(claude_batch.count_tokens(client, items, model, args.concurrency)))


def _claude_submit(args: argparse.Namespace) -> None:
    out = Path(args.out)
    if out.exists():
        raise SystemExit(f"{out} already holds a batch record; collect that batch or choose another file")
    items = _load_split(args)
    # Refuse a setting the model cannot run before anything is sent.
    claude_batch.reasoning_params(args.model, args.reasoning)
    client = claude_batch.build_client(args.api_key_env)
    record = claude_batch.submit(client, items, args.model, args.reasoning, args.max_tokens)
    record.update(split=args.split, split_digest=evaluate.split_digest(items))
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(record, indent=1) + "\n")
    print(f"submitted {record['requests']} requests as {record['batch_id']}; record in {out}")


def _claude_collect(args: argparse.Namespace) -> None:
    record = json.loads(Path(args.batch).read_text())
    collected = claude_batch.collect(claude_batch.build_client(args.api_key_env), record)
    if collected is None:
        print(f"{record['batch_id']} is still processing; try again later")
        return
    replies, run = collected
    evaluate.write_jsonl(
        Path(args.save_replies), ({"id": item_id, "replies": votes} for item_id, votes in replies.items())
    )
    Path(args.run_record).write_text(json.dumps(run, indent=1) + "\n")
    print(json.dumps({name: run[name] for name in ("outcomes", "stop_reasons", "refusals")}, indent=1))
    print(f"{len(replies)} replies in {args.save_replies}; score them with: scriptdiff evaluate --predictions")


def _export(args: argparse.Namespace) -> None:
    out = Path(args.out)
    for split in args.splits:
        items = _load_split(args, split)
        evaluate.write_jsonl(out / f"{split}.jsonl", export.export_rows(items, args.format))
        print(f"{split}: {len(items)} rows -> {out / f'{split}.jsonl'}")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="scriptdiff", description=__doc__)
    stages = parser.add_subparsers(dest="stage", required=True)

    def add_collect(name: str, handler, help_text: str) -> argparse.ArgumentParser:
        stage = stages.add_parser(name, help=help_text)
        stage.add_argument("--datadog", required=True, help="Checkout of the Datadog dataset (npm compromised_lib).")
        stage.add_argument("--cache", required=True, help="Directory for registry downloads.")
        stage.add_argument("--work", required=True, help="Directory for intermediate records.")
        stage.add_argument("--workers", type=int, default=4)
        stage.add_argument("--limit", type=int, default=0, help="Build only the first N pairs (0 = all).")
        stage.set_defaults(handler=handler)
        return stage

    def add_data(name: str, handler, help_text: str) -> argparse.ArgumentParser:
        stage = stages.add_parser(name, help=help_text)
        stage.add_argument("--data", required=True, help="Directory holding the split files.")
        stage.add_argument("--manifest", default=DEFAULT_MANIFEST, help="The manifest that seals the splits.")
        stage.add_argument(
            "--no-verify", action="store_true", help="Skip the seal check. Scores are then not comparable."
        )
        stage.set_defaults(handler=handler)
        return stage

    add_collect("collect-hijacks", _collect_hijacks, "Diff every hijacked release against its clean predecessor.")
    benign = add_collect(
        "collect-benign",
        _collect_benign,
        "Diff clean releases of the same packages and of browser libraries.",
    )
    benign.add_argument("--browser-libs", required=True, help="File listing one browser library package per line.")

    cluster = stages.add_parser("cluster", help="Group hijacked releases by shared payload and list the groups.")
    cluster.add_argument("--work", required=True)
    cluster.add_argument("--out", help="Write the full report here as JSON.")
    cluster.add_argument("--top", type=int, default=40)
    cluster.set_defaults(handler=_cluster)

    build = stages.add_parser("assemble", help="Label, cap and split the records, then seal the splits.")
    build.add_argument("--work", required=True)
    build.add_argument("--campaigns", default="data/campaigns.json")
    build.add_argument("--out", required=True, help="Directory for the split files and the hunk store.")
    build.add_argument("--manifest", default=DEFAULT_MANIFEST)
    build.add_argument("--report", default="data/build_report.json")
    build.add_argument("--datadog-commit", required=True, help="Commit of the Datadog dataset the records came from.")
    build.add_argument("--eval-from", help="Campaigns first seen on or after this day go to the eval.")
    build.add_argument("--cap-train", type=int, default=0)
    build.add_argument("--cap-eval", type=int, default=0)
    build.add_argument("--negatives", type=int, default=0, help="Benign items per malicious item.")
    build.set_defaults(handler=_assemble)

    add_data("verify", _verify, "Check every split file against the manifest.")

    rules = add_data("baseline", _baseline, "Score the rule and surface-cue baselines on a split.")
    rules.add_argument("--split", default="eval")
    rules.add_argument("--rules-only", action="store_true", help="Skip the logistic baselines (needs scikit-learn).")
    rules.add_argument("--resamples", type=int, default=evaluate.BOOTSTRAP_RESAMPLES)
    rules.add_argument("--out")

    score = add_data("evaluate", _evaluate, "Score a predictions file, or a model behind a chat endpoint.")
    score.add_argument("--split", default="eval")
    score.add_argument("--predictions", help="JSONL of {id, reply} or {id, replies} rows.")
    score.add_argument("--run-record", help="With --predictions: a JSON record of how the replies were made.")
    score.add_argument("--base-url", help="OpenAI-compatible endpoint, for example http://localhost:8000/v1.")
    score.add_argument("--model")
    score.add_argument("--votes", type=int, default=1, help="Replies sampled per item; more refine the ranking.")
    score.add_argument("--max-tokens", type=int, default=2048)
    score.add_argument("--api-key-env", default="OPENAI_API_KEY")
    score.add_argument("--concurrency", type=int, default=8)
    score.add_argument("--save-replies", help="Write the collected replies here.")
    score.add_argument(
        "--unanswered-as-escalation",
        action="store_true",
        help="A what-if beside the score: count every blank reply (refusal, error) as an escalation to a human.",
    )
    score.add_argument("--resamples", type=int, default=evaluate.BOOTSTRAP_RESAMPLES)
    score.add_argument("--out")

    count = add_data("claude-count", _claude_count, "Count a split's input tokens for Claude models (free).")
    count.add_argument("--split", default="eval")
    count.add_argument("--models", nargs="+", required=True)
    count.add_argument("--api-key-env", default="ANTHROPIC_API_KEY")
    count.add_argument("--concurrency", type=int, default=4)

    send = add_data("claude-submit", _claude_submit, "Submit a split to a Claude model as one batch. Spends money.")
    send.add_argument("--split", default="eval")
    send.add_argument("--model", required=True)
    send.add_argument("--reasoning", default="low", choices=claude_batch.REASONING_LEVELS)
    send.add_argument("--max-tokens", type=int, default=4096, help="Per reply; reasoning counts toward it.")
    send.add_argument("--api-key-env", default="ANTHROPIC_API_KEY")
    send.add_argument("--out", required=True, help="Where to write the batch record that claude-collect reads.")

    fetch = stages.add_parser("claude-collect", help="Fetch a finished batch's replies and its run record.")
    fetch.add_argument("--batch", required=True, help="The record claude-submit wrote.")
    fetch.add_argument("--save-replies", required=True)
    fetch.add_argument("--run-record", required=True)
    fetch.add_argument("--api-key-env", default="ANTHROPIC_API_KEY")
    fetch.set_defaults(handler=_claude_collect)

    views = add_data("export", _export, "Write training views of the splits.")
    views.add_argument("--format", required=True, choices=sorted(export.FORMATS))
    views.add_argument("--out", required=True)
    views.add_argument("--splits", nargs="+", default=["train", "dev"])
    return parser


def main(argv: list[str] | None = None) -> None:
    logging.basicConfig(level=logging.WARNING, format="%(levelname)s %(name)s: %(message)s")
    args = build_parser().parse_args(argv)
    args.handler(args)


if __name__ == "__main__":
    main()
