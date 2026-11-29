"""Turn candidate records into the released splits: label, cap, split by campaign date and family, and seal.

Every choice here is deterministic and reads only the records and the campaign file, so a rebuild from the same
upstream data gives the same items and the same digests.
"""

import dataclasses
import hashlib
import json
from collections import Counter, defaultdict
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass
from fnmatch import fnmatchcase

from scriptdiff_triage.cluster import cluster_sketches
from scriptdiff_triage.evaluate import item_digest, split_digest
from scriptdiff_triage.schema import BEHAVIOURS, GoldLabel

SPLITS = ("train", "dev", "eval")
SURFACES = ("node", "browser")
SIZE_ORDER = ("large", "medium", "small")


@dataclass(frozen=True)
class SplitRules:
    """How candidates become splits. Dates are ISO days; shares are of package families."""

    # A campaign first seen on or after this day is held out for the eval, with every family it touches.
    eval_from: str = "2026-01-01"
    # At most this many releases of one campaign per side: one campaign must not decide a score.
    campaign_cap_train: int = 120
    campaign_cap_eval: int = 30
    negatives_per_positive: int = 3
    # A hijack that still shows more injected hunks than this mixes in ordinary changes the labels cannot tell
    # apart from the payload.
    max_injected_hunks: int = 6
    dev_family_share: float = 0.1
    # Share of the families that never had a hijack (browser libraries) whose releases go to the eval.
    eval_unhijacked_family_share: float = 0.3


def _fraction(text: str) -> float:
    """A stable pseudo-random number in [0, 1) for a string."""
    return int(hashlib.sha256(text.encode()).hexdigest()[:12], 16) / 16**12


def defanged(host: str) -> str:
    return host.replace("[.]", ".").strip().lower()


def load_campaigns(document: Mapping) -> list[dict]:
    """Validate the campaign file: each campaign names its behaviour, how its releases are found (anchor releases,
    release rules or both) and its public sources."""
    campaigns = []
    seen_anchors: dict[str, str] = {}
    for campaign in document["campaigns"]:
        name = campaign["name"]
        if campaign["behaviour"] not in BEHAVIOURS or campaign["behaviour"] == "none":
            raise ValueError(f"campaign {name}: behaviour {campaign['behaviour']!r} is not a harmful behaviour tag")
        if campaign.get("surface") not in SURFACES:
            raise ValueError(f"campaign {name}: surface must be one of {SURFACES}")
        if not (campaign.get("anchors") or campaign.get("releases")) or not campaign.get("sources"):
            raise ValueError(f"campaign {name}: needs an anchor release or a release rule, and a source link")
        for anchor in campaign.get("anchors", []):
            if anchor in seen_anchors:
                raise ValueError(f"release {anchor} anchors both {seen_anchors[anchor]} and {name}")
            seen_anchors[anchor] = name
        for rule in campaign.get("releases", []):
            if not rule.get("packages") or not rule.get("from") or not rule.get("to"):
                raise ValueError(f"campaign {name}: a release rule needs packages, from and to")
        hosts = campaign.get("exfil_hosts")
        campaigns.append(
            {
                **campaign,
                "anchors": list(campaign.get("anchors", [])),
                "releases": list(campaign.get("releases", [])),
                "lineage": campaign.get("lineage") or name,
                "exfil_hosts": None if hosts is None else [defanged(host) for host in hosts],
            }
        )
    return campaigns


def _rule_matches(rule: Mapping, record: Mapping) -> bool:
    return rule["from"] <= record["date"] <= rule["to"] and any(
        fnmatchcase(record["package"], pattern) for pattern in rule["packages"]
    )


def assign_campaigns(
    records: Sequence[Mapping], clusters: Mapping[str, str], campaigns: Sequence[Mapping]
) -> dict[str, Mapping]:
    """Map record ids to campaigns. A record belongs to a campaign when it is one of its anchor releases, when a
    release rule of the campaign names its package and date, or when it shares a payload cluster with such a
    record. Raises when a record or a cluster falls to two campaigns: the campaign file then disagrees with itself
    or with the payloads."""
    direct: dict[str, Mapping] = {}

    def claim(record_id: str, campaign: Mapping, why: str) -> None:
        if direct.setdefault(record_id, campaign)["name"] != campaign["name"]:
            raise ValueError(f"{why} falls to both {direct[record_id]['name']} and {campaign['name']}")

    by_release = {f"{record['package']}@{record['new_version']}": record["id"] for record in records}
    for campaign in campaigns:
        for anchor in campaign["anchors"]:
            if anchor in by_release:
                claim(by_release[anchor], campaign, f"release {anchor}")
        for record in records:
            if any(_rule_matches(rule, record) for rule in campaign["releases"]):
                claim(record["id"], campaign, f"release {record['package']}@{record['new_version']}")

    of_cluster: dict[str, Mapping] = {}
    for record_id, campaign in sorted(direct.items()):
        cluster = clusters[record_id]
        if of_cluster.setdefault(cluster, campaign)["name"] != campaign["name"]:
            raise ValueError(
                f"payload cluster {cluster} holds releases of {of_cluster[cluster]['name']} and {campaign['name']}"
            )
    return {
        record["id"]: of_cluster[clusters[record["id"]]] for record in records if clusters[record["id"]] in of_cluster
    }


def positive_label(record: Mapping, campaign: Mapping) -> GoldLabel:
    """The gold label of a hijacked release. Endpoints are the campaign's known hosts among those the shown injected
    lines name, under the names the prompt gives them; a campaign with known hosts none of which the prompt shows
    leaves the endpoint term unscored."""
    known = campaign["exfil_hosts"]
    endpoints: tuple[str, ...] = ()
    scored = known is not None
    if known:
        endpoints = tuple(
            sorted(
                shown for shown, real in record["visible_hosts"].items() if any(_host_matches(real, k) for k in known)
            )
        )
        scored = bool(endpoints)
    return GoldLabel(
        verdict="malicious",
        evidence_hunks=tuple(record["injected_shown"]),
        exfil_endpoints=endpoints,
        behaviour=campaign["behaviour"],
        exfil_scored=scored,
        evidence_hunks_listed=tuple(record["injected_listed"]),
    )


def _host_matches(host: str, known: str) -> bool:
    return host == known or host.endswith("." + known)


def build_item(
    record: Mapping, gold: GoldLabel, surface: str, cluster: str | None = None, campaign: Mapping | None = None
) -> dict:
    features = record["features"]
    return {
        "id": record["id"],
        "source": record["kind"],
        "package": record["package"],
        "old_version": record["old_version"],
        "new_version": record["new_version"],
        "date": record["date"],
        "family": record["family"],
        "cluster": cluster,
        "campaign": campaign["name"] if campaign else None,
        "lineage": campaign["lineage"] if campaign else None,
        # For an eval item: whether train holds a campaign of the same lineage. Set once the splits are known.
        "lineage_seen": None,
        "label_quality": record.get("label_quality", "clean_release"),
        "behaviour": gold.behaviour,
        "surface": surface,
        "size_bucket": features["size_bucket"],
        "opacity": features["opacity"],
        "adds_install_hook": bool(features["adds_install_hook"]),
        "adds_new_host": bool(features["adds_new_host"]),
        "prompt": record["prompt"],
        "answer": json.dumps(gold.to_dict(), sort_keys=True),
    }


def _cap_campaign(members: Sequence[dict], cap: int) -> list[dict]:
    """Keep ``cap`` releases of a campaign, taking turns between its payload clusters and, inside a cluster, one
    release per family first, so the kept ones span as many payload variants and packages as possible."""
    by_cluster: dict[str, list[dict]] = defaultdict(list)
    for item in sorted(members, key=lambda item: _fraction(item["id"])):
        by_cluster[item["cluster"]].append(item)
    queues = []
    for cluster in sorted(by_cluster):
        first_of_family, rest, seen = [], [], set()
        for item in by_cluster[cluster]:
            (rest if item["family"] in seen else first_of_family).append(item)
            seen.add(item["family"])
        queues.append([*first_of_family, *rest])
    kept = []
    for rank in range(max((len(queue) for queue in queues), default=0)):
        kept.extend(queue[rank] for queue in queues if rank < len(queue))
    return kept[:cap]


def _cell(item: Mapping) -> tuple[str, str]:
    return item["size_bucket"], item["opacity"]


def _pick_negatives(negatives: list[dict], positives: list[dict], per_positive: int) -> list[dict]:
    """Up to ``per_positive`` negatives per positive. They are matched to the positives' size and opacity cells as
    far as the pool goes, and inside a cell a benign release that adds an install hook or a new host is taken
    first, so those cues tell the classes apart as little as the pool allows. Any shortfall is filled from the
    largest remaining releases."""
    wanted_total = per_positive * len(positives)
    wanted = Counter({cell: per_positive * count for cell, count in Counter(map(_cell, positives)).items()})
    ordered = sorted(
        negatives,
        key=lambda item: (not item["adds_install_hook"], not item["adds_new_host"], _fraction(item["id"])),
    )
    chosen, spare = [], []
    for item in ordered:
        if wanted[_cell(item)] > 0:
            wanted[_cell(item)] -= 1
            chosen.append(item)
        else:
            spare.append(item)
    spare.sort(key=lambda item: (SIZE_ORDER.index(item["size_bucket"]), _fraction(item["id"])))
    chosen.extend(spare[: max(0, wanted_total - len(chosen))])
    return chosen


def assemble(
    hijacks: Iterable[Mapping],
    benign: Iterable[Mapping],
    campaign_document: Mapping,
    rules: SplitRules | None = None,
) -> tuple[dict[str, list[dict]], dict]:
    """Build the splits and the build report from candidate records."""
    rules = rules or SplitRules()
    report: dict = {"rules": dataclasses.asdict(rules), "dropped": Counter()}
    campaigns = load_campaigns(campaign_document)

    built = [record for record in hijacks if "skipped" not in record]
    clusters = cluster_sketches({record["id"]: record["sketch"] for record in built})
    campaign_of = assign_campaigns(built, clusters, campaigns)

    positives: dict[str, list[dict]] = defaultdict(list)
    uncurated: dict[str, list[str]] = defaultdict(list)
    for record in built:
        campaign = campaign_of.get(record["id"])
        if campaign is None:
            report["dropped"]["hijack: no curated campaign"] += 1
            uncurated[clusters[record["id"]]].append(f"{record['date']} {record['package']}@{record['new_version']}")
        elif len(record["injected"]) > rules.max_injected_hunks:
            report["dropped"]["hijack: too many injected hunks to label"] += 1
        elif not record["injected_shown"]:
            report["dropped"]["hijack: no injected hunk fits the prompt"] += 1
        else:
            gold = positive_label(record, campaign)
            positives[campaign["name"]].append(
                build_item(record, gold, campaign["surface"], clusters[record["id"]], campaign)
            )

    # A campaign's day is its earliest release in the source data, kept or not.
    first_seen: dict[str, str] = {}
    for record in built:
        if record["id"] in campaign_of:
            name = campaign_of[record["id"]]["name"]
            first_seen[name] = min(first_seen.get(name, record["date"]), record["date"])
    eval_campaigns = {name for name in positives if first_seen[name] >= rules.eval_from}
    # A family seen in an eval campaign is held out whole, members over the cap included.
    eval_families = {item["family"] for name in eval_campaigns for item in positives[name]}
    eval_positives, train_positives = [], []
    for name in sorted(positives):
        if name in eval_campaigns:
            kept, cap, side = positives[name], rules.campaign_cap_eval, eval_positives
        else:
            kept = [item for item in positives[name] if item["family"] not in eval_families]
            report["dropped"]["hijack: family held out for the eval"] += len(positives[name]) - len(kept)
            cap, side = rules.campaign_cap_train, train_positives
        capped = _cap_campaign(kept, cap)
        report["dropped"]["hijack: over the per-campaign cap"] += len(kept) - len(capped)
        side.extend(capped)
    train_lineages = {item["lineage"] for item in train_positives}
    for item in eval_positives:
        item["lineage_seen"] = "yes" if item["lineage"] in train_lineages else "no"

    hijacked_families = {record["family"] for record in built}
    negatives = {"train": [], "eval": []}
    seen_ids = {record["id"] for record in built}
    for record in benign:
        if "skipped" in record:
            continue
        if record["id"] in seen_ids:
            report["dropped"]["benign: release listed twice"] += 1
            continue
        seen_ids.add(record["id"])
        surface = "browser" if record["kind"] == "browser_release" else "node"
        item = build_item(record, GoldLabel("benign"), surface)
        if item["family"] in hijacked_families:
            side = "eval" if item["family"] in eval_families else "train"
        else:
            side = "eval" if _fraction("eval|" + item["family"]) < rules.eval_unhijacked_family_share else "train"
        negatives[side].append(item)

    pools = {
        "train": train_positives + _pick_negatives(negatives["train"], train_positives, rules.negatives_per_positive),
        "eval": eval_positives + _pick_negatives(negatives["eval"], eval_positives, rules.negatives_per_positive),
    }
    splits: dict[str, list[dict]] = {name: [] for name in SPLITS}
    for item in pools["train"]:
        side = "dev" if _fraction("dev|" + item["family"]) < rules.dev_family_share else "train"
        splits[side].append(item)
    splits["eval"] = pools["eval"]
    for name in SPLITS:
        splits[name].sort(key=lambda item: item["id"])
        for item in splits[name]:
            item["split"] = name

    _check_disjoint(splits)
    report["dropped"] = dict(sorted(report["dropped"].items()))
    report["campaigns"] = {
        "hijack_records": len(built),
        "payload_clusters": len(set(clusters.values())),
        "uncurated_payload_clusters": len(uncurated),
        "largest_uncurated": [
            {"releases": len(members), "examples": sorted(members)[:3]}
            for members in sorted(uncurated.values(), key=lambda members: (-len(members), min(members)))[:15]
        ],
        "curated_campaigns": {name: len(members) for name, members in sorted(positives.items())},
        "first_seen": dict(sorted(first_seen.items())),
        "eval_campaigns": sorted(eval_campaigns),
    }
    report["candidates"] = {
        "negatives_train_pool": len(negatives["train"]),
        "negatives_eval_pool": len(negatives["eval"]),
    }
    report["splits"] = {name: split_stats(items) for name, items in splits.items()}
    return splits, report


def _check_disjoint(splits: Mapping[str, Sequence[Mapping]]) -> None:
    """No package family may appear in two splits, and no payload cluster or campaign on both sides of the eval.
    Dev shares campaigns with train on purpose: it is the in-distribution check used while training."""
    for key, sides in (("family", SPLITS), ("cluster", ("train+dev", "eval")), ("campaign", ("train+dev", "eval"))):
        seen: dict[str, str] = {}
        for side in sides:
            for name in side.split("+"):
                for item in splits[name]:
                    value = item[key]
                    if value is not None and seen.setdefault(value, side) != side:
                        raise AssertionError(f"{key} {value} is in both {seen[value]} and {side}")


def split_stats(items: Sequence[Mapping]) -> dict:
    labels = Counter(json.loads(item["answer"])["verdict"] for item in items)
    malicious = [item for item in items if item["source"] == "hijack"]
    return {
        "items": len(items),
        "verdicts": dict(sorted(labels.items())),
        "families": len({item["family"] for item in items}),
        "payload_clusters": len({item["cluster"] for item in malicious}),
        "campaigns": dict(sorted(Counter(item["campaign"] for item in malicious).items())),
        "behaviours": dict(sorted(Counter(item["behaviour"] for item in malicious).items())),
        "label_quality": dict(sorted(Counter(item["label_quality"] for item in malicious).items())),
        "endpoint_scored": sum(1 for item in malicious if json.loads(item["answer"])["exfil_scored"]),
        "dates": [
            min((item["date"] for item in malicious), default=None),
            max((item["date"] for item in malicious), default=None),
        ],
        "by_class": {
            verdict: {
                tag: dict(
                    sorted(
                        Counter(
                            str(item[tag]) for item in items if json.loads(item["answer"])["verdict"] == verdict
                        ).items()
                    )
                )
                for tag in ("size_bucket", "opacity", "surface", "adds_install_hook", "adds_new_host")
            }
            for verdict in sorted(labels)
        },
    }


def seal(splits: Mapping[str, Sequence[Mapping]], sources: Mapping) -> dict:
    """The manifest that pins every split: a digest per item and per split, and where the data came from."""
    return {
        "name": "scriptdiff-triage",
        "version": "0.1.0",
        "sources": dict(sources),
        "splits": {
            name: {
                "count": len(items),
                "digest": split_digest(items),
                "items": {item["id"]: item_digest(item) for item in sorted(items, key=lambda item: item["id"])},
            }
            for name, items in splits.items()
        },
    }
