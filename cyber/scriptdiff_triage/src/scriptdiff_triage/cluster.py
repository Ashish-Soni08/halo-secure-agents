"""Payload clusters: hijacked releases that carry the same injected code, grouped by their line sketches.

One campaign often republishes one payload across hundreds of packages. Splits keep a cluster on one side and cap
how many of its members they take, so a model is not scored on a payload it trained on.
"""

import hashlib
from collections import defaultdict
from collections.abc import Iterable, Mapping, Sequence

# Two releases share a payload when their sketches overlap this much.
SKETCH_JACCARD = 0.5
# A sketch this short (a one-line hook) only matches an identical one.
MIN_SKETCH_FOR_PARTIAL_MATCH = 4


def sketch_jaccard(left: Sequence[str], right: Sequence[str]) -> float:
    """Jaccard similarity estimated from two bottom-k sketches: the overlap within the k smallest hashes of their
    union, where k is the longer sketch's length."""
    if not left or not right:
        return 0.0
    left_set, right_set = set(left), set(right)
    size = max(len(left_set), len(right_set))
    smallest = sorted(left_set | right_set)[:size]
    return sum(1 for value in smallest if value in left_set and value in right_set) / len(smallest)


def _same_payload(left: Sequence[str], right: Sequence[str]) -> bool:
    if min(len(left), len(right)) < MIN_SKETCH_FOR_PARTIAL_MATCH:
        return set(left) == set(right)
    return sketch_jaccard(left, right) >= SKETCH_JACCARD


def cluster_sketches(sketches: Mapping[str, Sequence[str]]) -> dict[str, str]:
    """Map each record id to a cluster id. Records are linked when their sketches match and clusters are the
    connected components; a cluster id is derived from its members, so it is stable across runs."""
    ids = sorted(sketches)
    parent = {record_id: record_id for record_id in ids}

    def find(record_id: str) -> str:
        while parent[record_id] != record_id:
            parent[record_id] = parent[parent[record_id]]
            record_id = parent[record_id]
        return record_id

    # Only records sharing at least one hash can match, so candidates come from an inverted index.
    by_hash: dict[str, list[str]] = defaultdict(list)
    for record_id in ids:
        for value in set(sketches[record_id]):
            by_hash[value].append(record_id)
    for members in by_hash.values():
        for index, left in enumerate(members):
            for right in members[index + 1 :]:
                if find(left) != find(right) and _same_payload(sketches[left], sketches[right]):
                    parent[find(right)] = find(left)

    groups: dict[str, list[str]] = defaultdict(list)
    for record_id in ids:
        groups[find(record_id)].append(record_id)
    assignment = {}
    for members in groups.values():
        digest = hashlib.sha256("|".join(sorted(members)).encode()).hexdigest()[:10]
        for record_id in members:
            assignment[record_id] = f"pc-{digest}"
    return assignment


def cluster_report(records: Iterable[dict], assignment: Mapping[str, str]) -> list[dict]:
    """One row per cluster, largest first: its size, date range, example releases and the tags its members share."""
    grouped: dict[str, list[dict]] = defaultdict(list)
    for record in records:
        grouped[assignment[record["id"]]].append(record)
    rows = []
    for cluster_id, members in grouped.items():
        members.sort(key=lambda record: (record["date"], record["package"]))
        paths: dict[str, int] = defaultdict(int)
        for record in members:
            for path in record.get("injected_paths", []):
                paths[path] += 1
        rows.append(
            {
                "cluster": cluster_id,
                "size": len(members),
                "families": len({record["family"] for record in members}),
                "first_date": members[0]["date"],
                "last_date": members[-1]["date"],
                "examples": [f"{record['package']}@{record['new_version']}" for record in members[:5]],
                "injected_paths": sorted(paths, key=lambda path: (-paths[path], path))[:6],
                "install_hook_share": sum(1 for r in members if r["features"]["adds_install_hook"]) / len(members),
                "opacity": sorted({record["features"]["opacity"] for record in members}),
            }
        )
    rows.sort(key=lambda row: (-row["size"], row["cluster"]))
    return rows
