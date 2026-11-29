"""Collection stages: build a candidate record for every hijacked release and for benign releases beside them.

Each stage writes JSON lines to the work directory; ``assemble`` turns them into the released splits.
"""

import gzip
import hashlib
import itertools
import json
import logging
import re
from collections.abc import Callable, Iterable
from concurrent.futures import ProcessPoolExecutor, ThreadPoolExecutor
from dataclasses import dataclass
from pathlib import Path

from scriptdiff_triage import builder
from scriptdiff_triage.defang import find_hosts
from scriptdiff_triage.sources import datadog, npm
from scriptdiff_triage.textdiff import MANIFEST_PATH, is_script_path

logger = logging.getLogger(__name__)

# Benign releases drawn per hijacked package, and the cap that keeps one huge release from stalling the build.
NEGATIVES_PER_PACKAGE = 3
MAX_RELEASE_SCRIPT_BYTES = 48 * 1024 * 1024
# Lines kept per hunk for the tool-using variant; a long payload is never stored whole.
HUNK_STORE_LINES = 1500
MAX_CURATION_HOSTS = 80
_DIST_SCRIPT = re.compile(r"^(?:dist|umd|build|lib)/[^/]+\.(?:min\.)?js$")


@dataclass(frozen=True)
class ReleasePair:
    """A release to review against its predecessor. ``next_clean`` is set for hijacks that have one."""

    kind: str  # "hijack", "release" or "browser_release"
    package: str
    old_version: str
    new_version: str
    date: str
    next_clean: str | None = None
    archive: str | None = None


def item_id(package: str, old_version: str, new_version: str, variant: str = "") -> str:
    digest = hashlib.sha256(f"{package}|{old_version}|{new_version}|{variant}".encode()).hexdigest()
    return f"sdt-{digest[:12]}"


def package_family(package: str) -> str:
    """The unit splits keep together: a scope for a scoped package, else the package itself."""
    return package.split("/", 1)[0] if package.startswith("@") else package


def _path_filter(kind: str) -> Callable[[str], bool]:
    if kind == "browser_release":
        return lambda path: path == MANIFEST_PATH or bool(_DIST_SCRIPT.match(path))
    return is_script_path


def _total_bytes(files: dict[str, bytes]) -> int:
    return sum(len(body) for body in files.values())


def write_hunk_store(store: Path, record_id: str, diff: builder.ReleaseDiff) -> None:
    """Save the listed hunks' lines (at most ``HUNK_STORE_LINES`` each) for the ``view_hunk`` tool. Local work
    data: it holds more of a payload than a prompt shows, so it is rebuilt from upstream and never published."""
    listed = set(diff.rendered.listed)
    hunks = {
        hunk.hunk_id: {
            "path": hunk.path,
            "total": len(hunk.lines),
            "lines": [f"{tag}{text}" for tag, text in hunk.lines[:HUNK_STORE_LINES]],
        }
        for hunk in diff.hunks
        if hunk.hunk_id in listed
    }
    store.mkdir(parents=True, exist_ok=True)
    with gzip.open(store / f"{record_id}.json.gz", "wt", encoding="utf-8") as handle:
        json.dump(hunks, handle)


def build_record(pair: ReleasePair, cache: str, hunk_store: str | None = None) -> dict:
    """Build one candidate record, or ``{"skipped": reason}``. Runs in a worker process."""
    cache_dir = Path(cache)
    keep = _path_filter(pair.kind)
    base = {
        "id": item_id(pair.package, pair.old_version, pair.new_version),
        "kind": pair.kind,
        "package": pair.package,
        "family": package_family(pair.package),
        "old_version": pair.old_version,
        "new_version": pair.new_version,
        "date": pair.date,
    }
    try:
        packument = npm.fetch_packument(pair.package, cache_dir)
        old_files, old_others = npm.read_tarball(
            npm.fetch_tarball(pair.package, pair.old_version, packument, cache_dir), keep
        )
        if pair.kind == "hijack":
            sample = datadog.CompromisedSample(pair.package, pair.new_version, pair.date, Path(pair.archive))
            new_files, new_others, _ = datadog.read_sample(sample, keep)
        else:
            new_files, new_others = npm.read_tarball(
                npm.fetch_tarball(pair.package, pair.new_version, packument, cache_dir), keep
            )
        if _total_bytes(old_files) + _total_bytes(new_files) > MAX_RELEASE_SCRIPT_BYTES:
            return {**base, "skipped": "release scripts over the size limit"}
        diff = builder.build_release_diff(
            base["id"],
            pair.package,
            pair.old_version,
            pair.new_version,
            old_files,
            new_files,
            old_others,
            new_others,
        )
        if not diff.hunks:
            return {**base, "skipped": "no script change against the predecessor"}

        record = {
            **base,
            "prompt": diff.prompt,
            "features": diff.features,
            "shown": list(diff.rendered.shown),
            "listed": list(diff.rendered.listed),
        }
        if pair.kind != "hijack":
            if hunk_store:
                write_hunk_store(Path(hunk_store), base["id"], diff)
            return record

        next_files = None
        if pair.next_clean:
            try:
                next_files, _ = npm.read_tarball(
                    npm.fetch_tarball(pair.package, pair.next_clean, packument, cache_dir), keep
                )
            except npm.RegistryError as error:
                logger.info("%s@%s: next clean release unavailable (%s)", pair.package, pair.next_clean, error)
        injected = builder.injected_hunks(diff, next_files)
        shown = set(diff.rendered.shown)
        injected_shown = [hunk_id for hunk_id in injected if hunk_id in shown]
        if not injected_shown:
            reason = "no injected hunk found" if not injected else "no injected hunk fits the prompt"
            return {**base, "skipped": reason}
        by_id = {hunk.hunk_id: hunk for hunk in diff.hunks}
        visible = builder.visible_hosts(diff, injected_shown)
        pseudonym_to_real = {alias: real for real, alias in diff.pseudonymiser.host_map.items()}
        record.update(
            next_clean=pair.next_clean if next_files is not None else None,
            label_quality="next_clean" if next_files is not None else "predecessor_only",
            injected=injected,
            injected_shown=injected_shown,
            injected_listed=[hunk_id for hunk_id in injected if hunk_id in set(diff.rendered.listed)],
            injected_paths=sorted({by_id[hunk_id].path for hunk_id in injected}),
            sketch=builder.payload_sketch(diff, injected),
            # Real names of the hosts the shown injected lines name; work data only, never released.
            visible_hosts={host: pseudonym_to_real.get(host, host) for host in sorted(visible)},
            # Every host the injected hunks introduce, shown or not: what a curator checks a campaign's reports against.
            injected_hosts=sorted(
                {
                    pseudonym_to_real[host]
                    for hunk_id in injected
                    for line in by_id[hunk_id].added
                    for host in find_hosts(line)
                    if host in pseudonym_to_real
                }
            )[:MAX_CURATION_HOSTS],
            wallets_replaced=diff.pseudonymiser.wallets_replaced,
        )
        if hunk_store:
            write_hunk_store(Path(hunk_store), base["id"], diff)
        return record
    except npm.RegistryError as error:
        return {**base, "skipped": f"registry: {error}"}
    except Exception as error:  # noqa: BLE001 - one malformed archive must not end the build
        return {**base, "skipped": f"{type(error).__name__}: {error}"}


def prefetch_packuments(packages: Iterable[str], cache: Path, threads: int = 16) -> None:
    """Warm the packument cache; a package the registry no longer serves is left for its stage to report."""

    def fetch(package: str) -> None:
        try:
            npm.fetch_packument(package, cache)
        except npm.RegistryError:
            pass

    with ThreadPoolExecutor(threads) as pool:
        list(pool.map(fetch, sorted(set(packages))))


def hijack_pairs(checkout: Path, cache: Path) -> Iterable[ReleasePair | dict]:
    """A pair per dataset sample, or a skip record where the registry offers no predecessor to diff against."""
    compromised = datadog.load_compromised_versions(checkout)
    for sample in datadog.iter_samples(checkout):
        base = {
            "kind": "hijack",
            "package": sample.package,
            "new_version": sample.version,
            "date": sample.discovered,
        }
        excluded = compromised.get(sample.package, frozenset()) | {sample.version}
        try:
            packument = npm.fetch_packument(sample.package, cache)
        except npm.RegistryError as error:
            yield {**base, "skipped": f"registry: {error}"}
            continue
        available = set(packument.get("versions", {}))
        # Only releases the registry still serves can be diffed against; the hijack itself is usually gone.
        times = {v: t for v, t in npm.publish_times(packument).items() if v in available or v == sample.version}
        old_version = npm.predecessor(sample.version, times, excluded)
        if old_version is None:
            yield {**base, "skipped": "no clean predecessor on the registry"}
            continue
        next_clean = npm.successor(sample.version, times, excluded)
        yield ReleasePair(
            "hijack",
            sample.package,
            old_version,
            sample.version,
            sample.discovered,
            next_clean,
            str(sample.archive),
        )


def benign_pairs(
    packages: Iterable[str], compromised: dict[str, frozenset[str]], cache: Path, kind: str = "release"
) -> Iterable[ReleasePair]:
    """Up to ``NEGATIVES_PER_PACKAGE`` clean release pairs per package: the releases on either side of its hijack
    (where it had one) and others picked by hash, each paired with its predecessor by the same rule as a hijack."""
    for package in packages:
        try:
            packument = npm.fetch_packument(package, cache)
        except npm.RegistryError:
            continue
        available = set(packument.get("versions", {}))
        excluded = compromised.get(package, frozenset())
        times = {v: t for v, t in npm.publish_times(packument).items() if v in available and v not in excluded}
        clean = [v for v in times if npm.semver_key(v) is not None and npm.semver_key(v)[3] == 1]
        chosen: list[str] = []
        all_times = npm.publish_times(packument)
        for bad in sorted(excluded):
            if bad in all_times:
                around = {**times, bad: all_times[bad]}
                for neighbour in (npm.predecessor(bad, around), npm.successor(bad, around)):
                    if neighbour in clean and neighbour not in chosen:
                        chosen.append(neighbour)
        ranked = sorted(clean, key=lambda v: hashlib.sha256(f"{package}@{v}".encode()).hexdigest())
        for version in ranked:
            if len(chosen) >= NEGATIVES_PER_PACKAGE:
                break
            if version not in chosen:
                chosen.append(version)
        for version in chosen[:NEGATIVES_PER_PACKAGE]:
            old_version = npm.predecessor(version, times)
            if old_version is not None:
                yield ReleasePair(kind, package, old_version, version, times[version][:10])


def run_pairs(
    pairs: Iterable[ReleasePair | dict], cache: Path, out: Path, workers: int, hunk_store: Path | None = None
) -> dict:
    """Build every pair in a process pool and write the records; returns counts by outcome."""
    counts: dict[str, int] = {}
    out.parent.mkdir(parents=True, exist_ok=True)
    ready, todo = [], []
    for pair in pairs:
        (todo if isinstance(pair, ReleasePair) else ready).append(pair)
    with out.open("w") as handle, ProcessPoolExecutor(workers) as pool:
        store = str(hunk_store) if hunk_store else None
        futures = [pool.submit(build_record, pair, str(cache), store) for pair in todo]
        for record in itertools.chain(ready, (future.result() for future in futures)):
            outcome = record.get("skipped", "built")
            outcome = outcome.split(":")[0] if outcome.startswith("registry") else outcome
            counts[outcome] = counts.get(outcome, 0) + 1
            handle.write(json.dumps(record, ensure_ascii=False) + "\n")
            handle.flush()
    return counts
