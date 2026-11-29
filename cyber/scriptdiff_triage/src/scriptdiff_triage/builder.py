"""Turn two releases of a package into a triage item: the defanged diff, its prompt, and the facts labels need."""

import hashlib
import json
import re
from collections.abc import Iterable
from dataclasses import dataclass, field

from scriptdiff_triage.defang import Pseudonymiser, find_hosts
from scriptdiff_triage.prompts import build_user_prompt, summarise_other_files
from scriptdiff_triage.textdiff import (
    MANIFEST_PATH,
    Hunk,
    RenderedDiff,
    RenderLimits,
    diff_release,
    is_script_path,
    reflow,
    render_diff,
)

SKETCH_SIZE = 64
# Share of a hunk's added lines that must be gone from the next clean release for the hunk to count as injected.
INJECTED_SHARE = 0.5

# The manifest sections whose change can alter what runs or what is installed.
MANIFEST_CODE_SECTIONS = (
    "scripts",
    "dependencies",
    "optionalDependencies",
    "peerDependencies",
    "bundledDependencies",
    "bundleDependencies",
    "main",
    "module",
    "browser",
    "bin",
    "exports",
    "imports",
)
INSTALL_HOOKS = ("preinstall", "install", "postinstall", "prepare")
_MANIFEST_KEY = re.compile(r'^\s*"([^"]+)"\s*:')
_PSEUDONYM = re.compile(r"host-[0-9a-f]{6}\.invalid|(?:192\.0\.2|198\.51\.100)\.\d{1,3}")
_HEX_NAME = re.compile(r"_0x[0-9a-fA-F]{2,}|\\x[0-9a-fA-F]{2}|\\u[0-9a-fA-F]{4}")
_WORD = re.compile(r"[A-Za-z_$][A-Za-z0-9_$]*")


@dataclass
class ReleaseDiff:
    """A built diff, its prompt, and the pseudonymiser that defanged it."""

    package: str
    old_version: str
    new_version: str
    hunks: list[Hunk]
    rendered: RenderedDiff
    prompt: str
    pseudonymiser: Pseudonymiser
    features: dict = field(default_factory=dict)
    manifest_entries: dict[tuple[str, ...], str] = field(default_factory=dict)

    @property
    def manifest_keys(self) -> frozenset[str]:
        return entry_keys(self.manifest_entries)


def _leaves(value, prefix: tuple[str, ...] = ()) -> dict[tuple[str, ...], str]:
    if isinstance(value, dict):
        found: dict[tuple[str, ...], str] = {}
        for key, child in value.items():
            found.update(_leaves(child, (*prefix, str(key))))
        return found
    return {prefix: json.dumps(value, sort_keys=True)}


def _load_manifest(text: str | None) -> dict:
    try:
        parsed = json.loads(text) if text else {}
    except ValueError:
        return {}
    return parsed if isinstance(parsed, dict) else {}


def changed_manifest_entries(old_text: str | None, new_text: str | None) -> dict[tuple[str, ...], str]:
    """The code-bearing manifest entries a release added or changed, as ``path -> JSON value`` of each leaf."""
    old, new = _load_manifest(old_text), _load_manifest(new_text)
    changed: dict[tuple[str, ...], str] = {}
    for section in MANIFEST_CODE_SECTIONS:
        if section not in new:
            continue
        old_leaves = _leaves(old.get(section), (section,))
        for path, value in _leaves(new[section], (section,)).items():
            if old_leaves.get(path) != value:
                changed[path] = value
    return changed


def entry_keys(entries: Iterable[tuple[str, ...]]) -> frozenset[str]:
    """The key each entry's own manifest line sets (``postinstall`` for ``scripts.postinstall``)."""
    return frozenset(path[-1] for path in entries)


def adds_install_hook(entries: Iterable[tuple[str, ...]]) -> bool:
    return any(len(path) == 2 and path[0] == "scripts" and path[1] in INSTALL_HOOKS for path in entries)


def decode_scripts(files: dict[str, bytes]) -> dict[str, str]:
    """Text of the script files; a file holding a NUL byte is binary and left out."""
    texts = {}
    for path, body in files.items():
        if is_script_path(path) and b"\x00" not in body[:8192]:
            texts[path] = body.decode("utf-8", errors="replace")
    return texts


def substantive(lines: list[str], path: str, manifest_keys: frozenset[str] = frozenset()) -> list[str]:
    """Added lines that carry code. Blank and bracket-only lines say nothing, and in the manifest only a line that
    sets one of ``manifest_keys`` does: version stamps and registry metadata change on every publish."""
    kept = []
    for line in lines:
        stripped = line.strip()
        if len(stripped) < 6:
            continue
        if path == MANIFEST_PATH:
            key = _MANIFEST_KEY.match(line)
            if not key or key.group(1) not in manifest_keys:
                continue
        kept.append(stripped)
    return kept


def opacity(lines: list[str]) -> str:
    """``plain``, ``minified`` or ``obfuscated``, read off the added lines a prompt shows."""
    text = "\n".join(lines)
    if len(text) < 200:
        return "plain"
    hex_share = sum(len(m.group(0)) for m in _HEX_NAME.finditer(text)) / len(text)
    if hex_share > 0.04:
        return "obfuscated"
    long_lines = sum(1 for line in lines if len(line) > 160)
    whitespace = sum(1 for char in text if char in " \t") / len(text)
    words = _WORD.findall(text)
    short_names = sum(1 for word in words if len(word) <= 2) / max(len(words), 1)
    if long_lines >= max(3, len(lines) // 4) and whitespace < 0.06:
        return "obfuscated" if short_names < 0.05 and hex_share > 0.01 else "minified"
    return "plain"


def size_bucket(added_lines: int) -> str:
    if added_lines < 20:
        return "small"
    return "medium" if added_lines < 400 else "large"


def build_release_diff(
    item_id: str,
    package: str,
    old_version: str,
    new_version: str,
    old_files: dict[str, bytes],
    new_files: dict[str, bytes],
    old_others: dict[str, int],
    new_others: dict[str, int],
    limits: RenderLimits | None = None,
) -> ReleaseDiff:
    """Build the defanged, numbered diff of a release against its predecessor, and the prompt that shows it."""
    old_texts = decode_scripts(old_files)
    new_texts = decode_scripts(new_files)
    pseudonymiser = Pseudonymiser.for_release(item_id, list(old_texts.values()))
    # An untouched file needs no rewrite: whatever it names, the old release named too.
    new_texts = {
        path: text if old_texts.get(path) == text else pseudonymiser.rewrite(text) for path, text in new_texts.items()
    }
    hunks = diff_release(old_texts, new_texts)
    rendered = render_diff(hunks, limits)

    def non_script(sizes: dict[str, int], files: dict[str, bytes]) -> dict[str, int]:
        extra = {path: len(body) for path, body in files.items() if not is_script_path(path)}
        return {**sizes, **extra}

    old_rest, new_rest = non_script(old_others, old_files), non_script(new_others, new_files)
    other_files = summarise_other_files(
        added={p: s for p, s in new_rest.items() if p not in old_rest},
        removed={p: s for p, s in old_rest.items() if p not in new_rest},
        changed={p: s for p, s in new_rest.items() if p in old_rest and old_rest[p] != s},
    )
    prompt = build_user_prompt(package, old_version, new_version, rendered.text, other_files)

    visible = [line for hunk_id in rendered.shown for line in rendered.visible_added[hunk_id]]
    added_total = sum(hunk.added_count for hunk in hunks)
    manifest_entries = changed_manifest_entries(old_texts.get(MANIFEST_PATH), new_texts.get(MANIFEST_PATH))
    features = {
        "hunks": len(hunks),
        "hunks_shown": len(rendered.shown),
        "files_changed": len({hunk.path for hunk in hunks}),
        "added_lines": added_total,
        "size_bucket": size_bucket(added_total),
        "opacity": opacity(visible),
        "adds_install_hook": adds_install_hook(manifest_entries),
        "adds_new_host": any(_PSEUDONYM.search(line) for line in visible),
    }
    return ReleaseDiff(
        package, old_version, new_version, hunks, rendered, prompt, pseudonymiser, features, manifest_entries
    )


def injected_hunks(diff: ReleaseDiff, next_clean_files: dict[str, bytes] | None) -> list[str]:
    """Ids of the hunks a hijack injected.

    With the next clean release at hand, a script hunk is injected when at least ``INJECTED_SHARE`` of its
    substantive added lines are gone from that release's copy of the file, and a manifest hunk when it sets a
    code-bearing entry that release did not keep. Without one, every hunk that adds substantive lines is.
    """
    next_lines: dict[str, set[str]] | None = None
    manifest_keys = diff.manifest_keys
    if next_clean_files is not None:
        next_texts = decode_scripts(next_clean_files)
        next_lines = {
            path: {line.strip() for line in reflow(diff.pseudonymiser.rewrite(text))}
            for path, text in next_texts.items()
        }
        kept = _leaves(_load_manifest(next_texts.get(MANIFEST_PATH)))
        manifest_keys = entry_keys(path for path, value in diff.manifest_entries.items() if kept.get(path) != value)
    injected = []
    for hunk in diff.hunks:
        if hunk.path == MANIFEST_PATH:
            if substantive(hunk.added, hunk.path, manifest_keys):
                injected.append(hunk.hunk_id)
            continue
        lines = substantive(hunk.added, hunk.path)
        if not lines:
            continue
        if next_lines is None:
            injected.append(hunk.hunk_id)
            continue
        survivors = next_lines.get(hunk.path, set())
        gone = sum(1 for line in lines if line not in survivors)
        if gone / len(lines) >= INJECTED_SHARE:
            injected.append(hunk.hunk_id)
    return injected


def payload_sketch(diff: ReleaseDiff, hunk_ids: list[str]) -> list[str]:
    """A bottom-k sketch of the injected lines: the ``SKETCH_SIZE`` smallest line hashes, pseudonyms normalised."""
    wanted = set(hunk_ids)
    hashes = set()
    for hunk in diff.hunks:
        if hunk.hunk_id not in wanted:
            continue
        for line in substantive(hunk.added, hunk.path, diff.manifest_keys):
            normalised = _PSEUDONYM.sub("HOST", line)
            hashes.add(hashlib.sha1(normalised.encode("utf-8", "replace")).hexdigest()[:16])  # noqa: S324 - sketch
    return sorted(hashes)[:SKETCH_SIZE]


def visible_hosts(diff: ReleaseDiff, hunk_ids: list[str]) -> set[str]:
    """Hosts named by the added lines that a prompt shows for the given hunks."""
    hosts: set[str] = set()
    for hunk_id in hunk_ids:
        for line in diff.rendered.visible_added.get(hunk_id, ()):
            hosts |= find_hosts(line)
    return hosts
