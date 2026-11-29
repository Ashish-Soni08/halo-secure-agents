"""The npm registry: packuments, release tarballs read into memory, and the choice of a release's predecessor."""

import base64
import hashlib
import io
import json
import os
import posixpath
import re
import tarfile
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

REGISTRY_URL = "https://registry.npmjs.org"
USER_AGENT = "scriptdiff-triage/0.1"
MAX_TARBALL_BYTES = 40 * 1024 * 1024
MAX_MEMBER_BYTES = 16 * 1024 * 1024
MAX_PACKUMENT_BYTES = 400 * 1024 * 1024

_SEMVER = re.compile(r"^(\d+)\.(\d+)\.(\d+)(?:-([0-9A-Za-z.-]+))?(?:\+[0-9A-Za-z.-]+)?$")


class RegistryError(RuntimeError):
    """The registry holds no usable copy of what was asked for."""


def _safe_name(name: str) -> str:
    return name.replace("/", "__")


def _get(url: str, limit: int = MAX_TARBALL_BYTES, retries: int = 3) -> bytes:
    request = urllib.request.Request(url, headers={"User-Agent": USER_AGENT, "Accept": "application/json, */*"})
    for attempt in range(retries + 1):
        try:
            with urllib.request.urlopen(request, timeout=60) as response:
                return response.read(limit + 1)
        except urllib.error.HTTPError as error:
            if error.code in (404, 410, 451):
                raise RegistryError(f"{url}: HTTP {error.code}") from error
            if attempt == retries:
                raise RegistryError(f"{url}: HTTP {error.code}") from error
        except (urllib.error.URLError, TimeoutError, ConnectionError) as error:
            if attempt == retries:
                raise RegistryError(f"{url}: {error}") from error
        time.sleep(2**attempt)
    raise RegistryError(url)


def _write_atomic(path: Path, body: bytes) -> None:
    """Concurrent builders share the cache, so a file appears whole or not at all."""
    path.parent.mkdir(parents=True, exist_ok=True)
    partial = path.with_name(f"{path.name}.{os.getpid()}.part")
    partial.write_bytes(body)
    partial.replace(path)


def fetch_packument(name: str, cache: Path) -> dict:
    """The registry's full document for a package (versions, publish times, tarball locations), cached on disk."""
    path = cache / "packuments" / f"{_safe_name(name)}.json"
    if path.exists():
        return json.loads(path.read_text())
    body = _get(f"{REGISTRY_URL}/{urllib.parse.quote(name, safe='@')}", limit=MAX_PACKUMENT_BYTES)
    try:
        packument = json.loads(body)
    except ValueError as error:
        raise RegistryError(f"{name}: the registry document is not valid JSON or is over the size limit") from error
    # Only what the pipeline reads is kept: full packuments of busy packages run to tens of megabytes.
    slim = {
        "name": packument.get("name", name),
        "time": packument.get("time", {}),
        "versions": {
            version: {
                "dist": {k: meta.get("dist", {}).get(k) for k in ("tarball", "integrity", "shasum", "unpackedSize")}
            }
            for version, meta in packument.get("versions", {}).items()
        },
    }
    _write_atomic(path, json.dumps(slim).encode())
    return slim


def fetch_tarball(name: str, version: str, packument: dict, cache: Path) -> bytes:
    """A release tarball, verified against the registry's integrity value and cached on disk."""
    path = cache / "tarballs" / f"{_safe_name(name)}-{version}.tgz"
    if path.exists():
        return path.read_bytes()
    dist = (packument.get("versions", {}).get(version) or {}).get("dist") or {}
    url = dist.get("tarball")
    if not url:
        raise RegistryError(f"{name}@{version}: the registry lists no tarball")
    if (dist.get("unpackedSize") or 0) > 4 * MAX_TARBALL_BYTES:
        raise RegistryError(f"{name}@{version}: unpacked size {dist['unpackedSize']} is over the limit")
    if not url.startswith(f"{REGISTRY_URL}/"):
        raise RegistryError(f"{name}@{version}: tarball URL {url!r} is not on the registry")
    body = _get(url)
    if len(body) > MAX_TARBALL_BYTES:
        raise RegistryError(f"{name}@{version}: tarball is over {MAX_TARBALL_BYTES} bytes")
    integrity = dist.get("integrity") or ""
    if integrity.startswith("sha512-"):
        if base64.b64encode(hashlib.sha512(body).digest()).decode() != integrity[len("sha512-") :]:
            raise RegistryError(f"{name}@{version}: tarball does not match its sha512 integrity value")
    elif dist.get("shasum") and hashlib.sha1(body).hexdigest() != dist["shasum"]:  # noqa: S324 - registry checksum
        raise RegistryError(f"{name}@{version}: tarball does not match its shasum")
    _write_atomic(path, body)
    return body


def read_tarball(body: bytes, keep) -> tuple[dict[str, bytes], dict[str, int]]:
    """Read a release tarball into memory: files accepted by ``keep(path)`` as bytes, every other file as a size."""
    files: dict[str, bytes] = {}
    others: dict[str, int] = {}
    with tarfile.open(fileobj=io.BytesIO(body), mode="r:*") as archive:
        for member in archive:
            if not member.isfile():
                continue
            parts = member.name.split("/")
            relative = posixpath.normpath("/".join(parts[1:])) if len(parts) > 1 else ""
            if not relative or relative.startswith(("..", "/")):
                continue
            if keep(relative) and member.size <= MAX_MEMBER_BYTES:
                handle = archive.extractfile(member)
                if handle is not None:
                    files[relative] = handle.read()
            else:
                others[relative] = member.size
    return files, others


def semver_key(version: str) -> tuple | None:
    """A sort key for a semantic version, ``None`` for a string that is not one.
    A prerelease sorts below its release."""
    match = _SEMVER.match(version)
    if not match:
        return None
    major, minor, patch, prerelease = match.groups()
    if prerelease is None:
        return (int(major), int(minor), int(patch), 1, ())
    identifiers = tuple((0, int(part), "") if part.isdigit() else (1, 0, part) for part in prerelease.split("."))
    return (int(major), int(minor), int(patch), 0, identifiers)


def _neighbour(version: str, published: dict[str, str], excluded: frozenset[str], direction: int) -> str | None:
    target_key, target_time = semver_key(version), published.get(version)
    if target_key is None:
        return None
    candidates: list[tuple[tuple, str]] = []
    for candidate, when in published.items():
        key = semver_key(candidate)
        if key is None or candidate in excluded or candidate == version:
            continue
        if (key > target_key) != (direction > 0) or key == target_key:
            continue
        if target_time is not None and when is not None and (when > target_time) != (direction > 0):
            continue
        candidates.append((key, candidate))
    if not candidates:
        return None
    # A stable release is reviewed against stable releases; prereleases only stand in when there is no other.
    if target_key[3] == 1 and any(key[3] == 1 for key, _ in candidates):
        candidates = [(key, candidate) for key, candidate in candidates if key[3] == 1]
    return (max(candidates) if direction < 0 else min(candidates))[1]


def predecessor(version: str, published: dict[str, str], excluded: frozenset[str] = frozenset()) -> str | None:
    """The release a reviewer would diff ``version`` against: the highest lower semantic version published before
    it, skipping ``excluded`` (known-compromised) versions. ``published`` maps versions to ISO publish times."""
    return _neighbour(version, published, excluded, -1)


def successor(version: str, published: dict[str, str], excluded: frozenset[str] = frozenset()) -> str | None:
    """The lowest higher semantic version published after ``version``, skipping ``excluded`` versions."""
    return _neighbour(version, published, excluded, 1)


def publish_times(packument: dict) -> dict[str, str]:
    return {v: t for v, t in (packument.get("time") or {}).items() if v not in ("created", "modified")}
