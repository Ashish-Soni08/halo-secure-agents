"""Datadog malicious-software-packages-dataset: the index of compromised npm releases and safe reads of a sample.

Samples are password-protected archives of live malware. They are only ever read into memory as text; nothing here
writes a sample's files to disk or runs them.
"""

import json
import posixpath
import re
import zipfile
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path

DATASET_URL = "https://github.com/DataDog/malicious-software-packages-dataset"
COMPROMISED_DIR = "samples/npm/compromised_lib"
MANIFEST_FILE = "samples/npm/manifest.json"
ARCHIVE_PASSWORD = b"infected"
MAX_MEMBER_BYTES = 64 * 1024 * 1024

_ARCHIVE_NAME = re.compile(r"^(\d{4}-\d{2}-\d{2})-.+\.zip$")


@dataclass(frozen=True)
class CompromisedSample:
    """One hijacked release in the dataset checkout."""

    package: str
    version: str
    discovered: str  # ISO date from the archive name
    archive: Path


def package_name(directory: str) -> str:
    """The dataset stores ``@scope/name`` as the directory ``@scope@name``."""
    if directory.startswith("@") and "@" in directory[1:]:
        scope, name = directory[1:].split("@", 1)
        return f"@{scope}/{name}"
    return directory


def iter_samples(checkout: Path) -> Iterator[CompromisedSample]:
    root = checkout / COMPROMISED_DIR
    if not root.is_dir():
        raise FileNotFoundError(f"{root} is missing: check out {COMPROMISED_DIR} of {DATASET_URL} first")
    for archive in sorted(root.glob("*/*/*.zip")):
        match = _ARCHIVE_NAME.match(archive.name)
        if match:
            yield CompromisedSample(
                package=package_name(archive.parent.parent.name),
                version=archive.parent.name,
                discovered=match.group(1),
                archive=archive,
            )


def load_compromised_versions(checkout: Path) -> dict[str, frozenset[str]]:
    """Package to its known compromised versions, from the dataset manifest (``null`` entries are not hijacks)."""
    manifest = json.loads((checkout / MANIFEST_FILE).read_text())
    return {name: frozenset(versions) for name, versions in manifest.items() if versions is not None}


def read_sample(sample: CompromisedSample, keep) -> tuple[dict[str, bytes], dict[str, int], dict | None]:
    """Read a sample into memory: ``(files, other_sizes, packument)``.

    ``files`` maps package-relative paths accepted by ``keep(path)`` to bytes, ``other_sizes`` every other member to
    its size, and ``packument`` is the registry snapshot the dataset stored beside the package.
    """
    files: dict[str, bytes] = {}
    others: dict[str, int] = {}
    packument = None
    with zipfile.ZipFile(sample.archive) as archive:
        for member in archive.infolist():
            if member.is_dir():
                continue
            parts = member.filename.split("/")
            if posixpath.basename(member.filename).startswith("package_info-"):
                packument = json.loads(archive.read(member, pwd=ARCHIVE_PASSWORD))
                continue
            if "package" not in parts:
                continue
            relative = posixpath.normpath("/".join(parts[parts.index("package") + 1 :]))
            if not relative or relative.startswith(("..", "/")):
                continue
            if keep(relative) and member.file_size <= MAX_MEMBER_BYTES:
                files[relative] = archive.read(member, pwd=ARCHIVE_PASSWORD)
            else:
                others[relative] = member.file_size
    return files, others, packument
