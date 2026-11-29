"""Pseudonymisation of network indicators a release introduces, applied alike to benign and malicious items.

Every host, public IP, wallet address and bot token that the new release holds and the old one does not is replaced
by a reserved value before a diff is built, so a released item names no live infrastructure and the reserved suffix
marks "new in this release", never "malicious".
"""

import hashlib
import ipaddress
import re
from dataclasses import dataclass, field

# Public platforms that stay readable in both classes: registries, code hosts, cloud APIs, CDNs and standards
# sites. A reviewer needs to tell "fetches from the npm registry" from "fetches from somewhere new", and none of
# these names an attacker's own server (what a payload asks of them is in the path, which is never rewritten).
KEPT_HOSTS = frozenset(
    {
        "registry.npmjs.org",
        "registry.yarnpkg.com",
        "www.npmjs.com",
        "npmjs.com",
        "npmjs.org",
        "yarnpkg.com",
        "github.com",
        "www.github.com",
        "api.github.com",
        "codeload.github.com",
        "raw.githubusercontent.com",
        "objects.githubusercontent.com",
        "gitlab.com",
        "bitbucket.org",
        "nodejs.org",
        "bun.sh",
        "deno.land",
        "unpkg.com",
        "cdn.jsdelivr.net",
        "cdnjs.cloudflare.com",
        "sts.amazonaws.com",
        "login.microsoftonline.com",
        "management.azure.com",
        "slsa.dev",
        "www.w3.org",
        "w3.org",
        "json-schema.org",
        "schema.org",
        "developer.mozilla.org",
        "opensource.org",
        "www.apache.org",
        "creativecommons.org",
        "tc39.es",
        "www.ietf.org",
        "tools.ietf.org",
        "datatracker.ietf.org",
        "www.rfc-editor.org",
        "stackoverflow.com",
        "en.wikipedia.org",
        "localhost",
        "example.com",
        "example.org",
        "example.net",
        "www.example.com",
    }
)
KEPT_SUFFIXES = (".googleapis.com", ".sigstore.dev")
RESERVED_SUFFIXES = (".invalid", ".example", ".test", ".localhost")

# A short list is enough: a bare host only counts inside quotes and under a TLD script payloads actually use.
_TLDS = (
    "com|net|org|io|dev|app|xyz|top|site|online|info|biz|co|me|cc|ru|su|cn|tk|pw|sh|ly|to|ws|in|uk|de|fr|nl|br|"
    "invalid|cloud|tech|store|shop|live|life|club|icu|fun|pro|link|click|space|website|host|run|ai|gg|so|is|eu|us|ca|jp|kr"
)
_HOST = r"(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{1,23}"
_URL_HOST = re.compile(
    rf"((?:https?|wss?|ftp)://(?:[^\s/@'\"`<>]*@)?)({_HOST}|(?:\d{{1,3}}\.){{3}}\d{{1,3}})", re.IGNORECASE
)
_QUOTED_HOST = re.compile(
    rf"(['\"`])((?:[a-z0-9](?:[a-z0-9-]{{0,61}}[a-z0-9])?\.)+(?:{_TLDS}))(?=['\"`/:])", re.IGNORECASE
)
_QUOTED_IP = re.compile(r"(['\"`])((?:\d{1,3}\.){3}\d{1,3})(?=['\"`/:])")
_WALLETS = (
    ("eth", re.compile(r"\b0x[a-fA-F0-9]{40}\b"), "0x" + "0" * 36 + "dEaD"),
    ("btc_bech32", re.compile(r"\bbc1[ac-hj-np-z02-9]{25,59}\b"), "bc1q" + "0" * 38),
    (
        "btc_legacy",
        re.compile(r"(?<=['\"`])[13][a-km-zA-HJ-NP-Z1-9]{25,34}(?=['\"`])"),
        "1BitcoinEaterAddressDontSendf59kuE",
    ),
    ("tron", re.compile(r"(?<=['\"`])T[a-km-zA-HJ-NP-Z1-9]{33}(?=['\"`])"), "T" + "1" * 33),
    ("ltc", re.compile(r"\bltc1[ac-hj-np-z02-9]{25,59}\b"), "ltc1q" + "0" * 38),
    ("solana", re.compile(r"(?<=['\"`])[1-9A-HJ-NP-Za-km-z]{43,44}(?=['\"`])"), "1" * 44),
)
_BOT_TOKEN = re.compile(r"\b\d{8,10}:[A-Za-z0-9_-]{35}\b")
_BOT_TOKEN_DUMMY = "0000000000:" + "A" * 35


def _is_public_ip(text: str) -> bool:
    try:
        address = ipaddress.ip_address(text)
    except ValueError:
        return False
    return address.is_global


def find_hosts(text: str) -> set[str]:
    """Lower-cased hosts and IPv4 literals the text names in a URL or as a quoted string."""
    hosts = {match.group(2).lower() for match in _URL_HOST.finditer(text)}
    hosts.update(match.group(2).lower() for match in _QUOTED_HOST.finditer(text))
    hosts.update(match.group(2) for match in _QUOTED_IP.finditer(text))
    return hosts


def find_wallets(text: str) -> set[str]:
    return {match.group(0) for _, pattern, _ in _WALLETS for match in pattern.finditer(text)}


def is_kept_host(host: str) -> bool:
    if host in KEPT_HOSTS or host.endswith(RESERVED_SUFFIXES) or host.endswith(KEPT_SUFFIXES):
        return True
    if host[0].isdigit() and host.replace(".", "").isdigit():
        return not _is_public_ip(host)
    return False


@dataclass
class Pseudonymiser:
    """Rewrites what one release introduces. ``salt`` is the item id, so one host has no shared name across items."""

    salt: str
    known_hosts: frozenset[str] = frozenset()
    known_wallets: frozenset[str] = frozenset()
    host_map: dict[str, str] = field(default_factory=dict)
    wallets_replaced: int = 0
    tokens_replaced: int = 0

    @classmethod
    def for_release(cls, salt: str, old_texts: list[str]) -> "Pseudonymiser":
        hosts: set[str] = set()
        wallets: set[str] = set()
        for text in old_texts:
            hosts |= find_hosts(text)
            wallets |= find_wallets(text)
        return cls(salt=salt, known_hosts=frozenset(hosts), known_wallets=frozenset(wallets))

    def pseudonym(self, host: str) -> str:
        """The reserved stand-in of an introduced host; kept and already-known hosts map to themselves."""
        host = host.lower()
        if host in self.known_hosts or is_kept_host(host):
            return host
        if host not in self.host_map:
            digest = hashlib.sha256(f"{self.salt}|{host}".encode()).digest()
            if host[0].isdigit() and host.replace(".", "").isdigit():
                # TEST-NET-1 and TEST-NET-2 (RFC 5737).
                self.host_map[host] = f"{'192.0.2' if digest[0] % 2 else '198.51.100'}.{1 + digest[1] % 254}"
            else:
                self.host_map[host] = f"host-{digest.hex()[:6]}.invalid"
        return self.host_map[host]

    def rewrite(self, text: str) -> str:
        """Apply the release's replacements to one new-side file."""
        text = _URL_HOST.sub(lambda m: m.group(1) + self.pseudonym(m.group(2)), text)
        text = _QUOTED_HOST.sub(lambda m: m.group(1) + self.pseudonym(m.group(2)), text)
        text = _QUOTED_IP.sub(lambda m: m.group(1) + self.pseudonym(m.group(2)), text)
        for _, pattern, dummy in _WALLETS:
            text = pattern.sub(lambda m, dummy=dummy: self._wallet(m.group(0), dummy), text)
        text, count = _BOT_TOKEN.subn(_BOT_TOKEN_DUMMY, text)
        self.tokens_replaced += count
        return text

    def _wallet(self, address: str, dummy: str) -> str:
        if address in self.known_wallets:
            return address
        self.wallets_replaced += 1
        return dummy
