"""User-configured blocklist. Ships empty: nothing is filtered unless entries or rules exist."""
import hashlib
import re
from dataclasses import dataclass
from typing import Iterable

from torsearch.onion import is_valid_v3

_HEX32 = re.compile(r"^[0-9a-f]{32}$")
_HEX64 = re.compile(r"^[0-9a-f]{64}$")


@dataclass(frozen=True)
class Rule:
    id: int
    kind: str      # keyword | regex
    pattern: str
    action: str    # block | flag


@dataclass(frozen=True)
class RuleHit:
    rule_id: int
    action: str
    pattern: str


def parse_entry(line: str) -> tuple[str, str] | None:
    s = line.strip().lower()
    if not s or s.startswith("#"):
        return None
    s = s.split()[0]
    s = s.removeprefix("http://").removeprefix("https://").split("/")[0]
    if s.endswith(".onion"):
        s = s[: -len(".onion")].rsplit(".", 1)[-1]
    if is_valid_v3(s):
        return s, "addr"
    if _HEX32.match(s):
        return s, "md5"
    if _HEX64.match(s):
        return s, "sha256"
    return None


def address_keys(label: str) -> list[tuple[str, str]]:
    forms = (f"{label}.onion", label)
    return (
        [(label, "addr")]
        + [(hashlib.md5(f.encode()).hexdigest(), "md5") for f in forms]
        + [(hashlib.sha256(f.encode()).hexdigest(), "sha256") for f in forms]
    )


class Blocklist:
    def __init__(self, entries: Iterable[tuple[str, str]] = (), rules: Iterable[Rule] = ()):
        self.entries = set(entries)
        self.rules = list(rules)
        self._compiled: list[tuple[Rule, re.Pattern]] = []
        for rule in self.rules:
            if rule.kind == "keyword":
                rx = re.compile(r"\b" + re.escape(rule.pattern) + r"\b", re.IGNORECASE)
            else:
                try:
                    rx = re.compile(rule.pattern, re.IGNORECASE)
                except re.error:
                    continue
            self._compiled.append((rule, rx))

    @property
    def empty(self) -> bool:
        return not self.entries and not self.rules

    def address_blocked(self, label: str) -> bool:
        if not self.entries:
            return False
        return any(key in self.entries for key in address_keys(label))

    def check_content(self, title: str, text: str) -> list[RuleHit]:
        if not self._compiled:
            return []
        haystack = f"{title}\n{text}"
        return [RuleHit(r.id, r.action, r.pattern) for r, rx in self._compiled if rx.search(haystack)]


async def load_blocklist(conn) -> Blocklist:
    entries = {(r["value"], r["algo"]) for r in await conn.fetch("SELECT value, algo FROM blocklist_entries")}
    rules = [
        Rule(r["id"], r["kind"], r["pattern"], r["action"])
        for r in await conn.fetch("SELECT id, kind, pattern, action FROM blocklist_rules ORDER BY id")
    ]
    return Blocklist(entries, rules)
