import hashlib
import time
from dataclasses import dataclass

from torsearch.config import split_csv


@dataclass
class TorEndpoint:
    name: str
    host: str
    port: int
    consecutive_failures: int = 0
    cooldown_until: float = 0.0

    def healthy(self, now: float) -> bool:
        return now >= self.cooldown_until


class TorPool:
    """Tor SOCKS endpoints. The same key maps to the same healthy endpoint."""

    FAILURE_LIMIT = 5
    COOLDOWN = 60.0

    def __init__(self, endpoints: list[TorEndpoint], clock=time.monotonic):
        if not endpoints:
            raise ValueError("at least one Tor endpoint is required")
        self.endpoints = endpoints
        self.clock = clock

    @classmethod
    def from_setting(cls, value: str) -> "TorPool":
        eps = []
        for item in split_csv(value):
            host, _, port = item.partition(":")
            eps.append(TorEndpoint(name=host, host=host, port=int(port or 9050)))
        if not eps:
            raise ValueError("TOR_INSTANCES is empty")
        return cls(eps)

    def pick(self, key: str, exclude: frozenset[str] = frozenset()) -> TorEndpoint:
        now = self.clock()
        candidates = (
            [e for e in self.endpoints if e.name not in exclude and e.healthy(now)]
            or [e for e in self.endpoints if e.name not in exclude]
            or self.endpoints
        )
        idx = int.from_bytes(hashlib.sha1(key.encode()).digest()[:4], "big") % len(candidates)
        return candidates[idx]

    def report(self, ep: TorEndpoint, tor_ok: bool) -> None:
        if tor_ok:
            ep.consecutive_failures = 0
            return
        ep.consecutive_failures += 1
        if ep.consecutive_failures >= self.FAILURE_LIMIT:
            ep.cooldown_until = self.clock() + self.COOLDOWN
            ep.consecutive_failures = 0

    @staticmethod
    def proxy_url(ep: TorEndpoint, isolation_key: str) -> str:
        # IsolateSOCKSAuth: a distinct username gets a distinct circuit.
        user = hashlib.sha1(isolation_key.encode()).hexdigest()[:16]
        return f"socks5://{user}:x@{ep.host}:{ep.port}"
