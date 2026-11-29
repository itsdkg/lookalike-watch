"""Certificate-transparency search through crt.sh's public JSON endpoint.

crt.sh is a free community service run by Sectigo. It is often slow and sometimes returns 502/503,
so requests are spaced out (default one every 3 s), retried with backoff and cached on disk.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass
from datetime import UTC, datetime

import httpx

from .net import FetchError, HostRateLimiter, JsonCache, get_json

CRTSH_URL = "https://crt.sh/"


@dataclass(frozen=True, slots=True)
class Certificate:
    crtsh_id: int
    serial: str
    issuer: str
    names: tuple[str, ...]
    not_before: str  # ISO 8601, UTC
    not_after: str

    @property
    def not_before_dt(self) -> datetime | None:
        return parse_ts(self.not_before)

    def to_dict(self) -> dict:
        d = asdict(self)
        d["names"] = list(self.names)
        return d


def parse_ts(value: str | None) -> datetime | None:
    if not value:
        return None
    try:
        dt = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    return dt if dt.tzinfo else dt.replace(tzinfo=UTC)


def _issuer_cn(issuer: str) -> str:
    for part in issuer.split(","):
        k, _, v = part.strip().partition("=")
        if k == "CN":
            return v
    return issuer


def parse_crtsh(rows: list[dict]) -> list[Certificate]:
    """Normalise crt.sh rows; precertificate + certificate pairs are merged by serial number."""
    by_serial: dict[str, Certificate] = {}
    for row in rows or []:
        serial = str(row.get("serial_number") or row.get("id"))
        names = {n.strip().lower() for n in str(row.get("name_value", "")).splitlines() if n.strip()}
        if row.get("common_name"):
            names.add(str(row["common_name"]).strip().lower())
        cert = Certificate(
            crtsh_id=int(row.get("id") or 0),
            serial=serial,
            issuer=_issuer_cn(str(row.get("issuer_name", ""))),
            names=tuple(sorted(names)),
            not_before=str(row.get("not_before") or ""),
            not_after=str(row.get("not_after") or ""),
        )
        prev = by_serial.get(serial)
        if prev is None or cert.crtsh_id < prev.crtsh_id:
            by_serial[serial] = cert
    return sorted(by_serial.values(), key=lambda c: c.not_before, reverse=True)


class CrtShClient:
    def __init__(
        self,
        client: httpx.AsyncClient,
        cache: JsonCache,
        limiter: HostRateLimiter,
        *,
        ttl: float = 12 * 3600,
        retries: int = 2,
        backoff: float = 5.0,
    ):
        self.client, self.cache, self.limiter = client, cache, limiter
        self.ttl, self.retries, self.backoff = ttl, retries, backoff
        self.requests_made = 0
        self.failures: list[str] = []

    async def search(self, query: str) -> list[Certificate] | None:
        """Certificates whose identity matches ``query`` (``%`` is the crt.sh wildcard).

        Returns ``None`` (and records the failure) when crt.sh stays unavailable.
        """
        rows = self.cache.get("crtsh", query, self.ttl)
        if rows is None:
            self.requests_made += 1
            try:
                rows = await get_json(
                    self.client,
                    self.limiter,
                    CRTSH_URL,
                    params={"q": query, "output": "json"},
                    retries=self.retries,
                    backoff=self.backoff,
                )
            except FetchError as e:
                self.failures.append(f"{query}: {e}")
                return None
            self.cache.put("crtsh", query, rows or [])
        return parse_crtsh(rows or [])

    async def for_domain(self, domain: str) -> list[Certificate] | None:
        """Certificates for the domain itself and its subdomains (exact + ``%.domain`` queries).

        A leading ``%`` without the dot is not indexed by crt.sh and tends to time out, so it is avoided.
        """
        exact = await self.search(domain)
        subs = await self.search(f"%.{domain}")
        if exact is None and subs is None:
            return None
        return merge(exact or [], subs or [])


def merge(*lists: list[Certificate]) -> list[Certificate]:
    by_serial: dict[str, Certificate] = {}
    for certs in lists:
        for c in certs:
            by_serial.setdefault(c.serial, c)
    return sorted(by_serial.values(), key=lambda c: c.not_before, reverse=True)


CERTSPOTTER_URL = "https://api.certspotter.com/v1/issuances"


def parse_certspotter(rows: list[dict]) -> list[Certificate]:
    out = []
    for row in rows or []:
        issuer = row.get("issuer") or {}
        out.append(
            Certificate(
                crtsh_id=0,
                serial=str(row.get("cert_sha256") or row.get("tbs_sha256") or row.get("id")),
                issuer=_issuer_cn(str(issuer.get("name", ""))) if isinstance(issuer, dict) else "",
                names=tuple(sorted({str(n).lower() for n in row.get("dns_names", []) or []})),
                not_before=str(row.get("not_before") or "").replace("Z", ""),
                not_after=str(row.get("not_after") or "").replace("Z", ""),
            )
        )
    return sorted(out, key=lambda c: c.not_before, reverse=True)


class CertSpotterClient:
    """Optional second CT source (SSLMate Cert Spotter API). Works without a key at a low hourly
    quota; set CERTSPOTTER_API_KEY for more. It has no substring search, only per-domain lookups."""

    def __init__(
        self,
        client: httpx.AsyncClient,
        cache: JsonCache,
        limiter: HostRateLimiter,
        *,
        api_key: str = "",
        ttl: float = 12 * 3600,
        retries: int = 1,
        backoff: float = 5.0,
    ):
        self.client, self.cache, self.limiter = client, cache, limiter
        self.api_key, self.ttl, self.retries, self.backoff = api_key, ttl, retries, backoff
        self.requests_made = 0
        self.failures: list[str] = []

    async def for_domain(self, domain: str) -> list[Certificate] | None:
        rows = self.cache.get("certspotter", domain, self.ttl)
        if rows is None:
            self.requests_made += 1
            params = {"domain": domain, "include_subdomains": "true", "expand": ["dns_names", "issuer"]}
            headers = {"Authorization": f"Bearer {self.api_key}"} if self.api_key else None
            try:
                rows = await get_json(
                    self.client, self.limiter, CERTSPOTTER_URL, params=params, headers=headers,
                    retries=self.retries, backoff=self.backoff,
                )  # fmt: skip
            except FetchError as e:
                self.failures.append(f"{domain}: {e}")
                return None
            self.cache.put("certspotter", domain, rows or [])
        return parse_certspotter(rows or [])


_TWO_PART_SECOND_LEVELS = frozenset({"co", "com", "net", "org", "ac", "gov", "edu", "ltd", "plc", "me"})


def registrable_domain(name: str) -> str:
    """Best-effort registrable domain of a certificate name (no public-suffix list bundled)."""
    parts = name.lower().lstrip("*.").rstrip(".").split(".")
    if len(parts) >= 3 and len(parts[-1]) == 2 and parts[-2] in _TWO_PART_SECOND_LEVELS:
        return ".".join(parts[-3:])
    return ".".join(parts[-2:])


def group_by_domain(certs: list[Certificate]) -> dict[str, list[Certificate]]:
    out: dict[str, list[Certificate]] = {}
    for c in certs:
        for d in {registrable_domain(n) for n in c.names}:
            out.setdefault(d, []).append(c)
    return out
