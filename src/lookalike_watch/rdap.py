"""RDAP lookups (the JSON successor of WHOIS) for registration date, registrar and abuse contact.

The registry server for a TLD comes from the IANA bootstrap file. Several TLDs relevant to Swiss
brands (.ch, .li, .de, .eu, .it, .io, .co at the time of writing) are not listed there, so for those
the registration date stays unknown and the finding says so.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass

import httpx

from .net import FetchError, HostRateLimiter, JsonCache, get_json

BOOTSTRAP_URL = "https://data.iana.org/rdap/dns.json"


@dataclass(slots=True)
class RdapInfo:
    domain: str
    available: bool  # False when no RDAP server is known for the TLD
    found: bool = False
    registered: str = ""  # ISO date of the "registration" event
    registrar: str = ""
    abuse_email: str = ""
    abuse_phone: str = ""
    statuses: tuple[str, ...] = ()
    source: str = ""
    error: str = ""

    def to_dict(self) -> dict:
        d = asdict(self)
        d["statuses"] = list(self.statuses)
        return d


def _vcard_field(entity: dict, name: str) -> str:
    vcard = entity.get("vcardArray")
    if not (isinstance(vcard, list) and len(vcard) == 2 and isinstance(vcard[1], list)):
        return ""
    for item in vcard[1]:
        if isinstance(item, list) and len(item) >= 4 and item[0] == name:
            value = item[3]
            if isinstance(value, list):
                value = " ".join(str(v) for v in value if v)
            return str(value).removeprefix("tel:").removeprefix("mailto:")
    return ""


def _walk_entities(entities: list) -> list[dict]:
    out: list[dict] = []
    for e in entities or []:
        if isinstance(e, dict):
            out.append(e)
            out.extend(_walk_entities(e.get("entities", [])))
    return out


def parse_rdap(domain: str, data: dict, source: str = "") -> RdapInfo:
    info = RdapInfo(domain=domain, available=True, found=True, source=source)
    for ev in data.get("events", []) or []:
        if ev.get("eventAction") == "registration" and ev.get("eventDate"):
            info.registered = str(ev["eventDate"])
    info.statuses = tuple(str(s) for s in data.get("status", []) or [])
    for e in _walk_entities(data.get("entities", [])):
        roles = e.get("roles", []) or []
        if "registrar" in roles and not info.registrar:
            info.registrar = _vcard_field(e, "fn") or str(e.get("handle", ""))
        if "abuse" in roles:
            info.abuse_email = info.abuse_email or _vcard_field(e, "email")
            info.abuse_phone = info.abuse_phone or _vcard_field(e, "tel")
    return info


class RdapClient:
    def __init__(
        self,
        client: httpx.AsyncClient,
        cache: JsonCache,
        limiter: HostRateLimiter,
        *,
        ttl: float = 24 * 3600,
        bootstrap_ttl: float = 7 * 24 * 3600,
        retries: int = 1,
        backoff: float = 3.0,
    ):
        self.client, self.cache, self.limiter = client, cache, limiter
        self.ttl, self.bootstrap_ttl, self.retries, self.backoff = ttl, bootstrap_ttl, retries, backoff
        self._servers: dict[str, str] | None = None
        self.failures: list[str] = []

    async def servers(self) -> dict[str, str]:
        if self._servers is None:
            data = self.cache.get("rdap", BOOTSTRAP_URL, self.bootstrap_ttl)
            if data is None:
                try:
                    data = await get_json(self.client, self.limiter, BOOTSTRAP_URL, retries=self.retries)
                except FetchError as e:
                    self.failures.append(f"bootstrap: {e}")
                    data = {"services": []}
                else:
                    self.cache.put("rdap", BOOTSTRAP_URL, data)
            mapping: dict[str, str] = {}
            for tlds, urls in (s[:2] for s in data.get("services", []) if len(s) >= 2):
                https = [u for u in urls if u.startswith("https://")] or urls
                for t in tlds:
                    mapping[t.lower()] = https[0].rstrip("/") + "/"
            self._servers = mapping
        return self._servers

    async def lookup(self, domain: str) -> RdapInfo:
        tld = domain.rsplit(".", 1)[-1].lower()
        base = (await self.servers()).get(tld)
        if base is None:
            return RdapInfo(domain=domain, available=False)
        url = f"{base}domain/{domain}"
        cached = self.cache.get("rdap", url, self.ttl)
        if cached is not None:
            return parse_rdap(domain, cached, url) if cached else RdapInfo(domain, available=True, source=url)
        try:
            data = await get_json(
                self.client, self.limiter, url, retries=self.retries, backoff=self.backoff, not_found_ok=True
            )
        except FetchError as e:
            self.failures.append(f"{domain}: {e}")
            return RdapInfo(domain=domain, available=True, source=url, error=str(e))
        self.cache.put("rdap", url, data or {})
        if not data:
            return RdapInfo(domain=domain, available=True, source=url)
        return parse_rdap(domain, data, url)
