"""DNS lookups (A/AAAA/MX/NS/TXT) with bounded concurrency and timeouts.

Only the public DNS is asked. The found domain's own servers are contacted only in the sense that
any recursive resolver contacts authoritative name servers; nothing else is sent to the domain.
"""

from __future__ import annotations

import asyncio
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from enum import StrEnum
from typing import Protocol

import dns.asyncresolver
import dns.exception
import dns.rdatatype
import dns.resolver


class Status(StrEnum):
    OK = "ok"
    NXDOMAIN = "nxdomain"
    NOANSWER = "noanswer"
    ERROR = "error"


@dataclass(frozen=True, slots=True)
class Answer:
    status: Status
    records: tuple[str, ...] = ()
    error: str = ""


class Resolver(Protocol):
    async def query(self, name: str, rdtype: str) -> Answer: ...


class DnsPythonResolver:
    """dnspython-backed resolver. ``nameservers`` overrides the system configuration."""

    def __init__(self, nameservers: Iterable[str] | None = None, timeout: float = 3.0, lifetime: float = 6.0):
        self._r = dns.asyncresolver.Resolver(configure=nameservers is None)
        if nameservers is not None:
            self._r.nameservers = list(nameservers)
        self._r.timeout = timeout
        self._r.lifetime = lifetime

    async def query(self, name: str, rdtype: str) -> Answer:
        try:
            ans = await self._r.resolve(name, rdtype, raise_on_no_answer=True)
        except dns.resolver.NXDOMAIN:
            return Answer(Status.NXDOMAIN)
        except dns.resolver.NoAnswer:
            return Answer(Status.NOANSWER)
        except (dns.resolver.NoNameservers, dns.exception.Timeout, dns.resolver.LifetimeTimeout) as e:
            return Answer(Status.ERROR, error=type(e).__name__)
        except dns.exception.DNSException as e:
            return Answer(Status.ERROR, error=type(e).__name__)
        records = []
        for rr in ans:
            if rdtype == "MX":
                records.append(f"{rr.preference} {rr.exchange.to_text().rstrip('.').lower()}")
            elif rdtype == "NS":
                records.append(rr.target.to_text().rstrip(".").lower())
            elif rdtype == "TXT":
                records.append(b"".join(rr.strings).decode("utf-8", "replace"))
            else:
                records.append(rr.to_text())
        return Answer(Status.OK, tuple(sorted(records)))


@dataclass(slots=True)
class DnsResult:
    domain: str
    registered: bool = False
    a: list[str] = field(default_factory=list)
    aaaa: list[str] = field(default_factory=list)
    mx: list[str] = field(default_factory=list)
    ns: list[str] = field(default_factory=list)
    spf: str = ""
    error: str = ""

    @property
    def has_mx(self) -> bool:
        # RFC 7505 "null MX" (preference 0, exchange ".") means "accepts no mail".
        return any(m.partition(" ")[2] not in ("", ".") for m in self.mx)

    @property
    def has_address(self) -> bool:
        return bool(self.a or self.aaaa)


async def check_domain(resolver: Resolver, domain: str) -> DnsResult:
    """NS first: an NXDOMAIN there means the name is not delegated, so the other lookups are skipped."""
    res = DnsResult(domain=domain)
    ns = await resolver.query(domain, "NS")
    if ns.status is Status.NXDOMAIN:
        return res
    if ns.status is Status.ERROR:
        # SERVFAIL/timeout: try A once before giving up, some broken delegations still answer.
        a = await resolver.query(domain, "A")
        if a.status in (Status.NXDOMAIN, Status.ERROR):
            res.error = ns.error or a.error
            return res
    res.registered = True
    res.ns = list(ns.records)
    a, aaaa, mx, txt = await asyncio.gather(
        resolver.query(domain, "A"),
        resolver.query(domain, "AAAA"),
        resolver.query(domain, "MX"),
        resolver.query(domain, "TXT"),
    )
    res.a, res.aaaa, res.mx = list(a.records), list(aaaa.records), list(mx.records)
    res.spf = next((t for t in txt.records if t.lower().startswith("v=spf1")), "")
    return res


async def check_many(
    resolver: Resolver,
    domains: Iterable[str],
    *,
    concurrency: int = 32,
    progress: Callable[[int, int], None] | None = None,
) -> dict[str, DnsResult]:
    items = list(dict.fromkeys(domains))
    sem = asyncio.Semaphore(max(1, concurrency))
    done = 0
    out: dict[str, DnsResult] = {}

    async def one(d: str) -> None:
        nonlocal done
        async with sem:
            out[d] = await check_domain(resolver, d)
        done += 1
        if progress:
            progress(done, len(items))

    await asyncio.gather(*(one(d) for d in items))
    return out


#: Name-server and MX fragments of well-known domain parking / for-sale services.
#: Deliberately short: a false "parked" label would lower a score, so only clear markers are listed.
PARKING_NS_MARKERS: tuple[str, ...] = (
    "sedoparking.com", "parkingcrew.net", "bodis.com", "above.com", "parklogic.com",
    "dan.com", "afternic.com", "hugedomains.com", "parking",
)  # fmt: skip


def looks_parked(dns_result: DnsResult) -> bool:
    """Heuristic from DNS only: name servers or MX of a known parking/for-sale service."""
    hosts = [*dns_result.ns, *(m.split(" ", 1)[-1] for m in dns_result.mx)]
    return any(marker in h for h in hosts for marker in PARKING_NS_MARKERS)
