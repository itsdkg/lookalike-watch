"""The scan pipeline: generate, resolve, enrich with CT and RDAP, score."""

from __future__ import annotations

import asyncio
import os
import sys
from collections.abc import Callable, Iterable
from dataclasses import asdict, dataclass, field
from datetime import UTC, datetime
from pathlib import Path

import httpx

from . import __version__
from .ct import Certificate, CertSpotterClient, CrtShClient, group_by_domain, merge, parse_ts
from .dnscheck import DnsResult, Resolver, check_many, looks_parked
from .generator import DEFAULT_TLDS, DEFAULT_WORDS, Candidate, generate, parse_domain, to_ascii
from .httpprobe import HeadResult, head, make_head_client
from .net import HostRateLimiter, JsonCache, make_client
from .rdap import RdapClient, RdapInfo
from .scoring import Signals, defensive_suggestions, score


@dataclass(slots=True)
class Finding:
    domain: str
    display: str
    kind: str
    word: str
    points: int
    level: str
    flags: list[str]
    reasons: list[str]
    actions: list[str]
    a: list[str] = field(default_factory=list)
    aaaa: list[str] = field(default_factory=list)
    mx: list[str] = field(default_factory=list)
    ns: list[str] = field(default_factory=list)
    spf: str = ""
    cert_count: int = 0
    newest_cert: str = ""
    first_cert: str = ""
    certs: list[dict] = field(default_factory=list)
    registered_on: str = ""
    registrar: str = ""
    abuse_email: str = ""
    rdap_source: str = ""
    http: dict | None = None
    change: str = ""  # watch mode: "new", "escalated: +mx", or "" when already known

    def to_dict(self) -> dict:
        return asdict(self)

    @classmethod
    def from_dict(cls, d: dict) -> Finding:
        names = set(cls.__dataclass_fields__)
        return cls(**{k: v for k, v in d.items() if k in names})


@dataclass(slots=True)
class ScanOptions:
    tlds: tuple[str, ...] = DEFAULT_TLDS
    words: tuple[str, ...] = DEFAULT_WORDS
    kinds: tuple[str, ...] | None = None
    owned: tuple[str, ...] = ()
    concurrency: int = 32
    use_ct: bool = True
    use_certspotter: bool = False  # optional second CT source, per-domain only
    ct_brand_search: bool = True
    ct_limit: int = 40
    use_rdap: bool = True
    http_head: bool = False  # off by default: the only direct contact with found domains
    cert_days: int = 30
    registration_days: int = 90


@dataclass(slots=True)
class ScanResult:
    brand: str
    started_at: str
    finished_at: str
    tool_version: str
    candidates: int
    registered: int
    findings: list[Finding]
    defensive: list[dict]
    sources: dict[str, str]
    notes: list[str]
    options: dict

    def to_dict(self) -> dict:
        d = asdict(self)
        d["findings"] = [f.to_dict() for f in self.findings]
        return d


def _log(msg: str) -> None:
    print(msg, file=sys.stderr, flush=True)


def _is_brand_or_owned(domain: str, brand_domain: str, owned: set[str]) -> bool:
    return any(domain == d or domain.endswith("." + d) for d in {brand_domain, *owned})


async def run_scan(
    domain: str,
    options: ScanOptions,
    *,
    resolver: Resolver,
    cache_dir: Path | None,
    http_client: httpx.AsyncClient | None = None,
    head_client: httpx.AsyncClient | None = None,
    now: datetime | None = None,
    log: Callable[[str], None] = _log,
    crtsh_interval: float = 3.0,
    rdap_interval: float = 1.0,
    backoff: float = 5.0,
) -> ScanResult:
    started = datetime.now(UTC)
    now = now or started
    brand = parse_domain(domain)
    brand_ascii = to_ascii(brand.domain) or brand.domain
    owned = {to_ascii(o.lower().strip()) or o for o in options.owned if o.strip()}
    notes: list[str] = []
    sources: dict[str, str] = {}

    candidates = [
        c
        for c in generate(brand.domain, tlds=options.tlds, words=options.words, kinds=options.kinds)
        if not _is_brand_or_owned(c.domain, brand_ascii, owned)
    ]
    by_domain: dict[str, Candidate] = {c.domain: c for c in candidates}
    log(
        f"[lookalike-watch] {len(candidates)} candidates for {brand.domain}; "
        f"resolving with concurrency {options.concurrency}"
    )

    def progress(done: int, total: int) -> None:
        if done == total or done % 100 == 0:
            log(f"  dns {done}/{total}")

    dns_results: dict[str, DnsResult] = await check_many(
        resolver, by_domain, concurrency=options.concurrency, progress=progress
    )
    errors = sum(1 for r in dns_results.values() if r.error)
    sources["dns"] = f"{len(dns_results)} names looked up, {errors} errors/timeouts"
    if errors:
        notes.append(f"{errors} DNS lookups ended in SERVFAIL or timeout; those names are treated as unregistered.")

    own_client = http_client is None
    client = http_client or make_client(timeout=90.0)
    limiter = HostRateLimiter(default_interval=rdap_interval, per_host={"crt.sh": crtsh_interval})
    cache = JsonCache(cache_dir)
    certs_by_domain: dict[str, list[Certificate]] = {}
    rdap_by_domain: dict[str, RdapInfo] = {}
    head_by_domain: dict[str, HeadResult] = {}

    try:
        if options.use_ct:
            ct = CrtShClient(client, cache, limiter, backoff=backoff)
            brand_covered: set[str] = set()
            # Health check: the brand's own domain almost always has certificates. An empty answer means
            # crt.sh is lagging or degraded, so empty results for look-alikes cannot be trusted either.
            own = await ct.for_domain(brand_ascii)
            crtsh_suspect = own is not None and not own
            if crtsh_suspect:
                notes.append(
                    f"crt.sh returned no certificates even for {brand_ascii} itself; its data looked incomplete "
                    "during this run, so 'no certificate' below means 'unknown'."
                )
            if options.ct_brand_search and len(brand.label) >= 4:
                ascii_label = (to_ascii(brand.label) or brand.label).lower()
                log(f"[lookalike-watch] crt.sh: certificates for any name containing '{ascii_label}'")
                brand_certs = await ct.search(f"%{ascii_label}%")
                if brand_certs is not None:
                    grouped = group_by_domain(brand_certs)
                    for d, cs in grouped.items():
                        if _is_brand_or_owned(d, brand_ascii, owned):
                            continue
                        certs_by_domain[d] = cs
                        if d not in by_domain and ascii_label in d:
                            by_domain[d] = Candidate(domain=d, kind="ct-discovered")
                    if brand_certs or not crtsh_suspect:
                        brand_covered = {d for d in by_domain if ascii_label in d}
                    extra = [d for d in by_domain if d not in dns_results]
                    if extra:
                        log(f"  crt.sh found {len(extra)} extra names containing the brand; resolving them")
                        dns_results.update(await check_many(resolver, extra, concurrency=options.concurrency))
            elif options.ct_brand_search:
                notes.append("Brand label shorter than 4 characters: the brand-wide crt.sh search was skipped.")
            registered_now = [d for d, r in dns_results.items() if r.registered]
            todo = [d for d in registered_now if d not in brand_covered]
            if len(todo) > options.ct_limit:
                notes.append(
                    f"crt.sh was asked about {options.ct_limit} of {len(todo)} registered names "
                    "(--ct-limit); the rest have no certificate data."
                )
                todo = todo[: options.ct_limit]
            for i, d in enumerate(todo, 1):
                log(f"  crt.sh {i}/{len(todo)}: {d}")
                res = await ct.for_domain(d)
                if res is not None:
                    certs_by_domain[d] = merge(certs_by_domain.get(d, []), res)
            sources["crt.sh"] = (
                f"{ct.requests_made} new requests (others answered from cache), {len(ct.failures)} failed"
            )
            if ct.failures:
                notes.append(
                    "crt.sh did not answer for: "
                    + "; ".join(ct.failures[:5])
                    + (" ..." if len(ct.failures) > 5 else "")
                    + ". Certificate data is incomplete for this run."
                )
            if options.use_certspotter:
                cs_client = CertSpotterClient(
                    client, cache, limiter, api_key=os.environ.get("CERTSPOTTER_API_KEY", ""), backoff=backoff
                )
                cs_todo = registered_now[: options.ct_limit]
                log(f"[lookalike-watch] Cert Spotter for {len(cs_todo)} registered names")
                for d in cs_todo:
                    res = await cs_client.for_domain(d)
                    if res is not None:
                        certs_by_domain[d] = merge(certs_by_domain.get(d, []), res)
                sources["certspotter"] = (
                    f"{cs_client.requests_made} new requests (others answered from cache), "
                    f"{len(cs_client.failures)} failed"
                )
                if cs_client.failures:
                    notes.append("Cert Spotter did not answer for: " + "; ".join(cs_client.failures[:5]) + ".")
        else:
            sources["crt.sh"] = "disabled"

        registered = [d for d, r in dns_results.items() if r.registered]
        if options.use_rdap and registered:
            rdap = RdapClient(client, cache, limiter, backoff=backoff)
            log(f"[lookalike-watch] RDAP for {len(registered)} registered names")
            infos = await asyncio.gather(*(rdap.lookup(d) for d in registered))
            rdap_by_domain = {i.domain: i for i in infos}
            no_rdap = sorted({d.rsplit(".", 1)[-1] for d, i in rdap_by_domain.items() if not i.available})
            sources["rdap"] = f"{sum(1 for i in infos if i.found)} records found, {len(rdap.failures)} failed"
            if no_rdap:
                notes.append(
                    f"No RDAP server in the IANA bootstrap for: .{', .'.join(no_rdap)} (registration date unknown)."
                )
        elif not options.use_rdap:
            sources["rdap"] = "disabled"

        if options.http_head and registered:
            own_head = head_client is None
            hc = head_client or make_head_client()
            try:
                targets = [d for d in registered if dns_results[d].has_address]
                log(f"[lookalike-watch] HTTP HEAD (opt-in) for {len(targets)} names")
                sem = asyncio.Semaphore(8)

                async def one(d: str) -> HeadResult:
                    async with sem:
                        return await head(hc, d)

                head_by_domain = {r.domain: r for r in await asyncio.gather(*(one(d) for d in targets))}
                sources["http-head"] = f"{len(targets)} HEAD requests"
            finally:
                if own_head:
                    await hc.aclose()
    finally:
        if own_client:
            await client.aclose()

    errors = sum(1 for r in dns_results.values() if r.error)
    sources["dns"] = f"{len(dns_results)} names looked up, {errors} errors/timeouts"
    findings: list[Finding] = []
    for d, r in dns_results.items():
        if not r.registered:
            continue
        cand = by_domain[d]
        certs = certs_by_domain.get(d, [])
        dates = [c.not_before_dt for c in certs if c.not_before_dt]
        newest, first = max(dates, default=None), min(dates, default=None)
        info = rdap_by_domain.get(d)
        hr = head_by_domain.get(d)
        sig = Signals(
            candidate=cand,
            has_mx=r.has_mx,
            has_spf=bool(r.spf),
            has_address=r.has_address,
            parked=looks_parked(r),
            first_cert=first,
            cert_count=len(certs),
            registered_on=parse_ts(info.registered) if info else None,
            rdap_available=bool(info and info.available),
            registrar=info.registrar if info else "",
            abuse_email=info.abuse_email if info else "",
            http_status=hr.status if hr else None,
            http_location=hr.location if hr else "",
        )
        sc = score(sig, now=now, cert_days=options.cert_days, registration_days=options.registration_days)
        findings.append(
            Finding(
                domain=d,
                display=cand.display,
                kind=cand.kind,
                word=cand.word,
                points=sc.points,
                level=sc.level,
                flags=sc.flags,
                reasons=sc.reasons,
                actions=sc.actions,
                a=r.a,
                aaaa=r.aaaa,
                mx=r.mx,
                ns=r.ns,
                spf=r.spf,
                cert_count=len(certs),
                newest_cert=newest.isoformat() if newest else "",
                first_cert=first.isoformat() if first else "",
                certs=[c.to_dict() for c in certs[:5]],
                registered_on=info.registered if info else "",
                registrar=info.registrar if info else "",
                abuse_email=info.abuse_email if info else "",
                rdap_source=info.source if info else "",
                http=hr.to_dict() if hr else None,
            )
        )
    findings.sort(key=lambda f: (-f.points, f.domain))
    registered_set = {f.domain for f in findings}
    defensive = [
        {"domain": c.domain, "display": c.display, "kind": c.kind}
        for c in defensive_suggestions(candidates, registered_set)
    ]
    opts = asdict(options)
    return ScanResult(
        brand=brand.domain,
        started_at=started.isoformat(timespec="seconds"),
        finished_at=datetime.now(UTC).isoformat(timespec="seconds"),
        tool_version=__version__,
        candidates=len(by_domain),
        registered=len(findings),
        findings=findings,
        defensive=defensive,
        sources=sources,
        notes=notes,
        options=opts,
    )


def owned_from(values: Iterable[str]) -> tuple[str, ...]:
    """Accepts comma-separated values and @file references (one domain per line, # comments)."""
    out: list[str] = []
    for v in values:
        if v.startswith("@"):
            for line in Path(v[1:]).read_text().splitlines():
                line = line.split("#", 1)[0].strip()
                if line:
                    out.append(line)
        else:
            out.extend(x.strip() for x in v.split(",") if x.strip())
    return tuple(out)
