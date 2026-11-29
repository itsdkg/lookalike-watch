"""Render the README sample report from fictional fixture data (no network).

The brand "examplebrand.ch" and every look-alike below are invented; DNS, crt.sh and RDAP answers
are served from memory through the same code path a real scan uses.

    uv run python scripts/demo_report.py docs/sample-report.html
"""

from __future__ import annotations

import asyncio
import sys
from datetime import UTC, datetime
from pathlib import Path

import httpx

from lookalike_watch.dnscheck import Answer, Status
from lookalike_watch.rdap import BOOTSTRAP_URL
from lookalike_watch.report import console, to_html
from lookalike_watch.scan import ScanOptions, run_scan

NOW = datetime(2026, 11, 29, 9, 0, tzinfo=UTC)
HOST = ["ns1.hosting.example", "ns2.hosting.example"]
MX = ["10 mx.hosting.example"]
SPF = ["v=spf1 include:hosting.example ~all"]

ZONES: dict[str, dict[str, list[str]]] = {
    "examplebrand.ch": {"NS": ["ns1.brand.example"], "A": ["192.0.2.10"], "MX": ["10 mail.brand.example"]},
    # fresh payment-word look-alike that can send and receive mail
    "examplebrand-rechnung.ch": {"NS": HOST, "A": ["203.0.113.21"], "MX": MX, "TXT": SPF},
    # ASCII homoglyph (l -> 1) with mail
    "examp1ebrand.ch": {"NS": HOST, "A": ["203.0.113.22"], "MX": MX, "TXT": SPF},
    # country word on .com, mail only
    "examplebrand-switzerland.com": {"NS": HOST, "MX": MX},
    # subdomain-as-domain, parked
    "examplebrand-ch.com": {"NS": ["ns1.sedoparking.com", "ns2.sedoparking.com"], "A": ["198.51.100.7"]},
    # old TLD swap owned by someone else, web only
    "examplebrand.net": {"NS": HOST, "A": ["198.51.100.30"]},
    # typo, dormant
    "exampelbrand.ch": {"NS": HOST},
    # only visible in certificate transparency
    "examplebrand-portal.ch": {"NS": HOST, "A": ["203.0.113.23"]},
}


def _cert(cid: int, names: list[str], not_before: str) -> dict:
    return {
        "id": cid,
        "serial_number": f"{cid:x}",
        "issuer_name": "C=US, O=Example CA, CN=Example Issuing CA 1",
        "common_name": names[0],
        "name_value": "\n".join(names),
        "not_before": not_before,
        "not_after": "2027-02-25T00:00:00",
    }


CERTS = [
    _cert(101, ["examplebrand.ch", "www.examplebrand.ch"], "2026-10-01T00:00:00"),
    _cert(102, ["examplebrand-rechnung.ch", "www.examplebrand-rechnung.ch"], "2026-11-24T08:00:00"),
    _cert(103, ["examplebrand-portal.ch"], "2026-11-26T08:00:00"),
    _cert(104, ["examp1ebrand.ch"], "2026-11-20T08:00:00"),
    _cert(105, ["examplebrand.net"], "2019-04-02T00:00:00"),
]

RDAP = {
    "examplebrand-switzerland.com": {
        "events": [{"eventAction": "registration", "eventDate": "2026-11-18T10:00:00Z"}],
        "entities": [
            {
                "roles": ["registrar"],
                "vcardArray": ["vcard", [["fn", {}, "text", "Example Registrar Inc."]]],
                "entities": [
                    {"roles": ["abuse"], "vcardArray": ["vcard", [["email", {}, "text", "abuse@registrar.example"]]]}
                ],
            }
        ],
    },
    "examplebrand.net": {"events": [{"eventAction": "registration", "eventDate": "2009-06-01T00:00:00Z"}]},
}


class FixtureResolver:
    async def query(self, name: str, rdtype: str) -> Answer:
        zone = ZONES.get(name)
        if zone is None:
            return Answer(Status.NXDOMAIN)
        recs = zone.get(rdtype)
        return Answer(Status.OK, tuple(recs)) if recs else Answer(Status.NOANSWER)


def _names(row: dict) -> set[str]:
    return set(row["name_value"].split("\n"))


def handler(request: httpx.Request) -> httpx.Response:
    url = str(request.url)
    if request.url.host == "crt.sh":
        q = request.url.params["q"]
        if q.startswith("%.") and not q.endswith("%"):
            rows = [r for r in CERTS if any(n.endswith(q[1:]) for n in _names(r))]
        elif q.startswith("%") and q.endswith("%"):
            rows = [r for r in CERTS if any(q.strip("%") in n for n in _names(r))]
        else:
            rows = [r for r in CERTS if q in _names(r)]
        return httpx.Response(200, json=rows)
    if url == BOOTSTRAP_URL:
        return httpx.Response(200, json={"services": [[["com", "net"], ["https://rdap.registry.example/"]]]})
    if request.url.host == "rdap.registry.example":
        data = RDAP.get(url.rsplit("/", 1)[-1])
        return httpx.Response(200, json=data) if data else httpx.Response(404)
    return httpx.Response(404)


async def main(out: Path) -> None:
    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        result = await run_scan(
            "examplebrand.ch",
            ScanOptions(),
            resolver=FixtureResolver(),
            cache_dir=None,
            http_client=client,
            now=NOW,
            log=lambda _m: None,
            crtsh_interval=0.0,
            rdap_interval=0.0,
            backoff=0.0,
        )
    result.started_at = result.finished_at = NOW.isoformat(timespec="seconds")
    result.notes.insert(0, "Demo data: examplebrand.ch and all look-alikes are fictional fixtures.")
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(to_html(result, result.findings), encoding="utf-8")
    print(console(result, result.findings))
    print(f"wrote {out}", file=sys.stderr)


if __name__ == "__main__":
    asyncio.run(main(Path(sys.argv[1] if len(sys.argv) > 1 else "docs/sample-report.html")))
