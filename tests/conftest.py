from __future__ import annotations

import json
from pathlib import Path

import pytest

from lookalike_watch.dnscheck import Answer, Status

FIXTURES = Path(__file__).parent / "fixtures"


def load(name: str):
    return json.loads((FIXTURES / name).read_text())


class FakeResolver:
    """Answers from a dict {domain: {rdtype: [records]}}; unknown domains are NXDOMAIN."""

    def __init__(self, zones: dict[str, dict[str, list[str]]], errors: set[str] | None = None):
        self.zones = zones
        self.errors = errors or set()
        self.queries: list[tuple[str, str]] = []
        self.in_flight = 0
        self.max_in_flight = 0

    async def query(self, name: str, rdtype: str) -> Answer:
        import asyncio

        self.queries.append((name, rdtype))
        self.in_flight += 1
        self.max_in_flight = max(self.max_in_flight, self.in_flight)
        try:
            await asyncio.sleep(0)
            if name in self.errors:
                return Answer(Status.ERROR, error="Timeout")
            zone = self.zones.get(name)
            if zone is None:
                return Answer(Status.NXDOMAIN)
            recs = zone.get(rdtype)
            if not recs:
                return Answer(Status.NOANSWER)
            return Answer(Status.OK, tuple(sorted(recs)))
        finally:
            self.in_flight -= 1


@pytest.fixture
def fake_zones() -> dict[str, dict[str, list[str]]]:
    return {
        # payment-word look-alike, mail-capable, brand new certificate (see crtsh_brand.json)
        "example-rechnung.ch": {
            "NS": ["ns1.cheap-host.test"],
            "A": ["203.0.113.10"],
            "MX": ["10 mx.cheap-host.test"],
            "TXT": ["v=spf1 include:cheap-host.test ~all"],
        },
        # typo, old, parked
        "exampel.ch": {"NS": ["ns1.sedoparking.com", "ns2.sedoparking.com"], "A": ["198.51.100.7"]},
        # TLD swap with RDAP data (see rdap_domain.json, served for example-invoice.com)
        "example.com": {"NS": ["a.iana-servers.net"], "A": ["192.0.2.1"], "MX": ["0 ."]},
        "example-invoice.com": {"NS": ["ns1.cheap-host.test"], "MX": ["10 mx.cheap-host.test"]},
        # found only through CT
        "example-portal-login.com": {"NS": ["ns1.cheap-host.test"], "A": ["203.0.113.11"]},
        # the brand's own domain and an owned defensive registration
        "example.ch": {"NS": ["ns1.brand.test"], "A": ["192.0.2.50"], "MX": ["10 mail.brand.test"]},
        "example.li": {"NS": ["ns1.brand.test"], "A": ["192.0.2.50"]},
    }


def crtsh_emulator(rows: list[dict]):
    """Mimics crt.sh identity matching: exact name, '%.domain' (subdomains) and '%text%' (substring)."""
    import httpx

    def handler(request: httpx.Request) -> httpx.Response:
        q = request.url.params["q"].lower()

        def names(r: dict) -> set[str]:
            return {n.lower() for n in r["name_value"].splitlines()} | {r["common_name"].lower()}

        if q.startswith("%.") and not q.endswith("%"):
            hit = [r for r in rows if any(n.endswith(q[1:]) for n in names(r))]
        elif q.startswith("%") and q.endswith("%"):
            hit = [r for r in rows if any(q.strip("%") in n for n in names(r))]
        else:
            hit = [r for r in rows if q in names(r)]
        return httpx.Response(200, json=hit)

    return handler
