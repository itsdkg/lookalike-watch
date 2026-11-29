"""DNS, crt.sh and RDAP clients against mocked responses (no network)."""

from __future__ import annotations

import httpx
import pytest
import respx

from lookalike_watch.ct import CrtShClient, group_by_domain, parse_crtsh, registrable_domain
from lookalike_watch.dnscheck import DnsResult, check_domain, check_many, looks_parked
from lookalike_watch.net import USER_AGENT, HostRateLimiter, JsonCache
from lookalike_watch.rdap import BOOTSTRAP_URL, RdapClient

from .conftest import FakeResolver, crtsh_emulator, load

# ------------------------------------------------------------------------------------------ DNS


async def test_unregistered_name_costs_one_query(fake_zones):
    r = FakeResolver(fake_zones)
    res = await check_domain(r, "nothing-here.ch")
    assert not res.registered
    assert r.queries == [("nothing-here.ch", "NS")]


async def test_registered_name_collects_records(fake_zones):
    res = await check_domain(FakeResolver(fake_zones), "example-rechnung.ch")
    assert res.registered and res.has_mx and res.has_address
    assert res.spf.startswith("v=spf1")
    assert res.ns == ["ns1.cheap-host.test"]


async def test_null_mx_is_not_mail_capable(fake_zones):
    res = await check_domain(FakeResolver(fake_zones), "example.com")
    assert res.registered and res.mx == ["0 ."] and not res.has_mx


async def test_timeouts_are_errors_not_findings(fake_zones):
    res = await check_domain(FakeResolver(fake_zones, errors={"slow.ch"}), "slow.ch")
    assert not res.registered and res.error


async def test_concurrency_is_bounded(fake_zones):
    r = FakeResolver(fake_zones)
    out = await check_many(r, [f"d{i}.ch" for i in range(50)], concurrency=5)
    assert len(out) == 50
    assert r.max_in_flight <= 5


def test_parking_detection():
    assert looks_parked(DnsResult("a.ch", True, ns=["ns1.sedoparking.com"]))
    assert looks_parked(DnsResult("a.ch", True, mx=["10 mx.parkingcrew.net"]))
    assert not looks_parked(DnsResult("a.ch", True, ns=["ns1.infomaniak.com"]))


# ------------------------------------------------------------------------------------------ crt.sh


def test_parse_crtsh_merges_precert_and_cert():
    certs = parse_crtsh(load("crtsh_brand.json"))
    assert len(certs) == 3
    first = next(c for c in certs if c.serial == "aa01")
    assert first.crtsh_id == 9000
    assert first.issuer == "R11"
    assert "www.example-rechnung.ch" in first.names


def test_registrable_domain():
    assert registrable_domain("*.mail.example-ch.com") == "example-ch.com"
    assert registrable_domain("www.example.co.uk") == "example.co.uk"
    grouped = group_by_domain(parse_crtsh(load("crtsh_brand.json")))
    assert set(grouped) == {"example-rechnung.ch", "example.ch", "example-portal-login.com"}


def _ct(tmp_path, **kw) -> tuple[httpx.AsyncClient, CrtShClient]:
    client = httpx.AsyncClient(headers={"User-Agent": USER_AGENT})
    limiter = HostRateLimiter(default_interval=0.0)
    return client, CrtShClient(client, JsonCache(tmp_path), limiter, backoff=0.0, **kw)


@respx.mock
async def test_crtsh_retries_on_502_then_caches(tmp_path):
    route = respx.get("https://crt.sh/").mock(
        side_effect=[httpx.Response(502), httpx.Response(200, json=load("crtsh_brand.json"))]
    )
    client, ct = _ct(tmp_path)
    async with client:
        certs = await ct.search("%example%")
        again = await ct.search("%example%")
    assert len(certs) == 3 and len(again) == 3
    assert route.call_count == 2  # one 502, one 200, then the cache
    req = route.calls[0].request
    assert req.url.params["q"] == "%example%" and req.url.params["output"] == "json"
    ua = req.headers["user-agent"]
    assert ua.startswith("lookalike-watch/") and "@" not in ua


@respx.mock
async def test_crtsh_down_is_reported_not_raised(tmp_path):
    respx.get("https://crt.sh/").mock(return_value=httpx.Response(503))
    client, ct = _ct(tmp_path, retries=1)
    async with client:
        assert await ct.search("%example%") is None
    assert ct.failures and "503" in ct.failures[0]


@respx.mock
async def test_crtsh_for_domain_uses_exact_and_dot_wildcard(tmp_path):
    route = respx.get("https://crt.sh/").mock(side_effect=crtsh_emulator(load("crtsh_typo.json")))
    client, ct = _ct(tmp_path)
    async with client:
        certs = await ct.for_domain("exampel.ch")
    assert [c.serial for c in certs] == ["dd04"]  # myexampel.ch is not a subdomain
    assert [c.request.url.params["q"] for c in route.calls] == ["exampel.ch", "%.exampel.ch"]


@respx.mock
async def test_certspotter_parse_and_optional_key(tmp_path, monkeypatch):
    from lookalike_watch.ct import CERTSPOTTER_URL, CertSpotterClient

    route = respx.get(CERTSPOTTER_URL).mock(return_value=httpx.Response(200, json=load("certspotter_exampel.json")))
    client = httpx.AsyncClient()
    cs = CertSpotterClient(client, JsonCache(tmp_path), HostRateLimiter(0.0), api_key="k", backoff=0.0)
    async with client:
        certs = await cs.for_domain("exampel.ch")
    assert certs[0].issuer == "E6" and certs[0].not_before.startswith("2026-11-27")
    req = route.calls[0].request
    assert req.headers["authorization"] == "Bearer k"
    assert req.url.params["include_subdomains"] == "true"


async def test_rate_limiter_spaces_requests():
    import time

    lim = HostRateLimiter(default_interval=0.05)
    t0 = time.monotonic()
    for _ in range(3):
        lock = await lim.wait("https://crt.sh/")
        lim.done("https://crt.sh/", lock)
    assert time.monotonic() - t0 >= 0.09


# ------------------------------------------------------------------------------------------ RDAP


def _rdap(tmp_path) -> tuple[httpx.AsyncClient, RdapClient]:
    client = httpx.AsyncClient()
    return client, RdapClient(client, JsonCache(tmp_path), HostRateLimiter(0.0), backoff=0.0)


@respx.mock
async def test_rdap_lookup_parses_registration_and_abuse(tmp_path):
    respx.get(BOOTSTRAP_URL).mock(return_value=httpx.Response(200, json=load("rdap_bootstrap.json")))
    respx.get("https://rdap.registry.test/com/v1/domain/example-invoice.com").mock(
        return_value=httpx.Response(200, json=load("rdap_domain.json"))
    )
    client, rdap = _rdap(tmp_path)
    async with client:
        info = await rdap.lookup("example-invoice.com")
    assert info.found and info.registered.startswith("2026-11-10")
    assert info.registrar == "Test Registrar Ltd"
    assert info.abuse_email == "abuse@registrar.test"
    assert info.abuse_phone == "+41.000000000"


@respx.mock
async def test_rdap_prefers_https_and_handles_404_and_missing_tld(tmp_path):
    respx.get(BOOTSTRAP_URL).mock(return_value=httpx.Response(200, json=load("rdap_bootstrap.json")))
    route = respx.get("https://rdap.fr.test/domain/example.fr").mock(return_value=httpx.Response(404))
    client, rdap = _rdap(tmp_path)
    async with client:
        fr = await rdap.lookup("example.fr")
        ch = await rdap.lookup("example.ch")
    assert route.called and fr.available and not fr.found
    assert not ch.available


@pytest.mark.parametrize("status", [500, 429])
@respx.mock
async def test_rdap_errors_are_recorded(tmp_path, status):
    respx.get(BOOTSTRAP_URL).mock(return_value=httpx.Response(200, json=load("rdap_bootstrap.json")))
    respx.get("https://rdap.registry.test/com/v1/domain/x.com").mock(return_value=httpx.Response(status))
    client, rdap = _rdap(tmp_path)
    async with client:
        info = await rdap.lookup("x.com")
    assert info.error and rdap.failures
