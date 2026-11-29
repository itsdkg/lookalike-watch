"""End-to-end scan with mocked sources, watch-mode diffs, reports and the CLI."""

from __future__ import annotations

import csv
import io
import json
import re
from datetime import UTC, datetime

import httpx
import pytest
import respx

from lookalike_watch import cli
from lookalike_watch.rdap import BOOTSTRAP_URL
from lookalike_watch.report import console, to_csv, to_html, to_json
from lookalike_watch.scan import Finding, ScanOptions, run_scan
from lookalike_watch.store import Store, diff

from .conftest import FakeResolver, crtsh_emulator, load

NOW = datetime(2026, 11, 29, 12, tzinfo=UTC)


def _mock_public_sources(brand_has_certs: bool = True) -> respx.Route:
    rows = [*load("crtsh_brand.json"), *load("crtsh_typo.json")]
    if not brand_has_certs:
        rows = [r for r in rows if "example.ch" not in r["name_value"]]
    route = respx.get("https://crt.sh/").mock(side_effect=crtsh_emulator(rows))
    respx.get(BOOTSTRAP_URL).mock(return_value=httpx.Response(200, json=load("rdap_bootstrap.json")))
    respx.get("https://rdap.registry.test/com/v1/domain/example-invoice.com").mock(
        return_value=httpx.Response(200, json=load("rdap_domain.json"))
    )
    respx.get(url__regex=r"https://rdap\.registry\.test/.*").mock(return_value=httpx.Response(404))
    return route


async def _scan(zones, tmp_path, **opts):
    options = ScanOptions(owned=("example.li",), **opts)
    async with httpx.AsyncClient() as client:
        return await run_scan(
            "example.ch",
            options,
            resolver=FakeResolver(zones),
            cache_dir=tmp_path / "cache",
            http_client=client,
            now=NOW,
            log=lambda _m: None,
            crtsh_interval=0.0,
            rdap_interval=0.0,
            backoff=0.0,
        )


@respx.mock
async def test_full_scan_with_mocked_sources(fake_zones, tmp_path):
    crt = _mock_public_sources()
    result = await _scan(fake_zones, tmp_path)
    by = {f.domain: f for f in result.findings}

    # the brand itself and the owned domain are never findings
    assert "example.ch" not in by and "example.li" not in by
    assert set(by) == {"example-rechnung.ch", "exampel.ch", "example.com", "example-invoice.com",
                       "example-portal-login.com"}  # fmt: skip

    top = result.findings[0]
    assert top.domain == "example-rechnung.ch" and top.level == "high"
    assert "new-cert" in top.flags and top.first_cert.startswith("2026-11-20")

    inv = by["example-invoice.com"]
    assert inv.registered_on.startswith("2026-11-10") and "new-registration" in inv.flags
    assert inv.abuse_email == "abuse@registrar.test"

    assert "parked" in by["exampel.ch"].flags and by["exampel.ch"].cert_count == 1
    assert "mx" not in by["example.com"].flags  # null MX
    assert by["example-portal-login.com"].kind == "ct-discovered"

    # crt.sh: one brand-wide query, then only names that do not contain the brand label
    asked = [c.request.url.params["q"] for c in crt.calls]
    assert asked[:3] == ["example.ch", "%.example.ch", "%example%"]  # health check, then brand-wide search
    assert {"exampel.ch", "%.exampel.ch"} <= set(asked) and "example-rechnung.ch" not in asked
    assert not any("crt.sh returned no certificates" in n for n in result.notes)
    assert any("No RDAP" in n and ".ch" in n for n in result.notes)


@respx.mock
async def test_no_contact_with_found_domains_by_default(fake_zones, tmp_path):
    _mock_public_sources()
    await _scan(fake_zones, tmp_path)
    hosts = {c.request.url.host for c in respx.calls}
    assert hosts <= {"crt.sh", "data.iana.org", "rdap.registry.test"}
    assert "api.certspotter.com" not in hosts  # optional source, off by default


@respx.mock
async def test_crtsh_health_check_flags_incomplete_data(fake_zones, tmp_path):
    _mock_public_sources(brand_has_certs=False)
    result = await _scan(fake_zones, tmp_path)
    assert any("crt.sh returned no certificates even for example.ch" in n for n in result.notes)


@respx.mock
async def test_certspotter_adds_certificates_when_enabled(fake_zones, tmp_path):
    from lookalike_watch.ct import CERTSPOTTER_URL

    _mock_public_sources()

    def cs(request: httpx.Request) -> httpx.Response:
        if request.url.params["domain"] == "exampel.ch":
            return httpx.Response(200, json=load("certspotter_exampel.json"))
        return httpx.Response(200, json=[])

    respx.get(CERTSPOTTER_URL).mock(side_effect=cs)
    result = await _scan(fake_zones, tmp_path, use_certspotter=True)
    typo = next(f for f in result.findings if f.domain == "exampel.ch")
    assert typo.cert_count == 2  # crt.sh (2024) + Cert Spotter (2026-11-27)
    assert typo.newest_cert.startswith("2026-11-27") and typo.first_cert.startswith("2024-03-01")
    assert "new-cert" not in typo.flags  # a renewal on an old name is not a new certificate
    assert "certspotter" in result.sources


@respx.mock
async def test_crtsh_outage_is_reported(fake_zones, tmp_path):
    respx.get("https://crt.sh/").mock(return_value=httpx.Response(502))
    respx.get(BOOTSTRAP_URL).mock(return_value=httpx.Response(200, json={"services": []}))
    result = await _scan(fake_zones, tmp_path)
    assert result.findings  # DNS findings still reported
    assert any("crt.sh did not answer" in n for n in result.notes)


@respx.mock
async def test_http_head_is_opt_in_and_single_request(fake_zones, tmp_path):
    _mock_public_sources()
    head = respx.head(url__regex=r"https://[^/]+/$").mock(return_value=httpx.Response(200))
    result = await _scan(fake_zones, tmp_path, http_head=True)
    hosts = [c.request.url.host for c in head.calls]
    assert sorted(hosts) == sorted(set(hosts))  # one request per domain
    assert "example-rechnung.ch" in hosts
    assert "example-invoice.com" not in hosts  # no A/AAAA, so not probed
    assert "http-live" in next(f for f in result.findings if f.domain == "example-rechnung.ch").flags


def _f(domain: str, level: str = "low", flags: list[str] | None = None) -> Finding:
    return Finding(domain, domain, "tld-swap", "", 20, level, flags or [], [], [])


def test_diff_baseline_new_escalated_gone():
    assert diff(None, [_f("a.com")]).baseline

    prev = {"a.com": {"level": "low", "flags": []}, "b.com": {"level": "medium", "flags": ["mx"]},
            "gone.com": {"level": "low", "flags": []}}  # fmt: skip
    cur = [_f("a.com", "medium", ["mx"]), _f("b.com", "medium", ["mx"]), _f("c.com")]
    d = diff(prev, cur)
    assert [f.domain for f in d.new] == ["c.com"]
    assert [f.domain for f in d.escalated] == ["a.com"]
    assert "+mx" in d.escalated[0].change and "low->medium" in d.escalated[0].change
    assert d.gone == ["gone.com"]
    assert {f.domain for f in d.reportable} == {"a.com", "c.com"}


def test_diff_ignores_lost_flags():
    prev = {"a.com": {"level": "medium", "flags": ["mx", "new-cert"]}}
    d = diff(prev, [_f("a.com", "medium", ["mx"])])
    assert not d.reportable


@respx.mock
async def test_watch_twice_reports_only_new(fake_zones, tmp_path):
    _mock_public_sources()
    db = tmp_path / "watch.sqlite"
    first = await _scan(fake_zones, tmp_path)
    with Store(db) as st:
        d1 = st.watch(first)
    assert d1.baseline and len(d1.new) == len(first.findings)

    fake_zones["example-secure.ch"] = {"NS": ["ns1.cheap-host.test"], "MX": ["10 mx.cheap-host.test"]}
    second = await _scan(fake_zones, tmp_path)
    with Store(db) as st:
        d2 = st.watch(second)
        runs = st.runs("example.ch")
    assert not d2.baseline and d2.previous_run_id == 1
    assert [f.domain for f in d2.reportable] == ["example-secure.ch"]
    assert [r[0] for r in runs] == [1, 2]


@respx.mock
async def test_reports_render(fake_zones, tmp_path):
    _mock_public_sources()
    result = await _scan(fake_zones, tmp_path)
    d = diff(None, result.findings)

    data = json.loads(to_json(result, result.findings, d))
    assert data["brand"] == "example.ch" and data["watch"]["baseline"] is True
    assert len(data["findings"]) == len(result.findings)

    rows = list(csv.DictReader(io.StringIO(to_csv(result.findings))))
    assert rows[0]["domain"] == "example-rechnung.ch" and "mx" in rows[0]["flags"]

    html = to_html(result, result.findings, d)
    assert html.startswith("<!doctype html>") and "example-rechnung.ch" in html
    # self-contained: no external scripts, stylesheets, fonts or images
    assert not re.search(r"<(script|link|img)\b", html)
    assert "url(" not in html

    text = console(result, result.findings, d)
    assert "example-rechnung.ch" in text and "why:" in text and "do:" in text


def test_cli_generate(capsys):
    assert cli.main(["generate", "example.ch", "--kinds", "tld-swap", "--format", "json"]) == 0
    out = json.loads(capsys.readouterr().out)
    assert {"domain": "example.li", "display": "example.li", "kind": "tld-swap"} in out


def test_cli_rejects_bad_domain(capsys):
    assert cli.main(["generate", "localhost"]) == 2


def test_cli_help_mentions_head_is_off(capsys):
    with pytest.raises(SystemExit):
        cli.main(["scan", "--help"])
    assert "OFF by default" in capsys.readouterr().out
