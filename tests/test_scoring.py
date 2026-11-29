from __future__ import annotations

from datetime import UTC, datetime, timedelta

from lookalike_watch.generator import Candidate, generate
from lookalike_watch.scoring import WEIGHTS, Signals, defensive_suggestions, score

NOW = datetime(2026, 11, 29, tzinfo=UTC)


def sig(kind: str, word: str = "", **kw) -> Signals:
    return Signals(candidate=Candidate(domain=f"x-{kind}.ch", kind=kind, word=word), **kw)


def test_fresh_payment_lookalike_with_mail_is_high():
    s = sig(
        "added-word",
        "rechnung",
        has_mx=True,
        has_spf=True,
        has_address=True,
        newest_cert=NOW - timedelta(days=3),
        registered_on=NOW - timedelta(days=10),
    )
    r = score(s, now=NOW)
    assert r.level == "high"
    assert r.points == 100  # clamped
    assert {"mx", "spf", "new-cert", "new-registration", "resolves"} <= set(r.flags)
    assert any("rechnung" in x for x in r.reasons)
    assert any("bank details" in a for a in r.actions)
    assert any("blocklist" in a for a in r.actions)


def test_points_add_up_from_weights():
    s = sig("tld-swap", has_mx=True)
    r = score(s, now=NOW)
    assert r.points == WEIGHTS["registered"] + WEIGHTS["kind:tld-swap"] + WEIGHTS["mx"]
    assert r.level == "medium"
    assert len(r.reasons) == 3


def test_dormant_typo_is_low():
    r = score(sig("omission"), now=NOW)
    assert r.level == "low"
    assert r.flags == []
    assert any("Typo variant" in x for x in r.reasons)


def test_established_typo_business_is_not_high():
    s = sig("replacement", has_mx=True, has_spf=True, has_address=True, registered_on=NOW - timedelta(days=4000))
    r = score(s, now=NOW)
    assert r.level == "medium"
    assert "established" in r.flags


def test_homoglyph_with_mail_is_high():
    s = sig("idn-homoglyph", has_mx=True, has_spf=True, has_address=True)
    assert score(s, now=NOW).level == "high"


def test_old_certificate_and_registration_do_not_count_as_new():
    s = sig("tld-swap", newest_cert=NOW - timedelta(days=200), registered_on=NOW - timedelta(days=400))
    r = score(s, now=NOW, cert_days=30, registration_days=90)
    assert "new-cert" not in r.flags and "new-registration" not in r.flags


def test_parked_lowers_score_and_suggests_watching():
    base = score(sig("tld-swap", has_address=True), now=NOW)
    parked = score(sig("tld-swap", has_address=True, parked=True), now=NOW)
    assert parked.points < base.points
    assert "parked" in parked.flags and "resolves" not in parked.flags
    assert any("parked domain" in a for a in parked.actions)


def test_abuse_contact_from_rdap_is_used_in_actions():
    s = sig("tld-swap", has_mx=True, rdap_available=True, registrar="Test Registrar", abuse_email="abuse@reg.test")
    acts = score(s, now=NOW).actions
    assert any("abuse@reg.test" in a and "Test Registrar" in a for a in acts)


def test_no_rdap_points_to_registry_whois():
    acts = score(sig("tld-swap"), now=NOW).actions
    assert any("SWITCH" in a for a in acts)


def test_http_live_only_counts_when_probe_ran():
    assert "http-live" not in score(sig("tld-swap", has_address=True), now=NOW).flags
    r = score(sig("tld-swap", has_address=True, http_status=301, http_location="https://x/"), now=NOW)
    assert "http-live" in r.flags and any("301" in x for x in r.reasons)


def test_defensive_suggestions_prefer_tld_swaps_and_skip_registered():
    cands = generate("example.ch")
    sugg = defensive_suggestions(cands, registered={"example.com"}, limit=5)
    assert len(sugg) == 5
    assert all(c.domain != "example.com" for c in sugg)
    assert sugg[0].kind == "tld-swap"


def test_country_word_has_its_own_reason():
    r = score(sig("added-word", "switzerland", has_mx=True), now=NOW)
    assert r.points == WEIGHTS["registered"] + WEIGHTS["kind:country-word"] + WEIGHTS["mx"]
    assert any("switzerland" in x for x in r.reasons)
