from __future__ import annotations

import pytest

from lookalike_watch.generator import (
    DEFAULT_TLDS,
    KEYBOARD_ADJACENT,
    generate,
    hyphenations,
    insertions,
    omissions,
    parse_domain,
    repetitions,
    to_ascii,
    to_unicode,
    transpositions,
    unicode_homoglyphs,
)


def domains(kind: str, domain: str = "example.ch", **kw) -> set[str]:
    return {c.domain for c in generate(domain, kinds=[kind], **kw)}


def test_omission_known_values():
    assert list(omissions("abc")) == ["bc", "ac", "ab"]
    assert {"xample.ch", "exmple.ch", "exampl.ch"} <= domains("omission")


def test_repetition_known_values():
    assert list(repetitions("ab")) == ["aab", "abb"]
    assert "exxample.ch" in domains("repetition")


def test_transposition_known_values():
    assert list(transpositions("abc")) == ["bac", "acb"]
    assert list(transpositions("aab")) == ["aba"]  # swapping equal letters gives nothing new
    assert {"xeample.ch", "exapmle.ch", "exampel.ch"} <= domains("transposition")


def test_adjacent_keys_cover_qwerty_and_qwertz():
    assert {"q", "w", "s", "z", "x", "y"} <= KEYBOARD_ADJACENT["a"]  # z on QWERTY, y on QWERTZ
    assert "t" in KEYBOARD_ADJACENT["z"]  # QWERTZ: z sits between t and u
    reps = domains("replacement")
    assert "wxample.ch" in reps and "exanple.ch" in reps
    assert "exampke.ch" in reps  # l -> k
    assert "eexample" not in reps


def test_insertion_adds_neighbour_key():
    out = list(insertions("ab"))
    assert "qab" in out and "aqb" in out and "abn" in out


def test_ascii_homoglyphs():
    out = domains("homoglyph", "modern.ch")
    assert "rnodern.ch" in out  # m -> rn
    assert "modem.ch" in out  # rn -> m
    assert "m0dern.ch" in out
    assert domains("homoglyph", "paypal.com") >= {"paypa1.com", "paypai.com"}


def test_idn_homoglyph_is_punycode_and_round_trips():
    cands = generate("example.ch", kinds=["idn-homoglyph"])
    assert cands, "expected IDN candidates"
    for c in cands:
        assert c.domain.isascii()
        assert c.domain.startswith("xn--")
        assert to_unicode(c.domain) == c.unicode
        assert to_ascii(c.unicode) == c.domain
    by_display = {c.unicode: c.domain for c in cands}
    assert by_display["exämple.ch"] == "xn--exmple-cua.ch"


def test_full_cyrillic_homograph():
    out = list(unicode_homoglyphs("copy"))
    assert "сору" in out  # all four letters Cyrillic
    assert to_ascii("сору.com") == "xn--n1aebk.com"


def test_hyphenation():
    assert list(hyphenations("abc")) == ["a-bc", "ab-c"]
    assert "ab" in list(hyphenations("a-b"))
    assert "exa-mple.ch" in domains("hyphenation")


def test_subdomain_as_domain():
    out = domains("subdomain-as-domain")
    assert {"example-ch.com", "examplech.com", "wwwexample.ch", "www-example.ch"} <= out
    assert "example-co-uk.com" in domains("subdomain-as-domain", "example.co.uk")


def test_tld_swaps_include_swiss_and_eu_but_not_original():
    out = domains("tld-swap")
    expected = {f"example.{t}" for t in DEFAULT_TLDS if t != "ch"}
    assert out == expected
    assert "example.li" in out and "example.eu" in out and "example.cam" in out and "example.ch" not in out


def test_added_words_in_four_languages():
    out = domains("added-word")
    for d in (
        "example-invoice.ch",
        "invoice-example.com",
        "examplerechnung.ch",
        "facture-example.ch",
        "example-fattura.com",
        "zahlungexample.ch",
        "example-paiement.ch",
        "secure-example.ch",
        "example-login.com",
        "example-switzerland.com",
        "example-schweiz.ch",
    ):
        assert d in out, d
    words = {c.word for c in generate("example.ch", kinds=["added-word"])}
    assert {"rechnung", "facture", "fattura", "zahlung", "paiement"} <= words


def test_no_duplicates_no_original_all_valid():
    cands = generate("example.ch")
    names = [c.domain for c in cands]
    assert len(names) == len(set(names))
    assert "example.ch" not in names
    for n in names:
        label = n.split(".")[0]
        assert 0 < len(label) <= 63
        assert not label.startswith("-") and not label.endswith("-")
    assert len(cands) > 250


def test_parse_domain_variants():
    assert parse_domain("https://www.Example.CH/path").domain == "example.ch"
    assert parse_domain("xn--exmple-cua.ch").label == "exämple"
    assert parse_domain("example.co.uk").suffix == "co.uk"
    with pytest.raises(ValueError):
        parse_domain("localhost")


def test_unknown_kind_rejected():
    with pytest.raises(ValueError):
        generate("example.ch", kinds=["bitsquat"])
