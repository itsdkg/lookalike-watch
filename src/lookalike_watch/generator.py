"""Candidate generation: every look-alike of a brand domain that a fraudster could register.

Each candidate carries the technique ("kind") that produced it, because the kind matters for
scoring: a homoglyph is visually indistinguishable in a mail client, a typo is not.
"""

from __future__ import annotations

from collections.abc import Iterable, Iterator
from dataclasses import dataclass

import idna

# --------------------------------------------------------------------------------------------
# Static data
# --------------------------------------------------------------------------------------------

#: TLDs tried for TLD swaps: common gTLDs plus Swiss/EU ccTLDs. ".cam" is included because the Swiss
#: NCSC/BACS documented a BEC case that used it as a stand-in for ".com" (week 50/2024 review).
DEFAULT_TLDS: tuple[str, ...] = (
    "ch", "li", "com", "net", "org", "co", "io", "eu", "de", "fr", "it",
    "info", "biz", "online", "site", "cam",
)  # fmt: skip

#: Words fraudsters attach to a brand for invoice and credential lures (EN, DE, FR, IT).
DEFAULT_WORDS: tuple[str, ...] = (
    "invoice", "billing", "payment", "secure", "login", "support",
    "rechnung", "zahlung", "facture", "paiement", "fattura",
    # country words: BACS warns about info@company-switzerland.com posing as info@company.ch
    "switzerland", "schweiz", "suisse", "svizzera", "swiss",
)  # fmt: skip

#: Words whose presence points at payment fraud rather than generic phishing.
PAYMENT_WORDS: frozenset[str] = frozenset(
    {"invoice", "billing", "payment", "rechnung", "zahlung", "facture", "paiement", "fattura"}
)

#: Country words: they make a foreign registration read like the company's own Swiss domain.
COUNTRY_WORDS: frozenset[str] = frozenset({"switzerland", "schweiz", "suisse", "svizzera", "swiss"})

# Keyboard rows. Swiss and German users type on QWERTZ, so both layouts are used.
_QWERTY = ("1234567890", "qwertyuiop", "asdfghjkl", "zxcvbnm")
_QWERTZ = ("1234567890", "qwertzuiop", "asdfghjkl", "yxcvbnm")


def _adjacency(rows: tuple[str, ...]) -> dict[str, set[str]]:
    """Neighbours on the same row and the rows directly above/below (offset-tolerant)."""
    adj: dict[str, set[str]] = {}
    for r, row in enumerate(rows):
        for c, ch in enumerate(row):
            near = adj.setdefault(ch, set())
            for dc in (-1, 1):
                if 0 <= c + dc < len(row):
                    near.add(row[c + dc])
            for dr in (-1, 1):
                if 0 <= r + dr < len(rows):
                    other = rows[r + dr]
                    for oc in (c - 1, c, c + 1):
                        if 0 <= oc < len(other):
                            near.add(other[oc])
            near.discard(ch)
    return adj


def _merge(*maps: dict[str, set[str]]) -> dict[str, frozenset[str]]:
    out: dict[str, set[str]] = {}
    for m in maps:
        for k, v in m.items():
            out.setdefault(k, set()).update(v)
    return {k: frozenset(v) for k, v in out.items()}


KEYBOARD_ADJACENT: dict[str, frozenset[str]] = _merge(_adjacency(_QWERTY), _adjacency(_QWERTZ))

#: Multi-character ASCII look-alikes (both directions where it makes sense).
ASCII_SEQUENCE_HOMOGLYPHS: tuple[tuple[str, str], ...] = (
    ("m", "rn"), ("rn", "m"), ("w", "vv"), ("vv", "w"), ("d", "cl"), ("cl", "d"),
    ("nn", "m"), ("m", "nn"), ("ii", "u"),
)  # fmt: skip

#: Single-character ASCII look-alikes.
ASCII_HOMOGLYPHS: dict[str, tuple[str, ...]] = {
    "o": ("0",), "0": ("o",), "l": ("1", "i"), "i": ("1", "l"), "1": ("l", "i"),
    "e": ("3",), "a": ("4",), "s": ("5",), "g": ("q", "9"), "q": ("g",), "b": ("6",),
    "z": ("2",), "t": ("7",), "u": ("v",), "v": ("u",),
}  # fmt: skip

#: Unicode look-alikes that become IDN (punycode) domains. Latin diacritics are accepted by many
#: registries (including .ch and .li); Cyrillic/Greek letters are the classic "full homograph".
UNICODE_HOMOGLYPHS: dict[str, tuple[str, ...]] = {
    "a": ("à", "á", "â", "ã", "ä", "å", "ą", "а"),  # last: Cyrillic a
    "c": ("ç", "ć", "с"),  # last: Cyrillic es
    "e": ("è", "é", "ê", "ë", "ę", "е"),  # last: Cyrillic ie
    "i": ("ì", "í", "î", "ï", "і"),  # last: Cyrillic/Ukrainian i
    "j": ("ј",),  # Cyrillic je
    "k": ("к",),
    "n": ("ñ", "ń"),
    "o": ("ò", "ó", "ô", "õ", "ö", "ø", "о", "ο"),  # Cyrillic o, Greek omicron
    "p": ("р",),  # Cyrillic er
    "s": ("ś", "ѕ"),
    "u": ("ù", "ú", "û", "ü"),
    "x": ("х",),
    "y": ("ý", "ÿ", "у"),
    "z": ("ź", "ż"),
}

KINDS: tuple[str, ...] = (
    "omission", "repetition", "transposition", "replacement", "insertion",
    "homoglyph", "idn-homoglyph", "hyphenation", "subdomain-as-domain",
    "tld-swap", "added-word",
)  # fmt: skip


# --------------------------------------------------------------------------------------------
# Model
# --------------------------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class Candidate:
    """A look-alike domain. ``domain`` is always the ASCII (punycode) form used for DNS."""

    domain: str
    kind: str
    unicode: str = ""  # display form for IDN candidates
    word: str = ""  # the added word, for kind == "added-word"

    @property
    def display(self) -> str:
        return self.unicode or self.domain


@dataclass(frozen=True, slots=True)
class BrandDomain:
    label: str  # "example"
    suffix: str  # "ch" or "co.uk"

    @property
    def domain(self) -> str:
        return f"{self.label}.{self.suffix}"


def parse_domain(domain: str) -> BrandDomain:
    """Split ``example.ch`` into label ``example`` and suffix ``ch``.

    The first label is treated as the brand; everything after it is the suffix, so
    ``example.co.uk`` works too. A leading ``www.`` is dropped.
    """
    d = domain.strip().lower().rstrip(".")
    if d.startswith(("http://", "https://")):
        d = d.split("://", 1)[1].split("/", 1)[0]
    if d.startswith("www."):
        d = d[4:]
    d = to_unicode(d)
    if "." not in d:
        raise ValueError(f"not a domain name: {domain!r}")
    label, suffix = d.split(".", 1)
    if not label or not suffix:
        raise ValueError(f"not a domain name: {domain!r}")
    return BrandDomain(label=label, suffix=suffix)


# --------------------------------------------------------------------------------------------
# IDN helpers
# --------------------------------------------------------------------------------------------


def to_ascii(name: str) -> str | None:
    """IDNA 2008 encode a domain or label; ``None`` when it is not a valid IDN."""
    try:
        return idna.encode(name, uts46=True).decode("ascii")
    except (idna.IDNAError, UnicodeError):
        return None


def to_unicode(name: str) -> str:
    """Decode punycode labels for display; returns the input on failure."""
    try:
        return idna.decode(name)
    except (idna.IDNAError, UnicodeError):
        return name


# --------------------------------------------------------------------------------------------
# Label-level techniques. Each yields new labels (strings), never the original.
# --------------------------------------------------------------------------------------------


def omissions(label: str) -> Iterator[str]:
    for i in range(len(label)):
        yield label[:i] + label[i + 1 :]


def repetitions(label: str) -> Iterator[str]:
    for i, ch in enumerate(label):
        if ch != "-":
            yield label[: i + 1] + ch + label[i + 1 :]


def transpositions(label: str) -> Iterator[str]:
    for i in range(len(label) - 1):
        if label[i] != label[i + 1]:
            yield label[:i] + label[i + 1] + label[i] + label[i + 2 :]


def replacements(label: str) -> Iterator[str]:
    """One key replaced by a neighbouring key (QWERTY + QWERTZ)."""
    for i, ch in enumerate(label):
        for near in sorted(KEYBOARD_ADJACENT.get(ch, ())):
            yield label[:i] + near + label[i + 1 :]


def insertions(label: str) -> Iterator[str]:
    """A neighbouring key pressed together with the intended one (before or after)."""
    for i, ch in enumerate(label):
        for near in sorted(KEYBOARD_ADJACENT.get(ch, ())):
            yield label[:i] + near + label[i:]
            yield label[: i + 1] + near + label[i + 1 :]


def ascii_homoglyphs(label: str) -> Iterator[str]:
    for i, ch in enumerate(label):
        for sub in ASCII_HOMOGLYPHS.get(ch, ()):
            yield label[:i] + sub + label[i + 1 :]
    for src, dst in ASCII_SEQUENCE_HOMOGLYPHS:
        start = label.find(src)
        while start != -1:
            yield label[:start] + dst + label[start + len(src) :]
            start = label.find(src, start + 1)


def unicode_homoglyphs(label: str) -> Iterator[str]:
    """Single-character Unicode swaps plus whole-label Cyrillic swaps where every letter has one."""
    for i, ch in enumerate(label):
        for sub in UNICODE_HOMOGLYPHS.get(ch, ()):
            yield label[:i] + sub + label[i + 1 :]
    # Full-script homograph: every letter replaced by its Cyrillic twin (the last entry when
    # it is Cyrillic). Registries reject mixed scripts, so this is the realistic variant.
    cyr = []
    for ch in label:
        options = [c for c in UNICODE_HOMOGLYPHS.get(ch, ()) if "Ѐ" <= c <= "ӿ"]
        if not options:
            break
        cyr.append(options[0])
    else:
        if cyr:
            yield "".join(cyr)


def hyphenations(label: str) -> Iterator[str]:
    for i in range(1, len(label)):
        if label[i - 1] != "-" and label[i] != "-":
            yield label[:i] + "-" + label[i:]
    if "-" in label:  # hyphen removed
        yield label.replace("-", "")


# --------------------------------------------------------------------------------------------
# Assembly
# --------------------------------------------------------------------------------------------

_LABEL_TECHNIQUES = (
    ("omission", omissions),
    ("repetition", repetitions),
    ("transposition", transpositions),
    ("replacement", replacements),
    ("insertion", insertions),
    ("homoglyph", ascii_homoglyphs),
    ("idn-homoglyph", unicode_homoglyphs),
    ("hyphenation", hyphenations),
)


def _valid_ascii_label(label: str) -> bool:
    return (
        0 < len(label) <= 63
        and not label.startswith("-")
        and not label.endswith("-")
        and all(c.isascii() and (c.isalnum() or c == "-") for c in label)
        and label[2:4] != "--"  # reserved for xn-- style prefixes
    )


def _make(label: str, suffix: str, kind: str, word: str = "") -> Candidate | None:
    if all(c.isascii() for c in label):
        if not _valid_ascii_label(label):
            return None
        return Candidate(domain=f"{label}.{suffix}", kind=kind, word=word)
    ascii_label = to_ascii(label)
    if ascii_label is None or len(ascii_label) > 63:
        return None
    return Candidate(domain=f"{ascii_label}.{suffix}", kind=kind, unicode=f"{label}.{suffix}", word=word)


def generate(
    domain: str,
    *,
    tlds: Iterable[str] = DEFAULT_TLDS,
    words: Iterable[str] = DEFAULT_WORDS,
    kinds: Iterable[str] | None = None,
    word_tlds: Iterable[str] | None = None,
) -> list[Candidate]:
    """Return de-duplicated look-alike candidates for ``domain`` (first technique wins).

    ``word_tlds``: TLDs used for added-word variants; defaults to the brand's own suffix plus ``com``.
    """
    brand = parse_domain(domain)
    label, suffix = brand.label, brand.suffix
    wanted = set(kinds) if kinds is not None else set(KINDS)
    unknown = wanted - set(KINDS)
    if unknown:
        raise ValueError(f"unknown kind(s): {', '.join(sorted(unknown))}")
    tld_list = [t.lower().lstrip(".") for t in tlds]
    word_tld_list = list(word_tlds) if word_tlds is not None else list(dict.fromkeys([suffix, "com"]))

    original = to_ascii(brand.domain) or brand.domain
    seen: set[str] = {original}
    out: list[Candidate] = []

    def add(c: Candidate | None) -> None:
        if c is not None and c.domain not in seen:
            seen.add(c.domain)
            out.append(c)

    for kind, fn in _LABEL_TECHNIQUES:
        if kind in wanted:
            for variant in fn(label):
                if variant != label:
                    add(_make(variant, suffix, kind))

    if "subdomain-as-domain" in wanted:
        flat = suffix.replace(".", "")
        flat_dash = suffix.replace(".", "-")
        for tld in dict.fromkeys(["com", "net", *tld_list]):
            add(_make(f"{label}{flat}", tld, "subdomain-as-domain"))
            add(_make(f"{label}-{flat_dash}", tld, "subdomain-as-domain"))
        add(_make(f"www{label}", suffix, "subdomain-as-domain"))
        add(_make(f"www-{label}", suffix, "subdomain-as-domain"))

    if "tld-swap" in wanted:
        for tld in tld_list:
            if tld != suffix:
                add(_make(label, tld, "tld-swap"))

    if "added-word" in wanted:
        for word in words:
            w = word.lower().strip()
            for tld in word_tld_list:
                for variant in (f"{label}-{w}", f"{w}-{label}", f"{label}{w}", f"{w}{label}"):
                    add(_make(variant, tld, "added-word", word=w))
    return out
