"""Risk scoring. Every point added comes with a sentence saying why, so a reader can disagree."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime

from .generator import COUNTRY_WORDS, PAYMENT_WORDS, Candidate

#: Points per signal. Kept in one place so the README table and the code cannot drift apart.
WEIGHTS: dict[str, int] = {
    "registered": 10,
    "kind:idn-homoglyph": 25,
    "kind:homoglyph": 20,
    "kind:payment-word": 20,
    "kind:country-word": 15,
    "kind:added-word": 10,
    "kind:tld-swap": 10,
    "kind:subdomain-as-domain": 10,
    "kind:ct-discovered": 10,
    "kind:typo": 5,
    "mx": 25,
    "spf": 5,
    "new-cert": 15,
    "new-registration": 20,
    "address-not-parked": 5,
    "http-live": 5,
    "parked": -5,
    "established": -10,
}

LEVELS = (("high", 60), ("medium", 35), ("low", 0))
TYPO_KINDS = frozenset({"omission", "repetition", "transposition", "replacement", "insertion", "hyphenation"})


@dataclass(slots=True)
class Signals:
    """Everything the scorer needs to know about one registered candidate."""

    candidate: Candidate
    has_mx: bool = False
    has_spf: bool = False
    has_address: bool = False
    parked: bool = False
    first_cert: datetime | None = None  # oldest certificate seen for the name
    cert_count: int = 0
    registered_on: datetime | None = None
    rdap_available: bool = False
    registrar: str = ""
    abuse_email: str = ""
    http_status: int | None = None
    http_location: str = ""


@dataclass(slots=True)
class Score:
    points: int
    level: str
    reasons: list[str] = field(default_factory=list)
    actions: list[str] = field(default_factory=list)
    flags: list[str] = field(default_factory=list)  # short machine tags: mx, spf, new-cert, ...


def _level(points: int) -> str:
    return next(name for name, threshold in LEVELS if points >= threshold)


def score(s: Signals, *, now: datetime, cert_days: int = 30, registration_days: int = 90) -> Score:
    pts = WEIGHTS["registered"]
    reasons = ["Registered and delegated in DNS, so someone controls it."]
    flags: list[str] = []
    c = s.candidate

    if c.kind == "idn-homoglyph":
        pts += WEIGHTS["kind:idn-homoglyph"]
        reasons.append(
            f"Unicode look-alike ({c.display}, registered as {c.domain}): many mail clients and browsers "
            "render it almost identically to the real name."
        )
    elif c.kind == "homoglyph":
        pts += WEIGHTS["kind:homoglyph"]
        reasons.append("Swaps characters that look alike (such as l/1, o/0, rn/m), easy to miss when reading.")
    elif c.kind == "added-word" and c.word in PAYMENT_WORDS:
        pts += WEIGHTS["kind:payment-word"]
        reasons.append(f'Combines the brand with the payment word "{c.word}", the pattern behind fake invoices.')
    elif c.kind == "added-word" and c.word in COUNTRY_WORDS:
        pts += WEIGHTS["kind:country-word"]
        reasons.append(
            f'Adds the country word "{c.word}", the pattern of info@company-switzerland.com posing as company.ch.'
        )
    elif c.kind == "added-word":
        pts += WEIGHTS["kind:added-word"]
        reasons.append(f'Combines the brand with "{c.word}", a common lure for credential phishing.')
    elif c.kind == "tld-swap":
        pts += WEIGHTS["kind:tld-swap"]
        reasons.append("Same name under another top-level domain; recipients rarely check the ending.")
    elif c.kind == "subdomain-as-domain":
        pts += WEIGHTS["kind:subdomain-as-domain"]
        reasons.append(
            "Folds the real domain into a new one (for example brand-ch.com), which reads like the original."
        )
    elif c.kind == "ct-discovered":
        pts += WEIGHTS["kind:ct-discovered"]
        reasons.append("Contains the brand name and was found in certificate-transparency logs, not by the generator.")
    elif c.kind in TYPO_KINDS:
        pts += WEIGHTS["kind:typo"]
        reasons.append(
            f"Typo variant ({c.kind}): catches mistyped addresses and careless readers. Short names often "
            "collide with unrelated businesses, so check who runs it before acting."
        )

    if s.has_mx:
        pts += WEIGHTS["mx"]
        flags.append("mx")
        reasons.append(
            "Has MX records: it can receive e-mail, so replies to a fake invoice or a spoofed thread land there."
        )
    if s.has_spf:
        pts += WEIGHTS["spf"]
        flags.append("spf")
        reasons.append("Publishes an SPF record, which is set up when a domain is meant to send e-mail.")

    # Only the FIRST certificate counts: active sites renew every 60-90 days, so "a recent
    # certificate" alone says nothing. A first certificate means TLS was set up recently.
    if s.first_cert is not None:
        age = (now - s.first_cert).days
        if age <= cert_days:
            pts += WEIGHTS["new-cert"]
            flags.append("new-cert")
            reasons.append(
                f"First TLS certificate for this name was issued {s.first_cert:%Y-%m-%d} ({max(age, 0)} days ago): "
                "a website or mail service was set up recently."
            )

    if s.registered_on is not None:
        age = (now - s.registered_on).days
        if age <= registration_days:
            pts += WEIGHTS["new-registration"]
            flags.append("new-registration")
            reasons.append(f"Registered {s.registered_on:%Y-%m-%d} ({max(age, 0)} days ago).")
        elif age > 365 * 3:
            pts += WEIGHTS["established"]
            flags.append("established")
            reasons.append(
                f"Registered {s.registered_on:%Y-%m-%d}, more than three years ago: more likely an unrelated "
                "long-standing owner than a fresh fraud setup (still worth a look if it sends mail)."
            )

    if s.parked:
        pts += WEIGHTS["parked"]
        flags.append("parked")
        reasons.append(
            "Name servers or MX belong to a parking/for-sale service; parked domains can be activated any time."
        )
    elif s.has_address:
        pts += WEIGHTS["address-not-parked"]
        flags.append("resolves")
        reasons.append("Resolves to an IP address and is not on a known parking service, so it may host a live site.")

    if s.http_status is not None and 200 <= s.http_status < 400:
        pts += WEIGHTS["http-live"]
        flags.append("http-live")
        where = f" (redirects to {s.http_location})" if s.http_location else ""
        reasons.append(f"Answered an HTTP HEAD request with status {s.http_status}{where}.")

    pts = max(0, min(100, pts))
    level = _level(pts)
    return Score(points=pts, level=level, reasons=reasons, actions=_actions(s, level), flags=flags)


def _actions(s: Signals, level: str) -> list[str]:
    acts = ["Confirm it is not yours or a partner's; if it is, list it with --owned so it stops appearing."]
    if s.has_mx or level in ("high", "medium"):
        acts.append(
            f"If you have no business with its owner, add {s.candidate.domain} to your mail-filter blocklist "
            "(for example the Microsoft 365 "
            "Tenant Allow/Block List or Google Workspace blocked senders)."
        )
    if level == "high" or (s.candidate.kind == "added-word" and s.candidate.word in PAYMENT_WORDS):
        acts.append(
            "Warn finance and support staff: confirm any change of bank details by phone, using a number "
            "you already have, never one from the e-mail."
        )
    if s.abuse_email:
        who = f" ({s.registrar})" if s.registrar else ""
        acts.append(
            f"If it is used for phishing or fraud, report it with evidence (headers, screenshots) to the "
            f"registrar's abuse contact {s.abuse_email}{who}."
        )
    elif s.rdap_available:
        acts.append("If it is used for fraud, report it to the registrar listed in RDAP/WHOIS for this domain.")
    else:
        acts.append(
            "No RDAP for this TLD: find the registrar in the registry's WHOIS service and report abuse there "
            "(for .ch and .li the registry is SWITCH)."
        )
    if s.parked:
        acts.append("Keep it on watch: a parked domain can start sending mail without notice.")
    return acts


def defensive_suggestions(candidates: list[Candidate], registered: set[str], limit: int = 10) -> list[Candidate]:
    """Unregistered candidates most worth registering yourself (homoglyphs, TLD swaps, payment words)."""

    def rank(c: Candidate) -> int:
        if c.kind == "tld-swap":
            return 0 if c.domain.rsplit(".", 1)[-1] in ("ch", "li", "com", "eu", "de", "fr", "it") else 3
        if c.kind == "subdomain-as-domain":
            return 1
        if c.kind == "homoglyph":
            return 2
        if c.kind == "added-word" and c.word in PAYMENT_WORDS and "-" in c.domain:
            return 2
        if c.kind == "idn-homoglyph" and c.unicode and all(ord(ch) < 0x250 for ch in c.unicode):
            return 4  # Latin diacritics, accepted by many registries
        return 99

    pool = [c for c in candidates if c.domain not in registered and rank(c) < 99]
    return sorted(pool, key=lambda c: (rank(c), c.domain))[:limit]
