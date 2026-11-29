"""Command-line interface: generate, scan, watch, history."""

from __future__ import annotations

import argparse
import asyncio
import json
import os
import sys
from collections import Counter
from pathlib import Path

from . import __version__
from .dnscheck import DnsPythonResolver
from .generator import DEFAULT_TLDS, DEFAULT_WORDS, KINDS, generate
from .report import LEVEL_ORDER, console, to_csv, to_html, to_json
from .scan import Finding, ScanOptions, ScanResult, owned_from, run_scan
from .store import Diff, Store


def _csv_list(value: str) -> tuple[str, ...]:
    return tuple(x.strip().lower() for x in value.split(",") if x.strip())


def _home(args: argparse.Namespace) -> Path:
    return Path(args.home or os.environ.get("LOOKALIKE_WATCH_HOME") or "data")


def _add_generation_args(p: argparse.ArgumentParser) -> None:
    p.add_argument("domain", help="your brand domain, for example example.ch")
    p.add_argument("--tlds", type=_csv_list, default=DEFAULT_TLDS, help="comma-separated TLDs for TLD swaps")
    p.add_argument("--words", type=_csv_list, default=DEFAULT_WORDS, help="comma-separated words to attach")
    p.add_argument("--kinds", type=_csv_list, default=None, help=f"only these techniques: {', '.join(KINDS)}")


def _add_scan_args(p: argparse.ArgumentParser) -> None:
    _add_generation_args(p)
    p.add_argument(
        "--owned",
        action="append",
        default=[],
        help="domains you own (comma-separated or @file); they and their subdomains are never reported",
    )
    p.add_argument("--resolver", type=_csv_list, default=None, help="DNS resolvers, e.g. 1.1.1.1,9.9.9.9")
    p.add_argument("--concurrency", type=int, default=32, help="parallel DNS lookups (default 32)")
    p.add_argument("--dns-timeout", type=float, default=3.0, help="seconds per DNS attempt (default 3)")
    p.add_argument("--no-ct", action="store_true", help="skip crt.sh certificate-transparency search")
    p.add_argument(
        "--certspotter",
        action="store_true",
        help="also ask SSLMate Cert Spotter about each registered look-alike (optional CERTSPOTTER_API_KEY)",
    )
    p.add_argument("--no-ct-brand-search", action="store_true", help="skip the crt.sh search for %%brand%%")
    p.add_argument("--ct-limit", type=int, default=40, help="max registered names asked about at crt.sh (default 40)")
    p.add_argument("--no-rdap", action="store_true", help="skip RDAP registration lookups")
    p.add_argument(
        "--http-head",
        action="store_true",
        help="OFF by default. Send one HTTPS HEAD request to each registered look-alike that resolves. "
        "This is the only direct contact with found domains; their operator can see it.",
    )
    p.add_argument("--cert-days", type=int, default=30, help="a certificate this recent counts as new (default 30)")
    p.add_argument("--registration-days", type=int, default=90, help="a registration this recent counts as new")
    p.add_argument("--min-level", choices=["low", "medium", "high"], default="low", help="hide findings below this")
    p.add_argument("--json", type=Path, help="write JSON report to this path")
    p.add_argument("--csv", type=Path, help="write CSV report to this path")
    p.add_argument("--html", type=Path, help="write self-contained HTML report to this path")
    p.add_argument("--home", help="state and cache folder (default $LOOKALIKE_WATCH_HOME or ./data)")
    p.add_argument("--no-cache", action="store_true", help="do not read or write the crt.sh/RDAP cache")
    p.add_argument("--quiet", action="store_true", help="no progress output on stderr")


def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(
        prog="lookalike-watch",
        description="Find look-alike domains of your brand using public DNS, certificate-transparency and RDAP data.",
    )
    ap.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = ap.add_subparsers(dest="command", required=True)

    g = sub.add_parser("generate", help="list candidate look-alikes (no network)")
    _add_generation_args(g)
    g.add_argument("--format", choices=["text", "json", "csv"], default="text")

    s = sub.add_parser("scan", help="check all candidates once and report every registered look-alike")
    _add_scan_args(s)

    w = sub.add_parser("watch", help="scan, compare with the previous run and report only new findings")
    _add_scan_args(w)
    w.add_argument("--db", type=Path, help="SQLite state file (default <home>/watch.sqlite)")
    w.add_argument("--all", action="store_true", help="include already-known findings in the outputs")
    w.add_argument("--fail-on-new", action="store_true", help="exit with status 3 when there are new findings")

    h = sub.add_parser("history", help="list stored watch runs")
    h.add_argument("domain", nargs="?")
    h.add_argument("--db", type=Path)
    h.add_argument("--home")
    return ap


def _options(args: argparse.Namespace) -> ScanOptions:
    return ScanOptions(
        tlds=args.tlds,
        words=args.words,
        kinds=args.kinds,
        owned=owned_from(args.owned),
        concurrency=args.concurrency,
        use_ct=not args.no_ct,
        use_certspotter=args.certspotter,
        ct_brand_search=not args.no_ct_brand_search,
        ct_limit=args.ct_limit,
        use_rdap=not args.no_rdap,
        http_head=args.http_head,
        cert_days=args.cert_days,
        registration_days=args.registration_days,
    )


def _scan(args: argparse.Namespace) -> ScanResult:
    resolvers = args.resolver
    if resolvers is None and os.environ.get("LOOKALIKE_WATCH_RESOLVERS"):
        resolvers = _csv_list(os.environ["LOOKALIKE_WATCH_RESOLVERS"])
    resolver = DnsPythonResolver(resolvers, timeout=args.dns_timeout, lifetime=args.dns_timeout * 2)
    cache_dir = None if args.no_cache else _home(args) / "cache"
    log = (lambda _m: None) if args.quiet else None
    kwargs = {"log": log} if log else {}
    return asyncio.run(run_scan(args.domain, _options(args), resolver=resolver, cache_dir=cache_dir, **kwargs))


def _filter(findings: list[Finding], min_level: str) -> list[Finding]:
    limit = LEVEL_ORDER[min_level]
    return [f for f in findings if LEVEL_ORDER[f.level] <= limit]


def _write_outputs(args: argparse.Namespace, result: ScanResult, findings: list[Finding], diff: Diff | None) -> None:
    for path, text in (
        (args.json, lambda: to_json(result, findings, diff)),
        (args.csv, lambda: to_csv(findings)),
        (args.html, lambda: to_html(result, findings, diff)),
    ):
        if path:
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(text(), encoding="utf-8")
            print(f"wrote {path}", file=sys.stderr)


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        if args.command == "generate":
            cands = generate(args.domain, tlds=args.tlds, words=args.words, kinds=args.kinds)
            if args.format == "json":
                print(json.dumps([{"domain": c.domain, "display": c.display, "kind": c.kind} for c in cands], indent=2))
            elif args.format == "csv":
                print("domain,display,kind")
                for c in cands:
                    print(f"{c.domain},{c.display},{c.kind}")
            else:
                for c in cands:
                    print(f"{c.display:<40} {c.kind}" + (f"  ({c.domain})" if c.unicode else ""))
                counts = Counter(c.kind for c in cands)
                print(
                    f"\n{len(cands)} candidates: " + ", ".join(f"{k} {v}" for k, v in counts.items()), file=sys.stderr
                )
            return 0

        if args.command == "history":
            db = args.db or _home(args) / "watch.sqlite"
            if not db.exists():
                print(f"no watch state at {db}")
                return 0
            with Store(db) as st:
                for run_id, brand, started, n in st.runs(args.domain):
                    print(f"#{run_id:<4} {brand:<30} {started}  {n} findings")
            return 0

        result = _scan(args)
        if args.command == "scan":
            shown = _filter(result.findings, args.min_level)
            print(console(result, shown))
            _write_outputs(args, result, shown, None)
            return 0

        db = args.db or _home(args) / "watch.sqlite"
        with Store(db) as st:
            d = st.watch(result)
        shown = _filter(result.findings if args.all else d.reportable, args.min_level)
        print(console(result, shown, d))
        _write_outputs(args, result, shown, d)
        if args.fail_on_new and not d.baseline and d.reportable:
            return 3
        return 0
    except ValueError as e:
        print(f"error: {e}", file=sys.stderr)
        return 2
    except KeyboardInterrupt:
        return 130


if __name__ == "__main__":
    raise SystemExit(main())
