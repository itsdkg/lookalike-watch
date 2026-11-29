"""Output: console table, JSON, CSV and a self-contained HTML report (inline CSS, no external requests)."""

from __future__ import annotations

import csv
import io
import json
from html import escape

from .scan import Finding, ScanResult
from .store import Diff

LEVEL_ORDER = {"high": 0, "medium": 1, "low": 2}


def _flag_text(f: Finding) -> str:
    return ",".join(f.flags) or "-"


def console(result: ScanResult, findings: list[Finding], diff: Diff | None = None, *, width: int = 100) -> str:
    out = io.StringIO()
    w = out.write
    w(f"\nlookalike-watch {result.tool_version}  brand: {result.brand}  run: {result.started_at}\n")
    w(f"candidates: {result.candidates}   registered: {result.registered}   shown: {len(findings)}\n")
    for k, v in result.sources.items():
        w(f"  source {k}: {v}\n")
    if diff is not None:
        if diff.baseline:
            w("watch: first run for this brand, everything is new (baseline stored)\n")
        else:
            w(
                f"watch: compared with run #{diff.previous_run_id}: {len(diff.new)} new, "
                f"{len(diff.escalated)} escalated, {len(diff.gone)} no longer registered\n"
            )
    for n in result.notes:
        w(f"  note: {n}\n")
    if not findings:
        w("\nNo findings to report.\n")
    else:
        w("\n")
        head = f"{'score':>5}  {'level':<6}  {'domain':<34}  {'kind':<20}  flags"
        w(head + "\n" + "-" * min(width, len(head) + 30) + "\n")
        for f in findings:
            name = f.display if f.display == f.domain else f"{f.display} ({f.domain})"
            change = f"  [{f.change}]" if diff is not None and f.change else ""
            w(f"{f.points:>5}  {f.level:<6}  {name:<34}  {f.kind:<20}  {_flag_text(f)}{change}\n")
        top = [f for f in findings if f.level in ("high", "medium")][:5]
        for f in top:
            w(f"\n{f.display}  ({f.level}, {f.points})\n")
            for r in f.reasons:
                w(f"  why:  {r}\n")
            for a in f.actions:
                w(f"  do:   {a}\n")
    if result.defensive:
        w("\nUnregistered look-alikes worth registering defensively:\n  ")
        w(", ".join(d["display"] for d in result.defensive) + "\n")
    return out.getvalue()


def to_json(result: ScanResult, findings: list[Finding], diff: Diff | None = None) -> str:
    d = result.to_dict()
    d["findings"] = [f.to_dict() for f in findings]
    if diff is not None:
        d["watch"] = {
            "baseline": diff.baseline,
            "previous_run_id": diff.previous_run_id,
            "new": [f.domain for f in diff.new],
            "escalated": [f.domain for f in diff.escalated],
            "gone": diff.gone,
        }
    return json.dumps(d, indent=2, ensure_ascii=False)


CSV_FIELDS = (
    "domain", "display", "kind", "word", "points", "level", "flags", "change", "mx", "ns", "a", "spf",
    "cert_count", "first_cert", "newest_cert", "registered_on", "registrar", "abuse_email", "reasons", "actions",
)  # fmt: skip


def to_csv(findings: list[Finding]) -> str:
    buf = io.StringIO()
    w = csv.DictWriter(buf, fieldnames=CSV_FIELDS)
    w.writeheader()
    for f in findings:
        d = f.to_dict()
        row = {k: d.get(k, "") for k in CSV_FIELDS}
        for k in ("flags", "mx", "ns", "a"):
            row[k] = " ".join(d[k])
        row["reasons"] = " | ".join(f.reasons)
        row["actions"] = " | ".join(f.actions)
        w.writerow(row)
    return buf.getvalue()


_CSS = """
:root{--bg:#f7f7f5;--card:#fff;--fg:#1d1d1b;--muted:#6b6b66;--line:#e3e3de;--high:#b42318;--high-bg:#fdecea;
--med:#a15c00;--med-bg:#fff4e0;--low:#3d6b35;--low-bg:#eaf3e6;--accent:#2f4fb5}
@media (prefers-color-scheme:dark){:root{--bg:#141413;--card:#1e1e1c;--fg:#ecece8;--muted:#a3a39c;--line:#33332f;
--high:#ff8a7a;--high-bg:#3a1d19;--med:#ffc266;--med-bg:#36290f;--low:#9fd18f;--low-bg:#1d2d18;--accent:#9db1ff}}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--fg);
font:15px/1.5 -apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,Helvetica,Arial,sans-serif}
main{max-width:1080px;margin:0 auto;padding:28px 16px 48px}
h1{font-size:22px;margin:0 0 4px}h2{font-size:16px;margin:28px 0 10px}
.muted{color:var(--muted)}.mono{font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;font-size:13px}
.tiles{display:grid;grid-template-columns:repeat(auto-fit,minmax(140px,1fr));gap:10px;margin:18px 0}
.tile{background:var(--card);border:1px solid var(--line);border-radius:10px;padding:12px 14px}
.tile b{display:block;font-size:24px;line-height:1.2}.tile span{color:var(--muted);font-size:13px}
.notes{background:var(--card);border:1px solid var(--line);border-radius:10px;padding:10px 14px;font-size:14px}
.notes li{margin:2px 0}
details{background:var(--card);border:1px solid var(--line);border-radius:10px;margin:8px 0}
summary{cursor:pointer;list-style:none;padding:10px 14px;display:flex;gap:12px;align-items:center;flex-wrap:wrap}
summary::-webkit-details-marker{display:none}
.badge{font-size:12px;font-weight:600;border-radius:999px;padding:2px 9px;white-space:nowrap}
.high{color:var(--high);background:var(--high-bg)}.medium{color:var(--med);background:var(--med-bg)}
.low{color:var(--low);background:var(--low-bg)}
.score{font-variant-numeric:tabular-nums;font-weight:600;min-width:2.5em}
.dom{font-weight:600;word-break:break-all}.kind{color:var(--muted);font-size:13px}
.flag{font-size:12px;border:1px solid var(--line);border-radius:6px;padding:1px 6px;color:var(--muted)}
.change{font-size:12px;color:var(--accent);font-weight:600}
.body{padding:0 14px 14px;border-top:1px solid var(--line)}
.body h3{font-size:13px;text-transform:uppercase;letter-spacing:.04em;color:var(--muted);margin:14px 0 4px}
.body ul{margin:0;padding-left:20px}
table{border-collapse:collapse;width:100%}td{padding:3px 8px 3px 0;vertical-align:top}
td:first-child{color:var(--muted);white-space:nowrap;width:120px}
footer{margin-top:32px;color:var(--muted);font-size:13px}
a{color:var(--accent)}
"""


def _li(items: list[str]) -> str:
    return "".join(f"<li>{escape(i)}</li>" for i in items)


def _finding_html(f: Finding, show_change: bool, first: bool = False) -> str:
    name = escape(f.display)
    puny = f' <span class="mono muted">{escape(f.domain)}</span>' if f.display != f.domain else ""
    flags = "".join(f'<span class="flag">{escape(x)}</span>' for x in f.flags)
    change = f'<span class="change">{escape(f.change)}</span>' if show_change and f.change else ""
    rows = [
        ("MX", ", ".join(f.mx) or "none"),
        ("NS", ", ".join(f.ns) or "none"),
        ("A / AAAA", ", ".join([*f.a, *f.aaaa]) or "none"),
        ("SPF", f.spf or "none"),
        (
            "Certificates",
            f"{f.cert_count} in CT logs"
            + (f", first {f.first_cert[:10]}, newest {f.newest_cert[:10]}" if f.newest_cert else ""),
        ),
        ("Registered", f.registered_on[:10] if f.registered_on else "unknown"),
        ("Registrar", f.registrar or "unknown"),
        ("Abuse contact", f.abuse_email or "unknown"),
    ]
    if f.http:
        rows.append(("HTTP HEAD", f"{f.http.get('status') or f.http.get('error')} {f.http.get('location', '')}"))
    table = "".join(f"<tr><td>{escape(k)}</td><td class='mono'>{escape(str(v))}</td></tr>" for k, v in rows)
    certs = ""
    if f.certs:
        certs = (
            "<h3>Recent certificates</h3><ul>"
            + "".join(
                f"<li class='mono'>{escape(c['not_before'][:10])} {escape(c['issuer'])}: "
                f"{escape(', '.join(c['names'][:4]))}"
                f" (<a href='https://crt.sh/?id={int(c['crtsh_id'])}'>crt.sh</a>)</li>"
                for c in f.certs
            )
            + "</ul>"
        )
    open_attr = " open" if f.level == "high" or first else ""
    return (
        f"<details{open_attr}><summary><span class='score'>{f.points}</span>"
        f"<span class='badge {escape(f.level)}'>{escape(f.level)}</span>"
        f"<span class='dom'>{name}</span>{puny}<span class='kind'>{escape(f.kind)}</span>{flags}{change}</summary>"
        f"<div class='body'><h3>Why it matters</h3><ul>{_li(f.reasons)}</ul>"
        f"<h3>What to do</h3><ul>{_li(f.actions)}</ul><h3>Evidence</h3><table>{table}</table>{certs}</div></details>"
    )


def to_html(result: ScanResult, findings: list[Finding], diff: Diff | None = None) -> str:
    counts = {lvl: sum(1 for f in findings if f.level == lvl) for lvl in ("high", "medium", "low")}
    with_mx = sum(1 for f in findings if "mx" in f.flags)
    title = f"Look-alike domains of {result.brand}"
    if diff is not None and not diff.baseline:
        scope = f"New since run #{diff.previous_run_id}: {len(diff.new)} new, {len(diff.escalated)} escalated"
    elif diff is not None:
        scope = "First watch run: every registered look-alike is listed as new"
    else:
        scope = "All registered look-alikes"
    notes = [*(f"{k}: {v}" for k, v in result.sources.items()), *result.notes]
    tiles = [
        (result.candidates, "candidates checked"),
        (result.registered, "registered"),
        (counts["high"], "high"),
        (counts["medium"], "medium"),
        (counts["low"], "low"),
        (with_mx, "can receive mail"),
    ]
    tiles_html = "".join(f"<div class='tile'><b>{n}</b><span>{escape(t)}</span></div>" for n, t in tiles)
    body = (
        "".join(_finding_html(f, diff is not None, i == 0) for i, f in enumerate(findings))
        or "<p class='muted'>No findings.</p>"
    )
    defensive = ""
    if result.defensive:
        defensive = (
            "<h2>Unregistered look-alikes worth registering defensively</h2><p class='mono'>"
            + escape(", ".join(d["display"] for d in result.defensive))
            + "</p>"
        )
    gone = ""
    if diff is not None and diff.gone:
        gone = "<h2>No longer registered since last run</h2><p class='mono'>" + escape(", ".join(diff.gone)) + "</p>"
    return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>{escape(title)}</title><style>{_CSS}</style></head>
<body><main>
<h1>{escape(title)}</h1>
<div class="muted">{escape(scope)}. Run {escape(result.started_at)} UTC,
lookalike-watch {escape(result.tool_version)}.</div>
<div class="tiles">{tiles_html}</div>
<div class="notes"><ul>{_li(notes)}</ul></div>
<h2>Findings</h2>
{body}
{defensive}{gone}
<footer>Data from public DNS, certificate-transparency search (crt.sh, optionally Cert Spotter)
and RDAP only. Scores are heuristics: check each domain before acting.
A registered look-alike is not proof of bad intent.</footer>
</main></body></html>
"""
