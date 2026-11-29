"""Local SQLite state for watch mode: every run is stored, and a run is compared with the previous one."""

from __future__ import annotations

import json
import sqlite3
from dataclasses import dataclass
from pathlib import Path

from .scan import Finding, ScanResult

SCHEMA = """
CREATE TABLE IF NOT EXISTS runs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    brand TEXT NOT NULL,
    started_at TEXT NOT NULL,
    finished_at TEXT NOT NULL,
    summary TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS findings (
    run_id INTEGER NOT NULL REFERENCES runs(id) ON DELETE CASCADE,
    domain TEXT NOT NULL,
    level TEXT NOT NULL,
    points INTEGER NOT NULL,
    flags TEXT NOT NULL,
    data TEXT NOT NULL,
    PRIMARY KEY (run_id, domain)
);
CREATE INDEX IF NOT EXISTS runs_brand ON runs(brand, id);
"""

#: Flags whose appearance on a known domain counts as a new finding (the domain got more dangerous).
ESCALATING_FLAGS = ("mx", "spf", "new-cert", "new-registration", "resolves", "http-live")
LEVEL_RANK = {"low": 0, "medium": 1, "high": 2}


@dataclass(slots=True)
class Diff:
    baseline: bool  # True when there was no previous run for this brand
    previous_run_id: int | None
    new: list[Finding]
    escalated: list[Finding]
    gone: list[str]

    @property
    def reportable(self) -> list[Finding]:
        return sorted([*self.new, *self.escalated], key=lambda f: (-f.points, f.domain))


def diff(previous: dict[str, dict] | None, current: list[Finding]) -> Diff:
    """Compare current findings with the previous run's (domain -> {level, flags})."""
    if previous is None:
        for f in current:
            f.change = "new"
        return Diff(True, None, list(current), [], [])
    new, escalated = [], []
    for f in current:
        old = previous.get(f.domain)
        if old is None:
            f.change = "new"
            new.append(f)
            continue
        gained = [fl for fl in f.flags if fl in ESCALATING_FLAGS and fl not in old["flags"]]
        level_up = LEVEL_RANK.get(f.level, 0) > LEVEL_RANK.get(old["level"], 0)
        if gained or level_up:
            parts = [f"+{g}" for g in gained]
            if level_up:
                parts.append(f"{old['level']}->{f.level}")
            f.change = "escalated: " + ", ".join(parts)
            escalated.append(f)
        else:
            f.change = ""
    current_domains = {f.domain for f in current}
    gone = sorted(d for d in previous if d not in current_domains)
    return Diff(False, None, new, escalated, gone)


class Store:
    def __init__(self, path: Path):
        path.parent.mkdir(parents=True, exist_ok=True)
        self.path = path
        self.db = sqlite3.connect(path)
        self.db.execute("PRAGMA foreign_keys = ON")
        self.db.executescript(SCHEMA)

    def close(self) -> None:
        self.db.close()

    def __enter__(self) -> Store:
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()

    def last_run(self, brand: str) -> tuple[int, dict[str, dict]] | None:
        row = self.db.execute("SELECT id FROM runs WHERE brand = ? ORDER BY id DESC LIMIT 1", (brand,)).fetchone()
        if row is None:
            return None
        run_id = row[0]
        rows = self.db.execute("SELECT domain, level, flags FROM findings WHERE run_id = ?", (run_id,)).fetchall()
        return run_id, {d: {"level": lvl, "flags": json.loads(fl)} for d, lvl, fl in rows}

    def save(self, result: ScanResult) -> int:
        summary = {k: v for k, v in result.to_dict().items() if k != "findings"}
        with self.db:
            cur = self.db.execute(
                "INSERT INTO runs (brand, started_at, finished_at, summary) VALUES (?, ?, ?, ?)",
                (result.brand, result.started_at, result.finished_at, json.dumps(summary)),
            )
            run_id = int(cur.lastrowid or 0)
            self.db.executemany(
                "INSERT INTO findings (run_id, domain, level, points, flags, data) VALUES (?, ?, ?, ?, ?, ?)",
                [
                    (run_id, f.domain, f.level, f.points, json.dumps(f.flags), json.dumps(f.to_dict()))
                    for f in result.findings
                ],
            )
        return run_id

    def runs(self, brand: str | None = None) -> list[tuple[int, str, str, int]]:
        q = "SELECT r.id, r.brand, r.started_at, COUNT(f.domain) FROM runs r LEFT JOIN findings f ON f.run_id = r.id"
        args: tuple = ()
        if brand:
            q += " WHERE r.brand = ?"
            args = (brand,)
        q += " GROUP BY r.id ORDER BY r.id"
        return [tuple(r) for r in self.db.execute(q, args).fetchall()]

    def watch(self, result: ScanResult) -> Diff:
        """Diff against the previous run for the brand, then store this run."""
        prev = self.last_run(result.brand)
        d = diff(prev[1] if prev else None, result.findings)
        d.previous_run_id = prev[0] if prev else None
        self.save(result)
        return d
