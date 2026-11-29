"""Shared HTTP plumbing for crt.sh and RDAP: one User-Agent, per-host rate limits, an on-disk cache."""

from __future__ import annotations

import asyncio
import hashlib
import json
import time
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

import httpx

from . import __version__

#: Names the tool and nothing else: no e-mail address, no URL, no user data.
USER_AGENT = f"lookalike-watch/{__version__}"


class JsonCache:
    """Tiny file cache: one JSON file per key, expiry checked on read."""

    def __init__(self, root: Path | None):
        self.root = root
        if root is not None:
            root.mkdir(parents=True, exist_ok=True)

    def _path(self, namespace: str, key: str) -> Path | None:
        if self.root is None:
            return None
        digest = hashlib.sha256(key.encode()).hexdigest()[:32]
        return self.root / namespace / f"{digest}.json"

    def get(self, namespace: str, key: str, ttl: float) -> Any | None:
        p = self._path(namespace, key)
        if p is None or not p.exists():
            return None
        try:
            blob = json.loads(p.read_text())
        except (OSError, ValueError):
            return None
        if time.time() - blob.get("t", 0) > ttl:
            return None
        return blob.get("v")

    def put(self, namespace: str, key: str, value: Any) -> None:
        p = self._path(namespace, key)
        if p is None:
            return
        p.parent.mkdir(parents=True, exist_ok=True)
        tmp = p.with_suffix(".tmp")
        tmp.write_text(json.dumps({"t": time.time(), "k": key, "v": value}))
        tmp.replace(p)


class HostRateLimiter:
    """Enforces a minimum interval between requests to the same host (serialises per host)."""

    def __init__(self, default_interval: float = 1.0, per_host: dict[str, float] | None = None):
        self.default_interval = default_interval
        self.per_host = per_host or {}
        self._locks: dict[str, asyncio.Lock] = {}
        self._last: dict[str, float] = {}

    async def wait(self, url: str) -> asyncio.Lock:
        host = urlsplit(url).hostname or ""
        lock = self._locks.setdefault(host, asyncio.Lock())
        await lock.acquire()
        interval = self.per_host.get(host, self.default_interval)
        delay = self._last.get(host, 0.0) + interval - time.monotonic()
        if delay > 0:
            await asyncio.sleep(delay)
        return lock

    def done(self, url: str, lock: asyncio.Lock) -> None:
        host = urlsplit(url).hostname or ""
        self._last[host] = time.monotonic()
        lock.release()


class FetchError(Exception):
    """Raised when a source stays unavailable after retries."""


def make_client(timeout: float = 30.0) -> httpx.AsyncClient:
    return httpx.AsyncClient(
        headers={"User-Agent": USER_AGENT, "Accept": "application/json"},
        timeout=httpx.Timeout(timeout, connect=10.0),
        follow_redirects=True,
    )


async def get_json(
    client: httpx.AsyncClient,
    limiter: HostRateLimiter,
    url: str,
    *,
    params: dict | None = None,
    headers: dict[str, str] | None = None,
    retries: int = 2,
    backoff: float = 5.0,
    not_found_ok: bool = False,
) -> Any | None:
    """GET JSON with rate limiting and retry on 429/5xx/timeouts. ``None`` for 404 when allowed."""
    last_error = ""
    for attempt in range(retries + 1):
        lock = await limiter.wait(url)
        try:
            resp = await client.get(url, params=params, headers=headers)
        except httpx.HTTPError as e:
            last_error = type(e).__name__
            resp = None
        finally:
            limiter.done(url, lock)
        if resp is not None:
            if resp.status_code == 404 and not_found_ok:
                return None
            if resp.status_code == 200:
                try:
                    return resp.json()
                except ValueError:
                    last_error = "invalid JSON"
            elif resp.status_code in (429, 500, 502, 503, 504):
                last_error = f"HTTP {resp.status_code}"
            else:
                raise FetchError(f"HTTP {resp.status_code} from {urlsplit(url).hostname}")
        if attempt < retries:
            retry_after = 0.0
            if resp is not None and resp.headers.get("retry-after", "").isdigit():
                retry_after = float(resp.headers["retry-after"])
            await asyncio.sleep(max(backoff * (2**attempt), min(retry_after, 120.0)))
    raise FetchError(f"{urlsplit(url).hostname}: {last_error or 'unavailable'}")
