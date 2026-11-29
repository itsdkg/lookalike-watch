"""Optional "is it live" check: ONE HTTPS HEAD request per domain. Off by default.

This is the only place the tool talks to a found domain directly. It sends no body, follows no
redirects, reads no content and uses a short timeout. Enable it only if you accept that the
domain's operator can see the request (and your IP address) in their logs.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass

import httpx

from .net import USER_AGENT


@dataclass(slots=True)
class HeadResult:
    domain: str
    status: int | None = None
    location: str = ""
    error: str = ""

    def to_dict(self) -> dict:
        return asdict(self)


async def head(client: httpx.AsyncClient, domain: str) -> HeadResult:
    try:
        resp = await client.head(f"https://{domain}/", follow_redirects=False)
    except httpx.HTTPError as e:
        return HeadResult(domain=domain, error=type(e).__name__)
    return HeadResult(domain=domain, status=resp.status_code, location=resp.headers.get("location", "")[:200])


def make_head_client(timeout: float = 5.0) -> httpx.AsyncClient:
    return httpx.AsyncClient(headers={"User-Agent": USER_AGENT}, timeout=timeout, follow_redirects=False)
