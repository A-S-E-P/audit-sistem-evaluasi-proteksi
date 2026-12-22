"""Tahap Surface Discovery — Lightweight Passive Web Crawler (A.S.E.P.).

Menelusuri tautan internal HTML secara non-intrusif untuk memetakan
endpoint dan parameter input (query string & form) tanpa mengirim payload serangan.
"""

from __future__ import annotations

from typing import Callable, Optional
from urllib.parse import parse_qs, urljoin, urlparse, urlunparse

import httpx
from bs4 import BeautifulSoup

from core.version import __version__

STATIC_EXTENSIONS = {
    ".png", ".jpg", ".jpeg", ".gif", ".webp", ".css", ".js", ".svg",
    ".ico", ".woff", ".woff2", ".ttf", ".eot", ".pdf", ".zip", ".gz",
}


class WebCrawler:
    """Crawler pasif ringan untuk pemetaan permukaan aplikasi web."""

    def __init__(
        self,
        base_url: str,
        custom_headers: dict[str, str] | None = None,
        max_depth: int = 2,
        max_urls: int = 15,
        timeout: float = 15.0,
        log_cb: Optional[Callable[[str, str, str], None]] = None,
    ):
        self.base_url = self._canonical_url(base_url)
        self.custom_headers = custom_headers or {}
        self.max_depth = max_depth
        self.max_urls = max_urls
        self.timeout = timeout
        self.log_cb = log_cb
        self.visited: set[str] = set()
        self.discovered_urls: list[str] = []
        self.parameterized_targets: list[dict] = []
        self._seen_targets: set[tuple[str, str, tuple[str, ...]]] = set()

    @staticmethod
    def _canonical_url(url: str) -> str:
        parsed = urlparse(url)
        path = parsed.path.rstrip("/") or "/"
        normalized = parsed._replace(path=path, fragment="")
        return urlunparse(normalized)

    def _is_static(self, url: str) -> bool:
        path = urlparse(url).path.lower()
        return any(path.endswith(ext) for ext in STATIC_EXTENSIONS)

    def _normalize(self, url: str, base: str) -> str:
        return self._canonical_url(urljoin(base, url))

    def _same_origin(self, url: str) -> bool:
        p = urlparse(url)
        bp = urlparse(self.base_url)
        return p.scheme in ("http", "https") and p.netloc == bp.netloc

    def _url_params(self, url: str) -> list[str]:
        return list(parse_qs(urlparse(url).query).keys())

    def _add_target(self, target: dict) -> None:
        key = (
            target["url"],
            target["method"].upper(),
            tuple(sorted(set(target["parameters"]))),
        )
        if key not in self._seen_targets:
            self._seen_targets.add(key)
            target["parameters"] = sorted(set(target["parameters"]))
            self.parameterized_targets.append(target)

    def _form_params(self, soup: BeautifulSoup, base_url: str) -> list[dict]:
        targets: list[dict] = []
        for form in soup.find_all("form"):
            action = form.get("action", "") or ""
            method = (form.get("method") or "GET").upper()
            form_url = self._normalize(action, base_url).split("?")[0]
            if not self._same_origin(form_url):
                continue

            params: list[str] = []
            for tag in form.find_all(["input", "select", "textarea"]):
                name = tag.get("name")
                if not name:
                    continue
                if tag.name == "input" and tag.get("type", "").lower() == "hidden":
                    if "csrf" in name.lower() or "token" in name.lower():
                        continue
                params.append(name)

            if params:
                targets.append(
                    {
                        "url": form_url,
                        "method": method,
                        "parameters": params,
                        "source": "form",
                    }
                )
        return targets

    async def crawl(self) -> dict:
        headers = {"User-Agent": f"ASEP-Auditor/{__version__}"}
        headers.update(self.custom_headers)
        queue: list[tuple[str, int]] = [(self.base_url, 0)]

        async with httpx.AsyncClient(
            follow_redirects=False, timeout=self.timeout, headers=headers
        ) as client:
            while queue and len(self.discovered_urls) < self.max_urls:
                url, depth = queue.pop(0)
                if depth > self.max_depth or url in self.visited or self._is_static(url):
                    continue
                self.visited.add(url)

                try:
                    resp = await client.get(url)
                    if resp.status_code < 200 or resp.status_code >= 300:
                        continue
                    ct = resp.headers.get("content-type", "").lower()
                    if "text/html" not in ct:
                        continue

                    self.discovered_urls.append(url)
                    if self.log_cb:
                        self.log_cb(
                            "CRAWLER",
                            f"Memetakan halaman internal (depth {depth}): {url}",
                            "info",
                        )

                    url_params = self._url_params(url)
                    if url_params:
                        self._add_target(
                            {
                                "url": url.split("?")[0],
                                "method": "GET",
                                "parameters": url_params,
                                "source": "query",
                                "full_url": url,
                            }
                        )

                    soup = BeautifulSoup(resp.text, "html.parser")
                    for a in soup.find_all("a", href=True):
                        href = a["href"].strip()
                        if not href or href.startswith(("#", "javascript:", "mailto:", "tel:")):
                            continue
                        normalized = self._normalize(href, url)
                        if (
                            self._same_origin(normalized)
                            and not self._is_static(normalized)
                            and normalized not in self.visited
                        ):
                            queue.append((normalized, depth + 1))

                    for ft in self._form_params(soup, url):
                        self._add_target(ft)
                except Exception:
                    continue

        return {
            "discovered_urls": self.discovered_urls,
            "discovered_urls_count": len(self.discovered_urls),
            "parameterized_targets": self.parameterized_targets,
            "discovered_parameters": sorted(
                set(p for t in self.parameterized_targets for p in t["parameters"])
            ),
        }
