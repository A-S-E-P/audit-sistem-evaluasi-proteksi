"""Tahap 1 — Context & Baseline Calibration (A.S.E.P.).

Mengirim permintaan GET awal ke target_url, mengikuti redirect non-login
(maks 3 hop), mendeteksi login redirect, mengklasifikasikan context &
tech stack, serta melakukan kalibrasi baseline 404 acak (anti-false positive).
"""

from __future__ import annotations

import hashlib
import uuid
from typing import Callable, Optional
from urllib.parse import urljoin, urlparse

import httpx

from core.version import __version__

REDIRECT_STATUSES = {301, 302, 307, 308}
LOGIN_PATHS = ("/login", "/auth", "/signin", "/sign-in", "/masuk", "/sso")


class TargetProfile:
    """Profil target yang dihasilkan dari kalibrasi awal."""

    def __init__(self, target_url: str):
        self.target_url = target_url.rstrip("/")
        self.scan_id = str(uuid.uuid4())
        self.reachable = False
        self.status_code: int | None = None
        self.content_type: str | None = None
        self.context: str | None = None  # json_api | html_frontend | web_service
        self.tech_stack: str | None = None  # nextjs_react | php_laravel | generic_web_service
        self.baseline_404: dict | None = None
        self.headers: dict[str, str] = {}
        self.body: str = ""
        self.error: str | None = None
        self.custom_headers: dict[str, str] = {}
        self.authenticated_scan: bool = False
        self.auth_redirect_detected: bool = False
        self.redirect_location: str = ""
        self.audit_status: str = "ok"


async def _merge_headers(
    custom_headers: dict[str, str] | None, extra: dict[str, str] | None = None
) -> dict[str, str]:
    merged: dict[str, str] = {"User-Agent": f"ASEP-Auditor/{__version__}"}
    if custom_headers:
        merged.update(custom_headers)
    if extra:
        merged.update(extra)
    return merged


def _is_login_redirect(location: str) -> bool:
    loc = (location or "").lower()
    if not loc:
        return False
    parsed = urlparse(loc)
    path = parsed.path or loc
    return any(p in path for p in LOGIN_PATHS)


async def calibrate(
    target_url: str,
    timeout: float = 15.0,
    custom_headers: dict[str, str] | None = None,
    log_cb: Optional[Callable[[str, str, str], None]] = None,
) -> TargetProfile:
    """Jalankan kalibrasi konteks dan baseline 404 terhadap target_url."""
    def _log(stage: str, msg: str, level: str = "info") -> None:
        if log_cb:
            log_cb(stage, msg, level)

    profile = TargetProfile(target_url)
    profile.custom_headers = {k: "" for k in (custom_headers or {})}
    profile.authenticated_scan = bool(custom_headers)

    _log(
        "KALIBRASI",
        f"Mengirim request awal GET {target_url} (auth={'Ya' if profile.authenticated_scan else 'Tidak'})",
    )

    async with httpx.AsyncClient(follow_redirects=False, timeout=timeout) as client:
        try:
            headers = await _merge_headers(custom_headers)
            current_url = target_url
            resp = await client.get(current_url, headers=headers)
            hops = 0

            while resp.status_code in REDIRECT_STATUSES and hops < 3:
                location = resp.headers.get("location", "")
                profile.redirect_location = location
                if _is_login_redirect(location):
                    profile.auth_redirect_detected = True
                    profile.audit_status = "unauthenticated_redirect"
                    _log(
                        "KALIBRASI",
                        f"Terdeteksi redirect autentikasi ke {location} — halaman memerlukan login",
                        "warn",
                    )
                    break
                if not location:
                    break
                next_url = urljoin(current_url, location)
                _log(
                    "KALIBRASI",
                    f"Mengikuti redirect non-login HTTP {resp.status_code} -> {next_url}",
                )
                current_url = next_url
                profile.target_url = current_url.rstrip("/")
                resp = await client.get(current_url, headers=headers)
                hops += 1

            profile.reachable = True
            profile.status_code = resp.status_code
            profile.headers = dict(resp.headers)
            profile.content_type = resp.headers.get("content-type", "")
            profile.body = resp.text
            _log(
                "KALIBRASI",
                f"Target merespons HTTP {resp.status_code} | Content-Type: {profile.content_type or '-'}",
                "success",
            )
        except httpx.RequestError as exc:
            profile.reachable = False
            profile.error = str(exc)
            _log("KALIBRASI", f"Gagal terhubung ke target: {exc}", "error")
            return profile

        ct = (profile.content_type or "").lower()
        if "application/json" in ct:
            profile.context = "json_api"
        elif "text/html" in ct:
            profile.context = "html_frontend"
        else:
            profile.context = "web_service"

        body_lower = profile.body.lower()
        x_powered_by = profile.headers.get("x-powered-by", "").lower()
        set_cookie = " ".join(resp.headers.get_list("set-cookie")).lower()

        if "/_next/static" in body_lower or "__next_f" in body_lower or "next.js" in x_powered_by:
            profile.tech_stack = "nextjs_react"
        elif "php" in x_powered_by or "laravel_session" in set_cookie or "xsrf-token" in set_cookie:
            profile.tech_stack = "php_laravel"
        else:
            profile.tech_stack = "generic_web_service"

        _log(
            "KALIBRASI",
            f"Klasifikasi target -> Context: {profile.context} | Tech Stack: {profile.tech_stack}",
        )

        # Kalibrasi baseline 404 pada root origin
        parsed_target = urlparse(profile.target_url)
        root_origin = f"{parsed_target.scheme}://{parsed_target.netloc}"
        probe_path = f"/__asep_baseline_probe_{uuid.uuid4().hex}__"
        probe_url = root_origin + probe_path
        _log("KALIBRASI", f"Menjalankan kalibrasi baseline 404 acak -> {probe_path}")
        try:
            headers = await _merge_headers(custom_headers)
            probe_resp = await client.get(probe_url, headers=headers)
            profile.baseline_404 = {
                "path": probe_path,
                "status_code": probe_resp.status_code,
                "content_length": len(probe_resp.content),
                "body_hash": hashlib.sha256(probe_resp.content).hexdigest(),
            }
            _log(
                "KALIBRASI",
                f"Baseline 404 tercatat: HTTP {probe_resp.status_code} ({len(probe_resp.content)} bytes)",
            )
        except httpx.RequestError as exc:
            profile.baseline_404 = {
                "path": probe_path,
                "status_code": None,
                "content_length": 0,
                "body_hash": hashlib.sha256(b"").hexdigest(),
                "error": str(exc),
            }
            _log("KALIBRASI", f"Probe baseline 404 gagal: {exc}", "warn")

    return profile
