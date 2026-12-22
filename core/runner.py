"""Audit Runner — A.S.E.P. (Audit Sistem & Evaluasi Proteksi).

Mesin evaluasi keamanan web berbasis YAML yang menggabungkan seluruh fitur:
- Passive Security Configuration Audit (OWASP Top 10:2021)
- Surface Discovery & Passive Parameter Analysis
- Differential Access Control Check (auth vs unauth)
- Active Fuzzing / DAST (XSS, SQLi Error, Path Traversal, Open Redirect, SSRF)
- Anti-False Positive Baseline 404 & Baseline Error Comparison
- Kalkulasi CVSS v3.1 resmi, CWE, CVE, MITRE ATT&CK & Security Scoring (0–100)
"""

from __future__ import annotations

import asyncio
import glob
import hashlib
import os
import re
from typing import Any, Callable, Optional
from urllib.parse import urlparse

import httpx
import yaml
from bs4 import BeautifulSoup

from core.crawler import WebCrawler
from core.standards import calculate_cvss_v31
from core.version import __version__

SEVERITY_PENALTY = {
    "critical": 25,
    "high": 15,
    "medium": 8,
    "low": 3,
    "info": 0,
}

CORS_TEST_ORIGIN = "https://audit-origin-check.example"
EVIL_ORIGIN = "https://evil-audit.local"
SSRF_MARKER_HOST = "ssrf-audit.local"
REDIRECT_STATUSES = {301, 302, 307, 308}

FALLBACK_PARAMS = ["q", "search", "id", "redirect", "next", "file", "url"]

SQL_ERROR_PATTERNS = [
    r"SQLSTATE\[",
    r"You have an error in your SQL syntax",
    r"Warning:\s*mysql_",
    r"PostgreSQL.*ERROR",
    r"ORA-\d{5}",
    r"PDOException",
    r"SQLite3::OperationalError",
]

PATH_TRAVERSAL_SIGNATURES = ["root:x:0:0:", "[extensions]", "[fonts]"]

SSRF_ERROR_PATTERNS = [
    r"ssrf-audit\.local",
    r"getaddrinfo",
    r"Name or service not known",
    r"nodename nor servname",
    r"cURL error 6",
    r"Could not resolve host",
    r"ENOTFOUND",
]

DEBUG_TRACE_PATTERNS = [
    r"Traceback \(most recent call last\):",
    r"Whoops! There was an error",
    r"Illuminate\\.*Exception",
    r"Fatal error:\s+Uncaught",
    r"at Object\.<anonymous>",
]


def load_rules(rules_dir: str) -> list[dict]:
    rules = []
    for path in sorted(glob.glob(os.path.join(rules_dir, "*.yaml"))):
        with open(path, "r", encoding="utf-8") as f:
            rule = yaml.safe_load(f)
        if rule:
            rule["_source_file"] = os.path.basename(path)
            rules.append(rule)
    return rules


def rule_applies(rule: dict, context: str) -> bool:
    applicable = rule.get("applicable_contexts") or []
    return True if not applicable else (context in applicable)


def response_matches_baseline(resp: httpx.Response, baseline: dict) -> bool:
    if not baseline:
        return False
    resp_hash = hashlib.sha256(resp.content).hexdigest()
    if baseline.get("body_hash") and resp_hash == baseline["body_hash"]:
        return True
    if baseline.get("content_length") is not None:
        if abs(len(resp.content) - baseline["content_length"]) <= 5:
            return True
    return False


def _redact_cookie(raw_cookie: str) -> str:
    parts = [p.strip() for p in raw_cookie.split(";")]
    if not parts:
        return "[REDACTED]"
    if "=" in parts[0]:
        name, _, _ = parts[0].partition("=")
        parts[0] = f"{name.strip()}=[REDACTED]"
    else:
        parts[0] = "[REDACTED]"
    return "; ".join(parts)


def _resolve_request_url(profile, path: str) -> str:
    if not path or path == "/":
        return profile.target_url
    parsed = urlparse(profile.target_url)
    origin = f"{parsed.scheme}://{parsed.netloc}"
    if path.startswith("/."):
        return origin + path
    if parsed.path and parsed.path.rstrip("/").endswith(path.rstrip("/")):
        return profile.target_url
    return origin + path


def _build_finding(
    rule: dict,
    *,
    path: str,
    url: str,
    method: str,
    evidence: dict,
    is_active_finding: bool = False,
    detection_type: str = "passive",
) -> dict:
    cvss_vector = rule.get("cvss_vector") or ""
    computed_cvss = calculate_cvss_v31(cvss_vector) if cvss_vector else None
    cvss_score = (
        computed_cvss["base_score"]
        if computed_cvss is not None
        else float(rule.get("cvss_score") or 0.0)
    )
    return {
        "rule_id": rule.get("id"),
        "name": rule.get("name"),
        "owasp_category": rule.get("owasp_category"),
        "cwe": rule.get("cwe"),
        "cve_references": rule.get("cve_references") or [],
        "mitre_attack": rule.get("mitre_attack") or [],
        "severity": (rule.get("severity") or "info").lower(),
        "cvss_score": cvss_score,
        "cvss_vector": cvss_vector,
        "cvss_metrics": computed_cvss["metrics"] if computed_cvss else {},
        "path": path,
        "url": url,
        "method": method,
        "evidence": evidence,
        "remediation": rule.get("remediation") or {},
        "applicable_contexts": rule.get("applicable_contexts") or [],
        "is_active_finding": bool(is_active_finding),
        "detection_type": detection_type,
    }


def evaluate_conditions(
    resp: httpx.Response,
    conditions: list,
    profile,
    reconnaissance: dict | None = None,
) -> tuple:
    evidence: dict[str, Any] = {}
    is_https = urlparse(str(resp.url)).scheme == "https"

    for cond in conditions or []:
        ctype = cond.get("type")

        if ctype == "header_missing":
            header_name = (cond.get("header") or "").lower()
            present = {k.lower() for k in resp.headers.keys()}
            if header_name not in present:
                evidence["missing_header"] = header_name
                evidence["present_headers"] = sorted(present)
                return True, evidence, False, None

        elif ctype == "csp_missing_or_weak":
            csp = resp.headers.get("content-security-policy", "")
            if not csp:
                evidence["missing_header"] = "content-security-policy"
                evidence["reason"] = "Header Content-Security-Policy tidak ditemukan"
                return True, evidence, False, None
            csp_lower = csp.lower()
            weak = []
            if "'unsafe-inline'" in csp_lower:
                weak.append("'unsafe-inline'")
            if "'unsafe-eval'" in csp_lower:
                weak.append("'unsafe-eval'")
            if re.search(r"(script-src|default-src)[^;]*\s\*(\s|;|$)", csp_lower):
                weak.append("wildcard (*)")
            if weak:
                evidence["content_security_policy"] = csp[:300]
                evidence["weak_directives"] = weak
                evidence["reason"] = "Header CSP ada tetapi mengandung direktif longgar"
                return True, evidence, False, None

        elif ctype == "security_headers_missing":
            required = [h.lower() for h in (cond.get("headers") or [])]
            present = {k.lower() for k in resp.headers.keys()}
            missing = [h for h in required if h not in present]
            if missing:
                evidence["missing_headers"] = missing
                evidence["present_headers"] = sorted(present)
                return True, evidence, False, None

        elif ctype == "header_any_missing":
            candidates = [h.lower() for h in (cond.get("headers") or [])]
            present = {k.lower() for k in resp.headers.keys()}
            if candidates and not any(c in present for c in candidates):
                evidence["expected_any_of"] = candidates
                evidence["present_headers"] = sorted(present)
                return True, evidence, False, None

        elif ctype == "header_present":
            header_name = (cond.get("header") or "").lower()
            for k, v in resp.headers.items():
                if k.lower() == header_name:
                    evidence["header"] = header_name
                    evidence["value"] = v
                    return True, evidence, False, None

        elif ctype == "header_version_disclosure":
            check_headers = [h.lower() for h in (cond.get("headers") or ["server", "x-aspnet-version", "x-generator"])]
            disclosed = [
                {"header": k, "value": v}
                for k, v in resp.headers.items()
                if k.lower() in check_headers and re.search(r"\d+\.\d+", v)
            ]
            if disclosed:
                evidence["disclosed_versions"] = disclosed
                return True, evidence, False, None

        elif ctype == "cookie_insecure":
            insecure = []
            for raw_cookie in resp.headers.get_list("set-cookie"):
                vl = raw_cookie.lower()
                missing_flags = []
                if "httponly" not in vl:
                    missing_flags.append("HttpOnly")
                if "samesite" not in vl:
                    missing_flags.append("SameSite")
                if is_https and "secure" not in vl:
                    missing_flags.append("Secure")
                if missing_flags:
                    insecure.append({"cookie": _redact_cookie(raw_cookie), "missing": missing_flags})
            if insecure:
                evidence["insecure_cookies"] = insecure
                return True, evidence, False, None

        elif ctype == "auth_cache_control":
            has_session = bool(profile.authenticated_scan) or bool(resp.headers.get_list("set-cookie"))
            if not has_session:
                return False, evidence, False, None
            cc = resp.headers.get("cache-control", "").lower()
            if "no-store" not in cc:
                evidence["cache_control"] = resp.headers.get("cache-control", "(missing)")
                evidence["authenticated_scan"] = bool(profile.authenticated_scan)
                evidence["sets_cookie"] = bool(resp.headers.get_list("set-cookie"))
                return True, evidence, False, None

        elif ctype == "mixed_content_check":
            if not is_https or "text/html" not in resp.headers.get("content-type", "").lower():
                return False, evidence, False, None
            soup = BeautifulSoup(resp.text, "html.parser")
            insecure_refs = []
            for tag, attr in (("script", "src"), ("link", "href"), ("img", "src"), ("iframe", "src")):
                for el in soup.find_all(tag):
                    val = (el.get(attr) or "").strip()
                    if val.lower().startswith("http://"):
                        insecure_refs.append({"tag": tag, attr: val})
            if insecure_refs:
                evidence["mixed_content_assets"] = insecure_refs[:10]
                evidence["total_mixed_content"] = len(insecure_refs)
                return True, evidence, False, None

        elif ctype == "injection_defense_posture":
            ct = resp.headers.get("content-type", "").lower()
            if "text/html" not in ct:
                return False, evidence, False, None
            soup = BeautifulSoup(resp.text, "html.parser")
            forms = soup.find_all("form")
            inline_handlers = [
                tag.name for tag in soup.find_all(True)
                if any(attr.lower().startswith("on") for attr in tag.attrs)
            ]
            csp = resp.headers.get("content-security-policy", "").lower()
            has_strict_script_csp = bool(csp) and "'unsafe-inline'" not in csp and "script-src" in csp
            if (forms or inline_handlers) and not has_strict_script_csp:
                evidence["forms_count"] = len(forms)
                evidence["inline_event_handlers_count"] = len(inline_handlers)
                evidence["has_strict_script_csp"] = has_strict_script_csp
                return True, evidence, False, None

        elif ctype == "missing_sri":
            if "text/html" not in resp.headers.get("content-type", "").lower():
                return False, evidence, False, None
            soup = BeautifulSoup(resp.text, "html.parser")
            target_host = urlparse(str(resp.url)).netloc
            missing_assets = []
            for tag in soup.find_all("script", src=True):
                src = tag["src"].strip()
                if src.startswith(("http://", "https://", "//")):
                    host = urlparse("https:" + src if src.startswith("//") else src).netloc
                    if host and host != target_host and not tag.get("integrity"):
                        missing_assets.append({"tag": "script", "src": src})
            for tag in soup.find_all("link", href=True):
                rel = " ".join(tag.get("rel") or []).lower()
                href = tag["href"].strip()
                if "stylesheet" in rel and href.startswith(("http://", "https://", "//")):
                    host = urlparse("https:" + href if href.startswith("//") else href).netloc
                    if host and host != target_host and not tag.get("integrity"):
                        missing_assets.append({"tag": "link", "href": href})
            if missing_assets:
                evidence["external_assets_without_sri"] = missing_assets[:10]
                evidence["total_missing_sri"] = len(missing_assets)
                return True, evidence, False, None

        elif ctype == "logging_and_error_check":
            trace_headers = [h.lower() for h in (cond.get("trace_headers") or ["x-request-id", "x-correlation-id", "traceparent"])]
            present = {k.lower() for k in resp.headers.keys()}
            has_trace = any(h in present for h in trace_headers)
            matched_traces = [
                p for p in (cond.get("debug_patterns") or DEBUG_TRACE_PATTERNS)
                if re.search(p, resp.text, re.IGNORECASE)
            ]
            if matched_traces or not has_trace:
                evidence["missing_correlation_headers"] = [] if has_trace else trace_headers
                evidence["debug_trace_leaked"] = bool(matched_traces)
                if matched_traces:
                    evidence["debug_patterns_matched"] = matched_traces
                return True, evidence, False, None

        elif ctype == "cors_wildcard_or_reflect":
            acao = resp.headers.get("access-control-allow-origin", "")
            acac = resp.headers.get("access-control-allow-credentials", "").lower()
            if acao == "*" or (acao in (CORS_TEST_ORIGIN, EVIL_ORIGIN) and acac == "true"):
                evidence["access_control_allow_origin"] = acao
                evidence["access_control_allow_credentials"] = acac
                evidence["origin_tested"] = CORS_TEST_ORIGIN
                return True, evidence, False, None

        elif ctype == "anti_clickjacking":
            xfo = resp.headers.get("x-frame-options", "")
            csp = resp.headers.get("content-security-policy", "")
            has_fa = "frame-ancestors" in csp.lower()
            if xfo or has_fa:
                return False, evidence, False, None
            evidence["missing_header"] = "x-frame-options"
            evidence["csp_has_frame_ancestors"] = False
            evidence["present_headers"] = sorted({k.lower() for k in resp.headers.keys()})
            return True, evidence, False, None

        elif ctype == "status_code_equals":
            expected_status = cond.get("status_code")
            body_sigs = cond.get("body_contains_any") or []
            if expected_status is not None and resp.status_code != expected_status:
                return False, evidence, False, None
            matched_sigs = [s for s in body_sigs if s in resp.text] if body_sigs else []
            if body_sigs and not matched_sigs:
                return False, evidence, False, None
            if profile.baseline_404 and response_matches_baseline(resp, profile.baseline_404):
                fp_detail = {
                    "path": str(resp.url),
                    "status_code": resp.status_code,
                    "content_length": len(resp.content),
                    "body_hash": hashlib.sha256(resp.content).hexdigest(),
                    "baseline_404": profile.baseline_404,
                    "reason": "Response identik dengan baseline 404 acak (catch-all router / FP dicegah)",
                }
                return False, evidence, True, fp_detail
            evidence["status_code"] = resp.status_code
            evidence["path"] = str(resp.url)
            evidence["content_length"] = len(resp.content)
            evidence["body_signatures_matched"] = matched_sigs
            return True, evidence, False, None

        elif ctype == "ssrf_surface_indicator":
            if not reconnaissance:
                return False, evidence, False, None
            watch_params = {p.lower() for p in (cond.get("url_params") or [])}
            flagged = []
            for target in reconnaissance.get("parameterized_targets") or []:
                if target.get("source") == "fallback":
                    continue
                hits = [p for p in target.get("parameters", []) if p.lower() in watch_params]
                if hits:
                    flagged.append({"url": target["url"], "method": target["method"], "parameters": hits})
            if flagged:
                evidence["url_accepting_targets"] = flagged
                evidence["note"] = "Terdeteksi parameter penerima URL secara pasif — pastikan validasi allowlist domain & blokir IP privat diterapkan."
                return True, evidence, False, None

    return False, evidence, False, None


async def _check_auth_bypass_differential(
    client: httpx.AsyncClient,
    rule: dict,
    profile,
    custom_headers: dict,
) -> dict | None:
    if not rule_applies(rule, profile.context):
        return None
    has_auth = any(k.lower() in ("cookie", "authorization") for k in custom_headers)
    if not has_auth or profile.status_code != 200:
        return None
    try:
        resp_no_auth = await client.get(profile.target_url, headers={"User-Agent": f"ASEP-Auditor/{__version__}"})
    except Exception:
        return None
    if resp_no_auth.status_code != 200:
        return None
    location = resp_no_auth.headers.get("location", "").lower()
    if any(p in location for p in ("/login", "/auth", "/signin")):
        return None

    hash_with = hashlib.sha256(profile.body.encode()).hexdigest()
    hash_without = hashlib.sha256(resp_no_auth.content).hexdigest()
    len_with = len(profile.body.encode())
    len_without = len(resp_no_auth.content)
    similar = (hash_with == hash_without) or (
        len_with > 0 and len_without > 0 and (min(len_with, len_without) / max(len_with, len_without)) >= 0.90
    )
    if not similar:
        return None

    return _build_finding(
        rule,
        path=urlparse(profile.target_url).path or "/",
        url=profile.target_url,
        method="GET",
        evidence={
            "status_code_with_auth": profile.status_code,
            "status_code_without_auth": resp_no_auth.status_code,
            "content_length_with_auth": len_with,
            "content_length_without_auth": len_without,
            "body_hash_with_auth": hash_with,
            "body_hash_without_auth": hash_without,
            "target_url": profile.target_url,
            "auth_headers_used": list(custom_headers.keys()),
            "note": "Jika endpoint ini memang halaman publik (tanpa login), temuan ini dapat diabaikan.",
        },
        is_active_finding=True,
        detection_type="differential_auth",
    )


async def evaluate_rule(
    client: httpx.AsyncClient,
    rule: dict,
    profile,
    custom_headers: dict | None = None,
    reconnaissance: dict | None = None,
    log_cb: Optional[Callable[[str, str, str], None]] = None,
) -> tuple:
    rule_id = rule.get("id")
    rule_name = rule.get("name")
    if not rule_applies(rule, profile.context):
        if log_cb:
            log_cb("PASSIVE", f"[SKIP] {rule_id} tidak berlaku untuk context '{profile.context}'", "muted")
        return [], []

    request = rule.get("request", {}) or {}
    method = request.get("method", "GET").upper()
    paths = request.get("paths") or ([request["path"]] if request.get("path") else ["/"])
    req_headers = request.get("headers") or {}

    findings, suppressed = [], []
    base_headers = {"User-Agent": f"ASEP-Auditor/{__version__}"}
    if custom_headers:
        base_headers.update(custom_headers)

    for path in paths:
        url = _resolve_request_url(profile, path)
        headers = dict(base_headers)
        headers.update(req_headers)
        try:
            resp = await client.request(method, url, headers=headers)
        except httpx.RequestError:
            continue

        triggered, evidence, is_fp, fp_detail = evaluate_conditions(
            resp, rule.get("conditions") or [], profile, reconnaissance=reconnaissance
        )
        if is_fp:
            if log_cb:
                log_cb("PASSIVE", f"[FP DITEKAN] {rule_id} pada {path} identik baseline 404", "warn")
            suppressed.append(
                {
                    "rule_id": rule_id,
                    "rule_name": rule_name,
                    "path": path,
                    "url": url,
                    "method": method,
                    "fp_detail": fp_detail,
                }
            )
        elif triggered:
            if log_cb:
                log_cb(
                    "PASSIVE",
                    f"[TEMUAN {str(rule.get('severity', '')).upper()}] {rule_id} — {rule_name} ({method} {path})",
                    "finding",
                )
            findings.append(
                _build_finding(
                    rule,
                    path=path,
                    url=url,
                    method=method,
                    evidence=evidence,
                    is_active_finding=False,
                    detection_type=rule.get("scan_mode") or "passive",
                )
            )
        else:
            if log_cb:
                log_cb("PASSIVE", f"[AMAN] {rule_id} — {rule_name} ({method} {path})", "success")

    return findings, suppressed


async def _fuzz_parameter(
    client: httpx.AsyncClient,
    rule: dict,
    profile,
    target: dict,
    custom_headers: dict | None = None,
    log_cb: Optional[Callable[[str, str, str], None]] = None,
) -> list[dict]:
    """Jalankan active fuzzing DAST pada satu parameterized target dengan satu rule."""
    if not rule_applies(rule, profile.context):
        return []

    findings: list[dict] = []
    cond = (rule.get("conditions") or [{}])[0]
    ctype = cond.get("type")
    payloads = cond.get("payloads") or []
    base_headers = {"User-Agent": f"ASEP-Auditor/{__version__}"}
    if custom_headers:
        base_headers.update(custom_headers)

    target_url = target.get("url", profile.target_url)
    method = target.get("method", "GET").upper()
    parameters = target.get("parameters", [])
    if not parameters:
        return findings

    baseline_text = profile.body or ""

    for param in parameters:
        if ctype == "active_fuzz_open_redirect":
            redirect_params = cond.get("redirect_params") or []
            if redirect_params and param.lower() not in [p.lower() for p in redirect_params]:
                continue
        elif ctype == "active_fuzz_ssrf":
            ssrf_params = cond.get("ssrf_params") or []
            if ssrf_params and param.lower() not in [p.lower() for p in ssrf_params]:
                continue

        for payload in payloads:
            try:
                if method == "GET":
                    resp = await client.get(target_url, params={param: payload}, headers=base_headers)
                else:
                    resp = await client.request(method, target_url, headers=base_headers, data={param: payload})

                response_text = resp.text
                response_headers = resp.headers
                response_status = resp.status_code
                response_url = str(resp.url)
                response_ct = response_headers.get("content-type", "").lower()

                triggered = False
                evidence: dict[str, Any] = {}

                if ctype == "active_fuzz_reflected_xss":
                    if "text/html" in response_ct and payload in response_text:
                        triggered = True
                        evidence = {
                            "parameter": param,
                            "payload": payload,
                            "url": response_url,
                            "method": method,
                            "content_type": response_ct,
                            "reflected_raw": True,
                        }

                elif ctype == "active_fuzz_sqli_error":
                    for pattern in cond.get("error_patterns", SQL_ERROR_PATTERNS):
                        if (
                            re.search(pattern, response_text, re.IGNORECASE)
                            and not re.search(pattern, baseline_text, re.IGNORECASE)
                        ):
                            triggered = True
                            evidence = {
                                "parameter": param,
                                "payload": payload,
                                "url": response_url,
                                "method": method,
                                "error_pattern_matched": pattern,
                            }
                            break

                elif ctype == "active_fuzz_path_traversal":
                    file_sigs = cond.get("file_signatures", PATH_TRAVERSAL_SIGNATURES)
                    matched = [
                        s for s in file_sigs
                        if s in response_text and s not in baseline_text
                    ]
                    if matched and not (
                        profile.baseline_404
                        and response_matches_baseline(resp, profile.baseline_404)
                    ):
                        triggered = True
                        evidence = {
                            "parameter": param,
                            "payload": payload,
                            "url": response_url,
                            "method": method,
                            "file_signatures_matched": matched,
                        }

                elif ctype == "active_fuzz_open_redirect":
                    if response_status in REDIRECT_STATUSES:
                        location = response_headers.get("location", "")
                        parsed_loc = urlparse(location)
                        if parsed_loc.netloc.lower() == urlparse(EVIL_ORIGIN).netloc.lower():
                            triggered = True
                            evidence = {
                                "parameter": param,
                                "payload": payload,
                                "url": response_url,
                                "method": method,
                                "redirect_status": response_status,
                                "redirect_location": location,
                            }

                elif ctype == "active_fuzz_ssrf":
                    ssrf_patterns = cond.get("error_patterns", SSRF_ERROR_PATTERNS)
                    matched = [
                        p for p in ssrf_patterns
                        if re.search(p, response_text, re.IGNORECASE)
                        and not re.search(p, baseline_text, re.IGNORECASE)
                    ]
                    if matched:
                        triggered = True
                        evidence = {
                            "parameter": param,
                            "payload": payload,
                            "url": response_url,
                            "method": method,
                            "ssrf_indicators_matched": matched,
                        }

                if triggered:
                    if log_cb:
                        log_cb(
                            "FUZZING",
                            f"[TEMUAN {str(rule.get('severity', '')).upper()}] {rule.get('id')} — {rule.get('name')} pada param '{param}' ({target_url})",
                            "finding",
                        )
                    findings.append(
                        _build_finding(
                            rule,
                            path=urlparse(target_url).path or "/",
                            url=response_url,
                            method=method,
                            evidence=evidence,
                            is_active_finding=True,
                            detection_type="active_fuzz",
                        )
                    )
                    break
            except httpx.RequestError:
                continue

    return findings


def _deduplicate_findings(findings: list[dict]) -> list[dict]:
    seen: set[tuple] = set()
    unique: list[dict] = []
    for f in findings:
        param = (f.get("evidence") or {}).get("parameter", "")
        key = (f.get("rule_id"), f.get("path"), param)
        if key not in seen:
            seen.add(key)
            unique.append(f)
    return unique


async def run_scan(
    rules_dir: str,
    profile,
    timeout: float = 15.0,
    custom_headers: dict | None = None,
    enable_crawl: bool = True,
    enable_active_scan: bool = True,
    max_crawl_urls: int = 15,
    log_cb: Optional[Callable[[str, str, str], None]] = None,
) -> tuple:
    """Orkestrasi pemindaian lengkap A.S.E.P. (Passive + Surface + Auth + Active DAST)."""
    def _log(stage: str, msg: str, level: str = "info") -> None:
        if log_cb:
            log_cb(stage, msg, level)

    rules = load_rules(rules_dir)
    all_findings: list[dict] = []
    all_suppressed: list[dict] = []
    reconnaissance = None

    passive_rules = [r for r in rules if (r.get("scan_mode") or "passive") == "passive"]
    surface_rules = [r for r in rules if r.get("scan_mode") == "surface_analysis"]
    differential_auth_rules = [r for r in rules if r.get("scan_mode") == "differential_auth"]
    active_fuzz_rules = [r for r in rules if r.get("scan_mode") == "active_fuzz"]

    applicable_count = sum(1 for r in rules if rule_applies(r, profile.context))
    _log(
        "RULES",
        f"Memuat {len(rules)} modul YAML ({len(passive_rules)} passive, {len(surface_rules)} surface, "
        f"{len(differential_auth_rules)} auth, {len(active_fuzz_rules)} active_fuzz) — {applicable_count} relevan untuk '{profile.context}'",
    )

    # Tahap Surface Discovery (crawler)
    if enable_crawl and not getattr(profile, "auth_redirect_detected", False):
        _log("CRAWLER", f"Memulai Surface Discovery pada {profile.target_url} (max {max_crawl_urls} URL, depth 2)...")
        crawler = WebCrawler(
            profile.target_url,
            custom_headers=custom_headers,
            max_urls=max_crawl_urls,
            timeout=timeout,
            log_cb=log_cb,
        )
        reconnaissance = await crawler.crawl()
        # Tambahkan alias tested_parameters agar kompatibel penuh dengan skema platform
        reconnaissance["tested_parameters"] = list(reconnaissance.get("discovered_parameters") or [])
        _log(
            "CRAWLER",
            f"Surface discovery selesai: {reconnaissance['discovered_urls_count']} URL internal, "
            f"{len(reconnaissance['parameterized_targets'])} target berparameter",
            "success",
        )
    elif not enable_crawl:
        _log("CRAWLER", "Surface discovery dinonaktifkan (--no-crawl)", "muted")
    else:
        _log("CRAWLER", "Surface discovery dilewati karena target redirect ke halaman login", "warn")

    # Tahap Passive Audit + Surface Analysis (async paralel)
    eval_list = passive_rules + surface_rules
    _log("PASSIVE", f"Menjalankan {len(eval_list)} modul analisis konfigurasi & permukaan secara paralel...")
    async with httpx.AsyncClient(follow_redirects=False, timeout=timeout) as client:
        tasks = [
            evaluate_rule(
                client, rule, profile,
                custom_headers=custom_headers,
                reconnaissance=reconnaissance,
                log_cb=log_cb,
            )
            for rule in eval_list
        ]
        results = await asyncio.gather(*tasks, return_exceptions=True)

    for result in results:
        if isinstance(result, Exception):
            continue
        rf, rs = result
        all_findings.extend(rf)
        all_suppressed.extend(rs)

    # Tahap Differential Auth Check
    if custom_headers and profile.status_code == 200 and differential_auth_rules:
        _log("AUTH", "Menjalankan pengujian Differential Access Control (dengan auth vs tanpa auth)...")
        async with httpx.AsyncClient(follow_redirects=False, timeout=timeout) as client:
            for diff_rule in differential_auth_rules:
                bypass = await _check_auth_bypass_differential(client, diff_rule, profile, custom_headers)
                if bypass:
                    _log("AUTH", f"[TEMUAN HIGH] {diff_rule.get('id')} — Endpoint tetap dapat diakses tanpa kredensial", "finding")
                    all_findings.append(bypass)
                else:
                    _log("AUTH", f"[AMAN] {diff_rule.get('id')} — Endpoint menolak akses tanpa kredensial", "success")

    # Tahap Active Fuzzing (DAST)
    if (
        enable_active_scan
        and active_fuzz_rules
        and not getattr(profile, "auth_redirect_detected", False)
    ):
        if reconnaissance is None:
            reconnaissance = {
                "discovered_urls": [profile.target_url],
                "discovered_urls_count": 1,
                "parameterized_targets": [],
                "discovered_parameters": [],
                "tested_parameters": [],
            }

        targets = list(reconnaissance.get("parameterized_targets") or [])
        if not targets:
            _log(
                "FUZZING",
                f"0 parameter eksplisit ditemukan — menggunakan {len(FALLBACK_PARAMS)} fallback parameter ({', '.join(FALLBACK_PARAMS)})",
                "warn",
            )
            for p in FALLBACK_PARAMS:
                targets.append(
                    {
                        "url": profile.target_url,
                        "method": "GET",
                        "parameters": [p],
                        "source": "fallback",
                    }
                )
            reconnaissance["parameterized_targets"] = targets
            reconnaissance["tested_parameters"] = sorted(set(FALLBACK_PARAMS))

        applicable_active = [r for r in active_fuzz_rules if rule_applies(r, profile.context)]
        skipped_active = [r for r in active_fuzz_rules if not rule_applies(r, profile.context)]
        for sr in skipped_active:
            _log("FUZZING", f"[SKIP] {sr.get('id')} tidak berlaku untuk context '{profile.context}'", "muted")

        _log(
            "FUZZING",
            f"Menjalankan {len(applicable_active)} modul active fuzzing DAST terhadap {len(targets)} target (konkurensi maks 5)...",
        )

        async with httpx.AsyncClient(follow_redirects=False, timeout=timeout) as client:
            sem = asyncio.Semaphore(5)

            async def bounded_fuzz(rule, target):
                async with sem:
                    return await _fuzz_parameter(
                        client, rule, profile, target,
                        custom_headers=custom_headers,
                        log_cb=log_cb,
                    )

            fuzz_tasks = [
                bounded_fuzz(rule, target)
                for rule in applicable_active
                for target in targets
            ]
            fuzz_results = await asyncio.gather(*fuzz_tasks, return_exceptions=True)

        active_found_count = 0
        for result in fuzz_results:
            if isinstance(result, Exception):
                continue
            active_found_count += len(result)
            all_findings.extend(result)

        _log(
            "FUZZING",
            f"Active fuzzing selesai ({active_found_count} indikasi kerentanan aktif ditemukan)",
            "success" if active_found_count == 0 else "warn",
        )
    elif not enable_active_scan:
        _log("FUZZING", "Mode passive-only aktif — Active Fuzzing DAST dilewati", "muted")
    elif getattr(profile, "auth_redirect_detected", False):
        _log("FUZZING", "Active Fuzzing dilewati karena target redirect ke halaman login", "warn")

    before_dedup = len(all_findings)
    all_findings = _deduplicate_findings(all_findings)
    if before_dedup != len(all_findings):
        _log("SCORING", f"Deduplikasi temuan: {before_dedup} -> {len(all_findings)} temuan unik")

    score = 100
    for f in all_findings:
        score -= SEVERITY_PENALTY.get(f["severity"], 0)
    score = max(0, score)

    if getattr(profile, "auth_redirect_detected", False):
        score = 0
        profile.audit_status = "unauthenticated_redirect"

    _log(
        "SCORING",
        f"Kalkulasi selesai -> Security Score: {score}/100 | Temuan: {len(all_findings)} | FP Ditekan: {len(all_suppressed)}",
        "success",
    )

    summary = {
        "total_rules_loaded": len(rules),
        "total_rules_applicable": applicable_count,
        "total_findings": len(all_findings),
        "total_suppressed_false_positives": len(all_suppressed),
        "severity_counts": {
            "critical": sum(1 for f in all_findings if f["severity"] == "critical"),
            "high": sum(1 for f in all_findings if f["severity"] == "high"),
            "medium": sum(1 for f in all_findings if f["severity"] == "medium"),
            "low": sum(1 for f in all_findings if f["severity"] == "low"),
            "info": sum(1 for f in all_findings if f["severity"] == "info"),
        },
        "security_score": score,
        "audit_status": getattr(profile, "audit_status", "ok"),
        "active_scan_enabled": bool(enable_active_scan),
    }

    return all_findings, all_suppressed, summary, rules, reconnaissance
