"""Renderer Terminal (ANSI) & Eksportir Markdown untuk A.S.E.P."""

from __future__ import annotations

import json
import os
import sys
from typing import Any

# Aktifkan ANSI escape codes di Windows PowerShell/CMD modern
if os.name == "nt":
    os.system("")

RESET = "\033[0m"
BOLD = "\033[1m"
DIM = "\033[2m"
RED = "\033[91m"
GREEN = "\033[92m"
YELLOW = "\033[93m"
BLUE = "\033[94m"
MAGENTA = "\033[95m"
CYAN = "\033[96m"
WHITE = "\033[97m"
GRAY = "\033[90m"

SEV_COLORS = {
    "critical": RED + BOLD,
    "high": RED,
    "medium": YELLOW,
    "low": CYAN,
    "info": GRAY,
}

STAGE_COLORS = {
    "KALIBRASI": CYAN,
    "RULES": MAGENTA,
    "CRAWLER": BLUE,
    "PASSIVE": BLUE,
    "AUTH": MAGENTA,
    "SCORING": GREEN,
    "SELESAI": GREEN + BOLD,
}


def print_banner() -> None:
    banner = f"""{CYAN}{BOLD}
    ___      _____     ______     ____ 
   /   |    / ___/    / ____/    / __ \\
  / /| |    \\__ \\    / __/      / /_/ /
 / ___ |_  ___/ /_  / /___ _   / ____/_
/_/  |_(_)/____/(_)/_____/(_) /_/   (_)
{RESET}{WHITE}{BOLD}  A.S.E.P. — Audit Sistem & Evaluasi Proteksi{RESET}
{GRAY}  Context-Aware Web Security Auditor CLI · OWASP Top 10:2021 · CWE · CVE · MITRE ATT&CK · CVSS v3.1{RESET}
"""
    print(banner)


def print_live_log(elapsed_ms: int, stage: str, message: str, level: str = "info") -> None:
    sc = STAGE_COLORS.get(stage, WHITE)
    lc = {
        "finding": YELLOW + BOLD,
        "error": RED,
        "warn": YELLOW,
        "success": GREEN,
        "muted": GRAY,
    }.get(level, WHITE)
    print(f"  {GRAY}+{elapsed_ms:>5}ms{RESET}  {sc}[{stage:<9}]{RESET} {lc}{message}{RESET}", flush=True)


def _score_bar(score: int, width: int = 30) -> str:
    clamped = max(0, min(100, score))
    filled = int(round((clamped / 100) * width))
    color = GREEN if clamped >= 80 else (YELLOW if clamped >= 60 else (RED if clamped < 40 else YELLOW))
    bar = f"{color}{'#' * filled}{GRAY}{'-' * (width - filled)}{RESET}"
    label = (
        "Aman" if clamped >= 80
        else ("Cukup Aman" if clamped >= 60 else ("Rentan" if clamped >= 40 else "Sangat Rentan"))
    )
    return f"[{bar}] {color}{BOLD}{clamped}/100{RESET} ({label})"


def print_report(report: dict[str, Any], comparison: dict[str, Any] | None = None) -> None:
    tp = report["target_profile"]
    s = report["summary"]
    sa = report.get("standards_analysis") or {}
    findings = report.get("findings") or []
    suppressed = report.get("suppressed_false_positives_detail") or []
    recon = report.get("reconnaissance")

    line = f"{GRAY}{'=' * 78}{RESET}"
    sub = f"{GRAY}{'-' * 78}{RESET}"

    print(f"\n{line}")
    print(f"{BOLD}{WHITE}  HASIL AUDIT KEAMANAN — A.S.E.P.{RESET}")
    print(line)
    print(f"  Scan ID       : {CYAN}{report['scan_id']}{RESET}")
    print(f"  Target URL    : {BOLD}{tp['target_url']}{RESET}")
    print(f"  Status HTTP   : {tp['status_code']} | Content-Type: {tp['content_type'] or '-'}")
    print(f"  Context       : {tp['context']} | Tech Stack: {CYAN}{tp['tech_stack']}{RESET}")
    print(f"  Mode Auth     : {'Authenticated (' + ', '.join(tp['auth_headers']) + ')' if tp['authenticated_scan'] else 'Unauthenticated (Guest)'}")
    if s.get("duration_ms") is not None:
        print(f"  Durasi Audit  : {s['duration_ms']} ms")
    if tp.get("auth_redirect_detected"):
        print(f"  {YELLOW}{BOLD}PERINGATAN    : Target redirect ke halaman login ({tp.get('redirect_location')})!{RESET}")
    if comparison:
        diff = comparison["score_difference"]
        sign = "+" if diff > 0 else ""
        dc = GREEN if diff > 0 else (RED if diff < 0 else GRAY)
        print(
            f"  Before/After  : {dc}{sign}{diff} poin{RESET} "
            f"({comparison['previous_security_score']} -> {comparison['current_security_score']})"
        )

    print(sub)
    print(f"  Security Score: {_score_bar(s['security_score'])}")
    sc = s.get("severity_counts") or {}
    print(
        f"  Temuan ({s['total_findings']})   : "
        f"{RED}Critical:{sc.get('critical', 0)}{RESET} | "
        f"{RED}High:{sc.get('high', 0)}{RESET} | "
        f"{YELLOW}Medium:{sc.get('medium', 0)}{RESET} | "
        f"{CYAN}Low:{sc.get('low', 0)}{RESET} | "
        f"{GRAY}Info:{sc.get('info', 0)}{RESET} | "
        f"FP Ditekan: {s['total_suppressed_false_positives']}"
    )

    # CVSS v3.1 Summary
    cvss = sa.get("cvss_summary")
    if cvss:
        print(
            f"  CVSS v3.1     : Max {BOLD}{cvss['max_score']}{RESET} ({cvss['overall_rating'].upper()}) "
            f"| Rata-rata: {cvss['average_score']}"
        )

    # OWASP Top 10:2021 Matrix (10/10)
    owasp_list = sa.get("owasp_top_10") or []
    if owasp_list:
        print(sub)
        print(f"{BOLD}  DISTRIBUSI OWASP TOP 10 (2021) — 10/10 KATEGORI{RESET}")
        for row in owasp_list:
            if row["status"] == "vulnerable":
                st = f"{YELLOW}{BOLD}{row['findings_count']} TEMUAN{RESET} (Max CVSS {row['max_cvss']})"
            elif row["status"] == "pass":
                st = f"{GREEN}AMAN{RESET} ({row['rules_tested']} modul diuji)"
            else:
                st = f"{GRAY}N/A (context){RESET}"
            print(f"    {CYAN}{row['code']}{RESET}  {row['title']:<42} {st}")

    # CWE, MITRE ATT&CK, CVE
    cwe_list = sa.get("cwe_summary") or []
    mitre_list = sa.get("mitre_attack_summary") or []
    cve_list = sa.get("cve_summary") or []

    if cwe_list or mitre_list or cve_list:
        print(sub)
        print(f"{BOLD}  ANALISIS STANDAR KEAMANAN (CWE · MITRE ATT&CK · CVE){RESET}")
        if cwe_list:
            print(f"  {CYAN}CWE Terdeteksi:{RESET}")
            for c in cwe_list:
                print(f"    - {c['cwe']:<9} ({c['count']}x, CVSS {c['max_cvss']}) — {c['name']}")
        if mitre_list:
            print(f"  {MAGENTA}Eksposur MITRE ATT&CK:{RESET}")
            for m in mitre_list:
                print(f"    - {m['technique_id']:<10} [{m['tactic']}] — {m['name']}")
        if cve_list:
            print(f"  {RED}Referensi CVE Terkait:{RESET}")
            for v in cve_list:
                print(f"    - {v['cve']} ({', '.join(v['related_rules'])}) -> {v['url']}")

    # Reconnaissance
    if recon:
        print(sub)
        print(f"{BOLD}  RECONNAISSANCE & SURFACE DISCOVERY (PASIF){RESET}")
        print(f"    URL Internal Ditemukan : {recon.get('discovered_urls_count', 0)}")
        params = recon.get("discovered_parameters") or []
        print(f"    Parameter Terdeteksi   : {', '.join(params) if params else '-'}")
        for u in (recon.get("discovered_urls") or [])[:8]:
            print(f"      -> {GRAY}{u}{RESET}")

    # Findings & Remediations
    print(sub)
    print(f"{BOLD}  DAFTAR TEMUAN & MITIGASI ({len(findings)}){RESET}")
    if not findings:
        print(f"  {GREEN}Tidak ada temuan kerentanan pada target berdasarkan aturan aktif.{RESET}")
    else:
        stack = tp.get("tech_stack") or "nextjs_react"
        code_key = "php_laravel" if stack == "php_laravel" else "nextjs"
        code_label = "PHP / Laravel" if code_key == "php_laravel" else "Next.js / React"
        for idx, f in enumerate(findings, 1):
            scol = SEV_COLORS.get(f["severity"], WHITE)
            print(f"\n  {BOLD}{idx}. {f['name']}{RESET}  {scol}[{f['severity'].upper()} · CVSS {f['cvss_score']}]{RESET}")
            print(f"     Rule   : {f['rule_id']} | {f['cwe']} | {f.get('cvss_vector') or '-'}")
            print(f"     OWASP  : {f['owasp_category']}")
            if f.get("mitre_attack"):
                print(f"     MITRE  : {', '.join(f['mitre_attack'])}")
            if f.get("cve_references"):
                print(f"     CVE    : {', '.join(f['cve_references'])}")
            print(f"     Target : {f['method']} {f['url']}")
            rem = f.get("remediation") or {}
            if rem.get("description"):
                desc = " ".join(rem["description"].strip().split())
                print(f"     {GREEN}Mitigasi:{RESET} {desc}")
            if rem.get(code_key):
                print(f"     {CYAN}Contoh Kode ({code_label}):{RESET}")
                for cl in rem[code_key].strip().splitlines()[:8]:
                    print(f"       {GRAY}|{RESET} {cl}")

    if suppressed:
        print(sub)
        print(f"{BOLD}  FALSE POSITIVE DITEKAN ({len(suppressed)}){RESET}")
        for fp in suppressed:
            print(f"    [FP] {fp['rule_id']} — {fp['path']} ({fp['method']})")

    print(f"{line}\n")


def render_markdown_report(report: dict[str, Any], comparison: dict[str, Any] | None = None) -> str:
    """Bangun laporan lengkap berformat Markdown untuk dokumentasi / lampiran tugas akhir."""
    tp = report["target_profile"]
    s = report["summary"]
    sa = report.get("standards_analysis") or {}
    findings = report.get("findings") or []

    lines = [
        "# Laporan Audit Keamanan — A.S.E.P. (Audit Sistem & Evaluasi Proteksi)",
        "",
        "## Ringkasan Target",
        f"- **Scan ID**: `{report['scan_id']}`",
        f"- **Target URL**: `{tp['target_url']}`",
        f"- **Status HTTP**: `{tp['status_code']}` | **Content-Type**: `{tp['content_type'] or '-'}`",
        f"- **Context**: `{tp['context']}` | **Tech Stack**: `{tp['tech_stack']}`",
        f"- **Security Score**: **{s['security_score']} / 100**",
        f"- **Total Temuan**: **{s['total_findings']}** (Critical: {s['severity_counts'].get('critical', 0)}, High: {s['severity_counts'].get('high', 0)}, Medium: {s['severity_counts'].get('medium', 0)}, Low: {s['severity_counts'].get('low', 0)})",
        "",
    ]
    if comparison:
        lines.append(
            f"- **Perbandingan Before/After**: `{comparison['previous_security_score']}` -> `{comparison['current_security_score']}` ({comparison['score_difference']:+d} poin)"
        )
        lines.append("")

    # OWASP Top 10 table
    owasp_list = sa.get("owasp_top_10") or []
    if owasp_list:
        lines += [
            "## Distribusi OWASP Top 10:2021 (10/10 Kategori)",
            "",
            "| Kode | Kategori | Modul Diuji | Temuan | Max CVSS | Status |",
            "|---|---|---:|---:|---:|---|",
        ]
        for r in owasp_list:
            lines.append(
                f"| `{r['code']}` | {r['title']} | {r['rules_tested']} | {r['findings_count']} | {r['max_cvss']} | {r['status'].upper()} |"
            )
        lines.append("")

    # Findings
    lines += ["## Daftar Temuan & Mitigasi", ""]
    if not findings:
        lines.append("Tidak ada temuan kerentanan.")
    else:
        for idx, f in enumerate(findings, 1):
            rem = f.get("remediation") or {}
            lines += [
                f"### {idx}. {f['name']} (`{f['rule_id']}`)",
                f"- **Severity / CVSS v3.1**: `{f['severity'].upper()}` · `{f['cvss_score']}` (`{f.get('cvss_vector') or '-'}`)",
                f"- **OWASP Top 10**: {f['owasp_category']}",
                f"- **CWE**: `{f['cwe']}`",
                f"- **MITRE ATT&CK**: {', '.join(f.get('mitre_attack') or ['-'])}",
                f"- **Referensi CVE**: {', '.join(f.get('cve_references') or ['Konfigurasi Umum (Non-CVE)'])}",
                f"- **Endpoint**: `{f['method']} {f['url']}`",
                "",
                "**Bukti Teknis:**",
                "```json",
                json.dumps(f.get("evidence") or {}, indent=2, ensure_ascii=False),
                "```",
                "",
                f"**Mitigasi:** {rem.get('description', '-').strip()}",
                "",
            ]
            if rem.get("nextjs"):
                lines += ["**Contoh Perbaikan (Next.js / React):**", "```ts", rem["nextjs"].strip(), "```", ""]
            if rem.get("php_laravel"):
                lines += ["**Contoh Perbaikan (PHP / Laravel):**", "```php", rem["php_laravel"].strip(), "```", ""]

    return "\n".join(lines)
