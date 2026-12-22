"""Renderer Terminal (ANSI), Diff Before/After & Eksportir Markdown untuk A.S.E.P. (Full CLI)."""

from __future__ import annotations

import json
import os
import sys
from typing import Any

from core.version import git_tag

# Aktifkan ANSI escape codes & pastikan encoding UTF-8 aman di Windows PowerShell/CMD
if os.name == "nt":
    os.system("")
if hasattr(sys.stdout, "reconfigure"):
    try:
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass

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
    "FUZZING": YELLOW,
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
{RESET}{WHITE}{BOLD}  A.S.E.P. - Audit Sistem & Evaluasi Proteksi ({git_tag()} Full CLI){RESET}
{GRAY}  Context-Aware Web Security Auditor | DAST + Passive | OWASP 10/10 | CWE | CVE | MITRE | CVSS v3.1{RESET}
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


def _score_bar(score: int, width: int = 30, audit_status: str = "ok") -> str:
    clamped = max(0, min(100, score))
    filled = int(round((clamped / 100) * width))
    color = GREEN if clamped >= 80 else (YELLOW if clamped >= 60 else RED)
    bar = f"{color}{'#' * filled}{GRAY}{'-' * (width - filled)}{RESET}"
    if audit_status == "unauthenticated_redirect":
        label = "Tertahan Autentikasi (Skor Tidak Valid)"
    else:
        label = (
            "Aman" if clamped >= 80
            else ("Cukup Aman" if clamped >= 60 else ("Rentan" if clamped >= 40 else "Sangat Rentan"))
        )
    return f"[{bar}] {color}{BOLD}{clamped}/100{RESET} ({label})"


def print_compact_summary(
    report: dict[str, Any],
    *,
    html_path: str | None = None,
    comparison: dict[str, Any] | None = None,
) -> None:
    """Ringkasan super rapi di terminal (~10 baris); laporan lengkap ada di file HTML."""
    tp = report["target_profile"]
    s = report["summary"]
    sc = s.get("severity_counts") or {}
    line = f"{GRAY}{'=' * 76}{RESET}"

    print(f"\n{line}")
    print(f"{BOLD}{WHITE}  AUDIT SELESAI - A.S.E.P.{RESET}")
    print(line)
    print(f"  Target        : {BOLD}{tp['target_url']}{RESET} {GRAY}({tp['context']} | {tp['tech_stack']}){RESET}")
    print(f"  Scan ID       : {CYAN}{report['scan_id'][:8]}{RESET}  |  Durasi: {s.get('duration_ms', 0)} ms")
    print(f"  Security Score: {_score_bar(s['security_score'], audit_status=s.get('audit_status', 'ok'))}")
    print(
        f"  Temuan ({s['total_findings']})   : "
        f"{RED}Critical:{sc.get('critical', 0)}{RESET} | "
        f"{RED}High:{sc.get('high', 0)}{RESET} | "
        f"{YELLOW}Medium:{sc.get('medium', 0)}{RESET} | "
        f"{CYAN}Low:{sc.get('low', 0)}{RESET} | "
        f"FP Ditekan: {s['total_suppressed_false_positives']}"
    )
    if comparison:
        diff = comparison["score_difference"]
        sign = "+" if diff > 0 else ""
        dc = GREEN if diff > 0 else (RED if diff < 0 else GRAY)
        print(
            f"  Before/After  : {dc}{BOLD}{sign}{diff} poin{RESET} "
            f"({comparison['previous_security_score']} -> {comparison['current_security_score']})"
        )
    if tp.get("auth_redirect_detected"):
        print(f"  {YELLOW}{BOLD}Peringatan    : Target redirect ke login ({tp.get('redirect_location')})!{RESET}")
    if html_path:
        print(f"  {GREEN}Laporan HTML  :{RESET} {CYAN}{html_path}{RESET}")
    print(f"{line}\n")


def print_report(
    report: dict[str, Any],
    comparison: dict[str, Any] | None = None,
    *,
    stack_view: str = "auto",
    show_evidence: bool = False,
    show_logs: bool = False,
) -> None:
    tp = report["target_profile"]
    s = report["summary"]
    sa = report.get("standards_analysis") or {}
    findings = report.get("findings") or []
    suppressed = report.get("suppressed_false_positives_detail") or []
    recon = report.get("reconnaissance")
    scan_logs = report.get("scan_logs") or []

    line = f"{GRAY}{'=' * 82}{RESET}"
    sub = f"{GRAY}{'-' * 82}{RESET}"

    print(f"\n{line}")
    print(f"{BOLD}{WHITE}  HASIL AUDIT KEAMANAN - A.S.E.P.{RESET}")
    print(line)
    print(f"  Scan ID       : {CYAN}{report['scan_id']}{RESET}")
    print(f"  Target URL    : {BOLD}{tp['target_url']}{RESET}")
    print(f"  Status HTTP   : {tp['status_code']} | Content-Type: {tp['content_type'] or '-'}")
    print(f"  Context       : {tp['context']} | Tech Stack: {CYAN}{tp['tech_stack']}{RESET}")
    mode_scan = "Full DAST (Passive + Auth + Active Fuzzing)" if s.get("active_scan_enabled", True) else "Passive-Only"
    print(f"  Mode Audit    : {mode_scan}")
    print(f"  Mode Auth     : {'Authenticated (' + ', '.join(tp['auth_headers']) + ')' if tp['authenticated_scan'] else 'Unauthenticated (Guest)'}")
    if s.get("duration_ms") is not None:
        print(f"  Durasi Audit  : {s['duration_ms']} ms")
    if tp.get("baseline_404"):
        b404 = tp["baseline_404"]
        print(
            f"  Baseline 404  : HTTP {b404.get('status_code')} | "
            f"Len {b404.get('content_length')} | SHA-256 {(b404.get('body_hash') or '')[:16]}..."
        )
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
    print(f"  Security Score: {_score_bar(s['security_score'], audit_status=s.get('audit_status', 'ok'))}")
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

    cvss = sa.get("cvss_summary")
    if cvss:
        dist = cvss.get("distribution") or {}
        print(
            f"  CVSS v3.1     : Max {BOLD}{cvss['max_score']}{RESET} ({cvss['overall_rating'].upper()}) "
            f"| Rata-rata: {cvss['average_score']} "
            f"| Dist: C:{dist.get('critical',0)} H:{dist.get('high',0)} M:{dist.get('medium',0)} L:{dist.get('low',0)}"
        )

    owasp_list = sa.get("owasp_top_10") or []
    if owasp_list:
        print(sub)
        print(f"{BOLD}  DISTRIBUSI OWASP TOP 10 (2021) - 10/10 KATEGORI{RESET}")
        for row in owasp_list:
            if row["status"] == "vulnerable":
                st = f"{YELLOW}{BOLD}{row['findings_count']} TEMUAN{RESET} (Max CVSS {row['max_cvss']})"
            elif row["status"] == "pass":
                st = f"{GREEN}AMAN{RESET} ({row['rules_tested']} modul diuji)"
            else:
                st = f"{GRAY}N/A (context){RESET}"
            print(f"    {CYAN}{row['code']}{RESET}  {row['title']:<42} {st}")

    cwe_list = sa.get("cwe_summary") or []
    mitre_list = sa.get("mitre_attack_summary") or []
    cve_list = sa.get("cve_summary") or []

    if cwe_list or mitre_list or cve_list:
        print(sub)
        print(f"{BOLD}  ANALISIS STANDAR KEAMANAN (CWE | MITRE ATT&CK | CVE){RESET}")
        if cwe_list:
            print(f"  {CYAN}CWE Terdeteksi:{RESET}")
            for c in cwe_list:
                print(f"    - {c['cwe']:<9} ({c['count']}x, CVSS {c['max_cvss']}) - {c['name']}")
                print(f"      {GRAY}{c.get('url', '')}{RESET}")
        if mitre_list:
            print(f"  {MAGENTA}Eksposur MITRE ATT&CK:{RESET}")
            for m in mitre_list:
                print(f"    - {m['technique_id']:<10} [{m['tactic']}] - {m['name']} ({', '.join(m.get('related_rules') or [])})")
        if cve_list:
            print(f"  {RED}Referensi CVE Terkait:{RESET}")
            for v in cve_list:
                print(f"    - {v['cve']} ({', '.join(v['related_rules'])}) -> {v['url']}")

    if recon:
        print(sub)
        print(f"{BOLD}  RECONNAISSANCE & SURFACE DISCOVERY{RESET}")
        print(f"    URL Internal Ditemukan : {recon.get('discovered_urls_count', 0)}")
        params = recon.get("tested_parameters") or recon.get("discovered_parameters") or []
        print(f"    Parameter Diuji        : {', '.join(params) if params else '-'}")
        for u in (recon.get("discovered_urls") or [])[:8]:
            print(f"      -> {GRAY}{u}{RESET}")
        ptargets = recon.get("parameterized_targets") or []
        if ptargets:
            print(f"    Target Parameter ({len(ptargets)}):")
            for pt in ptargets[:6]:
                print(
                    f"      -> {GRAY}[{pt.get('method', 'GET')}] {pt.get('url')} "
                    f"| params: {', '.join(pt.get('parameters') or [])} ({pt.get('source', '-')}) {RESET}"
                )

    print(sub)
    print(f"{BOLD}  DAFTAR TEMUAN & MITIGASI ({len(findings)}){RESET}")
    if not findings:
        print(f"  {GREEN}Tidak ada temuan kerentanan pada target berdasarkan aturan aktif.{RESET}")
    else:
        detected_stack = tp.get("tech_stack") or "nextjs_react"
        if stack_view == "laravel":
            code_keys = [("php_laravel", "PHP / Laravel")]
        elif stack_view == "nextjs":
            code_keys = [("nextjs", "Next.js / React")]
        elif stack_view == "all":
            code_keys = [("nextjs", "Next.js / React"), ("php_laravel", "PHP / Laravel")]
        else:
            code_keys = (
                [("php_laravel", "PHP / Laravel")]
                if detected_stack == "php_laravel"
                else [("nextjs", "Next.js / React")]
            )

        for idx, f in enumerate(findings, 1):
            scol = SEV_COLORS.get(f["severity"], WHITE)
            dtype = f.get("detection_type") or ("active_fuzz" if f.get("is_active_finding") else "passive")
            dtag = (
                f" {YELLOW}[ACTIVE FUZZ]{RESET}" if dtype == "active_fuzz"
                else (f" {MAGENTA}[DIFF AUTH]{RESET}" if dtype == "differential_auth" else "")
            )
            print(f"\n  {BOLD}{idx}. {f['name']}{RESET}  {scol}[{f['severity'].upper()} | CVSS {f['cvss_score']}]{RESET}{dtag}")
            print(f"     Rule   : {f['rule_id']} | {f['cwe']} | {f.get('cvss_vector') or '-'}")
            print(f"     OWASP  : {f['owasp_category']}")
            if f.get("mitre_attack"):
                print(f"     MITRE  : {', '.join(f['mitre_attack'])}")
            if f.get("cve_references"):
                print(f"     CVE    : {', '.join(f['cve_references'])}")
            ev = f.get("evidence") or {}
            if ev.get("parameter"):
                print(
                    f"     {YELLOW}Fuzzing:{RESET} param={BOLD}{ev.get('parameter')}{RESET}"
                    + (f" | payload={ev.get('payload')}" if ev.get("payload") else "")
                )
            print(f"     Target : {f['method']} {f['url']}")
            if show_evidence and ev:
                print(f"     {GRAY}Bukti Teknis (JSON):{RESET}")
                for evl in json.dumps(ev, indent=2, ensure_ascii=False).splitlines()[:18]:
                    print(f"       {GRAY}|{RESET} {evl}")
            rem = f.get("remediation") or {}
            if rem.get("description"):
                desc = " ".join(rem["description"].strip().split())
                print(f"     {GREEN}Mitigasi:{RESET} {desc}")
            for ck, clabel in code_keys:
                if rem.get(ck):
                    print(f"     {CYAN}Contoh Kode ({clabel}):{RESET}")
                    for cl in rem[ck].strip().splitlines()[:10]:
                        print(f"       {GRAY}|{RESET} {cl}")

    if suppressed:
        print(sub)
        print(f"{BOLD}  FALSE POSITIVE DITEKAN ({len(suppressed)}){RESET}")
        for fp in suppressed:
            reason = (fp.get("fp_detail") or {}).get("reason") or ""
            print(f"    [FP] {fp['rule_id']} - {fp['path']} ({fp['method']})")
            if reason:
                print(f"         {GRAY}{reason}{RESET}")

    if show_logs and scan_logs:
        print(sub)
        print(f"{BOLD}  LOG EKSEKUSI PEMINDAIAN ({len(scan_logs)} langkah){RESET}")
        for entry in scan_logs:
            print_live_log(
                int(entry.get("elapsed_ms", 0)),
                str(entry.get("stage", "")),
                str(entry.get("message", "")),
                str(entry.get("level", "info")),
            )

    print(f"{line}\n")


def print_comparison_diff(old_row: dict[str, Any], new_row: dict[str, Any]) -> None:
    """Bandingkan dua hasil audit (Before vs After) secara mendetail di terminal."""
    old_rep = json.loads(old_row["report_json"])
    new_rep = json.loads(new_row["report_json"])

    def _fkey(f: dict[str, Any]) -> tuple[str, str, str]:
        return (
            str(f.get("rule_id") or ""),
            str(f.get("path") or ""),
            str((f.get("evidence") or {}).get("parameter") or ""),
        )

    old_map = {_fkey(f): f for f in (old_rep.get("findings") or [])}
    new_map = {_fkey(f): f for f in (new_rep.get("findings") or [])}

    fixed = [old_map[k] for k in old_map if k not in new_map]
    added = [new_map[k] for k in new_map if k not in old_map]
    remaining = [new_map[k] for k in new_map if k in old_map]

    old_score = int(old_row["security_score"])
    new_score = int(new_row["security_score"])
    diff = new_score - old_score
    dc = GREEN if diff > 0 else (RED if diff < 0 else GRAY)
    sign = "+" if diff > 0 else ""

    line = f"{GRAY}{'=' * 82}{RESET}"
    sub = f"{GRAY}{'-' * 82}{RESET}"

    print(f"\n{line}")
    print(f"{BOLD}{WHITE}  PERBANDINGAN BEFORE vs AFTER - A.S.E.P.{RESET}")
    print(line)
    print(f"  Before : {CYAN}{old_row['scan_id'][:8]}{RESET} ({old_row['created_at'][:19].replace('T', ' ')}) | Skor: {old_score}/100 | Temuan: {old_row['total_findings']}")
    print(f"  After  : {CYAN}{new_row['scan_id'][:8]}{RESET} ({new_row['created_at'][:19].replace('T', ' ')}) | Skor: {new_score}/100 | Temuan: {new_row['total_findings']}")
    print(f"  Delta  : {dc}{BOLD}{sign}{diff} poin{RESET} | Diperbaiki: {GREEN}{len(fixed)}{RESET} | Baru: {RED}{len(added)}{RESET} | Tersisa: {YELLOW}{len(remaining)}{RESET}")
    print(sub)

    if fixed:
        print(f"  {GREEN}{BOLD}TEMUAN BERHASIL DIPERBAIKI ({len(fixed)}):{RESET}")
        for f in fixed:
            param = (f.get("evidence") or {}).get("parameter")
            pinfo = f" (param: {param})" if param else ""
            print(f"    {GREEN}[FIXED]{RESET} {f['rule_id']} [{f['severity'].upper()}] - {f['name']}{pinfo}")
    if added:
        print(f"\n  {RED}{BOLD}TEMUAN BARU TERDETEKSI ({len(added)}):{RESET}")
        for f in added:
            param = (f.get("evidence") or {}).get("parameter")
            pinfo = f" (param: {param})" if param else ""
            print(f"    {RED}[BARU ]{RESET} {f['rule_id']} [{f['severity'].upper()}] - {f['name']}{pinfo}")
    if remaining:
        print(f"\n  {YELLOW}{BOLD}TEMUAN MASIH TERSISA ({len(remaining)}):{RESET}")
        for f in remaining:
            param = (f.get("evidence") or {}).get("parameter")
            pinfo = f" (param: {param})" if param else ""
            print(f"    {YELLOW}[SISA ]{RESET} {f['rule_id']} [{f['severity'].upper()}] - {f['name']}{pinfo}")

    if not fixed and not added and not remaining:
        print(f"  {GREEN}Kedua audit bersih (0 temuan kerentanan).{RESET}")

    print(f"{line}\n")


def render_markdown_report(report: dict[str, Any], comparison: dict[str, Any] | None = None) -> str:
    """Bangun laporan lengkap berformat Markdown untuk dokumentasi / lampiran laporan."""
    tp = report["target_profile"]
    s = report["summary"]
    sa = report.get("standards_analysis") or {}
    findings = report.get("findings") or []

    lines = [
        "# Laporan Audit Keamanan - A.S.E.P. (Audit Sistem & Evaluasi Proteksi)",
        "",
        "## Ringkasan Target",
        f"- **Scan ID**: `{report['scan_id']}`",
        f"- **Target URL**: `{tp['target_url']}`",
        f"- **Status HTTP**: `{tp['status_code']}` | **Content-Type**: `{tp['content_type'] or '-'}`",
        f"- **Context**: `{tp['context']}` | **Tech Stack**: `{tp['tech_stack']}`",
        f"- **Mode Audit**: `{'Full DAST (Passive + Active Fuzzing)' if s.get('active_scan_enabled', True) else 'Passive-Only'}`",
        f"- **Security Score**: **{s['security_score']} / 100**",
        f"- **Total Temuan**: **{s['total_findings']}** (Critical: {s['severity_counts'].get('critical', 0)}, High: {s['severity_counts'].get('high', 0)}, Medium: {s['severity_counts'].get('medium', 0)}, Low: {s['severity_counts'].get('low', 0)})",
        "",
    ]
    if comparison:
        lines.append(
            f"- **Perbandingan Before/After**: `{comparison['previous_security_score']}` -> `{comparison['current_security_score']}` ({comparison['score_difference']:+d} poin)"
        )
        lines.append("")

    if tp.get("baseline_404"):
        b = tp["baseline_404"]
        lines += [
            "## Baseline 404 (Anti-False Positive)",
            f"- **Path**: `{b.get('path')}` | **Status**: `{b.get('status_code')}` | **Length**: `{b.get('content_length')}` | **SHA-256**: `{b.get('body_hash')}`",
            "",
        ]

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

    lines += ["## Daftar Temuan & Mitigasi", ""]
    if not findings:
        lines.append("Tidak ada temuan kerentanan.")
    else:
        for idx, f in enumerate(findings, 1):
            rem = f.get("remediation") or {}
            dtype = f.get("detection_type") or ("active_fuzz" if f.get("is_active_finding") else "passive")
            lines += [
                f"### {idx}. {f['name']} (`{f['rule_id']}`)",
                f"- **Severity / CVSS v3.1**: `{f['severity'].upper()}` | `{f['cvss_score']}` (`{f.get('cvss_vector') or '-'}`)",
                f"- **Tipe Deteksi**: `{dtype}`",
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
