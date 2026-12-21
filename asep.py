#!/usr/bin/env python3
"""A.S.E.P. — Audit Sistem & Evaluasi Proteksi (CLI).

Tools CLI Python untuk audit keamanan aplikasi web berbasis standar
OWASP Top 10:2021 (10/10), CWE, CVE, MITRE ATT&CK, dan CVSS v3.1.

Subcommands:
  asep run     -u <URL> [opsi]   Jalankan audit keamanan target (alias: scan)
  asep rules   [filter]          Tampilkan seluruh modul YAML aktif
  asep history                   Tampilkan riwayat audit dari SQLite
  asep show    <scan_id>         Tampilkan detail laporan tersimpan
  asep delete  <scan_id>         Hapus riwayat audit dari database
"""

from __future__ import annotations

import argparse
import asyncio
import json
import os
import sys
import time
from datetime import datetime, timezone

# Saat berjalan sebagai binary standalone (PyInstaller), aset rules/ ada di sys._MEIPASS
if getattr(sys, "frozen", False) and hasattr(sys, "_MEIPASS"):
    ROOT_DIR = sys._MEIPASS  # type: ignore[attr-defined]
else:
    ROOT_DIR = os.path.dirname(os.path.abspath(__file__))

if ROOT_DIR not in sys.path:
    sys.path.insert(0, ROOT_DIR)

from core.calibrator import calibrate
from core.database import delete_scan, get_previous_scan, get_scan, get_scans, init_db, save_scan
from core.renderer import (
    BOLD,
    CYAN,
    GRAY,
    GREEN,
    RED,
    RESET,
    YELLOW,
    print_banner,
    print_live_log,
    print_report,
    render_markdown_report,
)
from core.runner import load_rules, run_scan
from core.standards import build_standards_analysis

RULES_DIR = os.path.join(ROOT_DIR, "rules")


def _parse_header_value(value: str) -> tuple[str, str]:
    if ":" in value:
        k, _, v = value.partition(":")
    elif "=" in value:
        k, _, v = value.partition("=")
    else:
        k, v = value, ""
    return k.strip(), v.strip()


def _build_report(profile, findings, suppressed, summary, rules, reconnaissance=None, scan_logs=None):
    safe_headers = {
        k: ("[REDACTED]" if k.lower() == "set-cookie" else v)
        for k, v in (profile.headers or {}).items()
    }
    report = {
        "scan_id": profile.scan_id,
        "target_profile": {
            "target_url": profile.target_url,
            "reachable": profile.reachable,
            "status_code": profile.status_code,
            "content_type": profile.content_type,
            "context": profile.context,
            "tech_stack": profile.tech_stack,
            "baseline_404": profile.baseline_404,
            "headers": safe_headers,
            "error": profile.error,
            "authenticated_scan": bool(profile.authenticated_scan),
            "auth_headers": list(profile.custom_headers.keys()),
            "auth_redirect_detected": bool(profile.auth_redirect_detected),
            "redirect_location": profile.redirect_location,
            "audit_status": getattr(profile, "audit_status", "ok"),
        },
        "summary": summary,
        "standards_analysis": build_standards_analysis(findings, rules or [], profile.context or ""),
        "findings": findings,
        "suppressed_false_positives_detail": suppressed,
    }
    if reconnaissance:
        report["reconnaissance"] = reconnaissance
    if scan_logs is not None:
        report["scan_logs"] = scan_logs
    return report


async def cmd_scan(args: argparse.Namespace) -> int:
    print_banner()
    target_url = args.url.strip()
    if not (target_url.startswith("http://") or target_url.startswith("https://")):
        print(f"{RED}Error: URL target harus dimulai dengan http:// atau https://{RESET}")
        return 1

    custom_headers: dict[str, str] = {}
    if args.cookie:
        custom_headers["Cookie"] = args.cookie.strip()
    if args.bearer:
        custom_headers["Authorization"] = f"Bearer {args.bearer.strip()}"
    for h in args.header or []:
        k, v = _parse_header_value(h)
        if k:
            custom_headers[k] = v

    started = time.perf_counter()
    scan_logs: list[dict] = []

    def on_log(stage: str, message: str, level: str = "info") -> None:
        elapsed_ms = int((time.perf_counter() - started) * 1000)
        scan_logs.append(
            {
                "timestamp": datetime.now(timezone.utc).isoformat(),
                "elapsed_ms": elapsed_ms,
                "stage": stage,
                "message": message,
                "level": level,
            }
        )
        if not args.quiet:
            print_live_log(elapsed_ms, stage, message, level)

    print(f"{BOLD}  Memulai audit terhadap {CYAN}{target_url}{RESET}\n")

    profile = await calibrate(
        target_url,
        timeout=args.timeout,
        custom_headers=custom_headers or None,
        log_cb=on_log,
    )
    if not profile.reachable:
        print(f"\n{RED}Target tidak dapat dijangkau: {profile.error}{RESET}")
        return 2

    findings, suppressed, summary, rules, reconnaissance = await run_scan(
        RULES_DIR,
        profile,
        timeout=args.timeout,
        custom_headers=custom_headers or None,
        enable_crawl=not args.no_crawl,
        max_crawl_urls=args.max_urls,
        log_cb=on_log,
    )

    duration_ms = int((time.perf_counter() - started) * 1000)
    summary["duration_ms"] = duration_ms
    on_log("SELESAI", f"Audit selesai dalam {duration_ms} ms.", "success")

    report = _build_report(
        profile, findings, suppressed, summary, rules,
        reconnaissance=reconnaissance,
        scan_logs=scan_logs,
    )

    created_at = datetime.now(timezone.utc).isoformat()
    comparison = None

    if not args.no_save:
        init_db()
        prev = get_previous_scan(
            profile.target_url,
            profile.scan_id,
            before_created_at=created_at,
            is_authenticated=1 if profile.authenticated_scan else 0,
        )
        if prev:
            diff = int(summary["security_score"]) - int(prev["security_score"])
            comparison = {
                "previous_scan_id": prev["scan_id"],
                "previous_security_score": int(prev["security_score"]),
                "current_security_score": int(summary["security_score"]),
                "score_difference": diff,
            }
        save_scan(
            scan_id=profile.scan_id,
            target_url=profile.target_url,
            context=profile.context or "",
            tech_stack=profile.tech_stack or "",
            security_score=int(summary["security_score"]),
            total_findings=int(summary["total_findings"]),
            created_at=created_at,
            report_json=json.dumps(report, ensure_ascii=False),
            is_authenticated=1 if profile.authenticated_scan else 0,
        )

    print_report(report, comparison=comparison)

    if args.output:
        with open(args.output, "w", encoding="utf-8") as f:
            json.dump(report, f, indent=2, ensure_ascii=False)
        print(f"{GREEN}  Laporan JSON disimpan ke: {args.output}{RESET}")

    if args.markdown:
        md = render_markdown_report(report, comparison=comparison)
        with open(args.markdown, "w", encoding="utf-8") as f:
            f.write(md)
        print(f"{GREEN}  Laporan Markdown disimpan ke: {args.markdown}{RESET}")

    return 0


def cmd_rules(args: argparse.Namespace) -> int:
    print_banner()
    rules = load_rules(RULES_DIR)
    if args.owasp:
        q = args.owasp.upper()
        rules = [r for r in rules if q in (r.get("owasp_category") or "").upper()]
    if args.severity:
        q = args.severity.lower()
        rules = [r for r in rules if (r.get("severity") or "").lower() == q]

    print(f"{BOLD}  MODUL YAML AKTIF A.S.E.P. ({len(rules)} aturan){RESET}")
    print(f"  {GRAY}{'-' * 96}{RESET}")
    print(f"  {'ID':<13} {'SEV':<9} {'CVSS':<5} {'CWE':<9} {'OWASP':<10} {'MODE':<17} {'NAMA'}")
    print(f"  {GRAY}{'-' * 96}{RESET}")
    for r in rules:
        owasp_code = (r.get("owasp_category") or "").split(" ")[0]
        print(
            f"  {CYAN}{r.get('id', ''):<13}{RESET} "
            f"{str(r.get('severity', '')).upper():<9} "
            f"{float(r.get('cvss_score') or 0):<5.1f} "
            f"{r.get('cwe', ''):<9} "
            f"{owasp_code:<10} "
            f"{(r.get('scan_mode') or 'passive'):<17} "
            f"{r.get('name', '')}"
        )
    print(f"  {GRAY}{'-' * 96}{RESET}\n")
    return 0


def cmd_history(args: argparse.Namespace) -> int:
    print_banner()
    scans = get_scans(limit=args.limit)
    print(f"{BOLD}  RIWAYAT AUDIT A.S.E.P. ({len(scans)} entri){RESET}")
    if not scans:
        print(f"  {GRAY}Belum ada riwayat audit. Jalankan: asep run -u <URL>{RESET}\n")
        return 0

    print(f"  {GRAY}{'-' * 98}{RESET}")
    print(f"  {'ID (8-char)':<12} {'SKOR':<6} {'TEMUAN':<7} {'AUTH':<6} {'STACK':<19} {'WAKTU':<20} {'TARGET'}")
    print(f"  {GRAY}{'-' * 98}{RESET}")
    for s in scans:
        sid = s["scan_id"][:8]
        auth = "Ya" if s.get("is_authenticated") else "Tidak"
        ts = (s["created_at"] or "")[:19].replace("T", " ")
        print(
            f"  {CYAN}{sid:<12}{RESET} "
            f"{s['security_score']:<6} "
            f"{s['total_findings']:<7} "
            f"{auth:<6} "
            f"{(s['tech_stack'] or '-'):<19} "
            f"{ts:<20} "
            f"{s['target_url']}"
        )
    print(f"  {GRAY}{'-' * 98}{RESET}")
    print(f"  {GRAY}Tip: gunakan 'asep show <ID>' untuk melihat detail laporan.{RESET}\n")
    return 0


def cmd_show(args: argparse.Namespace) -> int:
    print_banner()
    row = get_scan(args.scan_id)
    if not row:
        print(f"{RED}Laporan dengan ID '{args.scan_id}' tidak ditemukan.{RESET}")
        return 1

    report = json.loads(row["report_json"])
    prev = get_previous_scan(
        row["target_url"],
        row["scan_id"],
        before_created_at=row["created_at"],
        is_authenticated=int(row.get("is_authenticated") or 0),
    )
    comparison = None
    if prev:
        comparison = {
            "previous_scan_id": prev["scan_id"],
            "previous_security_score": int(prev["security_score"]),
            "current_security_score": int(row["security_score"]),
            "score_difference": int(row["security_score"]) - int(prev["security_score"]),
        }

    print_report(report, comparison=comparison)

    if args.output:
        with open(args.output, "w", encoding="utf-8") as f:
            json.dump(report, f, indent=2, ensure_ascii=False)
        print(f"{GREEN}  Diekspor ke JSON: {args.output}{RESET}")
    if args.markdown:
        with open(args.markdown, "w", encoding="utf-8") as f:
            f.write(render_markdown_report(report, comparison=comparison))
        print(f"{GREEN}  Diekspor ke Markdown: {args.markdown}{RESET}")
    return 0


def cmd_delete(args: argparse.Namespace) -> int:
    ok = delete_scan(args.scan_id)
    if ok:
        print(f"{GREEN}Riwayat audit '{args.scan_id}' berhasil dihapus.{RESET}")
        return 0
    print(f"{RED}Riwayat audit '{args.scan_id}' tidak ditemukan.{RESET}")
    return 1


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="asep",
        description="A.S.E.P. — Audit Sistem & Evaluasi Proteksi (CLI Auditor Keamanan Web)",
    )
    sub = parser.add_subparsers(dest="command")

    # run (alias: scan)
    p_scan = sub.add_parser("run", aliases=["scan"], help="Jalankan audit keamanan terhadap URL target")
    p_scan.add_argument("-u", "--url", required=True, help="URL target (http:// atau https://)")
    p_scan.add_argument("--timeout", type=float, default=15.0, help="Timeout HTTP dalam detik (default: 15)")
    p_scan.add_argument("--cookie", help="Header Cookie sesi untuk authenticated audit")
    p_scan.add_argument("--bearer", help="Bearer Token untuk authenticated audit")
    p_scan.add_argument("-H", "--header", action="append", default=[], help="Custom header tambahan ('Key: Value')")
    p_scan.add_argument("--no-crawl", action="store_true", help="Nonaktifkan surface discovery crawler")
    p_scan.add_argument("--max-urls", type=int, default=15, help="Maksimal URL untuk crawler (default: 15)")
    p_scan.add_argument("-o", "--output", help="Simpan laporan lengkap ke file JSON")
    p_scan.add_argument("-m", "--markdown", help="Ekspor laporan lengkap ke file Markdown (.md)")
    p_scan.add_argument("--no-save", action="store_true", help="Jangan simpan hasil ke database SQLite")
    p_scan.add_argument("-q", "--quiet", action="store_true", help="Sembunyikan live log saat memindai")

    # rules
    p_rules = sub.add_parser("rules", help="Tampilkan daftar modul YAML aktif (10/10 OWASP Top 10:2021)")
    p_rules.add_argument("--owasp", help="Filter berdasarkan kode OWASP (mis. A01, A05)")
    p_rules.add_argument("--severity", help="Filter berdasarkan severity (critical, high, medium, low)")

    # history
    p_hist = sub.add_parser("history", help="Tampilkan riwayat audit tersimpan")
    p_hist.add_argument("--limit", type=int, default=20, help="Jumlah riwayat ditampilkan (default: 20)")

    # show
    p_show = sub.add_parser("show", help="Tampilkan detail laporan berdasarkan Scan ID (bisa 8 karakter awal)")
    p_show.add_argument("scan_id", help="Scan ID lengkap atau prefix (mis. 8 karakter pertama)")
    p_show.add_argument("-o", "--output", help="Ekspor laporan ke JSON")
    p_show.add_argument("-m", "--markdown", help="Ekspor laporan ke Markdown (.md)")

    # delete
    p_del = sub.add_parser("delete", help="Hapus satu riwayat audit dari database")
    p_del.add_argument("scan_id", help="Scan ID lengkap atau prefix")

    return parser


def main(argv=None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if not args.command:
        print_banner()
        parser.print_help()
        return 0

    if args.command in ("run", "scan"):
        return asyncio.run(cmd_scan(args))
    if args.command == "rules":
        return cmd_rules(args)
    if args.command == "history":
        return cmd_history(args)
    if args.command == "show":
        return cmd_show(args)
    if args.command == "delete":
        return cmd_delete(args)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
