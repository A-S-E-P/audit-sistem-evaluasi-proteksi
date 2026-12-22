#!/usr/bin/env python3
"""A.S.E.P. — Audit Sistem & Evaluasi Proteksi (v2.0 Full CLI + Auto HTML Report)."""

from __future__ import annotations

import argparse
import asyncio
import json
import os
import sys
import time
from datetime import datetime, timezone
from typing import Any

# Saat berjalan sebagai binary standalone (PyInstaller), aset rules/ ada di sys._MEIPASS
if getattr(sys, "frozen", False) and hasattr(sys, "_MEIPASS"):
    ROOT_DIR = sys._MEIPASS  # type: ignore[attr-defined]
else:
    ROOT_DIR = os.path.dirname(os.path.abspath(__file__))

if ROOT_DIR not in sys.path:
    sys.path.insert(0, ROOT_DIR)

from core.calibrator import calibrate
from core.config import (
    delete_profile,
    extract_headers_from_config,
    get_profile,
    load_profiles,
    load_project_config,
    save_profile,
    write_project_config,
)
from core.database import delete_scan, get_latest_scan, get_previous_scan, get_scan, get_scans, init_db, save_scan
from core.html_report import write_and_open_comparison_html, write_and_open_html_report
from core.interactive import run_interactive_menu
from core.renderer import (
    BOLD,
    CYAN,
    GRAY,
    GREEN,
    RED,
    RESET,
    YELLOW,
    print_banner,
    print_compact_summary,
    print_comparison_diff,
    print_live_log,
    print_report,
    render_markdown_report,
)
from core.runner import load_rules, run_scan
from core.standards import build_standards_analysis
from core.updater import run_update
from core.version import __version__ as VERSION, git_tag

RULES_DIR = os.path.join(ROOT_DIR, "rules")


def print_compact_help() -> None:
    print(f"""
{CYAN}{BOLD}A.S.E.P. v{VERSION}{RESET} - Audit Sistem & Evaluasi Proteksi (Full CLI + Auto HTML)

{BOLD}Perintah:{RESET}
  {CYAN}asep{RESET}                       Mode interaktif (menu angka)
  {CYAN}asep run [URL]{RESET}             Jalankan audit -> otomatis buka laporan HTML
  {CYAN}asep show [no|id]{RESET}          Buka laporan HTML dari riwayat (default: 1)
  {CYAN}asep compare [id1 id2]{RESET}     Bandingkan Before vs After ke HTML
  {CYAN}asep history{RESET}               Daftar riwayat audit bernomor
  {CYAN}asep rules{RESET}                 Daftar 22 modul YAML (OWASP Top 10:2021)
  {CYAN}asep init [URL]{RESET}            Buat asep.json di folder proyek
  {CYAN}asep profile [aksi]{RESET}        Kelola profil target & auth tersimpan
  {CYAN}asep delete <no|id>{RESET}        Hapus satu riwayat audit
  {CYAN}asep update [--check]{RESET}      Cek & perbarui A.S.E.P. ke versi terbaru
  {CYAN}asep version{RESET}               Tampilkan versi
  {CYAN}asep help [perintah]{RESET}       Bantuan singkat / detail subcommand

{BOLD}Opsi cepat `asep run`:{RESET}
  --passive       Mode pasif saja         --cookie / --bearer   Auth sesi
  --profile <nm>  Pakai profil            --html <file>         Output HTML
  --no-open       Jangan buka browser     -o <json> / -m <md>   Ekspor tambahan
""")


def _parse_header_value(value: str) -> tuple[str, str]:
    if ":" in value:
        k, _, v = value.partition(":")
    elif "=" in value:
        k, _, v = value.partition("=")
    else:
        k, v = value, ""
    return k.strip(), v.strip()


def _build_report(profile, findings, suppressed, summary, rules, reconnaissance=None, scan_logs=None) -> dict[str, Any]:
    safe_headers = {
        k: ("[REDACTED]" if k.lower() == "set-cookie" else v)
        for k, v in (profile.headers or {}).items()
    }
    report: dict[str, Any] = {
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


async def execute_scan(
    *,
    target_url: str,
    timeout: float = 15.0,
    custom_headers: dict[str, str] | None = None,
    enable_crawl: bool = True,
    enable_active_scan: bool = True,
    max_crawl_urls: int = 15,
    save: bool = True,
    quiet: bool = False,
    html_output: str | None = None,
    open_browser: bool = True,
    terminal_report: bool = False,
) -> dict[str, Any] | None:
    target_url = target_url.strip()
    if not (target_url.startswith("http://") or target_url.startswith("https://")):
        target_url = "http://" + target_url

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
        if not quiet:
            print_live_log(elapsed_ms, stage, message, level)

    mode_label = "Full DAST" if enable_active_scan else "Passive-Only"
    print(f"\n{BOLD}  Audit ({mode_label}) -> {CYAN}{target_url}{RESET}\n")

    profile = await calibrate(
        target_url,
        timeout=timeout,
        custom_headers=custom_headers or None,
        log_cb=on_log,
    )
    if not profile.reachable:
        print(f"\n{RED}  Target tidak terjangkau: {profile.error}{RESET}")
        return None

    findings, suppressed, summary, rules, reconnaissance = await run_scan(
        RULES_DIR,
        profile,
        timeout=timeout,
        custom_headers=custom_headers or None,
        enable_crawl=enable_crawl,
        enable_active_scan=enable_active_scan,
        max_crawl_urls=max_crawl_urls,
        log_cb=on_log,
    )

    duration_ms = int((time.perf_counter() - started) * 1000)
    summary["duration_ms"] = duration_ms
    on_log("SELESAI", f"Selesai dalam {duration_ms} ms.", "success")

    report = _build_report(
        profile, findings, suppressed, summary, rules,
        reconnaissance=reconnaissance,
        scan_logs=scan_logs,
    )

    created_at = datetime.now(timezone.utc).isoformat()
    comparison = None

    if save:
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

    html_path = write_and_open_html_report(
        report,
        output_path=html_output,
        comparison=comparison,
        created_at=created_at,
        open_browser=open_browser,
    )

    if terminal_report:
        print_report(report, comparison=comparison)
    else:
        print_compact_summary(report, html_path=html_path, comparison=comparison)

    return {
        "report": report,
        "comparison": comparison,
        "created_at": created_at,
        "html_path": html_path,
    }


async def cmd_scan(args: argparse.Namespace) -> int:
    print_banner()

    base_cfg: dict[str, Any] = {}
    proj_cfg = load_project_config()
    if proj_cfg:
        base_cfg.update(proj_cfg)

    if args.profile:
        prof = get_profile(args.profile)
        if not prof:
            print(f"{RED}  Profil '{args.profile}' tidak ditemukan.{RESET}")
            return 1
        base_cfg.update(prof)

    target_url = (args.url or args.target or base_cfg.get("target_url") or "").strip()
    if not target_url:
        print(f"{RED}  URL belum diisi. Contoh: asep run http://localhost:3000{RESET}")
        return 1

    custom_headers = extract_headers_from_config(base_cfg)
    if args.cookie:
        custom_headers["Cookie"] = args.cookie.strip()
    if args.bearer:
        custom_headers["Authorization"] = f"Bearer {args.bearer.strip()}"
    for h in args.header or []:
        k, v = _parse_header_value(h)
        if k:
            custom_headers[k] = v

    timeout = args.timeout if args.timeout is not None else float(base_cfg.get("timeout", 15.0))
    max_urls = args.max_urls if args.max_urls is not None else int(base_cfg.get("max_urls", 15))
    enable_active = False if args.passive else bool(base_cfg.get("active_scan", True))
    enable_crawl = False if (args.no_crawl or args.passive) else bool(base_cfg.get("enable_crawl", True))

    if args.save_profile:
        save_profile(
            args.save_profile,
            {
                "target_url": target_url,
                "timeout": timeout,
                "active_scan": enable_active,
                "max_urls": max_urls,
                "headers": custom_headers,
            },
        )
        print(f"  {GREEN}Profil '{args.save_profile}' disimpan.{RESET}")

    res = await execute_scan(
        target_url=target_url,
        timeout=timeout,
        custom_headers=custom_headers,
        enable_crawl=enable_crawl,
        enable_active_scan=enable_active,
        max_crawl_urls=max_urls,
        save=not args.no_save,
        quiet=args.quiet,
        html_output=args.html,
        open_browser=not args.no_open,
        terminal_report=args.terminal,
    )
    if not res:
        return 2

    report = res["report"]
    comparison = res["comparison"]

    if args.output:
        with open(args.output, "w", encoding="utf-8") as f:
            json.dump(report, f, indent=2, ensure_ascii=False)
        print(f"{GREEN}  JSON disimpan: {args.output}{RESET}")

    if args.markdown:
        md = render_markdown_report(report, comparison=comparison)
        with open(args.markdown, "w", encoding="utf-8") as f:
            f.write(md)
        print(f"{GREEN}  Markdown disimpan: {args.markdown}{RESET}")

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
    if args.mode:
        q = args.mode.lower()
        rules = [r for r in rules if (r.get("scan_mode") or "passive").lower() == q]

    print(f"{BOLD}  MODUL YAML AKTIF ({len(rules)} aturan){RESET}")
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
    print(f"{BOLD}  RIWAYAT AUDIT ({len(scans)} entri){RESET}")
    if not scans:
        print(f"  {GRAY}Belum ada riwayat. Jalankan: asep run http://localhost:3000{RESET}\n")
        return 0

    print(f"  {GRAY}{'-' * 98}{RESET}")
    print(f"  {'NO':<4} {'ID':<10} {'SKOR':<6} {'TEMUAN':<7} {'AUTH':<6} {'STACK':<18} {'WAKTU':<20} {'TARGET'}")
    print(f"  {GRAY}{'-' * 98}{RESET}")
    for idx, s in enumerate(scans, 1):
        sid = s["scan_id"][:8]
        auth = "Ya" if s.get("is_authenticated") else "-"
        ts = (s["created_at"] or "")[:19].replace("T", " ")
        print(
            f"  {CYAN}{idx:<4}{RESET} {sid:<10} {s['security_score']:<6} "
            f"{s['total_findings']:<7} {auth:<6} {(s['tech_stack'] or '-'):<18} {ts:<20} {s['target_url']}"
        )
    print(f"  {GRAY}{'-' * 98}{RESET}")
    print(f"  {GRAY}Tip: 'asep show 1' untuk buka HTML terbaru.{RESET}\n")
    return 0


def _resolve_comparison(row: dict[str, Any]) -> dict[str, Any] | None:
    prev = get_previous_scan(
        row["target_url"],
        row["scan_id"],
        before_created_at=row["created_at"],
        is_authenticated=int(row.get("is_authenticated") or 0),
    )
    if not prev:
        return None
    return {
        "previous_scan_id": prev["scan_id"],
        "previous_security_score": int(prev["security_score"]),
        "current_security_score": int(row["security_score"]),
        "score_difference": int(row["security_score"]) - int(prev["security_score"]),
    }


def cmd_show(args: argparse.Namespace) -> int:
    row = get_scan(args.scan_id or "latest")
    if not row:
        print(f"{RED}  Laporan '{args.scan_id}' tidak ditemukan.{RESET}")
        return 1

    report = json.loads(row["report_json"])
    comparison = _resolve_comparison(row)

    html_path = write_and_open_html_report(
        report,
        output_path=args.html,
        comparison=comparison,
        created_at=row.get("created_at"),
        open_browser=not args.no_open,
    )

    if args.terminal:
        print_report(report, comparison=comparison)
    else:
        print_compact_summary(report, html_path=html_path, comparison=comparison)

    if args.output:
        with open(args.output, "w", encoding="utf-8") as f:
            json.dump(report, f, indent=2, ensure_ascii=False)
        print(f"{GREEN}  JSON disimpan: {args.output}{RESET}")
    if args.markdown:
        with open(args.markdown, "w", encoding="utf-8") as f:
            f.write(render_markdown_report(report, comparison=comparison))
        print(f"{GREEN}  Markdown disimpan: {args.markdown}{RESET}")
    return 0


def cmd_compare(args: argparse.Namespace) -> int:
    if args.old_id and args.new_id:
        old_row = get_scan(args.old_id)
        new_row = get_scan(args.new_id)
    else:
        new_row = get_latest_scan()
        if not new_row:
            print(f"{RED}  Belum ada riwayat audit.{RESET}")
            return 1
        old_row = get_previous_scan(
            new_row["target_url"],
            new_row["scan_id"],
            before_created_at=new_row["created_at"],
            is_authenticated=int(new_row.get("is_authenticated") or 0),
        )
        if not old_row:
            scans = get_scans(limit=2)
            if len(scans) >= 2:
                old_row = get_scan(scans[1]["scan_id"])

    if not old_row or not new_row:
        print(f"{YELLOW}  Minimal perlu 2 riwayat untuk dibandingkan.{RESET}")
        return 1

    html_path = write_and_open_comparison_html(
        old_row,
        new_row,
        output_path=args.html,
        open_browser=not args.no_open,
    )
    if args.terminal:
        print_comparison_diff(old_row, new_row)
    else:
        diff = int(new_row["security_score"]) - int(old_row["security_score"])
        print(f"  Before : {CYAN}{old_row['scan_id'][:8]}{RESET} ({old_row['security_score']}/100)")
        print(f"  After  : {CYAN}{new_row['scan_id'][:8]}{RESET} ({new_row['security_score']}/100) [{diff:+d}]")
        print(f"  {GREEN}HTML   :{RESET} {CYAN}{html_path}{RESET}")
    return 0


def cmd_delete(args: argparse.Namespace) -> int:
    if delete_scan(args.scan_id):
        print(f"{GREEN}  Riwayat '{args.scan_id}' dihapus.{RESET}")
        return 0
    print(f"{RED}  Riwayat '{args.scan_id}' tidak ditemukan.{RESET}")
    return 1


def cmd_init(args: argparse.Namespace) -> int:
    url = args.url or "http://localhost:3000"
    cfg: dict[str, Any] = {
        "target_url": url,
        "timeout": args.timeout,
        "active_scan": not args.passive,
        "max_urls": args.max_urls,
    }
    if args.cookie:
        cfg["cookie"] = args.cookie
    if args.bearer:
        cfg["bearer"] = args.bearer
    path = write_project_config(cfg)
    print(f"{GREEN}  Dibuat: {path}{RESET} (cukup jalankan 'asep run')")
    return 0


def cmd_profile(args: argparse.Namespace) -> int:
    action = args.action or "list"
    if action == "list":
        profiles = load_profiles()
        if not profiles:
            print(f"  {GRAY}Belum ada profil. Contoh: asep profile add staging http://localhost:3000{RESET}")
            return 0
        for name, cfg in profiles.items():
            hdrs = list((cfg.get("headers") or {}).keys())
            print(f"  - {CYAN}{name:<14}{RESET} {cfg.get('target_url', '-'):<32} auth:{','.join(hdrs) if hdrs else 'Guest'}")
        return 0

    if action == "add":
        if not args.name or not args.url:
            print(f"{RED}  Format: asep profile add <nama> <url> [--cookie ...] [--bearer ...]{RESET}")
            return 1
        headers = {}
        if args.cookie:
            headers["Cookie"] = args.cookie
        if args.bearer:
            headers["Authorization"] = f"Bearer {args.bearer}"
        save_profile(args.name, {"target_url": args.url, "timeout": 15.0, "active_scan": not args.passive, "headers": headers})
        print(f"{GREEN}  Profil '{args.name}' disimpan.{RESET}")
        return 0

    if action == "delete":
        if args.name and delete_profile(args.name):
            print(f"{GREEN}  Profil '{args.name}' dihapus.{RESET}")
            return 0
        print(f"{RED}  Profil tidak ditemukan.{RESET}")
        return 1
    return 0


def cmd_version() -> int:
    print(f"A.S.E.P. {git_tag(VERSION)}")
    return 0


def cmd_update(args: argparse.Namespace) -> int:
    return run_update(VERSION, check_only=bool(args.check), force=bool(args.force))


def build_parser() -> tuple[argparse.ArgumentParser, dict[str, argparse.ArgumentParser]]:
    parser = argparse.ArgumentParser(prog="asep", add_help=False)
    parser.add_argument("-h", "--help", action="store_true", dest="show_help")
    parser.add_argument("-v", "--version", action="store_true", dest="show_version")
    sub = parser.add_subparsers(dest="command")
    subparsers: dict[str, argparse.ArgumentParser] = {}

    # run (alias: scan)
    p_scan = sub.add_parser("run", aliases=["scan"], help="Jalankan audit -> buka HTML")
    p_scan.add_argument("target", nargs="?", help="URL target (opsional jika ada asep.json)")
    p_scan.add_argument("-u", "--url", help="URL target")
    p_scan.add_argument("--passive", "--passive-only", dest="passive", action="store_true", help="Passive-only")
    p_scan.add_argument("--timeout", type=float, default=None, help="Timeout detik (15)")
    p_scan.add_argument("--cookie", help="Cookie sesi")
    p_scan.add_argument("--bearer", help="Bearer token")
    p_scan.add_argument("-H", "--header", action="append", default=[], help="Custom header")
    p_scan.add_argument("--profile", help="Pakai profil tersimpan")
    p_scan.add_argument("--save-profile", help="Simpan sebagai profil")
    p_scan.add_argument("--no-crawl", action="store_true", help="Tanpa crawler")
    p_scan.add_argument("--max-urls", type=int, default=None, help="Maks URL crawl (15)")
    p_scan.add_argument("--html", help="Path output HTML")
    p_scan.add_argument("--no-open", action="store_true", help="Jangan buka browser")
    p_scan.add_argument("--terminal", action="store_true", help="Cetak teks di terminal")
    p_scan.add_argument("-o", "--output", help="Ekspor JSON")
    p_scan.add_argument("-m", "--markdown", help="Ekspor Markdown")
    p_scan.add_argument("--no-save", action="store_true", help="Jangan simpan SQLite")
    p_scan.add_argument("-q", "--quiet", action="store_true", help="Senyapkan live log")
    subparsers["run"] = subparsers["scan"] = p_scan

    # show
    p_show = sub.add_parser("show", help="Buka laporan HTML riwayat")
    p_show.add_argument("scan_id", nargs="?", default="latest", help="Nomor (1, 2..) atau ID")
    p_show.add_argument("--html", help="Path output HTML")
    p_show.add_argument("--no-open", action="store_true", help="Jangan buka browser")
    p_show.add_argument("--terminal", action="store_true", help="Cetak teks di terminal")
    p_show.add_argument("-o", "--output", help="Ekspor JSON")
    p_show.add_argument("-m", "--markdown", help="Ekspor Markdown")
    subparsers["show"] = p_show

    # compare (alias: diff)
    p_cmp = sub.add_parser("compare", aliases=["diff"], help="Bandingkan Before vs After")
    p_cmp.add_argument("old_id", nargs="?", help="ID/no Before")
    p_cmp.add_argument("new_id", nargs="?", help="ID/no After")
    p_cmp.add_argument("--html", help="Path output HTML")
    p_cmp.add_argument("--no-open", action="store_true", help="Jangan buka browser")
    p_cmp.add_argument("--terminal", action="store_true", help="Cetak diff di terminal")
    subparsers["compare"] = subparsers["diff"] = p_cmp

    # history
    p_hist = sub.add_parser("history", help="Riwayat audit bernomor")
    p_hist.add_argument("--limit", type=int, default=20, help="Batas jumlah (20)")
    subparsers["history"] = p_hist

    # rules
    p_rules = sub.add_parser("rules", help="Daftar 22 modul YAML")
    p_rules.add_argument("--owasp", help="Filter OWASP (mis. A01)")
    p_rules.add_argument("--severity", help="Filter severity")
    p_rules.add_argument("--mode", help="Filter mode")
    subparsers["rules"] = p_rules

    # init
    p_init = sub.add_parser("init", help="Buat asep.json")
    p_init.add_argument("url", nargs="?", default="http://localhost:3000", help="URL default")
    p_init.add_argument("--timeout", type=float, default=15.0, help="Timeout (15)")
    p_init.add_argument("--max-urls", type=int, default=15, help="Maks URL (15)")
    p_init.add_argument("--passive", action="store_true", help="Default passive-only")
    p_init.add_argument("--cookie", help="Default Cookie")
    p_init.add_argument("--bearer", help="Default Bearer")
    subparsers["init"] = p_init

    # profile
    p_prof = sub.add_parser("profile", help="Kelola profil auth")
    p_prof.add_argument("action", nargs="?", choices=["list", "add", "delete"], default="list")
    p_prof.add_argument("name", nargs="?", help="Nama profil")
    p_prof.add_argument("url", nargs="?", help="URL target")
    p_prof.add_argument("--cookie", help="Cookie sesi")
    p_prof.add_argument("--bearer", help="Bearer token")
    p_prof.add_argument("--passive", action="store_true", help="Mode passive-only")
    subparsers["profile"] = p_prof

    # delete
    p_del = sub.add_parser("delete", help="Hapus riwayat audit")
    p_del.add_argument("scan_id", help="Nomor (1, 2..) atau ID")
    subparsers["delete"] = p_del

    # version
    p_ver = sub.add_parser("version", help="Tampilkan versi A.S.E.P.")
    subparsers["version"] = p_ver

    # update (alias: upgrade)
    p_upd = sub.add_parser("update", aliases=["upgrade"], help="Cek & perbarui A.S.E.P.")
    p_upd.add_argument("--check", action="store_true", help="Hanya cek pembaruan")
    p_upd.add_argument("--force", action="store_true", help="Paksa unduh ulang")
    subparsers["update"] = subparsers["upgrade"] = p_upd

    # help
    p_help = sub.add_parser("help", help="Tampilkan bantuan singkat")
    p_help.add_argument("topic", nargs="?", help="Nama perintah (mis. run, compare)")
    subparsers["help"] = p_help

    # menu (alias: interactive)
    p_menu = sub.add_parser("menu", aliases=["interactive"], help="Mode interaktif")
    subparsers["menu"] = subparsers["interactive"] = p_menu

    return parser, subparsers


def main(argv=None) -> int:
    parser, subparsers = build_parser()
    args = parser.parse_args(argv)

    if args.show_version:
        return cmd_version()

    if args.show_help:
        if args.command and args.command in subparsers:
            subparsers[args.command].print_help()
        else:
            print_compact_help()
        return 0

    if not args.command:
        if sys.stdin.isatty() and sys.stdout.isatty():
            return run_interactive_menu(RULES_DIR, execute_scan)
        print_compact_help()
        return 0

    if args.command == "help":
        topic = (args.topic or "").strip().lower()
        if topic and topic in subparsers:
            subparsers[topic].print_help()
        else:
            print_compact_help()
        return 0
    if args.command == "version":
        return cmd_version()
    if args.command in ("update", "upgrade"):
        return cmd_update(args)
    if args.command in ("menu", "interactive"):
        return run_interactive_menu(RULES_DIR, execute_scan)
    if args.command in ("run", "scan"):
        return asyncio.run(cmd_scan(args))
    if args.command == "show":
        return cmd_show(args)
    if args.command in ("compare", "diff"):
        return cmd_compare(args)
    if args.command == "history":
        return cmd_history(args)
    if args.command == "rules":
        return cmd_rules(args)
    if args.command == "init":
        return cmd_init(args)
    if args.command == "profile":
        return cmd_profile(args)
    if args.command == "delete":
        return cmd_delete(args)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
