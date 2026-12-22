"""Mode Interaktif Full CLI (Ringkas & Cepat) untuk A.S.E.P."""

from __future__ import annotations

import asyncio
import json
import os
from typing import Any, Callable

from core.config import (
    DEFAULT_PRESETS,
    delete_profile,
    extract_headers_from_config,
    load_profiles,
    load_project_config,
    reports_dir,
    save_profile,
    write_project_config,
)
from core.database import delete_scan, get_latest_scan, get_previous_scan, get_scan, get_scans
from core.html_report import write_and_open_comparison_html, write_and_open_html_report
from core.renderer import (
    BOLD,
    CYAN,
    GRAY,
    GREEN,
    RED,
    RESET,
    WHITE,
    YELLOW,
    print_banner,
    print_compact_summary,
    render_markdown_report,
)
from core.runner import load_rules
from core.version import build_report_filename


def _ask(prompt: str, default: str = "") -> str:
    suffix = f" {GRAY}[{default}]{RESET}" if default else ""
    try:
        val = input(f"  {CYAN}>{RESET} {prompt}{suffix}: ").strip()
    except (EOFError, KeyboardInterrupt):
        print()
        return ""
    return val if val else default


def _pause() -> None:
    try:
        input(f"\n  {GRAY}Tekan Enter...{RESET}")
    except (EOFError, KeyboardInterrupt):
        print()


def _pick_target_and_auth() -> tuple[str, dict[str, str], bool, float] | None:
    profiles = load_profiles()
    proj_cfg = load_project_config()
    recent = get_scans(limit=3)

    print(f"\n{BOLD}  [1] Audit Baru{RESET}")
    quick_choices: list[tuple[str, str, dict[str, Any] | None]] = []
    if proj_cfg and proj_cfg.get("target_url"):
        quick_choices.append(("asep.json", str(proj_cfg["target_url"]), proj_cfg))
    for pname, pdata in profiles.items():
        if pdata.get("target_url"):
            quick_choices.append((f"profil:{pname}", str(pdata["target_url"]), pdata))
    seen_urls = {u for _, u, _ in quick_choices}
    for s in recent:
        if s["target_url"] not in seen_urls:
            quick_choices.append(("terakhir", s["target_url"], None))
            seen_urls.add(s["target_url"])
    for p in DEFAULT_PRESETS:
        if p not in seen_urls and len(quick_choices) < 5:
            quick_choices.append(("preset", p, None))
            seen_urls.add(p)

    for idx, (tag, url, _) in enumerate(quick_choices, 1):
        print(f"    {CYAN}[{idx}]{RESET} {url} {GRAY}({tag}){RESET}")

    raw_target = _ask("URL / nomor (0 batal)", "1" if quick_choices else "http://localhost:3000")
    if not raw_target or raw_target == "0":
        return None

    selected_cfg: dict[str, Any] | None = None
    if raw_target.isdigit() and 1 <= int(raw_target) <= len(quick_choices):
        _, target_url, selected_cfg = quick_choices[int(raw_target) - 1]
    else:
        target_url = raw_target
        if not (target_url.startswith("http://") or target_url.startswith("https://")):
            target_url = "http://" + target_url

    default_mode = "2" if (selected_cfg and selected_cfg.get("active_scan") is False) else "1"
    print(f"    {CYAN}[1]{RESET} Full DAST   {CYAN}[2]{RESET} Passive-Only")
    enable_active = _ask("Mode (1/2)", default_mode) != "2"

    custom_headers = extract_headers_from_config(selected_cfg or {})
    if custom_headers:
        print(f"  {GREEN}Auth profil:{RESET} {', '.join(custom_headers.keys())}")
        if _ask("Pakai auth ini? (y/n)", "y").lower() == "n":
            custom_headers = {}

    if not custom_headers:
        print(f"    {CYAN}[1]{RESET} Guest   {CYAN}[2]{RESET} Cookie   {CYAN}[3]{RESET} Bearer   {CYAN}[4]{RESET} Header")
        auth_pick = _ask("Auth (1-4)", "1")
        if auth_pick == "2":
            ck = _ask("Cookie")
            if ck:
                custom_headers["Cookie"] = ck
        elif auth_pick == "3":
            tk = _ask("Bearer token")
            if tk:
                custom_headers["Authorization"] = f"Bearer {tk}"
        elif auth_pick == "4":
            while True:
                line = _ask("Header (Key: Value, kosong=selesai)")
                if not line:
                    break
                if ":" in line:
                    k, _, v = line.partition(":")
                    if k.strip():
                        custom_headers[k.strip()] = v.strip()

    timeout_str = _ask("Timeout (detik)", str((selected_cfg or {}).get("timeout", 15)))
    try:
        timeout = max(5.0, float(timeout_str))
    except ValueError:
        timeout = 15.0

    if not selected_cfg:
        save_name = _ask("Simpan profil? (nama / Enter lewati)")
        if save_name:
            save_profile(
                save_name,
                {"target_url": target_url, "active_scan": enable_active, "timeout": timeout, "headers": custom_headers},
            )
            print(f"  {GREEN}Profil '{save_name}' tersimpan.{RESET}")

    return target_url, custom_headers, enable_active, timeout


def _post_scan_actions(report: dict[str, Any], comparison: dict[str, Any] | None, created_at: str, html_path: str) -> None:
    while True:
        print(f"  {CYAN}[b]{RESET} Buka HTML  {CYAN}[m]{RESET} Markdown  {CYAN}[j]{RESET} JSON  {CYAN}[Enter]{RESET} Menu")
        act = _ask("Aksi").lower()
        if not act:
            return
        if act == "b":
            write_and_open_html_report(report, output_path=html_path, comparison=comparison, created_at=created_at, open_browser=True)
        elif act == "m":
            turl = str((report.get("target_profile") or {}).get("target_url") or "")
            fname = _ask("File Markdown", build_report_filename(reports_dir(), "LaporanAuditASEP", "md", target_url=turl))
            with open(fname, "w", encoding="utf-8") as f:
                f.write(render_markdown_report(report, comparison=comparison))
            print(f"  {GREEN}Disimpan: {fname}{RESET}")
        elif act == "j":
            turl = str((report.get("target_profile") or {}).get("target_url") or "")
            fname = _ask("File JSON", build_report_filename(reports_dir(), "LaporanAuditASEP", "json", target_url=turl))
            with open(fname, "w", encoding="utf-8") as f:
                json.dump(report, f, indent=2, ensure_ascii=False)
            print(f"  {GREEN}Disimpan: {fname}{RESET}")


def _menu_history() -> None:
    while True:
        scans = get_scans(limit=15)
        print(f"\n{BOLD}  Riwayat Audit ({len(scans)}){RESET}")
        if not scans:
            print(f"  {GRAY}Belum ada riwayat.{RESET}")
            _pause()
            return

        print(f"  {'NO':<4} {'ID':<10} {'SKOR':<6} {'TEMUAN':<7} {'AUTH':<6} {'WAKTU':<19} {'TARGET'}")
        for idx, s in enumerate(scans, 1):
            auth = "Ya" if s.get("is_authenticated") else "-"
            ts = (s["created_at"] or "")[:19].replace("T", " ")
            print(f"  {CYAN}{idx:<4}{RESET} {s['scan_id'][:8]:<10} {s['security_score']:<6} {s['total_findings']:<7} {auth:<6} {ts:<19} {s['target_url']}")

        pick = _ask("Nomor riwayat (Enter kembali)")
        if not pick:
            return
        row = get_scan(pick)
        if not row:
            print(f"  {RED}Tidak ditemukan.{RESET}")
            continue

        report = json.loads(row["report_json"])
        prev = get_previous_scan(
            row["target_url"],
            row["scan_id"],
            before_created_at=row["created_at"],
            is_authenticated=int(row.get("is_authenticated") or 0),
        )
        comparison = (
            {
                "previous_scan_id": prev["scan_id"],
                "previous_security_score": int(prev["security_score"]),
                "current_security_score": int(row["security_score"]),
                "score_difference": int(row["security_score"]) - int(prev["security_score"]),
            }
            if prev
            else None
        )

        print(f"  {CYAN}[1]{RESET} Buka HTML   {CYAN}[2]{RESET} Markdown   {CYAN}[3]{RESET} JSON   {CYAN}[4]{RESET} {RED}Hapus{RESET}   {CYAN}[0]{RESET} Kembali")
        act = _ask("Aksi", "1")
        if act == "1":
            path = write_and_open_html_report(report, comparison=comparison, created_at=row["created_at"], open_browser=True)
            print_compact_summary(report, html_path=path, comparison=comparison)
        elif act == "2":
            fname = _ask("File Markdown", build_report_filename(reports_dir(), "LaporanAuditASEP", "md", target_url=str(row.get("target_url") or "")))
            with open(fname, "w", encoding="utf-8") as f:
                f.write(render_markdown_report(report, comparison=comparison))
            print(f"  {GREEN}Disimpan: {fname}{RESET}")
        elif act == "3":
            fname = _ask("File JSON", build_report_filename(reports_dir(), "LaporanAuditASEP", "json", target_url=str(row.get("target_url") or "")))
            with open(fname, "w", encoding="utf-8") as f:
                json.dump(report, f, indent=2, ensure_ascii=False)
            print(f"  {GREEN}Disimpan: {fname}{RESET}")
        elif act == "4":
            if _ask("Hapus? (y/n)", "n").lower() == "y" and delete_scan(row["scan_id"]):
                print(f"  {GREEN}Dihapus.{RESET}")


def _menu_compare() -> None:
    scans = get_scans(limit=10)
    if len(scans) < 2:
        print(f"  {YELLOW}Perlu minimal 2 riwayat audit.{RESET}")
        _pause()
        return

    for idx, s in enumerate(scans, 1):
        ts = (s["created_at"] or "")[:19].replace("T", " ")
        print(f"    {CYAN}[{idx}]{RESET} {s['scan_id'][:8]} | {s['security_score']}/100 | {ts} | {s['target_url']}")

    old_row = get_scan(_ask("Before (no/id)", "2"))
    new_row = get_scan(_ask("After (no/id)", "1"))
    if not old_row or not new_row:
        print(f"  {RED}Scan ID tidak ditemukan.{RESET}")
        _pause()
        return
    path = write_and_open_comparison_html(old_row, new_row, open_browser=True)
    diff = int(new_row["security_score"]) - int(old_row["security_score"])
    print(f"  {GREEN}HTML:{RESET} {CYAN}{path}{RESET} ({old_row['security_score']} -> {new_row['security_score']}, {diff:+d})")
    _pause()


def _menu_rules(rules_dir: str) -> None:
    rules = load_rules(rules_dir)
    owasp_f = _ask("Filter OWASP (mis. A01, Enter=semua)").upper()
    if owasp_f:
        rules = [r for r in rules if owasp_f in (r.get("owasp_category") or "").upper()]

    print(f"\n{BOLD}  Modul YAML ({len(rules)}){RESET}")
    for r in rules:
        owasp_code = (r.get("owasp_category") or "").split(" ")[0]
        print(f"  {CYAN}{r.get('id', ''):<12}{RESET} {str(r.get('severity', '')).upper():<8} {owasp_code:<9} {(r.get('scan_mode') or 'passive'):<16} {r.get('name', '')}")
    _pause()


def _menu_profiles() -> None:
    while True:
        profiles = load_profiles()
        proj = load_project_config()
        print(f"\n{BOLD}  Profil & Config{RESET}")
        print(f"  asep.json : {proj.get('target_url', '-') if proj else '-'}")
        for name, cfg in profiles.items():
            print(f"  - {CYAN}{name:<12}{RESET} {cfg.get('target_url', '-')}")
        print(f"  {CYAN}[1]{RESET} Buat asep.json   {CYAN}[2]{RESET} Tambah Profil   {CYAN}[3]{RESET} Hapus Profil   {CYAN}[0]{RESET} Kembali")
        act = _ask("Aksi", "0")
        if act == "0" or not act:
            return
        if act == "1":
            url = _ask("URL Target", (proj or {}).get("target_url", "http://localhost:3000"))
            mode = _ask("Active DAST? (y/n)", "y").lower() != "n"
            path = write_project_config({"target_url": url, "timeout": 15, "active_scan": mode, "max_urls": 15})
            print(f"  {GREEN}Dibuat: {path}{RESET}")
        elif act == "2":
            name = _ask("Nama profil")
            if not name:
                continue
            url = _ask("URL Target", "http://localhost:3000")
            ck = _ask("Cookie (opsional)")
            br = _ask("Bearer (opsional)")
            headers = {}
            if ck:
                headers["Cookie"] = ck
            if br:
                headers["Authorization"] = f"Bearer {br}"
            save_profile(name, {"target_url": url, "timeout": 15, "active_scan": True, "headers": headers})
            print(f"  {GREEN}Tersimpan.{RESET}")
        elif act == "3":
            if delete_profile(_ask("Nama profil")):
                print(f"  {GREEN}Dihapus.{RESET}")
            else:
                print(f"  {RED}Tidak ditemukan.{RESET}")


def run_interactive_menu(
    rules_dir: str,
    execute_scan_fn: Callable[..., Any],
) -> int:
    """Loop menu utama interaktif A.S.E.P. yang ringkas."""
    while True:
        print_banner()
        latest = get_latest_scan()
        if latest:
            print(f"  {GRAY}Terakhir:{RESET} {CYAN}{latest['target_url']}{RESET} | Skor {BOLD}{latest['security_score']}/100{RESET} ({latest['scan_id'][:8]})\n")

        print(f"  {BOLD}{WHITE}Menu:{RESET}")
        print(f"    {CYAN}[1]{RESET} Audit Baru          {CYAN}[4]{RESET} Compare Before/After")
        print(f"    {CYAN}[2]{RESET} Re-Scan Terakhir    {CYAN}[5]{RESET} Daftar 22 Modul YAML")
        print(f"    {CYAN}[3]{RESET} Riwayat & Laporan   {CYAN}[6]{RESET} Profil & asep.json")
        print(f"    {CYAN}[0]{RESET} Keluar\n")

        choice = _ask("Pilih (0-6)", "1")

        if choice == "0" or choice.lower() in ("q", "exit", "quit"):
            return 0

        if choice == "1":
            picked = _pick_target_and_auth()
            if not picked:
                continue
            target_url, custom_headers, enable_active, timeout = picked
            res = asyncio.run(
                execute_scan_fn(
                    target_url=target_url,
                    timeout=timeout,
                    custom_headers=custom_headers,
                    enable_crawl=enable_active,
                    enable_active_scan=enable_active,
                    max_crawl_urls=15,
                    save=True,
                    quiet=False,
                    open_browser=True,
                )
            )
            if res:
                _post_scan_actions(res["report"], res["comparison"], res["created_at"], res["html_path"])

        elif choice == "2":
            if not latest:
                print(f"  {YELLOW}Belum ada riwayat.{RESET}")
                _pause()
                continue
            prev_report = json.loads(latest["report_json"])
            prev_active = bool((prev_report.get("summary") or {}).get("active_scan_enabled", True))
            res = asyncio.run(
                execute_scan_fn(
                    target_url=latest["target_url"],
                    timeout=15.0,
                    custom_headers={},
                    enable_crawl=prev_active,
                    enable_active_scan=prev_active,
                    max_crawl_urls=15,
                    save=True,
                    quiet=False,
                    open_browser=False,
                )
            )
            if res:
                new_row = get_scan(res["report"]["scan_id"])
                if new_row:
                    cmp_path = write_and_open_comparison_html(latest, new_row, open_browser=True)
                    print(f"  {GREEN}Diff HTML:{RESET} {CYAN}{cmp_path}{RESET}")
                _post_scan_actions(res["report"], res["comparison"], res["created_at"], res["html_path"])

        elif choice == "3":
            _menu_history()
        elif choice == "4":
            _menu_compare()
        elif choice == "5":
            _menu_rules(rules_dir)
        elif choice == "6":
            _menu_profiles()
        else:
            print(f"  {RED}Pilihan tidak valid.{RESET}")
