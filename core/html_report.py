"""Generator Laporan HTML Interaktif Mandiri - A.S.E.P. (Full CLI).

Menghasilkan 1 berkas HTML offline-ready (tanpa web server, tanpa Node.js) untuk:
1. Laporan Audit Lengkap (ScoreGauge, Before/After, Baseline 404, Reconnaissance,
   OWASP Top 10:2021, CVSS/CWE/MITRE/CVE, FindingCard Next.js/Laravel + Copy,
   False Positive Ditekan, Log Eksekusi, Cetak PDF, dan Unduh JSON).
2. Laporan Perbandingan Before vs After (Delta Skor, Temuan Fixed, Baru, & Tersisa).
"""

from __future__ import annotations

import html
import json
import os
import webbrowser
from typing import Any

from core.config import reports_dir
from core.version import __version__, build_report_filename, git_tag


def _esc(val: Any) -> str:
    return html.escape("" if val is None else str(val), quote=True)


def _score_color(score: int) -> str:
    if score >= 80:
        return "#22c55e"
    if score >= 60:
        return "#eab308"
    if score >= 40:
        return "#f97316"
    return "#ef4444"


def _score_label(score: int, audit_status: str) -> str:
    if audit_status == "unauthenticated_redirect":
        return "Tertahan Autentikasi (Skor Tidak Valid)"
    if score >= 80:
        return "Aman"
    if score >= 60:
        return "Cukup Aman"
    if score >= 40:
        return "Rentan"
    return "Sangat Rentan"


def render_html_report(
    report: dict[str, Any],
    comparison: dict[str, Any] | None = None,
    created_at: str | None = None,
) -> str:
    tp = report.get("target_profile") or {}
    s = report.get("summary") or {}
    sa = report.get("standards_analysis") or {}
    findings = report.get("findings") or []
    suppressed = report.get("suppressed_false_positives_detail") or []
    recon = report.get("reconnaissance")
    scan_logs = report.get("scan_logs") or []

    scan_id = report.get("scan_id") or "-"
    score = max(0, min(100, int(s.get("security_score", 0))))
    audit_status = s.get("audit_status") or tp.get("audit_status") or "ok"
    scolor = _score_color(score)
    slabel = _score_label(score, audit_status)
    tech_stack = tp.get("tech_stack") or "generic_web_service"
    default_tab = "php_laravel" if tech_stack == "php_laravel" else "nextjs"
    is_auth = bool(tp.get("authenticated_scan"))
    auth_redirect = bool(tp.get("auth_redirect_detected"))

    comp_html = ""
    if comparison:
        diff = int(comparison.get("score_difference", 0))
        prev_s = int(comparison.get("previous_security_score", 0))
        curr_s = int(comparison.get("current_security_score", score))
        if diff > 0:
            cls = "banner-good"
            msg = f"Skor meningkat +{diff} poin ({prev_s} &rarr; {curr_s})"
        elif diff < 0:
            cls = "banner-bad"
            msg = f"Skor menurun {diff} poin ({prev_s} &rarr; {curr_s})"
        else:
            cls = "banner-neutral"
            msg = f"Skor stabil 0 poin ({prev_s} &rarr; {curr_s})"
        comp_html = f'<div class="banner {cls}"><strong>Before / After:</strong> {msg}</div>'

    auth_warn_html = ""
    if auth_redirect:
        auth_warn_html = f"""
        <div class="banner banner-warn">
          <strong>Pemindaian tertahan pada autentikasi:</strong>
          Target mengembalikan HTTP {_esc(tp.get("status_code"))} redirect menuju
          <code>{_esc(tp.get("redirect_location"))}</code>. Ulangi audit dengan <code>--cookie</code> atau
          <code>--bearer</code> agar halaman terproteksi dapat diaudit secara akurat.
        </div>"""

    b404 = tp.get("baseline_404")
    b404_html = ""
    if b404:
        b404_html = f"""
        <div class="subbox">
          <div class="subbox-title">Baseline 404 (Anti-False Positive)</div>
          <div class="mono-grid">
            <span>Path: <code>{_esc(b404.get("path"))}</code></span>
            <span>Status: <code>{_esc(b404.get("status_code"))}</code></span>
            <span>Length: <code>{_esc(b404.get("content_length"))}</code></span>
            <span>SHA-256: <code>{_esc(b404.get("body_hash"))}</code></span>
          </div>
        </div>"""

    recon_html = ""
    if recon:
        urls = recon.get("discovered_urls") or []
        params = recon.get("tested_parameters") or recon.get("discovered_parameters") or []
        ptargets = recon.get("parameterized_targets") or []
        url_rows = "".join(f'<tr><td class="mono">{_esc(u)}</td></tr>' for u in urls)
        pt_rows = "".join(
            f'<tr><td class="mono">{_esc(t.get("url"))}</td><td>{_esc(t.get("method"))}</td>'
            f'<td class="mono">{_esc(", ".join(t.get("parameters") or []))}</td>'
            f'<td class="muted">{_esc(t.get("source"))}</td></tr>'
            for t in ptargets
        )
        recon_html = f"""
        <section class="card">
          <h2>Reconnaissance &amp; Surface Discovery</h2>
          <div class="grid-2">
            <div class="kv"><span class="k">Endpoint Ditemukan</span><span class="v mono">{_esc(recon.get("discovered_urls_count", len(urls)))}</span></div>
            <div class="kv"><span class="k">Parameter Diuji</span><span class="v mono">{_esc(", ".join(params) if params else "-")}</span></div>
          </div>
          {f'<div class="table-wrap mt"><table><thead><tr><th>URL Internal</th></tr></thead><tbody>{url_rows}</tbody></table></div>' if url_rows else ''}
          {f'<div class="table-wrap mt"><table><thead><tr><th>URL Target Parameter</th><th>Method</th><th>Parameter</th><th>Sumber</th></tr></thead><tbody>{pt_rows}</tbody></table></div>' if pt_rows else ''}
        </section>"""

    sc = s.get("severity_counts") or {}
    sev_rows = ""
    for sev, col in (("critical", "#f87171"), ("high", "#fb923c"), ("medium", "#fbbf24"), ("low", "#38bdf8"), ("info", "#94a3b8")):
        sev_rows += f'<div class="sev-row"><span class="cap">{sev}</span><span class="mono bold" style="color:{col}">{int(sc.get(sev, 0))}</span></div>'

    owasp_list = sa.get("owasp_top_10") or []
    owasp_rows = ""
    total_f = max(1, len(findings))
    for row in owasp_list:
        cnt = int(row.get("findings_count", 0))
        st = row.get("status", "pass")
        pct = min(100, int(round((cnt / total_f) * 100))) if cnt > 0 else 0
        if cnt > 0:
            badge = f'<span class="mono bold" style="color:#fb923c">{cnt} temuan</span>'
            bar = f'<div class="mini-bar"><div style="width:{pct}%"></div></div>'
        elif st == "pass":
            badge = '<span class="mono" style="color:#34d399">Aman</span>'
            bar = ""
        else:
            badge = '<span class="mono muted">N/A</span>'
            bar = ""
        owasp_rows += f"""
        <div class="owasp-item {'vuln' if cnt > 0 else ''}">
          <div class="owasp-top">
            <span><code class="cyan">{_esc(row.get("code"))}</code> {_esc(row.get("title"))}</span>
            {badge}
          </div>
          {bar}
        </div>"""

    cvss = sa.get("cvss_summary") or {}
    dist = cvss.get("distribution") or {}
    cwe_items = "".join(
        f"""<div class="std-item">
          <div class="std-head">
            <a href="{_esc(c.get("url"))}" target="_blank" rel="noopener">{_esc(c.get("cwe"))} &nearr;</a>
            <span class="mono muted">{c.get("count")}x | CVSS {c.get("max_cvss")}</span>
          </div>
          <p>{_esc(c.get("name"))}</p>
        </div>"""
        for c in (sa.get("cwe_summary") or [])
    ) or '<p class="muted">Tidak ada kelemahan CWE terdeteksi.</p>'

    mitre_items = "".join(
        f"""<div class="std-item">
          <div class="std-head">
            <a href="{_esc(m.get("url"))}" target="_blank" rel="noopener" class="indigo">{_esc(m.get("technique_id"))} &nearr;</a>
            <span class="pill-indigo">{_esc(m.get("tactic"))}</span>
          </div>
          <p>{_esc(m.get("name"))}</p>
          <div class="mono tiny muted">Modul: {_esc(", ".join(m.get("related_rules") or []))}</div>
        </div>"""
        for m in (sa.get("mitre_attack_summary") or [])
    ) or '<p class="muted">Tidak ada eksposur teknik MITRE ATT&amp;CK.</p>'

    cve_items = "".join(
        f"""<div class="std-item">
          <div class="std-head">
            <a href="{_esc(v.get("url"))}" target="_blank" rel="noopener" class="rose">{_esc(v.get("cve"))} &nearr;</a>
            <span class="mono muted">{_esc(", ".join(v.get("related_rules") or []))}</span>
          </div>
          <p>{_esc(v.get("owasp_category"))}</p>
        </div>"""
        for v in (sa.get("cve_summary") or [])
    ) or '<p class="muted">Seluruh temuan merupakan kelemahan konfigurasi umum (Non-CVE).</p>'

    finding_cards = ""
    if not findings:
        finding_cards = '<p class="center muted pad">Tidak ada temuan kerentanan. Aplikasi target relatif aman berdasarkan aturan aktif.</p>'
    else:
        for idx, f in enumerate(findings):
            sev = (f.get("severity") or "info").lower()
            dtype = f.get("detection_type") or ("active_fuzz" if f.get("is_active_finding") else "passive")
            dlabel = {"active_fuzz": "Active Fuzzing", "differential_auth": "Differential Auth", "surface_analysis": "Surface Analysis"}.get(dtype, "Passive Audit")
            dcls = "badge-active" if dtype == "active_fuzz" else ("badge-auth" if dtype == "differential_auth" else "badge-passive")
            ev = f.get("evidence") or {}
            ev_json = json.dumps(ev, indent=2, ensure_ascii=False)
            rem = f.get("remediation") or {}
            next_code = (rem.get("nextjs") or "").strip()
            php_code = (rem.get("php_laravel") or "").strip()
            init_code = php_code if default_tab == "php_laravel" else next_code

            fuzz_bar = ""
            if ev.get("parameter"):
                fuzz_bar = f"""
                <div class="fuzz-banner">
                  <strong>Parameter Rentan:</strong> <code>{_esc(ev.get("parameter"))}</code>
                  {f' &middot; <strong>Payload:</strong> <code>{_esc(ev.get("payload"))}</code>' if ev.get("payload") else ''}
                </div>"""

            mitre_pills = "".join(f'<span class="pill-indigo">{_esc(m)}</span>' for m in (f.get("mitre_attack") or [])) or '<span class="muted">-</span>'
            cve_pills = "".join(f'<span class="pill-rose">{_esc(c)}</span>' for c in (f.get("cve_references") or [])) or '<span class="muted">Konfigurasi Umum (Non-CVE)</span>'

            finding_cards += f"""
            <article class="finding {'finding-active' if dtype == 'active_fuzz' else ''}">
              <div class="finding-head">
                <div>
                  <h3>{idx + 1}. {_esc(f.get("name"))}</h3>
                  <div class="mono tiny muted">{_esc(f.get("rule_id"))} &middot; {_esc(f.get("cwe"))}{f' &middot; {_esc(f.get("cvss_vector"))}' if f.get("cvss_vector") else ''}</div>
                </div>
                <div class="badges">
                  <span class="sev-pill sev-{sev}">{sev.upper()} &middot; CVSS {_esc(f.get("cvss_score"))}</span>
                  <span class="det-pill {dcls}">{dlabel}</span>
                </div>
              </div>

              <div class="grid-3 meta-strip">
                <div><div class="tiny muted upper">OWASP Top 10:2021</div><div>{_esc(f.get("owasp_category"))}</div></div>
                <div><div class="tiny muted upper">MITRE ATT&amp;CK</div><div class="pill-wrap">{mitre_pills}</div></div>
                <div><div class="tiny muted upper">Referensi CVE</div><div class="pill-wrap">{cve_pills}</div></div>
              </div>

              <div class="block">
                <div class="tiny muted upper mb4">Bukti Teknis (Evidence) &mdash; <code>{_esc(f.get("method"))} {_esc(f.get("url"))}</code></div>
                {fuzz_bar}
                <pre class="code-box">{_esc(ev_json)}</pre>
              </div>

              {f'<div class="mitigation-box"><div class="tiny upper" style="color:#34d399;font-weight:600;margin-bottom:4px">Rekomendasi Mitigasi</div><div>{_esc((rem.get("description") or "").strip())}</div></div>' if rem.get("description") else ''}

              <div class="code-tabs no-print">
                <button class="ctab {'active' if default_tab == 'nextjs' else ''}" onclick="switchCode({idx}, 'nextjs', this)">Next.js / React</button>
                <button class="ctab {'active' if default_tab == 'php_laravel' else ''}" onclick="switchCode({idx}, 'php_laravel', this)">PHP / Laravel</button>
                <button class="copy-btn" id="copy-code-{idx}" onclick="copyCode({idx})">Salin Kode</button>
              </div>
              <pre class="code-box green" id="code-view-{idx}">{_esc(init_code)}</pre>
              <script type="application/json" id="code-data-{idx}">{json.dumps({"nextjs": next_code, "php_laravel": php_code}, ensure_ascii=False).replace("</", "<\\/")}</script>
            </article>"""

    fp_html = ""
    if suppressed:
        fp_rows = "".join(
            f"""<div class="fp-row">
              <div class="std-head"><span class="mono">{_esc(fp.get("rule_id"))}</span><span class="tiny bold" style="color:#fbbf24">FALSE POSITIVE DITEKAN</span></div>
              <div class="mono tiny muted">{_esc(fp.get("method"))} {_esc(fp.get("path"))}</div>
              <div class="tiny muted">{_esc((fp.get("fp_detail") or {}).get("reason"))}</div>
            </div>"""
            for fp in suppressed
        )
        fp_html = f'<section class="card"><h2>False Positive Ditekan ({len(suppressed)})</h2>{fp_rows}</section>'

    logs_html = ""
    if scan_logs:
        lrows = "".join(
            f'<div class="log-line"><span class="log-t">+{int(e.get("elapsed_ms", 0))}ms</span>'
            f'<span class="log-s">[{_esc(e.get("stage"))}]</span>'
            f'<span class="log-m lv-{_esc(e.get("level", "info"))}">{_esc(e.get("message"))}</span></div>'
            for e in scan_logs
        )
        logs_html = f"""
        <section class="card">
          <div class="sec-head">
            <h2>Log Eksekusi Pemindaian</h2>
            <span class="mono tiny muted">{len(scan_logs)} langkah{f' | {s.get("duration_ms")} ms' if s.get("duration_ms") is not None else ''}</span>
          </div>
          <div class="log-box">{lrows}</div>
        </section>"""

    safe_report_json = json.dumps(report, indent=2, ensure_ascii=False).replace("</", "<\\/")

    return f"""<!DOCTYPE html>
<html lang="id">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>Laporan Audit A.S.E.P. - {_esc(tp.get("target_url") or scan_id)}</title>
<style>
  :root {{
    --bg: #090c10; --card: #111620; --sub: #0d1117; --border: #1f2937;
    --text: #f1f5f9; --muted: #94a3b8; --dim: #64748b; --accent: #22d3ee;
  }}
  * {{ box-sizing: border-box; margin: 0; padding: 0; }}
  body {{ font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; background: var(--bg); color: var(--text); line-height: 1.55; padding: 28px 18px 60px; }}
  .wrap {{ max-width: 1120px; margin: 0 auto; display: flex; flex-direction: column; gap: 20px; }}
  h1 {{ font-size: 22px; font-weight: 700; color: #fff; }}
  h2 {{ font-size: 13px; font-weight: 700; color: #cbd5e1; text-transform: uppercase; letter-spacing: .06em; margin-bottom: 14px; }}
  h3 {{ font-size: 15px; font-weight: 600; color: #f8fafc; }}
  code {{ font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 12px; }}
  .mono {{ font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; }}
  .bold {{ font-weight: 700; }}
  .muted {{ color: var(--muted); }}
  .tiny {{ font-size: 11px; }}
  .upper {{ text-transform: uppercase; letter-spacing: .05em; }}
  .cap {{ text-transform: capitalize; }}
  .cyan {{ color: var(--accent); }}
  .indigo {{ color: #a5b4fc; }}
  .rose {{ color: #fda4af; }}
  .center {{ text-align: center; }}
  .pad {{ padding: 28px 0; }}
  .mt {{ margin-top: 12px; }}
  .mb4 {{ margin-bottom: 6px; }}
  .card {{ background: var(--card); border: 1px solid var(--border); border-radius: 12px; padding: 20px; }}
  .header-row {{ display: flex; justify-content: space-between; align-items: flex-start; gap: 14px; flex-wrap: wrap; margin-bottom: 16px; }}
  .actions {{ display: flex; gap: 8px; flex-wrap: wrap; }}
  .btn {{ border: 1px solid var(--border); background: #1e293b; color: #e2e8f0; padding: 8px 14px; border-radius: 8px; font-size: 13px; cursor: pointer; font-weight: 500; }}
  .btn:hover {{ background: #334155; }}
  .btn-primary {{ background: #0284c7; border-color: #0284c7; color: #fff; }}
  .btn-primary:hover {{ background: #0369a1; }}
  .banner {{ padding: 12px 16px; border-radius: 8px; font-size: 13px; margin-bottom: 14px; }}
  .banner-good {{ background: rgba(16,185,129,.12); border: 1px solid rgba(16,185,129,.35); color: #6ee7b7; }}
  .banner-bad {{ background: rgba(239,68,68,.12); border: 1px solid rgba(239,68,68,.35); color: #fca5a5; }}
  .banner-neutral {{ background: rgba(148,163,184,.12); border: 1px solid rgba(148,163,184,.3); color: #cbd5e1; }}
  .banner-warn {{ background: rgba(245,158,11,.12); border: 1px solid rgba(245,158,11,.35); color: #fcd34d; }}
  .grid-4 {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(180px, 1fr)); gap: 10px; }}
  .grid-3 {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(260px, 1fr)); gap: 14px; }}
  .grid-2 {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(240px, 1fr)); gap: 12px; }}
  .grid-6 {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(130px, 1fr)); gap: 10px; margin-bottom: 16px; }}
  .kv {{ background: var(--sub); border: 1px solid var(--border); border-radius: 8px; padding: 10px 12px; display: flex; flex-direction: column; gap: 3px; }}
  .kv .k {{ font-size: 10px; text-transform: uppercase; color: var(--dim); letter-spacing: .05em; }}
  .kv .v {{ font-size: 13px; color: #e2e8f0; word-break: break-all; }}
  .subbox {{ margin-top: 12px; background: var(--sub); border: 1px solid var(--border); border-radius: 8px; padding: 12px; }}
  .subbox-title {{ font-size: 11px; font-weight: 600; color: #cbd5e1; margin-bottom: 6px; }}
  .mono-grid {{ display: flex; flex-wrap: wrap; gap: 14px; font-size: 12px; color: var(--muted); }}
  .gauge-score {{ font-size: 28px; font-weight: 700; }}
  .bar-bg {{ width: 100%; height: 14px; background: #1e293b; border-radius: 999px; overflow: hidden; margin: 14px 0 8px; }}
  .bar-fill {{ height: 100%; border-radius: 999px; }}
  .ticks {{ display: flex; justify-content: space-between; font-size: 10px; color: var(--dim); }}
  .sev-row {{ display: flex; justify-content: space-between; padding: 7px 10px; background: var(--sub); border-radius: 6px; margin-bottom: 6px; font-size: 13px; }}
  .owasp-item {{ padding: 8px 10px; border-radius: 7px; border: 1px solid #1e293b; background: rgba(13,17,23,.6); margin-bottom: 6px; font-size: 12px; }}
  .owasp-item.vuln {{ border-color: #475569; background: #0f172a; }}
  .owasp-top {{ display: flex; justify-content: space-between; gap: 8px; }}
  .mini-bar {{ height: 5px; background: #1e293b; border-radius: 99px; margin-top: 6px; overflow: hidden; }}
  .mini-bar div {{ height: 100%; background: #f97316; }}
  .std-col {{ background: var(--sub); border: 1px solid var(--border); border-radius: 8px; padding: 14px; }}
  .std-item {{ background: #090c10; border: 1px solid #1e293b; border-radius: 6px; padding: 9px 10px; margin-bottom: 8px; font-size: 12px; }}
  .std-item p {{ color: var(--muted); margin-top: 4px; font-size: 11px; }}
  .std-head {{ display: flex; justify-content: space-between; align-items: center; gap: 8px; flex-wrap: wrap; }}
  .std-head a {{ color: #38bdf8; text-decoration: none; font-family: ui-monospace, monospace; font-weight: 600; }}
  .std-head a:hover {{ text-decoration: underline; }}
  .pill-indigo {{ background: rgba(99,102,241,.16); color: #a5b4fc; border: 1px solid rgba(99,102,241,.35); padding: 2px 6px; border-radius: 4px; font-size: 10px; font-family: ui-monospace, monospace; }}
  .pill-rose {{ background: rgba(244,63,94,.16); color: #fda4af; border: 1px solid rgba(244,63,94,.35); padding: 2px 6px; border-radius: 4px; font-size: 10px; font-family: ui-monospace, monospace; }}
  .pill-wrap {{ display: flex; flex-wrap: wrap; gap: 4px; margin-top: 4px; }}
  .finding {{ background: #131926; border: 1px solid var(--border); border-radius: 10px; padding: 16px; margin-bottom: 14px; }}
  .finding-active {{ border-color: rgba(245,158,11,.5); background: rgba(120,53,15,.12); }}
  .finding-head {{ display: flex; justify-content: space-between; align-items: flex-start; gap: 10px; flex-wrap: wrap; margin-bottom: 12px; }}
  .badges {{ display: flex; gap: 6px; flex-wrap: wrap; }}
  .sev-pill {{ padding: 3px 8px; border-radius: 5px; font-size: 11px; font-weight: 700; color: #fff; }}
  .sev-critical {{ background: #dc2626; }} .sev-high {{ background: #ea580c; }} .sev-medium {{ background: #ca8a04; }} .sev-low {{ background: #0284c7; }} .sev-info {{ background: #475569; }}
  .det-pill {{ padding: 3px 8px; border-radius: 5px; font-size: 10px; font-weight: 700; text-transform: uppercase; border: 1px solid; }}
  .badge-active {{ background: rgba(245,158,11,.18); color: #fbbf24; border-color: rgba(245,158,11,.4); }}
  .badge-auth {{ background: rgba(168,85,247,.18); color: #d8b4fe; border-color: rgba(168,85,247,.4); }}
  .badge-passive {{ background: rgba(100,116,139,.2); color: #cbd5e1; border-color: #475569; }}
  .meta-strip {{ background: var(--sub); border: 1px solid var(--border); border-radius: 8px; padding: 10px 12px; margin-bottom: 12px; font-size: 12px; }}
  .block {{ margin-bottom: 12px; }}
  .fuzz-banner {{ background: rgba(245,158,11,.15); border: 1px solid rgba(245,158,11,.35); color: #fde68a; padding: 8px 10px; border-radius: 6px; font-size: 12px; margin-bottom: 8px; }}
  .code-box {{ background: #080b10; border: 1px solid #1e293b; border-radius: 8px; padding: 12px; overflow-x: auto; font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 12px; color: #cbd5e1; white-space: pre; }}
  .code-box.green {{ color: #86efac; }}
  .mitigation-box {{ background: rgba(6,78,59,.25); border: 1px solid rgba(16,185,129,.25); border-radius: 8px; padding: 12px; font-size: 12.5px; color: #e2e8f0; margin-bottom: 12px; white-space: pre-line; }}
  .code-tabs {{ display: flex; align-items: center; gap: 6px; margin-bottom: 6px; }}
  .ctab {{ background: #1e293b; border: 1px solid var(--border); color: #cbd5e1; padding: 5px 10px; border-radius: 6px; font-size: 12px; cursor: pointer; }}
  .ctab.active {{ background: #0284c7; border-color: #0284c7; color: #fff; }}
  .copy-btn {{ margin-left: auto; background: #1e293b; border: 1px solid var(--border); color: #cbd5e1; padding: 5px 10px; border-radius: 6px; font-size: 11px; cursor: pointer; }}
  .copy-btn:hover {{ background: #334155; color: #fff; }}
  .table-wrap {{ overflow-x: auto; }}
  table {{ width: 100%; border-collapse: collapse; font-size: 12px; }}
  th, td {{ text-align: left; padding: 8px 10px; border-bottom: 1px solid #1e293b; }}
  th {{ color: var(--muted); font-size: 11px; text-transform: uppercase; }}
  .fp-row {{ background: var(--sub); border: 1px solid var(--border); border-radius: 8px; padding: 10px 12px; margin-bottom: 8px; }}
  .sec-head {{ display: flex; justify-content: space-between; align-items: center; margin-bottom: 10px; }}
  .log-box {{ max-height: 300px; overflow-y: auto; background: #070a0f; border: 1px solid #1e293b; border-radius: 8px; padding: 12px; font-family: ui-monospace, monospace; font-size: 11.5px; }}
  .log-line {{ display: flex; gap: 10px; padding: 2px 0; }}
  .log-t {{ color: var(--dim); min-width: 60px; text-align: right; flex-shrink: 0; }}
  .log-s {{ color: #38bdf8; min-width: 92px; font-weight: 600; flex-shrink: 0; }}
  .lv-finding {{ color: #fb923c; font-weight: 600; }}
  .lv-error {{ color: #f87171; }}
  .lv-warn {{ color: #fbbf24; }}
  .lv-success {{ color: #34d399; }}
  .lv-muted {{ color: var(--dim); }}
  @media print {{
    body {{ background: #fff; color: #111; padding: 0; }}
    .no-print {{ display: none !important; }}
    .card, .finding, .kv, .subbox, .std-col, .std-item, .code-box {{ background: #fff !important; color: #111 !important; border-color: #cbd5e1 !important; }}
  }}
</style>
</head>
<body>
<div class="wrap">
  <section class="card">
    <div class="header-row">
      <div>
        <h1>Laporan Audit Keamanan - A.S.E.P.</h1>
        <div class="muted">{_esc(tp.get("target_url"))}</div>
      </div>
      <div class="actions no-print">
        <button class="btn" onclick="window.print()">Cetak / Save PDF</button>
        <button class="btn btn-primary" onclick="downloadJson()">Unduh JSON</button>
      </div>
    </div>
    {comp_html}
    {auth_warn_html}
    <div class="grid-4">
      <div class="kv"><span class="k">Scan ID</span><span class="v mono">{_esc(scan_id)}</span></div>
      <div class="kv"><span class="k">Status HTTP</span><span class="v mono">{_esc(tp.get("status_code") or "-")}</span></div>
      <div class="kv"><span class="k">Tech Stack</span><span class="v mono cyan">{_esc(tech_stack)}</span></div>
      <div class="kv"><span class="k">Context</span><span class="v mono">{_esc(tp.get("context") or "-")}</span></div>
      <div class="kv"><span class="k">Mode Audit</span><span class="v mono">{'Full DAST (Active + Passive)' if s.get('active_scan_enabled', True) else 'Passive-Only'}</span></div>
      <div class="kv"><span class="k">Mode Auth</span><span class="v mono" style="color:{'#34d399' if is_auth else '#cbd5e1'}">{'Authenticated' if is_auth else 'Unauthenticated (Guest)'}</span></div>
      <div class="kv"><span class="k">FP Ditekan</span><span class="v mono">{len(suppressed)}</span></div>
      <div class="kv"><span class="k">Waktu / Durasi</span><span class="v mono">{_esc((created_at or '')[:19].replace('T', ' ') or '-')}{f' ({s.get("duration_ms")} ms)' if s.get("duration_ms") is not None else ''}</span></div>
    </div>
    {b404_html}
  </section>

  {recon_html}

  <section class="grid-3">
    <div class="card">
      <h2>Security Score</h2>
      <div class="gauge-score mono" style="color:{scolor}">{score} / 100</div>
      <div class="bar-bg"><div class="bar-fill" style="width:{score}%;background:{scolor}"></div></div>
      <div class="ticks mono"><span>0</span><span>25</span><span>50</span><span>75</span><span>100</span></div>
      <div class="mt" style="display:flex;justify-content:space-between;font-size:13px;border-top:1px solid var(--border);padding-top:12px;">
        <span class="muted">Status Keamanan</span>
        <strong style="color:{scolor}">{_esc(slabel)}</strong>
      </div>
    </div>

    <div class="card">
      <h2>Ringkasan Temuan</h2>
      {sev_rows}
      <div style="display:flex;justify-content:space-between;padding-top:10px;margin-top:8px;border-top:1px solid var(--border);font-size:13px;">
        <span class="muted">Total Temuan</span>
        <strong>{int(s.get("total_findings", len(findings)))}</strong>
      </div>
    </div>

    <div class="card">
      <h2>Distribusi OWASP Top 10 (2021)</h2>
      {owasp_rows}
    </div>
  </section>

  <section class="card">
    <h2>Analisis Standar Keamanan (CVSS v3.1 &middot; CWE &middot; MITRE ATT&amp;CK &middot; CVE)</h2>
    <div class="grid-6">
      <div class="kv"><span class="k">Max CVSS v3.1</span><span class="v mono bold">{_esc(cvss.get("max_score", 0.0))}</span></div>
      <div class="kv"><span class="k">Rata-rata CVSS</span><span class="v mono bold">{_esc(cvss.get("average_score", 0.0))}</span></div>
      <div class="kv"><span class="k" style="color:#f87171">Critical (9.0+)</span><span class="v mono bold" style="color:#f87171">{int(dist.get("critical", 0))}</span></div>
      <div class="kv"><span class="k" style="color:#fb923c">High (7.0-8.9)</span><span class="v mono bold" style="color:#fb923c">{int(dist.get("high", 0))}</span></div>
      <div class="kv"><span class="k" style="color:#fbbf24">Medium (4.0-6.9)</span><span class="v mono bold" style="color:#fbbf24">{int(dist.get("medium", 0))}</span></div>
      <div class="kv"><span class="k" style="color:#38bdf8">Low (0.1-3.9)</span><span class="v mono bold" style="color:#38bdf8">{int(dist.get("low", 0))}</span></div>
    </div>
    <div class="grid-3">
      <div class="std-col"><h2>Pemetaan CWE ({len(sa.get("cwe_summary") or [])})</h2>{cwe_items}</div>
      <div class="std-col"><h2>MITRE ATT&amp;CK ({len(sa.get("mitre_attack_summary") or [])})</h2>{mitre_items}</div>
      <div class="std-col"><h2>Referensi CVE ({len(sa.get("cve_summary") or [])})</h2>{cve_items}</div>
    </div>
  </section>

  <section class="card">
    <div class="sec-head">
      <h2>Daftar Temuan &amp; Mitigasi ({len(findings)})</h2>
      <span class="tiny muted">Default kode sesuai tech stack: <code>{_esc(tech_stack)}</code></span>
    </div>
    {finding_cards}
  </section>

  {fp_html}
  {logs_html}
</div>

<script id="raw-report" type="application/json">{safe_report_json}</script>
<script>
  function switchCode(idx, lang, btn) {{
    const data = JSON.parse(document.getElementById('code-data-' + idx).textContent);
    document.getElementById('code-view-' + idx).textContent = data[lang] || '(tidak tersedia)';
    const parent = btn.parentElement;
    parent.querySelectorAll('.ctab').forEach(b => b.classList.remove('active'));
    btn.classList.add('active');
  }}
  function copyCode(idx) {{
    const text = document.getElementById('code-view-' + idx).textContent;
    navigator.clipboard.writeText(text).then(() => {{
      const btn = document.getElementById('copy-code-' + idx);
      btn.textContent = 'Tersalin!';
      setTimeout(() => btn.textContent = 'Salin Kode', 1800);
    }});
  }}
  function downloadJson() {{
    const raw = document.getElementById('raw-report').textContent;
    const blob = new Blob([raw], {{ type: 'application/json' }});
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = '{_esc(os.path.basename(build_report_filename(".", "LaporanAuditASEP", "json", target_url=str(tp.get("target_url") or ""))))}';
    a.click();
    URL.revokeObjectURL(url);
  }}
</script>
</body>
</html>"""


def render_comparison_html(old_row: dict[str, Any], new_row: dict[str, Any]) -> str:
    """Bangun laporan HTML perbandingan Before vs After."""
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
    dcol = "#34d399" if diff > 0 else ("#f87171" if diff < 0 else "#94a3b8")
    sign = "+" if diff > 0 else ""

    def _rows(items: list[dict[str, Any]], tag: str, cls: str) -> str:
        if not items:
            return '<p class="muted tiny">Tidak ada item pada kategori ini.</p>'
        out = ""
        for f in items:
            p = (f.get("evidence") or {}).get("parameter")
            pinfo = f' &middot; param: <code>{_esc(p)}</code>' if p else ""
            out += (
                f'<div class="row {cls}">'
                f'<div><span class="tag {cls}">{tag}</span> <code>{_esc(f.get("rule_id"))}</code> '
                f'<strong>{_esc(f.get("name"))}</strong>{pinfo}</div>'
                f'<div class="mono tiny muted">{_esc(str(f.get("severity", "")).upper())} | CVSS {_esc(f.get("cvss_score"))} | {_esc(f.get("owasp_category"))}</div>'
                f'</div>'
            )
        return out

    return f"""<!DOCTYPE html>
<html lang="id">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>Perbandingan Before vs After - A.S.E.P.</title>
<style>
  :root {{ --bg:#090c10; --card:#111620; --sub:#0d1117; --border:#1f2937; --text:#f1f5f9; --muted:#94a3b8; }}
  * {{ box-sizing:border-box; margin:0; padding:0; }}
  body {{ font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif; background:var(--bg); color:var(--text); padding:28px 18px 60px; line-height:1.55; }}
  .wrap {{ max-width:980px; margin:0 auto; display:flex; flex-direction:column; gap:18px; }}
  .card {{ background:var(--card); border:1px solid var(--border); border-radius:12px; padding:20px; }}
  h1 {{ font-size:21px; margin-bottom:4px; }}
  h2 {{ font-size:13px; text-transform:uppercase; letter-spacing:.06em; color:#cbd5e1; margin-bottom:12px; }}
  .grid-3 {{ display:grid; grid-template-columns:repeat(auto-fit,minmax(220px,1fr)); gap:12px; margin-top:14px; }}
  .kv {{ background:var(--sub); border:1px solid var(--border); border-radius:8px; padding:12px; }}
  .k {{ font-size:10px; text-transform:uppercase; color:var(--muted); }}
  .v {{ font-size:20px; font-weight:700; font-family:ui-monospace,monospace; margin-top:4px; }}
  .muted {{ color:var(--muted); }} .tiny {{ font-size:12px; }} .mono {{ font-family:ui-monospace,monospace; }}
  code {{ font-family:ui-monospace,monospace; font-size:12px; }}
  .row {{ background:var(--sub); border:1px solid var(--border); border-radius:8px; padding:11px 14px; margin-bottom:8px; display:flex; flex-direction:column; gap:4px; }}
  .row.fixed {{ border-color:rgba(16,185,129,.4); }} .row.added {{ border-color:rgba(239,68,68,.4); }} .row.rem {{ border-color:rgba(245,158,11,.35); }}
  .tag {{ font-size:10px; font-weight:700; padding:2px 6px; border-radius:4px; font-family:ui-monospace,monospace; margin-right:6px; }}
  .tag.fixed {{ background:rgba(16,185,129,.2); color:#34d399; }}
  .tag.added {{ background:rgba(239,68,68,.2); color:#f87171; }}
  .tag.rem {{ background:rgba(245,158,11,.2); color:#fbbf24; }}
  .btn {{ border:1px solid var(--border); background:#1e293b; color:#e2e8f0; padding:7px 13px; border-radius:8px; font-size:12.5px; cursor:pointer; float:right; }}
  @media print {{ body {{ background:#fff; color:#111; }} .btn {{ display:none; }} .card,.kv,.row {{ background:#fff!important; color:#111!important; border-color:#cbd5e1!important; }} }}
</style>
</head>
<body>
<div class="wrap">
  <section class="card">
    <button class="btn" onclick="window.print()">Cetak / Save PDF</button>
    <h1>Perbandingan Before vs After - A.S.E.P.</h1>
    <div class="muted tiny">{_esc(new_row.get("target_url"))}</div>
    <div class="grid-3">
      <div class="kv"><div class="k">Before ({_esc(old_row['scan_id'][:8])})</div><div class="v">{old_score}/100</div><div class="tiny muted">{old_row['total_findings']} temuan &middot; {_esc((old_row['created_at'] or '')[:19].replace('T',' '))}</div></div>
      <div class="kv"><div class="k">After ({_esc(new_row['scan_id'][:8])})</div><div class="v">{new_score}/100</div><div class="tiny muted">{new_row['total_findings']} temuan &middot; {_esc((new_row['created_at'] or '')[:19].replace('T',' '))}</div></div>
      <div class="kv"><div class="k">Perubahan Skor</div><div class="v" style="color:{dcol}">{sign}{diff} poin</div><div class="tiny muted">Fixed: {len(fixed)} &middot; Baru: {len(added)} &middot; Sisa: {len(remaining)}</div></div>
    </div>
  </section>
  <section class="card"><h2>Berhasil Diperbaiki ({len(fixed)})</h2>{_rows(fixed, "FIXED", "fixed")}</section>
  <section class="card"><h2>Temuan Baru ({len(added)})</h2>{_rows(added, "BARU", "added")}</section>
  <section class="card"><h2>Masih Tersisa ({len(remaining)})</h2>{_rows(remaining, "SISA", "rem")}</section>
</div>
</body>
</html>"""


def write_and_open_html_report(
    report: dict[str, Any],
    *,
    output_path: str | None = None,
    comparison: dict[str, Any] | None = None,
    created_at: str | None = None,
    open_browser: bool = True,
) -> str:
    target_url = str((report.get("target_profile") or {}).get("target_url") or "")
    path = output_path or build_report_filename(
        reports_dir(),
        "LaporanAuditASEP",
        "html",
        target_url=target_url,
    )
    html_content = render_html_report(report, comparison=comparison, created_at=created_at)
    with open(path, "w", encoding="utf-8") as f:
        f.write(html_content)
    if open_browser:
        webbrowser.open("file://" + os.path.abspath(path).replace("\\", "/"))
    return path


def write_and_open_comparison_html(
    old_row: dict[str, Any],
    new_row: dict[str, Any],
    *,
    output_path: str | None = None,
    open_browser: bool = True,
) -> str:
    target_url = str(new_row.get("target_url") or old_row.get("target_url") or "")
    path = output_path or build_report_filename(
        reports_dir(),
        "PerbandinganAuditASEP",
        "html",
        target_url=target_url,
    )
    with open(path, "w", encoding="utf-8") as f:
        f.write(render_comparison_html(old_row, new_row))
    if open_browser:
        webbrowser.open("file://" + os.path.abspath(path).replace("\\", "/"))
    return path
