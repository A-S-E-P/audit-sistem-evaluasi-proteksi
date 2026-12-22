# A.S.E.P. — Audit Sistem & Evaluasi Proteksi (v1.1.0 Full CLI + Auto HTML Report)

[![Version](https://img.shields.io/badge/Version-1.1.0-blue.svg)](https://github.com/A-S-E-P/Audit-Sistem-Evaluasi-Proteksi/releases)
[![Website](https://img.shields.io/badge/Installer%20Page-a--s--e--p.github.io-06b6d4.svg)](https://a-s-e-p.github.io/asep.github.io/)
[![License: MIT](https://img.shields.io/badge/License-MIT-emerald.svg)](LICENSE)
[![Runtime: Standalone](https://img.shields.io/badge/Runtime-Zero%20Dependency%20Binary-10b981.svg)](#1-quick-installation-one-line-script)
[![OWASP Top 10](https://img.shields.io/badge/OWASP%20Top%2010%3A2021-22%20Modul%20(10%2F10)-orange.svg)](#5-daftar-22-modul-yaml-owasp-top-102021)
[![Python](https://img.shields.io/badge/Python-3.10%2B-3776AB.svg?logo=python&logoColor=white)](pyproject.toml)

**A.S.E.P. (Audit Sistem & Evaluasi Proteksi)** adalah *Context-Aware Web Security Auditor* **Full CLI** tanpa web server dan tanpa perlu Python di komputer pengguna. Seluruh kontrol dilakukan langsung dari terminal, sementara **hasil laporan detail otomatis dihasilkan ke berkas HTML interaktif** (offline, bisa dicetak ke PDF, copy kode perbaikan, dan unduh JSON) agar output terminal tetap bersih dan ringkas.

---

## 1. Quick Installation (One-Line Script)

### Windows — PowerShell
```powershell
irm https://raw.githubusercontent.com/A-S-E-P/Audit-Sistem-Evaluasi-Proteksi/main/installers/install.ps1 | iex
```

### Windows — Command Prompt (CMD)
```cmd
curl -fsSL https://raw.githubusercontent.com/A-S-E-P/Audit-Sistem-Evaluasi-Proteksi/main/installers/install.cmd -o install.cmd && install.cmd && del install.cmd
```

### macOS & Linux (`bash` / `zsh` / `fish`)
```bash
curl -fsSL https://raw.githubusercontent.com/A-S-E-P/Audit-Sistem-Evaluasi-Proteksi/main/installers/install.sh | bash
```

### Alternatif via Python (`pip`)
```bash
pip install git+https://github.com/A-S-E-P/Audit-Sistem-Evaluasi-Proteksi.git
```

---

## 2. Cara Pakai Nyaman & Tidak Ribet

1. **Cukup ketik `asep` (Mode Interaktif / Menu Angka)** — wizard memandu pilih target, mode Full DAST vs Passive-Only, autentikasi (Guest / Cookie / Bearer / Custom / Profil tersimpan), lalu **otomatis membuat & membuka laporan HTML lengkap** setelah audit selesai.
2. **Shortcut CLI 1 baris tanpa `-u`**:
   ```bash
   asep run http://localhost:3000                 # Audit Full DAST -> otomatis buat & buka HTML Report
   asep run http://localhost:3000 --passive       # Mode passive-only (cepat)
   asep run http://localhost:3000 --no-open       # Buat file HTML tanpa membuka browser otomatis
   asep run http://localhost:3000 --html out.html # Simpan laporan HTML ke lokasi kustom
   ```
3. **Simpan konfigurasi proyek sekali (`asep init` → `asep.json`)**:
   ```bash
   asep init http://localhost:3000
   asep run                                       # Selanjutnya cukup ketik 'asep run' saja!
   ```
4. **Simpan Cookie/Bearer di Profil (`--save-profile` / `--profile`)**:
   ```bash
   asep run http://localhost:3000/dashboard --cookie "session=abc" --save-profile staging
   asep run --profile staging                     # Tidak perlu paste cookie panjang lagi!
   ```
5. **Buka Riwayat & Perbandingan Before/After dalam HTML**:
   ```bash
   asep history                                   # Riwayat bernomor (#1, #2, ...)
   asep show 1                                    # Buka laporan HTML audit terbaru (pakai angka)
   asep compare                                   # Buat & buka laporan HTML Before vs After ([FIXED]/[BARU])
   ```

---

## 3. Referensi Perintah & Opsi CLI

| Perintah | Alias | Deskripsi |
| :--- | :--- | :--- |
| `asep` | `asep menu`, `asep interactive` | Membuka **Mode Interaktif Full CLI** (wizard menu angka) |
| `asep run [URL] [opsi]` | `asep scan` | Audit keamanan (DAST + Passive), cetak ringkasan singkat + buka **HTML Report** |
| `asep show [no\|id]` | — | Buka **HTML Report** dari riwayat (default `latest`, bisa pakai nomor `1`, `2`, ...) |
| `asep compare [id1] [id2]` | `asep diff` | Buat & buka **HTML Comparison Report** Before vs After |
| `asep init [URL]` | — | Buat berkas `asep.json` di direktori proyek saat ini |
| `asep profile [list\|add\|delete]` | — | Kelola profil URL & autentikasi tersimpan (`~/.asep/profiles.json`) |
| `asep rules [filter]` | — | Tampilkan daftar **22 modul YAML aktif** (`--owasp`, `--severity`, `--mode`) |
| `asep history [--limit N]` | — | Tampilkan riwayat audit bernomor (`#1`, `#2`, ...) |
| `asep delete <no\|id>` | — | Hapus satu riwayat audit dari database SQLite |
| `asep update [--check]` | `asep upgrade` | Cek & perbarui binary A.S.E.P. ke rilis GitHub terbaru |
| `asep version` | `asep -v` | Tampilkan versi A.S.E.P. |
| `asep help [perintah]` | `asep -h` | Tampilkan bantuan singkat atau detail subcommand |

### Opsi `asep run` / `asep scan`
- `target` atau `-u, --url <URL>` — URL target (`http://` atau `https://`)
- `--passive` / `--passive-only` — Hanya audit konfigurasi pasif (nonaktifkan crawler & active fuzzing)
- `--cookie "<k=v>"` / `--bearer "<token>"` / `-H "Key: Value"` — Kredensial *authenticated audit*
- `--profile <nama>` / `--save-profile <nama>` — Muat atau simpan profil target & auth
- `--no-crawl` / `--max-urls <N>` / `--timeout <detik>` — Kontrol crawler & timeout HTTP
- `--html <file.html>` — Simpan laporan HTML ke lokasi kustom (default: `YYYY-MM-DD_LaporanAuditASEP_<target>_v1.0.html` di `.\asep-reports\` atau `D:\asep-reports\` jika dijalankan dari drive `C:`)
- `--no-open` — Jangan buka browser otomatis (cocok untuk CI/CD)
- `--terminal` — Cetak juga detail teks lengkap di terminal selain file HTML
- `-o <file.json>` / `-m <file.md>` — Ekspor tambahan ke JSON & Markdown
- `--no-save` / `-q, --quiet` — Tanpa simpan SQLite / sembunyikan live log

---

## 4. Fitur Utama

- **22 Modul YAML (10/10 OWASP Top 10:2021)**: 15 modul *passive*, 1 *surface_analysis*, 1 *differential_auth*, dan 5 modul *active_fuzz* (Reflected XSS, SQLi Error, Path Traversal, Open Redirect, SSRF Probe).
- **5 Standar Keamanan Global**: OWASP Top 10:2021, CVSS v3.1 (kalkulator FIRST.org), CWE, MITRE ATT&CK, dan referensi CVE (NVD).
- **Laporan HTML Mandiri (Offline-Ready)**: Dilengkapi *ScoreGauge*, *Before/After banner*, *Baseline 404*, *Reconnaissance*, grafik *OWASP Top 10*, tautan klik langsung ke CWE/MITRE/CVE, tab kode remediasi **Next.js/React vs PHP/Laravel** dengan tombol **Salin Kode**, tombol **Cetak / Save PDF**, dan **Unduh JSON**.
- **Kalibrasi Konteks & Anti-False Positive**: Deteksi otomatis konteks (`html_frontend`, `json_api`, `web_service`), tech stack (`nextjs_react`, `php_laravel`), *baseline 404 SHA-256*, dan *baseline error check*.
- **Riwayat Persisten SQLite (`~/.asep/asep_history.db`)**: Perbandingan Before/After otomatis & redaksi nilai `Set-Cookie`.

---

## 5. Daftar 22 Modul YAML (OWASP Top 10:2021)

| ID Modul | Severity | CVSS | CWE | OWASP | Mode | Nama Modul |
| :--- | :---: | :---: | :--- | :---: | :--- | :--- |
| `MOD-A01-006` | **CRITICAL** | `9.1` | `CWE-538` | `A01:2021` | `passive` | Exposed Environment or Server Configuration File |
| `MOD-A01-007` | **HIGH** | `7.5` | `CWE-284` | `A01:2021` | `differential_auth` | Broken Access Control: Unauthenticated Endpoint Access |
| `MOD-A01-008` | **HIGH** | `7.5` | `CWE-22` | `A01:2021` | `active_fuzz` | Path Traversal (Directory Traversal) |
| `MOD-A01-009` | **MEDIUM** | `6.1` | `CWE-601` | `A01:2021` | `active_fuzz` | Open Redirect |
| `MOD-A02-001` | **MEDIUM** | `6.5` | `CWE-319` | `A02:2021` | `passive` | Missing Strict-Transport-Security (HSTS) Header |
| `MOD-A02-002` | **MEDIUM** | `5.9` | `CWE-319` | `A02:2021` | `passive` | Mixed Content Assets on HTTPS Page |
| `MOD-A03-001` | **HIGH** | `7.1` | `CWE-79` | `A03:2021` | `active_fuzz` | Reflected Cross-Site Scripting (XSS) |
| `MOD-A03-002` | **CRITICAL** | `9.1` | `CWE-89` | `A03:2021` | `active_fuzz` | SQL Injection via Error Disclosure |
| `MOD-A03-003` | **MEDIUM** | `6.1` | `CWE-79` | `A03:2021` | `passive` | Missing Client-Side Injection Defense Controls (HTML Forms & Strict Script CSP) |
| `MOD-A04-001` | **LOW** | `5.3` | `CWE-799` | `A04:2021` | `passive` | Missing Rate-Limiting Protection Headers |
| `MOD-A05-001` | **MEDIUM** | `5.3` | `CWE-693` | `A05:2021` | `passive` | Missing or Weak Content-Security-Policy Header |
| `MOD-A05-002` | **MEDIUM** | `5.4` | `CWE-1004` | `A05:2021` | `passive` | Insecure Session Cookie Attributes |
| `MOD-A05-003` | **LOW** | `3.1` | `CWE-497` | `A05:2021` | `passive` | Technology Stack Disclosure via X-Powered-By |
| `MOD-A05-004` | **MEDIUM** | `4.7` | `CWE-1021` | `A05:2021` | `passive` | Missing Anti-Clickjacking Protection X-Frame-Options |
| `MOD-A05-005` | **HIGH** | `7.5` | `CWE-942` | `A05:2021` | `passive` | Permissive CORS Policy |
| `MOD-A05-006` | **LOW** | `3.7` | `CWE-693` | `A05:2021` | `passive` | Missing Browser Hardening Security Headers |
| `MOD-A06-001` | **LOW** | `5.3` | `CWE-1104` | `A06:2021` | `passive` | Server or Framework Version Disclosure (Outdated Component Risk) |
| `MOD-A07-001` | **MEDIUM** | `5.4` | `CWE-613` | `A07:2021` | `passive` | Missing Cache-Control no-store on Authenticated or Session Response |
| `MOD-A08-001` | **MEDIUM** | `6.1` | `CWE-829` | `A08:2021` | `passive` | External Script or Stylesheet Without Subresource Integrity (SRI) |
| `MOD-A09-001` | **LOW** | `4.3` | `CWE-778` | `A09:2021` | `passive` | Insufficient Request Traceability or Verbose Error Disclosure |
| `MOD-A10-001` | **HIGH** | `8.6` | `CWE-918` | `A10:2021` | `active_fuzz` | Potential Server-Side Request Forgery (SSRF) |
| `MOD-A10-002` | **MEDIUM** | `5.3` | `CWE-918` | `A10:2021` | `surface_analysis` | Potential SSRF Attack Surface (URL-Accepting Parameters Discovered) |

---

## 6. Build Binary Standalone, Versioning & Rilis Otomatis (Developer)

Proyek ini mengikuti standar **Semantic Versioning (SemVer)** (`MAJOR.MINOR.PATCH`, termasuk label pre-release `-alpha`, `-beta`, `-rc`) dan format penamaan berkas laporan `YYYY-MM-DD_NamaDokumen_vX.Y.ext`. Lihat [VERSIONING.md](VERSIONING.md) dan [CHANGELOG.md](CHANGELOG.md).

```bash
pip install -r requirements.txt pyinstaller
python build.py
```
Hasil binary mandiri ada di `dist/asep.exe` (Windows) atau `dist/asep` (macOS/Linux). Untuk merilis ke **GitHub Releases** secara otomatis (otomatis membuat **Git Tag** + **GitHub Release** 4 OS, dan otomatis menandai *Pre-release* bila ada `-alpha`/`-beta`/`-rc`):
1. Ubah versi di `core/version.py` dan `pyproject.toml` (mis. `1.1.0` -> `1.2.0`).
2. `git commit` & `git push origin main` — workflow `.github/workflows/build-release.yml` otomatis membuat tag `v1.2.0` dan mempublikasikan Release!
*(Atau push tag manual: `git tag v1.1.0 && git push origin v1.1.0`)*

---

## 7. Uninstall Global

- **Windows (PowerShell)**: `irm https://raw.githubusercontent.com/A-S-E-P/Audit-Sistem-Evaluasi-Proteksi/main/installers/uninstall.ps1 | iex`
- **macOS & Linux**: `curl -fsSL https://raw.githubusercontent.com/A-S-E-P/Audit-Sistem-Evaluasi-Proteksi/main/installers/uninstall.sh | bash`

---

## 8. Etika Penggunaan & Lisensi

> **Peringatan:** A.S.E.P. dirancang semata-mata untuk tujuan **audit defensif, pengujian keamanan internal, dan edukasi**. Gunakan hanya pada sistem, aplikasi, atau domain yang Anda miliki atau yang telah memberikan izin tertulis secara resmi.

Dirilis di bawah lisensi **MIT** — lihat berkas [LICENSE](LICENSE).
