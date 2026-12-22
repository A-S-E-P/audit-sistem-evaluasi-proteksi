# Changelog

Semua perubahan penting pada proyek **A.S.E.P. (Audit Sistem & Evaluasi Proteksi)** dicatat di berkas ini mengikuti standar [Semantic Versioning (SemVer)](VERSIONING.md).

---

## [1.1.0] - 2026-12-23

### Pembaruan Utama (Melanjutkan dari v1.0.0)
- Mode default `asep run` kini menjalankan **Full DAST** (Passive + Differential Auth + Crawler + Active Fuzzing) dengan 22 modul YAML (mode pasif tersedia melalui `--passive`).
- Hasil laporan audit otomatis dihasilkan ke berkas **HTML interaktif** di folder `asep-reports` (di drive aktif / `D:\asep-reports`, bukan di `C:\Users`), sementara terminal menampilkan ringkasan singkat yang bersih.
- Menjalankan `asep` tanpa argumen di terminal interaktif langsung membuka **Mode Interaktif** (menu angka).

### Ditambahkan
- **5 modul Active Fuzzing (DAST)**: Path Traversal (`MOD-A01-008`), Open Redirect (`MOD-A01-009`), Reflected XSS (`MOD-A03-001`), SQL Injection Error (`MOD-A03-002`), dan SSRF Active Probe (`MOD-A10-001`) — total **22 modul YAML** (10/10 OWASP Top 10:2021).
- Generator **Laporan HTML Mandiri** (offline, *ScoreGauge*, *OWASP Breakdown*, *CVSS/CWE/MITRE/CVE*, tab kode remediasi Next.js vs PHP/Laravel + tombol *Copy*, *Cetak/Save PDF*, dan *Unduh JSON*).
- Perintah baru: `asep compare` (Before vs After HTML Diff), `asep init` (`asep.json`), `asep profile` (profil auth tersimpan), `asep version`, `asep update` (self-updater SemVer), dan `asep help`.
- Standar **Versioning Guidelines** ([VERSIONING.md](VERSIONING.md)): `core/version.py` sebagai *single source of truth* SemVer (termasuk label pre-release `-alpha`, `-beta`, `-rc`) serta penamaan file laporan otomatis `YYYY-MM-DD_NamaDokumen_vX.Y.ext`.
- **Auto-Tag & Auto-Release GitHub Actions** (`.github/workflows/build-release.yml`): setiap pembaruan versi pada `core/version.py` + `pyproject.toml` yang di-push ke `main` otomatis membuat Git Tag `vX.Y.Z` dan mempublikasikan GitHub Release 4 OS.
- One-line installer untuk Windows PowerShell, Windows CMD, serta macOS & Linux (`installers/`).

### Diperbaiki
- Encoding UTF-8 pada `installers/install.ps1` di Windows PowerShell 5.1 dan dukungan penggantian binary aman (*in-use rename*) saat binary sedang berjalan.
- Pemetaan `CWE-22`, `CWE-89`, `CWE-601`, `T1083`, dan `T1566` pada `core/standards.py`.

---

## [1.0.0] - 2026-12-21

### Rilis Awal
- Rilis perdana **A.S.E.P.** CLI auditor keamanan web dengan 17 modul YAML pasif & *surface analysis* (10/10 OWASP Top 10:2021).
- Kalibrasi konteks target, deteksi tech stack (Next.js/React & PHP/Laravel), dan kalibrasi *baseline 404* anti-*false positive*.
- Kalkulator CVSS v3.1 resmi FIRST.org, pemetaan CWE, MITRE ATT&CK, dan referensi CVE.
- Persistensi riwayat SQLite (`~/.asep/asep_history.db`), ekspor laporan JSON & Markdown, serta build binary standalone via PyInstaller.
