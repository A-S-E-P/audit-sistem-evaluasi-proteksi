# A.S.E.P. — Audit Sistem & Evaluasi Proteksi (CLI)

**A.S.E.P.** adalah *Context-Aware Web Security Auditor* berbasis **Command-Line Interface (CLI)** yang ditulis dengan Python dan dapat dikompilasi menjadi **binary standalone** (tidak memerlukan Python di komputer pengguna) untuk **Windows (PowerShell & CMD)**, **macOS**, dan **Linux**.

Mengacu pada 5 standar keamanan:
- **OWASP Top 10:2021** (cakupan penuh 10/10 kategori `A01`–`A10`)
- **CWE** (Common Weakness Enumeration)
- **CVSS v3.1** (kalkulator Base Score resmi FIRST.org)
- **MITRE ATT&CK** (pemetaan teknik & taktik eksposur)
- **CVE** (referensi kerentanan terkait + tautan NVD)

---

## 1. Instalasi Global (Tanpa Perlu Python di Komputer User)

### Windows — PowerShell
```powershell
.\installers\install.ps1
# Atau unduh langsung dari GitHub Release:
# .\installers\install.ps1 -DownloadUrl "https://github.com/<user>/<repo>/releases/latest/download/asep-windows-amd64.exe"
```

### Windows — Command Prompt (CMD)
```cmd
installers\install.bat
```

### macOS & Linux
```bash
chmod +x installers/install.sh
./installers/install.sh
# Atau unduh langsung dari GitHub Release:
# ASEP_DOWNLOAD_URL="https://github.com/<user>/<repo>/releases/latest/download/asep-linux-amd64" ./installers/install.sh
```

> Setelah terinstal, buka terminal baru dan langsung ketik `asep` dari direktori mana saja. Data riwayat SQLite tersimpan otomatis di `~/.asep/asep_history.db`.

---

## 2. Build Binary Standalone (Untuk Developer / Distribusi)

```bash
pip install -r requirements.txt pyinstaller
python build.py
```
Hasil binary mandiri ada di `dist/asep.exe` (Windows) atau `dist/asep` (macOS/Linux). Untuk membangun binary Windows, Linux, dan macOS sekaligus secara otomatis, gunakan workflow GitHub Actions di `.github/workflows/build-release.yml`.

---

## 3. Penggunaan CLI

```bash
# Tampilkan banner & bantuan
asep

# Jalankan audit keamanan
asep run -u http://localhost:3000

# Audit terautentikasi + ekspor laporan JSON & Markdown
asep run -u http://localhost:3000/dashboard --cookie "session=abc" -o laporan.json -m laporan.md
asep run -u http://localhost:8000/api --bearer "<token>"

# Lihat daftar 17 modul YAML aktif (10/10 OWASP Top 10:2021)
asep rules
asep rules --owasp A05

# Lihat riwayat audit & detail laporan tersimpan
asep history
asep show <8-karakter-scan-id> -m laporan.md

# Hapus riwayat audit
asep delete <8-karakter-scan-id>
```

## 4. Uninstall Global
- **Windows**: `.\installers\uninstall.ps1`
- **macOS / Linux**: `./installers/uninstall.sh`
