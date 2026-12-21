# A.S.E.P. — Audit Sistem & Evaluasi Proteksi (CLI)

**A.S.E.P.** adalah *Context-Aware Web Security Auditor* berbasis **Command-Line Interface (CLI)** yang ditulis dengan Python dan dapat dikompilasi menjadi **binary standalone** (tidak memerlukan Python di komputer pengguna) untuk **Windows (PowerShell & CMD)**, **macOS**, dan **Linux**.

Mengacu pada 5 standar keamanan:
- **OWASP Top 10:2021** (cakupan penuh 10/10 kategori `A01`–`A10`)
- **CWE** (Common Weakness Enumeration)
- **CVSS v3.1** (kalkulator Base Score resmi FIRST.org)
- **MITRE ATT&CK** (pemetaan teknik & taktik eksposur)
- **CVE** (referensi kerentanan terkait + tautan NVD)

---

## 1. Quick Installation (One-Line Script — Tanpa Perlu Python)

Cukup salin dan jalankan satu perintah sesuai sistem operasi Anda:

### Windows — PowerShell
```powershell
irm https://raw.githubusercontent.com/A-S-E-P/Audit-Sistem-Evaluasi-Proteksi/main/installers/install.ps1 | iex
```

### Windows — Command Prompt (CMD)
```cmd
curl -fsSL https://raw.githubusercontent.com/A-S-E-P/Audit-Sistem-Evaluasi-Proteksi/main/installers/install.cmd -o install.cmd && install.cmd && del install.cmd
```

### macOS & Linux (bash / zsh / fish)
```bash
curl -fsSL https://raw.githubusercontent.com/A-S-E-P/Audit-Sistem-Evaluasi-Proteksi/main/installers/install.sh | bash
```

> Setelah terinstal, langsung ketik `asep` dari direktori mana saja (atau buka terminal baru jika PATH belum termuat). Data riwayat SQLite tersimpan otomatis di `~/.asep/asep_history.db`.

### Alternatif via Python (`pip`)
Jika sudah memiliki Python 3.10+, Anda juga bisa menginstal langsung dari GitHub:
```bash
pip install git+https://github.com/A-S-E-P/Audit-Sistem-Evaluasi-Proteksi.git
```

---

## 2. Penggunaan CLI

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

---

## 3. Build Binary Standalone & Rilis (Untuk Developer)

```bash
pip install -r requirements.txt pyinstaller
python build.py
```
Hasil binary mandiri ada di `dist/asep.exe` (Windows) atau `dist/asep` (macOS/Linux). Untuk membangun binary Windows, Linux, dan macOS sekaligus serta mempublikasikan **GitHub Release** secara otomatis, cukup push tag versi (contoh `git tag v1.0.0 && git push origin v1.0.0`) yang akan memicu workflow `.github/workflows/build-release.yml`.

---

## 4. Uninstall Global

### Windows — PowerShell
```powershell
irm https://raw.githubusercontent.com/A-S-E-P/Audit-Sistem-Evaluasi-Proteksi/main/installers/uninstall.ps1 | iex
```

### macOS & Linux
```bash
curl -fsSL https://raw.githubusercontent.com/A-S-E-P/Audit-Sistem-Evaluasi-Proteksi/main/installers/uninstall.sh | bash
```
