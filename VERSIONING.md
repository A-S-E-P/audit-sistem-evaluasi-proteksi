# Panduan Penamaan Versi (Versioning Guidelines)

Dokumen ini menjelaskan standar penamaan versi yang digunakan dalam proyek **A.S.E.P. (Audit Sistem & Evaluasi Proteksi)** agar setiap rilis dan berkas laporan mudah dilacak, dipahami, dan dikelola.

---

## 1. Semantic Versioning (SemVer)

Standar utama yang digunakan adalah **Semantic Versioning (SemVer)** dengan format:

```text
MAJOR.MINOR.PATCH
```

Contoh: `2.4.1`

| Bagian | Contoh Perubahan | Kapan Dinaikkan |
| :--- | :--- | :--- |
| **MAJOR** | `1.4.2` -> `2.0.0` | Terdapat perubahan besar yang tidak kompatibel dengan versi sebelumnya (*breaking changes*). |
| **MINOR** | `1.4.2` -> `1.5.0` | Penambahan fitur baru yang masih kompatibel dengan versi sebelumnya (*backward-compatible*). |
| **PATCH** | `1.4.2` -> `1.4.3` | Perbaikan *bug* atau *hotfix* kecil tanpa mengubah fungsionalitas utama. |

> **Aturan Reset:** Setiap kali angka di sebelah kiri naik, semua angka di sebelah kanannya wajib di-reset kembali ke `0`.

---

## 2. Tahap Pengembangan & Pre-release

### Pengembangan Awal (`0.x.y`)
* Gunakan `0.1.0` untuk rilis awal saat proyek masih dalam tahap pengembangan aktif dan belum stabil.
* Naikkan ke `1.0.0` ketika fitur inti sudah stabil, teruji, dan siap digunakan di lingkungan produksi (*production*).

### Label Pre-release
Tambahkan tanda hubung (`-`) setelah nomor versi untuk menandai versi uji coba:

* **`1.0.0-alpha.1`** — Uji coba internal; fitur masih mentah atau belum lengkap.
* **`1.0.0-beta.2`** — Fitur utama sudah selesai; tahap pengujian untuk menemukan *bug*.
* **`1.0.0-rc.1`** (*Release Candidate*) — Kandidat rilis final; jika tidak ditemukan *bug* kritis, versi ini akan langsung dirilis sebagai `1.0.0`.

> Workflow `.github/workflows/build-release.yml` secara otomatis menandai tag yang memiliki label `-alpha`, `-beta`, atau `-rc` sebagai **Pre-release** di GitHub Releases.

---

## 3. Alternatif Format & Penamaan Berkas Laporan

### Calendar Versioning (CalVer)
Cocok untuk proyek dengan jadwal rilis berkala daripada berbasis *breaking changes*.
* **Format:** `YYYY.MM` atau `YY.MM`
* **Contoh:** `2026.12`, `24.04`

### Penamaan Versi Dokumen / File Laporan A.S.E.P.
Untuk seluruh berkas laporan (HTML, Markdown, JSON, dan perbandingan Before/After), hindari penamaan seperti `Laporan_Final_Revisi2.html`. A.S.E.P. menerapkan format otomatis agar urutan file rapi secara kronologis:
* **Format:** `YYYY-MM-DD_NamaDokumen_vX.Y.ext`
* **Contoh Laporan Audit:** `2026-12-23_LaporanAuditASEP_localhost-3000_v1.0.html`
* **Contoh Revisi / Scan Ulang di Hari Sama:** `2026-12-23_LaporanAuditASEP_localhost-3000_v1.1.html`
* **Contoh Perbandingan Before/After:** `2026-12-23_PerbandinganAuditASEP_localhost-3000_v1.0.html`

---

## 4. Konvensi di Git & File Konfigurasi

* **Git Tag & GitHub Releases:** Gunakan awalan huruf `v` di depan nomor versi (contoh: `v1.1.0`, `v1.2.0-rc.1`).
* **File Konfigurasi Paket & Source (`pyproject.toml`, `core/version.py`):** Tulis nomor versi **tanpa** awalan `v` (contoh: `1.1.0`).
* **Otomatisasi GitHub Actions:** Cukup perbarui nomor versi yang sama di `core/version.py` dan `pyproject.toml`, lalu push ke branch `main`. Workflow `.github/workflows/build-release.yml` akan otomatis memvalidasi SemVer, membangun binary 4 OS, membuat Git Tag `vX.Y.Z`, dan mempublikasikan GitHub Release.
