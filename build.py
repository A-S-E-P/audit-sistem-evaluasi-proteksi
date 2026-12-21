#!/usr/bin/env python3
"""Skrip build binary standalone A.S.E.P. menggunakan PyInstaller.

Menghasilkan 1 file executable mandiri (tanpa perlu Python di komputer user):
- Windows : dist/asep.exe
- macOS   : dist/asep
- Linux   : dist/asep

Penggunaan:
    python build.py
"""

from __future__ import annotations

import os
import platform
import shutil
import subprocess
import sys

ROOT = os.path.dirname(os.path.abspath(__file__))


def main() -> int:
    try:
        import PyInstaller  # noqa: F401
    except ImportError:
        print("[build] PyInstaller belum terpasang. Menginstal PyInstaller...")
        subprocess.check_call([sys.executable, "-m", "pip", "install", "pyinstaller"])

    sep = ";" if os.name == "nt" else ":"
    rules_src = os.path.join(ROOT, "rules")
    add_data = f"{rules_src}{sep}rules"

    cmd = [
        sys.executable,
        "-m",
        "PyInstaller",
        "--noconfirm",
        "--clean",
        "--onefile",
        "--name",
        "asep",
        "--add-data",
        add_data,
        "--hidden-import",
        "yaml",
        "--hidden-import",
        "bs4",
        "--hidden-import",
        "httpx",
        os.path.join(ROOT, "asep.py"),
    ]

    print(f"[build] Membangun binary standalone A.S.E.P. untuk {platform.system()} ({platform.machine()})...")
    subprocess.check_call(cmd, cwd=ROOT)

    ext = ".exe" if os.name == "nt" else ""
    out_bin = os.path.join(ROOT, "dist", f"asep{ext}")
    if os.path.exists(out_bin):
        size_mb = os.path.getsize(out_bin) / (1024 * 1024)
        print(f"[build] SUKSES! Binary standalone tersedia di: {out_bin} ({size_mb:.1f} MB)")
        print("[build] User dapat menjalankan file ini tanpa menginstal Python.")
        return 0

    print("[build] Gagal menemukan binary output.")
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
