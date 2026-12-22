"""Self-updater bawaan A.S.E.P. (`asep update` / `asep update --check`).

Format output ringkas bergaya CLI modern:
  [A.S.E.P.] Memeriksa pembaruan (versi terpasang: v2.0.0)...
  [A.S.E.P.] Sudah menggunakan versi terbaru (v2.0.0 - latest version).
"""

from __future__ import annotations

import os
import platform
import stat
import sys
import tempfile
from typing import Any

import httpx

from core.version import git_tag, is_newer_version

REPO_OWNER = "A-S-E-P"
REPO_NAME = "Audit-Sistem-Evaluasi-Proteksi"
RELEASE_API_URL = f"https://api.github.com/repos/{REPO_OWNER}/{REPO_NAME}/releases/latest"
PREFIX = "[A.S.E.P.]"


def _detect_asset_name() -> str | None:
    sys_name = platform.system().lower()
    machine = platform.machine().lower()
    if sys_name == "windows":
        return "asep-windows-amd64.exe"
    if sys_name == "linux" and machine in ("x86_64", "amd64"):
        return "asep-linux-amd64"
    if sys_name == "darwin":
        if machine in ("arm64", "aarch64"):
            return "asep-macos-arm64"
        if machine in ("x86_64", "amd64"):
            return "asep-macos-amd64"
    return None


def _replace_executable(src_tmp: str, target_exe: str) -> None:
    if os.name == "nt":
        backup = target_exe + ".old"
        if os.path.exists(backup):
            try:
                os.remove(backup)
            except OSError:
                pass
        if os.path.exists(target_exe):
            os.replace(target_exe, backup)
        os.replace(src_tmp, target_exe)
    else:
        st = os.stat(src_tmp)
        os.chmod(src_tmp, st.st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
        os.replace(src_tmp, target_exe)


def run_update(current_version: str, *, check_only: bool = False, force: bool = False) -> int:
    ver_tag = git_tag(current_version)
    print(f"{PREFIX} Memeriksa pembaruan (versi terpasang: {ver_tag})...")

    headers = {
        "User-Agent": f"ASEP-Updater/{current_version}",
        "Accept": "application/vnd.github+json",
    }
    latest_tag = ""
    download_url = ""
    asset_name = _detect_asset_name()

    try:
        with httpx.Client(timeout=15.0, follow_redirects=True, headers=headers) as client:
            resp = client.get(RELEASE_API_URL)
            if resp.status_code == 404:
                if not force:
                    print(f"{PREFIX} Sudah menggunakan versi terbaru ({ver_tag} - latest version).")
                    return 0
                if platform.system().lower() == "windows":
                    download_url = f"https://raw.githubusercontent.com/{REPO_OWNER}/{REPO_NAME}/main/dist/asep.exe"
                    latest_tag = ver_tag
                else:
                    print(f"{PREFIX} Binary rilis untuk platform ini belum tersedia di GitHub Releases.")
                    return 1
            elif resp.status_code >= 400:
                print(f"{PREFIX} Gagal memeriksa pembaruan (HTTP {resp.status_code}).")
                return 1
            else:
                data: dict[str, Any] = resp.json()
                latest_tag = str(data.get("tag_name") or "").strip()
                if latest_tag and not latest_tag.startswith(("v", "V")):
                    latest_tag = f"v{latest_tag}"
                if asset_name:
                    for asset in data.get("assets") or []:
                        if asset.get("name") == asset_name:
                            download_url = str(asset.get("browser_download_url") or "")
                            break
    except Exception as exc:
        print(f"{PREFIX} Gagal memeriksa pembaruan: {exc}")
        return 1

    is_newer = bool(latest_tag) and is_newer_version(latest_tag, current_version)
    if not is_newer and not force:
        print(f"{PREFIX} Sudah menggunakan versi terbaru ({ver_tag} - latest version).")
        return 0

    if check_only:
        print(f"{PREFIX} Pembaruan tersedia: {ver_tag} -> {latest_tag}. Jalankan 'asep update' untuk memasang.")
        return 0

    if not getattr(sys, "frozen", False):
        print(f"{PREFIX} Pembaruan tersedia ({latest_tag}). Anda berjalan dari source Python; jalankan 'git pull' atau 'pip install --upgrade'.")
        return 0

    if not download_url:
        print(f"{PREFIX} Binary rilis ({asset_name or platform.system()}) tidak ditemukan pada {latest_tag}.")
        return 1

    target_exe = os.path.abspath(sys.executable)
    target_dir = os.path.dirname(target_exe)
    print(f"{PREFIX} Mengunduh pembaruan {latest_tag} ({asset_name})...")

    fd, tmp_path = tempfile.mkstemp(prefix="asep-update-", dir=target_dir)
    os.close(fd)
    try:
        with httpx.Client(timeout=120.0, follow_redirects=True, headers=headers) as client:
            with client.stream("GET", download_url) as r:
                r.raise_for_status()
                with open(tmp_path, "wb") as f:
                    for chunk in r.iter_bytes(chunk_size=65536):
                        f.write(chunk)

        if os.path.getsize(tmp_path) < 102400:
            raise RuntimeError("File unduhan tidak valid.")

        _replace_executable(tmp_path, target_exe)
        print(f"{PREFIX} Berhasil diperbarui ke {latest_tag}!")
        return 0
    except PermissionError:
        print(f"{PREFIX} Izin ditolak saat memperbarui {target_exe}. Jalankan sebagai Administrator / sudo.")
        return 1
    except Exception as exc:
        print(f"{PREFIX} Gagal memperbarui: {exc}")
        return 1
    finally:
        if os.path.exists(tmp_path):
            try:
                os.remove(tmp_path)
            except OSError:
                pass
