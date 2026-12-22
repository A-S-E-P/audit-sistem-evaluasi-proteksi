"""Pengelola Konfigurasi Proyek (asep.json) & Profil Auth (~/.asep/profiles.json).

Memungkinkan pengguna menyimpan target URL, mode scan (active/passive),
cookie sesi, bearer token, atau custom header sekali saja lalu menjalankan
`asep run` atau `asep run --profile <nama>` tanpa mengetik ulang flag panjang.
"""

from __future__ import annotations

import json
import os
from typing import Any

DEFAULT_PRESETS = [
    "http://localhost:3000",
    "http://localhost:8000",
    "http://localhost:3000/dashboard",
    "http://localhost:8000/admin",
]

PROJECT_CONFIG_FILENAME = "asep.json"


def _asep_home() -> str:
    d = os.path.join(os.path.expanduser("~"), ".asep")
    os.makedirs(d, exist_ok=True)
    return d


def profiles_path() -> str:
    return os.path.join(_asep_home(), "profiles.json")


def reports_dir() -> str:
    """Tentukan folder penyimpanan laporan yang mudah diakses (hindari C:\\Users).

    Prioritas:
    1. Env var `ASEP_REPORTS_DIR` atau field `reports_dir` di `asep.json`.
    2. Di Windows:
       - Jika folder kerja saat ini berada di drive selain C: -> `<cwd>\\asep-reports`
       - Jika folder kerja berada di drive C: -> `<non-C drive>:\\asep-reports` (mis. `D:\\asep-reports`)
    3. Di macOS / Linux (atau jika tidak ada drive selain C:) -> `<cwd>/asep-reports`.
    """
    env_dir = (os.environ.get("ASEP_REPORTS_DIR") or "").strip()
    if env_dir:
        os.makedirs(env_dir, exist_ok=True)
        return os.path.abspath(env_dir)

    proj = load_project_config()
    if proj and proj.get("reports_dir"):
        pdir = os.path.abspath(str(proj["reports_dir"]))
        os.makedirs(pdir, exist_ok=True)
        return pdir

    cwd = os.getcwd()
    if os.name == "nt":
        drive, _ = os.path.splitdrive(cwd)
        if drive and drive.upper() != "C:":
            target = os.path.join(cwd, "asep-reports")
        else:
            target = ""
            for letter in "DEFGHIJKLMNOPQRSTUVWXYZ":
                root = f"{letter}:\\"
                if os.path.exists(root):
                    target = os.path.join(root, "asep-reports")
                    break
            if not target:
                target = os.path.join(cwd, "asep-reports")
    else:
        target = os.path.join(cwd, "asep-reports")

    os.makedirs(target, exist_ok=True)
    return os.path.abspath(target)


def load_profiles() -> dict[str, dict[str, Any]]:
    path = profiles_path()
    if not os.path.exists(path):
        return {}
    try:
        with open(path, "r", encoding="utf-8") as f:
            data = json.load(f)
        return data if isinstance(data, dict) else {}
    except Exception:
        return {}


def save_profile(name: str, data: dict[str, Any]) -> str:
    profiles = load_profiles()
    profiles[name.strip()] = data
    path = profiles_path()
    with open(path, "w", encoding="utf-8") as f:
        json.dump(profiles, f, indent=2, ensure_ascii=False)
    return path


def delete_profile(name: str) -> bool:
    profiles = load_profiles()
    key = name.strip()
    if key not in profiles:
        return False
    del profiles[key]
    with open(profiles_path(), "w", encoding="utf-8") as f:
        json.dump(profiles, f, indent=2, ensure_ascii=False)
    return True


def get_profile(name: str) -> dict[str, Any] | None:
    return load_profiles().get(name.strip())


def load_project_config(cwd: str | None = None) -> dict[str, Any] | None:
    base = cwd or os.getcwd()
    path = os.path.join(base, PROJECT_CONFIG_FILENAME)
    if not os.path.exists(path):
        return None
    try:
        with open(path, "r", encoding="utf-8") as f:
            data = json.load(f)
        return data if isinstance(data, dict) else None
    except Exception:
        return None


def write_project_config(config: dict[str, Any], cwd: str | None = None) -> str:
    base = cwd or os.getcwd()
    path = os.path.join(base, PROJECT_CONFIG_FILENAME)
    with open(path, "w", encoding="utf-8") as f:
        json.dump(config, f, indent=2, ensure_ascii=False)
    return path


def extract_headers_from_config(cfg: dict[str, Any]) -> dict[str, str]:
    headers: dict[str, str] = {}
    if not cfg:
        return headers
    if isinstance(cfg.get("headers"), dict):
        for k, v in cfg["headers"].items():
            if str(k).strip():
                headers[str(k).strip()] = str(v).strip()
    if cfg.get("cookie"):
        headers["Cookie"] = str(cfg["cookie"]).strip()
    if cfg.get("bearer"):
        headers["Authorization"] = f"Bearer {str(cfg['bearer']).strip()}"
    return headers
