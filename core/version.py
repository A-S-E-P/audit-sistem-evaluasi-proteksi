"""Single Source of Truth versi A.S.E.P. berbasis Semantic Versioning (SemVer).

Konvensi:
- Paket / internal : MAJOR.MINOR.PATCH[-prerelease] tanpa awalan 'v' (mis. 2.0.0, 2.1.0-beta.1)
- Git tag / rilis  : awalan 'v' (mis. v2.0.0, v2.1.0-rc.1)
- File laporan     : YYYY-MM-DD_NamaDokumen_vX.Y.ext (otomatis terurut rapi)
"""

from __future__ import annotations

import os
import re
from datetime import datetime
from urllib.parse import urlparse

# Nomor versi paket tanpa awalan 'v' (sinkron dengan pyproject.toml)
__version__ = "1.1.0"

_SEMVER_RE = re.compile(
    r"^[vV]?(?P<major>\d+)\.(?P<minor>\d+)\.(?P<patch>\d+)"
    r"(?:-(?P<prerelease>[0-9A-Za-z.-]+))?"
    r"(?:\+[0-9A-Za-z.-]+)?$"
)


def git_tag(version: str = __version__) -> str:
    """Format versi untuk Git Tag / GitHub Release (dengan awalan 'v')."""
    v = version.strip().lstrip("vV")
    return f"v{v}"


def parse_semver(version: str) -> tuple[tuple[int, int, int], int, tuple[tuple[int, object], ...]]:
    """Parse SemVer menjadi tuple yang dapat dibandingkan sesuai spesifikasi SemVer 2.0.0.

    Aturan presedensi:
    - Rilis stabil (1.0.0) > pre-release (1.0.0-rc.1 > 1.0.0-beta.2 > 1.0.0-alpha.1).
    - Identifier numerik pada pre-release dibandingkan secara numerik, lebih rendah dari string.
    """
    m = _SEMVER_RE.match((version or "").strip())
    if not m:
        # Fallback aman untuk string versi non-standar
        nums = [int(x) for x in re.findall(r"\d+", version or "")]
        while len(nums) < 3:
            nums.append(0)
        return ((nums[0], nums[1], nums[2]), 1, ())

    core = (int(m.group("major")), int(m.group("minor")), int(m.group("patch")))
    pre = m.group("prerelease")
    if not pre:
        return (core, 1, ())  # 1 = stable release (lebih tinggi dari 0 = pre-release)

    pre_parts: list[tuple[int, object]] = []
    for part in pre.split("."):
        if part.isdigit():
            pre_parts.append((0, int(part)))
        else:
            pre_parts.append((1, part.lower()))
    return (core, 0, tuple(pre_parts))


def is_newer_version(candidate: str, current: str = __version__) -> bool:
    """True jika `candidate` lebih baru daripada `current` menurut SemVer 2.0.0."""
    return parse_semver(candidate) > parse_semver(current)


def is_prerelease(version: str = __version__) -> bool:
    """True jika versi memiliki label pre-release (-alpha, -beta, -rc, dll.)."""
    return parse_semver(version)[1] == 0


def _slugify_target(target_url: str) -> str:
    parsed = urlparse(target_url or "")
    raw = parsed.netloc or parsed.path or "target"
    slug = re.sub(r"[^A-Za-z0-9]+", "-", raw).strip("-")
    return (slug[:36] or "target")


def build_report_filename(
    directory: str,
    doc_name: str,
    ext: str,
    *,
    target_url: str = "",
    date_str: str | None = None,
) -> str:
    """Hasilkan path file laporan sesuai konvensi:
        YYYY-MM-DD_NamaDokumen_vX.Y.ext

    Jika file `v1.0` pada tanggal & target yang sama sudah ada, otomatis
    menaikkan revisi dokumen (`v1.1`, `v1.2`, ...) agar laporan lama tidak tertimpa.
    """
    today = date_str or datetime.now().strftime("%Y-%m-%d")
    clean_ext = ext.lstrip(".")
    suffix = f"_{_slugify_target(target_url)}" if target_url else ""
    base = f"{today}_{doc_name}{suffix}"

    minor = 0
    while True:
        candidate = os.path.join(directory, f"{base}_v1.{minor}.{clean_ext}")
        if not os.path.exists(candidate):
            return candidate
        minor += 1
