"""SQLite persistence untuk riwayat audit A.S.E.P."""

from __future__ import annotations

import os
import sqlite3
from typing import Any, Dict, List, Optional


def _resolve_db_path() -> str:
    """Simpan database riwayat di direktori user (~/.asep) agar persisten
    saat A.S.E.P. dijalankan sebagai binary standalone (PyInstaller)."""
    data_dir = os.path.join(os.path.expanduser("~"), ".asep")
    os.makedirs(data_dir, exist_ok=True)
    return os.path.join(data_dir, "asep_history.db")


DB_PATH = _resolve_db_path()


def get_connection() -> sqlite3.Connection:
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def init_db() -> None:
    conn = get_connection()
    try:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS scans (
                scan_id TEXT PRIMARY KEY,
                target_url TEXT NOT NULL,
                context TEXT,
                tech_stack TEXT,
                security_score INTEGER,
                total_findings INTEGER,
                created_at TEXT NOT NULL,
                report_json TEXT NOT NULL,
                is_authenticated INTEGER DEFAULT 0
            )
            """
        )
        conn.execute("CREATE INDEX IF NOT EXISTS idx_scans_target_url ON scans(target_url)")
        conn.execute("CREATE INDEX IF NOT EXISTS idx_scans_created_at ON scans(created_at DESC)")
        conn.commit()
    finally:
        conn.close()


def save_scan(
    scan_id: str,
    target_url: str,
    context: str,
    tech_stack: str,
    security_score: int,
    total_findings: int,
    created_at: str,
    report_json: str,
    is_authenticated: int = 0,
) -> None:
    init_db()
    conn = get_connection()
    try:
        conn.execute(
            """
            INSERT INTO scans
                (scan_id, target_url, context, tech_stack, security_score,
                 total_findings, created_at, report_json, is_authenticated)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                scan_id,
                target_url,
                context,
                tech_stack,
                security_score,
                total_findings,
                created_at,
                report_json,
                int(is_authenticated),
            ),
        )
        conn.commit()
    finally:
        conn.close()


def get_scans(limit: int = 50) -> List[Dict[str, Any]]:
    init_db()
    conn = get_connection()
    try:
        rows = conn.execute(
            """
            SELECT scan_id, target_url, context, tech_stack,
                   security_score, total_findings, created_at, is_authenticated
            FROM scans
            ORDER BY created_at DESC
            LIMIT ?
            """,
            (limit,),
        ).fetchall()
        return [dict(r) for r in rows]
    finally:
        conn.close()


def get_latest_scan() -> Optional[Dict[str, Any]]:
    init_db()
    conn = get_connection()
    try:
        row = conn.execute(
            "SELECT * FROM scans ORDER BY created_at DESC LIMIT 1"
        ).fetchone()
        return dict(row) if row else None
    finally:
        conn.close()


def get_scan(scan_id: str) -> Optional[Dict[str, Any]]:
    """Lookup scan berdasarkan:
    - 'latest' atau '1' (scan terbaru)
    - nomor urut 1..N sesuai urutan `asep history`
    - scan_id lengkap atau prefix (mis. 8 karakter pertama)
    """
    init_db()
    ref = (scan_id or "").strip()
    if not ref:
        return None
    conn = get_connection()
    try:
        if ref.lower() == "latest":
            row = conn.execute("SELECT * FROM scans ORDER BY created_at DESC LIMIT 1").fetchone()
            return dict(row) if row else None

        # Lookup exact atau prefix terlebih dahulu
        row = conn.execute("SELECT * FROM scans WHERE scan_id = ?", (ref,)).fetchone()
        if row:
            return dict(row)

        # Jika berupa angka kecil (mis. 1, 2, 3), anggap nomor urut pada daftar history
        if ref.isdigit():
            idx = int(ref)
            if idx >= 1:
                row = conn.execute(
                    "SELECT * FROM scans ORDER BY created_at DESC LIMIT 1 OFFSET ?",
                    (idx - 1,),
                ).fetchone()
                if row:
                    return dict(row)

        row = conn.execute(
            "SELECT * FROM scans WHERE scan_id LIKE ? ORDER BY created_at DESC LIMIT 1",
            (f"{ref}%",),
        ).fetchone()
        return dict(row) if row else None
    finally:
        conn.close()


def delete_scan(scan_id: str) -> bool:
    init_db()
    target = get_scan(scan_id)
    if not target:
        return False
    conn = get_connection()
    try:
        cur = conn.execute("DELETE FROM scans WHERE scan_id = ?", (target["scan_id"],))
        conn.commit()
        return cur.rowcount > 0
    finally:
        conn.close()


def get_previous_scan(
    target_url: str,
    exclude_scan_id: str,
    before_created_at: Optional[str] = None,
    is_authenticated: Optional[int] = None,
) -> Optional[Dict[str, Any]]:
    init_db()
    conn = get_connection()
    try:
        query = """
            SELECT scan_id, target_url, context, tech_stack,
                   security_score, total_findings, created_at, report_json, is_authenticated
            FROM scans
            WHERE target_url = ? AND scan_id != ?
        """
        params: list[Any] = [target_url, exclude_scan_id]
        if before_created_at:
            query += " AND created_at < ?"
            params.append(before_created_at)
        if is_authenticated is not None:
            query += " AND COALESCE(is_authenticated, 0) = ?"
            params.append(int(is_authenticated))
        query += " ORDER BY created_at DESC LIMIT 1"
        row = conn.execute(query, tuple(params)).fetchone()
        return dict(row) if row else None
    finally:
        conn.close()
