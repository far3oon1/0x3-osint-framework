"""SQLite-backed history of portal investigations."""

from __future__ import annotations

import json
import time
from pathlib import Path
from typing import Any

import aiosqlite


class HistoryStore:
    """Append-only SQLite log of scans run from the portal."""

    def __init__(self, db_path: str | Path = ".cache/portal_history.db") -> None:
        self.db_path = Path(db_path)
        self._ready = False

    async def _init(self) -> None:
        if self._ready:
            return
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        async with aiosqlite.connect(self.db_path) as db:
            await db.execute(
                """
                CREATE TABLE IF NOT EXISTS scans (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    created_at REAL NOT NULL,
                    username TEXT NOT NULL,
                    module TEXT NOT NULL,
                    target TEXT NOT NULL,
                    status TEXT NOT NULL,
                    execution_time REAL NOT NULL,
                    result_json TEXT NOT NULL
                )
                """
            )
            await db.execute("CREATE INDEX IF NOT EXISTS idx_scans_created ON scans(created_at DESC)")
            await db.commit()
        self._ready = True

    async def record(self, username: str, result: dict[str, Any]) -> int:
        await self._init()
        async with aiosqlite.connect(self.db_path) as db:
            cursor = await db.execute(
                """
                INSERT INTO scans
                    (created_at, username, module, target, status, execution_time, result_json)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    time.time(),
                    username,
                    result.get("module", ""),
                    result.get("target", ""),
                    result.get("status", ""),
                    float(result.get("execution_time", 0.0)),
                    json.dumps(result, default=str),
                ),
            )
            await db.commit()
            return cursor.lastrowid or 0

    async def list_recent(self, limit: int = 50) -> list[dict[str, Any]]:
        await self._init()
        async with aiosqlite.connect(self.db_path) as db:
            cursor = await db.execute(
                """
                SELECT id, created_at, username, module, target, status, execution_time
                FROM scans
                ORDER BY created_at DESC
                LIMIT ?
                """,
                (limit,),
            )
            rows = await cursor.fetchall()
        return [
            {
                "id": r[0],
                "created_at": r[1],
                "timestamp": time.strftime("%Y-%m-%d %H:%M:%S UTC", time.gmtime(r[1])),
                "username": r[2],
                "module": r[3],
                "target": r[4],
                "status": r[5],
                "execution_time": r[6],
            }
            for r in rows
        ]

    async def get(self, scan_id: int) -> dict[str, Any] | None:
        await self._init()
        async with aiosqlite.connect(self.db_path) as db:
            cursor = await db.execute(
                """
                SELECT id, created_at, username, module, target, status, execution_time, result_json
                FROM scans
                WHERE id = ?
                """,
                (scan_id,),
            )
            row = await cursor.fetchone()
        if not row:
            return None
        return {
            "id": row[0],
            "created_at": row[1],
            "timestamp": time.strftime("%Y-%m-%d %H:%M:%S UTC", time.gmtime(row[1])),
            "username": row[2],
            "module": row[3],
            "target": row[4],
            "status": row[5],
            "execution_time": row[6],
            "result": json.loads(row[7]),
        }

    async def clear(self) -> None:
        await self._init()
        async with aiosqlite.connect(self.db_path) as db:
            await db.execute("DELETE FROM scans")
            await db.commit()
