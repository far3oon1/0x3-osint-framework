"""Caching system for OSINT results."""

from __future__ import annotations

import hashlib
import json
import sqlite3
from typing import Any

import aiosqlite

from .config import Config


class CacheManager:
    """Async caching manager with SQLite backend."""

    def __init__(self, config: Config) -> None:
        self.config = config
        self.enabled = config.cache.enabled
        self.ttl = config.cache.ttl
        self._db_path = ".cache/osint_cache.db"
        self._initialized = False

    async def _init_db(self) -> None:
        if self._initialized:
            return

        import os
        os.makedirs(".cache", exist_ok=True)

        async with aiosqlite.connect(self._db_path) as db:
            await db.execute("""
                CREATE TABLE IF NOT EXISTS cache (
                    key TEXT PRIMARY KEY,
                    value TEXT NOT NULL,
                    created_at REAL NOT NULL,
                    ttl INTEGER NOT NULL
                )
            """)
            await db.execute("""
                CREATE INDEX IF NOT EXISTS idx_created ON cache(created_at)
            """)
            await db.commit()

        self._initialized = True

    async def get(self, key: str) -> Any | None:
        if not self.enabled:
            return None

        await self._init_db()

        async with aiosqlite.connect(self._db_path) as db:
            import time
            cursor = await db.execute(
                "SELECT value, created_at, ttl FROM cache WHERE key = ?",
                (key,)
            )
            row = await cursor.fetchone()

            if row:
                value, created_at, ttl = row
                if time.time() - created_at < ttl:
                    return json.loads(value)
                else:
                    await db.execute("DELETE FROM cache WHERE key = ?", (key,))
                    await db.commit()

        return None

    async def set(self, key: str, value: Any, ttl: int | None = None) -> None:
        if not self.enabled:
            return

        await self._init_db()
        ttl = ttl or self.ttl

        async with aiosqlite.connect(self._db_path) as db:
            import time
            await db.execute(
                "INSERT OR REPLACE INTO cache (key, value, created_at, ttl) VALUES (?, ?, ?, ?)",
                (key, json.dumps(value, default=str), time.time(), ttl)
            )
            await db.commit()

    async def clear(self) -> None:
        await self._init_db()
        async with aiosqlite.connect(self._db_path) as db:
            await db.execute("DELETE FROM cache")
            await db.commit()

    async def close(self) -> None:
        pass
