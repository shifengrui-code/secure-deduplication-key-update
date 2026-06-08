import os
import sqlite3
from typing import Optional, Tuple


class CSPStore:
    def __init__(self, db_path: str = "reed_csp.db"):
        self.db_path = db_path
        self._init_db()

    def _connect(self) -> sqlite3.Connection:
        return sqlite3.connect(self.db_path)

    def _init_db(self) -> None:
        conn = self._connect()
        cur = conn.cursor()

        cur.execute("""
        CREATE TABLE IF NOT EXISTS objects (
            hC TEXT PRIMARY KEY,
            remainder BLOB NOT NULL,
            gathered_enc BLOB NOT NULL,
            rhC BLOB NOT NULL,
            version INTEGER NOT NULL
        )
        """)

        conn.commit()
        conn.close()

    def put_object(
        self,
        hC: str,
        remainder: bytes,
        gathered_enc: bytes,
        rhC: bytes,
        version: int = 1
    ) -> None:
        conn = self._connect()
        cur = conn.cursor()

        cur.execute("""
        INSERT OR REPLACE INTO objects (hC, remainder, gathered_enc, rhC, version)
        VALUES (?, ?, ?, ?, ?)
        """, (hC, remainder, gathered_enc, rhC, version))

        conn.commit()
        conn.close()

    def get_object(self, hC: str) -> Optional[Tuple[bytes, bytes, bytes, int]]:
        conn = self._connect()
        cur = conn.cursor()

        cur.execute("""
        SELECT remainder, gathered_enc, rhC, version
        FROM objects
        WHERE hC = ?
        """, (hC,))

        row = cur.fetchone()
        conn.close()

        if row is None:
            return None

        remainder, gathered_enc, rhC, version = row
        return remainder, gathered_enc, rhC, version

    def update_rhC(self, hC: str) -> bytes:
        new_rhC = os.urandom(32)

        conn = self._connect()
        cur = conn.cursor()

        cur.execute("""
        UPDATE objects
        SET rhC = ?, version = version + 1
        WHERE hC = ?
        """, (new_rhC, hC))

        conn.commit()
        conn.close()

        return new_rhC

    def replace_gathered(self, hC: str, new_gathered_enc: bytes) -> None:
        conn = self._connect()
        cur = conn.cursor()

        cur.execute("""
        UPDATE objects
        SET gathered_enc = ?
        WHERE hC = ?
        """, (new_gathered_enc, hC))

        conn.commit()
        conn.close()

    def list_objects(self):
        conn = self._connect()
        cur = conn.cursor()

        cur.execute("""
        SELECT hC, remainder, gathered_enc, rhC, version
        FROM objects
        """)

        rows = cur.fetchall()
        conn.close()
        return rows


