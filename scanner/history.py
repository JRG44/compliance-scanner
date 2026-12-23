import sqlite3
from contextlib import closing


class History:
    """Remembers past scans in a small SQLite file, so a fixed risk can show up as closed."""

    def __init__(self, path):
        self.path = path
        with closing(sqlite3.connect(path)) as db, db:
            db.execute("""CREATE TABLE IF NOT EXISTS runs (
                run_id TEXT PRIMARY KEY, account TEXT, region TEXT, manifest_sha256 TEXT)""")
            db.execute("""CREATE TABLE IF NOT EXISTS risks (
                run_id TEXT, check_id TEXT, score INTEGER, first_seen TEXT, status TEXT)""")

    def last_risks(self, account, region):
        """Risks from the most recent scan of the same account and region."""
        with closing(sqlite3.connect(self.path)) as db:
            run = db.execute(
                "SELECT run_id FROM runs WHERE account = ? AND region = ? ORDER BY run_id DESC LIMIT 1",
                (account, region),
            ).fetchone()
            if run is None:
                return {}
            rows = db.execute("SELECT check_id, score, first_seen, status FROM risks WHERE run_id = ?", run).fetchall()
        return {row[0]: {"score": row[1], "first_seen": row[2], "status": row[3]} for row in rows}

    def save(self, run_id, account, region, manifest_sha256, risks):
        with closing(sqlite3.connect(self.path)) as db, db:
            db.execute("INSERT INTO runs VALUES (?, ?, ?, ?)", (run_id, account, region, manifest_sha256))
            db.executemany(
                "INSERT INTO risks VALUES (?, ?, ?, ?, ?)",
                [(run_id, r.check_id, r.score, r.first_seen, r.status) for r in risks],
            )

    def manifest_hash(self, run_id):
        with closing(sqlite3.connect(self.path)) as db:
            row = db.execute("SELECT manifest_sha256 FROM runs WHERE run_id = ?", (run_id,)).fetchone()
        return row[0] if row else None
