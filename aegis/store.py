"""SQLite store: logs, signatures, vault."""
import os
import shutil
import sqlite3
import threading
import time

from .util import BASE, QUAR, RESTORE_DIR, THREAT, ensure_dirs, hash_file, unique

SCHEMA = """
CREATE TABLE IF NOT EXISTS files (
    id INTEGER PRIMARY KEY AUTOINCREMENT, path TEXT, status TEXT,
    severity TEXT, reason TEXT, added INTEGER
);
CREATE TABLE IF NOT EXISTS logs (id INTEGER PRIMARY KEY AUTOINCREMENT, ts INTEGER, level TEXT, msg TEXT, extra TEXT);
CREATE TABLE IF NOT EXISTS sigs (sha256 TEXT PRIMARY KEY, name TEXT, source TEXT, kind TEXT, added INTEGER);
CREATE TABLE IF NOT EXISTS vulns (url TEXT PRIMARY KEY, source TEXT, note TEXT, ref TEXT, added INTEGER);
CREATE TABLE IF NOT EXISTS badfiles (sha256 TEXT PRIMARY KEY, name TEXT, label TEXT, added INTEGER);
CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT);
CREATE TABLE IF NOT EXISTS vault (
    id INTEGER PRIMARY KEY AUTOINCREMENT, sha256 TEXT, name TEXT, blob TEXT,
    orig_path TEXT, orig_mode INTEGER, label TEXT, status TEXT, size INTEGER, added INTEGER
);
"""

REQUIRED = {
    "files": {"id", "path", "status", "severity", "reason", "added"},
    "logs": {"id", "ts", "level", "msg", "extra"},
    "sigs": {"sha256", "name", "source", "kind", "added"},
    "vulns": {"url", "source", "note", "ref", "added"},
    "badfiles": {"sha256", "name", "label", "added"},
    "meta": {"key", "value"},
}

VAULT_COLS = {
    "sha256": "TEXT", "name": "TEXT", "blob": "TEXT", "orig_path": "TEXT",
    "orig_mode": "INTEGER", "label": "TEXT", "status": "TEXT",
    "size": "INTEGER", "added": "INTEGER",
}


class DB:
    def __init__(self, path=None):
        ensure_dirs()
        self.path = str(path or (BASE / "aegis.db"))
        self._lock = threading.Lock()
        self.conn = sqlite3.connect(self.path, check_same_thread=False)
        self.conn.row_factory = sqlite3.Row
        with self._lock:
            self.conn.execute("PRAGMA journal_mode=WAL")
            self.conn.executescript(SCHEMA)
            self._migrate()
            self.conn.executescript(SCHEMA)
            self.conn.commit()

    def _cols(self, table):
        try:
            rows = self.conn.execute(f"PRAGMA table_info({table})").fetchall()
        except sqlite3.OperationalError:
            return set()
        return {r[1] for r in rows}

    def _migrate(self):
        for table, needed in REQUIRED.items():
            cols = self._cols(table)
            if cols and not needed.issubset(cols):
                self.conn.execute(f"DROP TABLE {table}")
        cols = self._cols("vault")
        if cols:
            for col, decl in VAULT_COLS.items():
                if col not in cols:
                    self.conn.execute(f"ALTER TABLE vault ADD COLUMN {col} {decl}")
        self.conn.commit()

    def q(self, sql, params=()):
        with self._lock:
            cur = self.conn.execute(sql, params)
            self.conn.commit()
            return cur

    def one(self, sql, params=()):
        with self._lock:
            return self.conn.execute(sql, params).fetchone()

    def many(self, sql, params=()):
        with self._lock:
            return self.conn.execute(sql, params).fetchall()

    def log(self, level, msg, extra=""):
        self.q("INSERT INTO logs (ts, level, msg, extra) VALUES (?,?,?,?)",
               (int(time.time()), level, str(msg), str(extra)))

    def meta(self, key, value=None):
        if value is None:
            row = self.one("SELECT value FROM meta WHERE key=?", (key,))
            return row["value"] if row else None
        self.q("INSERT INTO meta (key, value) VALUES (?,?) "
               "ON CONFLICT(key) DO UPDATE SET value=excluded.value", (key, value))
        return value

    def add_sig(self, name, sha, algo="sha256", source="feed", level="INFO"):
        self.q("INSERT OR IGNORE INTO sigs (sha256, name, source, kind, added) VALUES (?,?,?,?,?)",
               (sha, name, source, algo, int(time.time())))

    def has_sig(self, sha):
        return self.one("SELECT 1 FROM sigs WHERE sha256=?", (sha,)) is not None

    def add_sigs_bulk(self, rows):
        payload = [(r[0], r[1], r[2], r[3], int(time.time())) for r in rows]
        if not payload:
            return 0
        with self._lock:
            self.conn.executemany(
                "INSERT OR IGNORE INTO sigs (sha256, name, source, kind, added) VALUES (?,?,?,?,?)",
                payload)
            self.conn.commit()
        return len(payload)

    def count_sigs(self):
        return self.one("SELECT COUNT(*) AS c FROM sigs")["c"]

    def prune_feed_sigs(self, days=30):
        cut = int(time.time()) - days * 86400
        return self.q("DELETE FROM sigs WHERE source='feed' AND added < ?", (cut,)).rowcount

    def sigs(self):
        rows = self.many(
            "SELECT rowid AS id, name, sha256 AS pattern, kind, source "
            "FROM sigs ORDER BY rowid DESC LIMIT 500")
        return [{"id": r["id"], "name": r["name"], "pattern": r["pattern"],
                 "kind": r["kind"], "severity": THREAT, "source": r["source"]}
                for r in rows]

    def del_sig(self, sid):
        self.q("DELETE FROM sigs WHERE rowid=?", (int(sid),))

    def clear_sigs(self, source=None):
        if source == "feed":
            return self.q(
                "DELETE FROM sigs WHERE source != 'manual' AND kind != 'regex'"
            ).rowcount
        if source:
            return self.q("DELETE FROM sigs WHERE source=?", (source,)).rowcount
        return self.q("DELETE FROM sigs").rowcount

    def add_vuln(self, url, source, note="", ref=""):
        self.q("INSERT OR IGNORE INTO vulns (url, source, note, ref, added) VALUES (?,?,?,?,?)",
               (url, source, note, ref, int(time.time())))

    def is_vuln(self, url):
        return self.one("SELECT 1 FROM vulns WHERE url=?", (url,)) is not None

    def count_vulns(self):
        return self.one("SELECT COUNT(*) AS c FROM vulns")["c"]

    def vulns(self):
        return self.many(
            "SELECT url AS ref, source AS vendor, '' AS product, "
            "note AS title FROM vulns ORDER BY added DESC LIMIT 500")

    def remember_badfile(self, sha, name, label):
        self.q("INSERT OR IGNORE INTO badfiles (sha256, name, label, added) VALUES (?,?,?,?)",
               (sha, name, label, int(time.time())))

    def known_badfile(self, sha):
        return self.one("SELECT * FROM badfiles WHERE sha256=?", (sha,))

    def record_file(self, path, status, severity="", reason=""):
        self.q("INSERT INTO files (path, status, severity, reason, added) "
               "VALUES (?,?,?,?,?)",
               (path, status, severity or "", reason or "", int(time.time())))

    def files(self):
        return self.many("SELECT * FROM files ORDER BY id DESC LIMIT 1000")

    def detections(self):
        return self.many(
            "SELECT * FROM files WHERE status IN ('bad','note') "
            "ORDER BY id DESC LIMIT 200")

    def counts(self):
        return {
            "total": self.one("SELECT COUNT(*) AS n FROM files")["n"],
            "bad":   self.one("SELECT COUNT(*) AS n FROM files WHERE status='bad'")["n"],
            "note":  self.one("SELECT COUNT(*) AS n FROM files WHERE status='note'")["n"],
            "vault": self.one("SELECT COUNT(*) AS n FROM vault")["n"],
            "vuln":  self.one("SELECT COUNT(*) AS n FROM vulns")["n"],
        }

    def logs(self):
        return self.many(
            "SELECT ts, level, msg AS event, extra AS detail "
            "FROM logs ORDER BY id DESC LIMIT 500")

    def reset_stats(self):
        self.q("DELETE FROM files")
        self.q("DELETE FROM logs")


class Quarantine:
    def __init__(self, db, key=None):
        self.db = db
        self.key = key
        ensure_dirs()

    def get(self, qid):
        return self.db.one("SELECT * FROM vault WHERE id=?", (qid,))

    def rows(self):
        return self.db.many("SELECT * FROM vault ORDER BY id DESC")

    def count(self):
        row = self.db.one("SELECT COUNT(*) AS n FROM vault")
        return row["n"] if row else 0

    def vault(self, path, name=None, severity=THREAT):
        """Move a file into quarantine after verifying the copy."""
        path = os.path.abspath(str(path))
        if not os.path.isfile(path):
            raise FileNotFoundError(path)
        name = name or os.path.basename(path)
        sha = hash_file(path)
        st = os.stat(path)
        blob = unique(os.path.join(QUAR, name))
        shutil.copy2(path, blob)
        if hash_file(blob) != sha:
            try:
                os.remove(blob)
            except OSError:
                pass
            raise ValueError("vault copy verification failed")
        cur = self.db.q(
            "INSERT INTO vault (sha256, name, blob, orig_path, orig_mode, label, status, size, added) "
            "VALUES (?,?,?,?,?,?,?,?,?)",
            (sha, name, blob, path, st.st_mode, severity, "vaulted",
             st.st_size, int(time.time())))
        try:
            if os.path.abspath(blob) != os.path.abspath(path):
                os.remove(path)
        except OSError as e:
            self.db.log("WARN", "Vault remove original failed", f"{path}: {e}")
        self.db.log("WARN", "Vault", f"#{cur.lastrowid} {path} -> {blob}")
        return cur.lastrowid

    def place(self, qid, dest_dir=RESTORE_DIR):
        row = self.get(qid)
        if not row:
            raise ValueError(f"no vault row {qid}")
        with open(row["blob"], "rb") as fh:
            data = fh.read()
        if hash_file(row["blob"]) != row["sha256"]:
            raise ValueError(f"checksum mismatch for {row['name']}")
        dest_dir = os.path.abspath(str(dest_dir))
        os.makedirs(dest_dir, exist_ok=True)
        target = unique(os.path.join(dest_dir, row["name"]))
        tmp = str(target) + ".aegis-tmp"
        with open(tmp, "wb") as fh:
            fh.write(data)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, target)
        if hash_file(target) != row["sha256"]:
            raise ValueError("post-write verification failed")
        return str(target)

    def restore(self, qid, dest_dir=RESTORE_DIR):
        target = self.place(qid, dest_dir)
        self.drop_vault_row(qid)
        self.db.log("INFO", "Restore", f"#{qid} -> {target}")
        return target

    def restore_many(self, ids, dest_dir=RESTORE_DIR):
        ok, bad = [], []
        for qid in ids:
            try:
                ok.append((qid, self.restore(qid, dest_dir)))
            except Exception as e:
                bad.append((qid, str(e)))
                self.db.log("ERROR", "Restore failed", f"#{qid}: {e}")
        return ok, bad

    def _shred(self, blob, head=1 << 20):
        try:
            size = os.path.getsize(blob)
            with open(blob, "r+b") as fh:
                fh.write(b"\x00" * min(size, head))
                fh.flush()
                os.fsync(fh.fileno())
        except OSError:
            pass

    def delete(self, qid):
        row = self.get(qid)
        if not row:
            raise ValueError(f"no vault row {qid}")
        blob = row["blob"]
        name = row["name"]
        if blob and os.path.exists(blob):
            self._shred(blob)
            try:
                os.remove(blob)
            except OSError:
                pass
        self.db.q("DELETE FROM vault WHERE id=?", (qid,))
        self.db.log("WARN", "Delete", f"#{qid} {name} permanently removed")
        return name

    def delete_many(self, ids):
        ok, bad = [], []
        for qid in ids:
            try:
                ok.append((qid, self.delete(qid)))
            except Exception as e:
                bad.append((qid, str(e)))
                self.db.log("ERROR", "Delete failed", f"#{qid}: {e}")
        return ok, bad

    def delete_all(self):
        ids = [r["id"] for r in self.rows()]
        return self.delete_many(ids)

    def drop_vault_row(self, qid):
        row = self.get(qid)
        if not row:
            return
        try:
            os.remove(row["blob"])
        except OSError:
            pass
        self.db.q("DELETE FROM vault WHERE id=?", (qid,))


def __getattr__(name):
    from .util import make_stub
    if name.startswith("__"):
        raise AttributeError(name)
    obj = make_stub(name)
    globals()[name] = obj
    return obj
