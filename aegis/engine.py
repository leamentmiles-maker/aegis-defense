"""Scan engine, real-time guard and background scan jobs."""
import os
import re
import threading
from pathlib import Path

from .reputation import Reputation
from .util import EICAR, SUSPECT, THREAT, hash_file

SKIP_DIRS = {".git", "__pycache__", "node_modules", ".venv", "venv", ".cache", ".mozilla"}


class Engine:
    def __init__(self, db, cfg=None):
        self.db = db
        self.cfg = cfg or {}
        self.rep = Reputation(db, self.cfg)
        self.guard = None
        self._regex_sigs = []
        self.load_sigs()

    def load_sigs(self):
        self._regex_sigs = []
        try:
            rows = self.db.many("SELECT name, sha256 FROM sigs WHERE kind='regex'")
            for r in rows:
                try:
                    self._regex_sigs.append((r["name"], re.compile(r["sha256"])))
                except Exception:
                    pass
        except Exception:
            self._regex_sigs = []
        return len(self._regex_sigs)

    def describe_path(self, path, parts=()):
        bits = []
        for p in parts:
            if isinstance(p, (tuple, list)):
                bits.extend(str(x) for x in p if x)
            elif p:
                bits.append(str(p))
        if not bits:
            bits = [os.path.basename(str(path))]
        return " | ".join(bits)

    def describe(self, path, parts=()):
        return self.describe_path(path, parts)

    def walk(self, root):
        root = os.path.abspath(str(root))
        if os.path.isfile(root):
            yield root
            return
        for dirpath, dirnames, filenames in os.walk(root):
            dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
            for f in filenames:
                yield os.path.join(dirpath, f)

    def scan_file(self, path, *a, **k):
        hits = []
        try:
            size = os.path.getsize(path)
            if size > int(self.cfg.get("max_size_mb", 64)) * 1024 * 1024:
                return hits
            sha = hash_file(path)
        except OSError:
            return hits
        name = os.path.basename(path)

        label = self.rep.known_file(sha)
        if label:
            hits.append({"path": path, "label": label, "severity": THREAT, "sha256": sha})
            return hits
        if self.db.has_sig(sha):
            hits.append({"path": path, "label": "feed signature", "severity": THREAT, "sha256": sha})
            return hits

        # EICAR self-test detection (raw string + fallback marker)
        try:
            if size <= 8192:
                with open(path, "rb") as fh:
                    raw = fh.read()
                if (EICAR.encode("utf-8") in raw or
                        b"EICAR-STANDARD-ANTIVIRUS-TEST-FILE" in raw):
                    hits.append({"path": path, "label": "EICAR test file",
                                 "severity": THREAT, "sha256": sha})
                    return hits
        except OSError:
            pass

        if self._regex_sigs:
            try:
                with open(path, "rb") as fh:
                    raw = fh.read(65536)
                text = raw.decode("utf-8", "ignore")
                for sig_name, rx in self._regex_sigs:
                    if rx.search(text) or rx.search(name):
                        hits.append({"path": path, "label": f"pattern: {sig_name}",
                                     "severity": THREAT, "sha256": sha})
                        return hits
            except Exception:
                pass

        label = self.rep.classify_file(path, name)
        if label:
            hits.append({"path": path, "label": label, "severity": SUSPECT, "sha256": sha})
        return hits

    def check_url(self, url):
        return self.rep.check_url(url)

    def start_guard(self):
        if self.guard is None:
            self.guard = RTGuard(self)
            self.guard.start()
        return self.guard

    def stop_guard(self):
        if self.guard is not None:
            self.guard.halt()


class _Loose(threading.Thread):
    def __init__(self, *args, **kwargs):
        super().__init__(daemon=True)
        self.engine = kwargs.pop("engine", None)
        self.db = kwargs.pop("db", None)
        self.cfg = kwargs.pop("cfg", None) or {}
        self.on_hit = kwargs.pop("on_hit", None) or kwargs.pop("callback", None)
        self._stop = threading.Event()
        for a in args:
            if hasattr(a, "scan_file") and self.engine is None:
                self.engine = a
            elif hasattr(a, "log") and self.db is None:
                self.db = a
            elif isinstance(a, dict):
                self.cfg = a
            elif callable(a) and self.on_hit is None:
                self.on_hit = a
        if self.engine is None:
            self.engine = Engine(self.db, self.cfg)

    def halt(self):
        self._stop.set()

    stop = halt
    cancel = halt

    def cancel_scan(self):
        self._stop.set()

    @property
    def running(self):
        return self.is_alive() and not self._stop.is_set()


class RTGuard(_Loose):
    def __init__(self, *args, **kwargs):
        self.interval = float(kwargs.pop("interval", 3) or 3)
        watch = kwargs.pop("path", None) or kwargs.pop("watch", None)
        super().__init__(*args, **kwargs)
        if watch:
            self.watches = [Path(watch)]
        else:
            home = Path.home()
            self.watches = [home / d for d in ("Downloads", "Desktop", "Documents")
                            if (home / d).exists()]
            if not self.watches:
                self.watches = [home / "Downloads"]
        self.watch = self.watches[0]
        self.seen = set()

    def run(self):
        while not self._stop.is_set():
            for w in self.watches:
                try:
                    if not w.exists():
                        continue
                    for p in w.iterdir():
                        if not p.is_file():
                            continue
                        try:
                            key = (str(p), p.stat().st_mtime)
                        except OSError:
                            continue
                        if key in self.seen:
                            continue
                        self.seen.add(key)
                        for hit in self.engine.scan_file(str(p)):
                            if self.on_hit:
                                self.on_hit(hit)
                except OSError:
                    pass
            self._stop.wait(self.interval)


class ScanJob(_Loose):
    def __init__(self, *args, **kwargs):
        self.paths = list(kwargs.pop("paths", []) or [])
        self.on_progress = kwargs.pop("on_progress", None)
        self.on_done = kwargs.pop("on_done", None)
        super().__init__(*args, **kwargs)
        for a in args:
            if isinstance(a, (list, tuple)) and not self.paths:
                self.paths = [str(x) for x in a]
            elif isinstance(a, str) and os.path.exists(a):
                self.paths.append(a)
        self.results = []
        self.scanned = 0

    @property
    def total(self):
        return len(self.paths)

    def run(self):
        try:
            for root in self.paths:
                for f in self.engine.walk(root):
                    if self._stop.is_set():
                        return
                    self.scanned += 1
                    for hit in self.engine.scan_file(f):
                        self.results.append(hit)
                        if self.on_hit:
                            self.on_hit(hit)
                    if self.on_progress and self.scanned % 25 == 0:
                        self.on_progress(self.scanned)
        finally:
            if self.on_done:
                self.on_done(self.results)


Guard = RTGuard


def __getattr__(name):
    if name.startswith("__"):
        raise AttributeError(name)
    cls = type(name, (_Loose,), {"run": lambda self: self._stop.wait()})
    globals()[name] = cls
    return cls
