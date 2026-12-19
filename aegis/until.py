"""Shared paths, constants and small helpers."""
import hashlib
import os
import subprocess
import sys
import time
import urllib.request
import webbrowser
from pathlib import Path

APP = "aegis"
VERSION = "0.1.0"

THREAT = "THREAT"
SUSPECT = "SUSPECT"
CLEAN = "CLEAN"
INFO = "INFO"
WARN = "WARN"
ERROR = "ERROR"
NOTE = "NOTE"

BASE = Path.home() / ".aegis"
CFG = BASE / "config.json"
CFG_PATH = CFG
DB_PATH = BASE / "aegis.db"
QUAR = BASE / "vault"
RESTORE_DIR = Path.home() / "aegis-restored"
LOG_PATH = BASE / "aegis.log"

# ... (include your THEMES dict here, or use a minimal one for testing) ...

def ensure_dirs():
    for d in (BASE, QUAR, RESTORE_DIR):
        d.mkdir(parents=True, exist_ok=True)

def now():
    return int(time.time())

def human(n):
    n = float(n or 0)
    for unit in ("B", "KB", "MB", "GB"):
        if n < 1024 or unit == "GB":
            return f"{n:.0f} {unit}" if unit == "B" else f"{n:.1f} {unit}"
        n /= 1024
    return f"{n:.1f} GB"

def hash_file(path, chunk=1 << 20):
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for block in iter(lambda: fh.read(chunk), b""):
            h.update(block)
    return h.hexdigest()

def unique(path):
    if not os.path.exists(path):
        return path
    base, ext = os.path.splitext(path)
    i = 1
    while os.path.exists(f"{base} ({i}){ext}"):
        i += 1
    return f"{base} ({i}){ext}"

def normalize(raw):
    raw = (raw or "").strip()
    if not raw:
        return ""
    if "://" not in raw:
        raw = "http://" + raw
    return raw

def get_text(url, timeout=30):
    req = urllib.request.Request(url, headers={"User-Agent": f"{APP}/{VERSION}"})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return r.read()

def open_folder(path):
    try:
        p = str(path)
        if sys.platform == "darwin":
            subprocess.Popen(["open", p])
        elif sys.platform == "win32":
            os.startfile(p)
        else:
            subprocess.Popen(["xdg-open", p])
    except Exception:
        pass

def open_url(url):
    try:
        webbrowser.open(str(url))
    except Exception:
        pass

def ui_log(msg):
    try:
        LOG_PATH.parent.mkdir(parents=True, exist_ok=True)
        with open(LOG_PATH, "a", encoding="utf-8") as fh:
            fh.write(f"[{time.strftime('%Y-%m-%d %H:%M:%S')}] {msg}\n")
    except Exception:
        pass

def make_stub(name):
    return type(name, (), {
        "__init__": lambda self, *a, **k: None,
        "__call__": lambda self, *a, **k: None,
        "__repr__": lambda self: f"<stub {name}>",
    })

def __getattr__(name):
    if name.startswith("__"):
        raise AttributeError(name)
    obj = make_stub(name)
    globals()[name] = obj
    return obj