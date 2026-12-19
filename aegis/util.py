"""Shared paths, constants and small helpers."""
import hashlib
import json as _json
import os
import subprocess
import sys
import time
import urllib.request
import webbrowser
from pathlib import Path

APP = "aegis"
VERSION = "0.2.0"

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

DONATE_URL = "https://buy.stripe.com/9B64gz2sAffF1w2dyO4ko02"
EICAR = r"X5O!P%@AP[4\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"

TICK_MS = 200
VAULT_REFRESH_TICKS = 25

THEMES = {
    "midnight": {
        "bg": "#1e1e2e", "fg": "#e0e0e0", "dim": "#8888a0",
        "card": "#2a2a3e", "panel": "#252538", "sel": "#3a3a5e",
        "acc": "#6a8dff", "bad": "#ff5555", "warn": "#ffb86c", "good": "#50fa7b",
    },
    "daylight": {
        "bg": "#f5f5f5", "fg": "#222222", "dim": "#666666",
        "card": "#ffffff", "panel": "#ebebeb", "sel": "#d0e0ff",
        "acc": "#0066cc", "bad": "#cc0000", "warn": "#cc8800", "good": "#008800",
    },
    "ocean": {
        "bg": "#0b192c", "fg": "#e0f2fe", "dim": "#7a9cb8",
        "card": "#132a44", "panel": "#0f2238", "sel": "#1e4976",
        "acc": "#38bdf8", "bad": "#fb7185", "warn": "#fbbf24", "good": "#34d399",
    },
    "dracula": {
        "bg": "#282a36", "fg": "#f8f8f2", "dim": "#6272a4",
        "card": "#343746", "panel": "#2e303e", "sel": "#44475a",
        "acc": "#bd93f9", "bad": "#ff5555", "warn": "#ffb86c", "good": "#50fa7b",
    },
    "nord": {
        "bg": "#2e3440", "fg": "#eceff4", "dim": "#81a1c1",
        "card": "#3b4252", "panel": "#343b48", "sel": "#434c5e",
        "acc": "#88c0d0", "bad": "#bf616a", "warn": "#ebcb8b", "good": "#a3be8c",
    },
    "gruvbox": {
        "bg": "#282828", "fg": "#ebdbb2", "dim": "#a89984",
        "card": "#3c3836", "panel": "#32302f", "sel": "#504945",
        "acc": "#fabd2f", "bad": "#fb4934", "warn": "#fe8019", "good": "#b8bb26",
    },
    "matrix": {
        "bg": "#050a05", "fg": "#b8ffb8", "dim": "#4a8a4a",
        "card": "#0d1f0d", "panel": "#091509", "sel": "#174f17",
        "acc": "#00ff66", "bad": "#ff3333", "warn": "#ffcc00", "good": "#00ff66",
    },
    "cyberpunk": {
        "bg": "#120b1f", "fg": "#f5f0ff", "dim": "#8b7bb0",
        "card": "#1e1233", "panel": "#180e29", "sel": "#3b1f6e",
        "acc": "#00f0ff", "bad": "#ff2a6d", "warn": "#f9f871", "good": "#05d9e8",
    },
    "sunset": {
        "bg": "#1f1410", "fg": "#fde8d7", "dim": "#b08b72",
        "card": "#2d1d17", "panel": "#261813", "sel": "#4a2e23",
        "acc": "#ff8c42", "bad": "#e63946", "warn": "#ffb703", "good": "#90be6d",
    },
    "solarized": {
        "bg": "#002b36", "fg": "#eee8d5", "dim": "#586e75",
        "card": "#073642", "panel": "#04303b", "sel": "#0d4c5b",
        "acc": "#268bd2", "bad": "#dc322f", "warn": "#b58900", "good": "#859900",
    },
    "rose_pine": {
        "bg": "#191724", "fg": "#e0def4", "dim": "#6e6a86",
        "card": "#1f1d2e", "panel": "#1a1826", "sel": "#403d52",
        "acc": "#c4a7e7", "bad": "#eb6f92", "warn": "#f6c177", "good": "#9ccfd8",
    },
    "forest": {
        "bg": "#102116", "fg": "#e3f2e6", "dim": "#7da88b",
        "card": "#183322", "panel": "#142a1c", "sel": "#255236",
        "acc": "#4ade80", "bad": "#f87171", "warn": "#facc15", "good": "#86efac",
    },
    "crimson": {
        "bg": "#1a0b0d", "fg": "#fde8ea", "dim": "#a87077",
        "card": "#2b1115", "panel": "#220d10", "sel": "#4a1b22",
        "acc": "#ff4d6d", "bad": "#ff1e42", "warn": "#ffb347", "good": "#4ade80",
    },
    "paper": {
        "bg": "#f4f1ea", "fg": "#2b2b2b", "dim": "#6f6a60",
        "card": "#fbf9f4", "panel": "#e9e4d8", "sel": "#d8d0bd",
        "acc": "#2f6690", "bad": "#b3261e", "warn": "#b26a00", "good": "#2e7d32",
    },
    "mono": {
        "bg": "#121212", "fg": "#f0f0f0", "dim": "#8a8a8a",
        "card": "#1e1e1e", "panel": "#181818", "sel": "#383838",
        "acc": "#ffffff", "bad": "#ff4d4d", "warn": "#ffd24d", "good": "#4dff88",
    },
    "neon_abyss": {
        "bg": "#0a0118", "fg": "#e8e0ff", "dim": "#7a6ba8",
        "card": "#150228", "panel": "#100120", "sel": "#2a0a4a",
        "acc": "#00f5ff", "bad": "#ff2a6d", "warn": "#f9f871", "good": "#05ffa1",
    },
    "vaporwave": {
        "bg": "#1a0b2e", "fg": "#f8e8ff", "dim": "#a878c8",
        "card": "#2a1245", "panel": "#220e38", "sel": "#4a2070",
        "acc": "#ff6ec7", "bad": "#ff3864", "warn": "#ffd319", "good": "#00ffd5",
    },
    "bloodmoon": {
        "bg": "#0d0203", "fg": "#fde8e8", "dim": "#8a5050",
        "card": "#1a0507", "panel": "#140306", "sel": "#3d0a10",
        "acc": "#ff1e42", "bad": "#ff0040", "warn": "#ff9500", "good": "#00c853",
    },
    "hacker": {
        "bg": "#000000", "fg": "#00ff41", "dim": "#008f11",
        "card": "#001100", "panel": "#000800", "sel": "#003300",
        "acc": "#00ff41", "bad": "#ff0033", "warn": "#ffff00", "good": "#00ff41",
    },
    "obsidian": {
        "bg": "#0b0b0f", "fg": "#f0f0f5", "dim": "#8888a0",
        "card": "#16161d", "panel": "#111117", "sel": "#2a2a3a",
        "acc": "#d4af37", "bad": "#ff4560", "warn": "#ffb86c", "good": "#50fa7b",
    },
    "amethyst": {
        "bg": "#120b1f", "fg": "#f0e8ff", "dim": "#8a7ab0",
        "card": "#1e1235", "panel": "#180f2a", "sel": "#3a2060",
        "acc": "#b388ff", "bad": "#ff4081", "warn": "#ffb74d", "good": "#69f0ae",
    },
    "inferno": {
        "bg": "#0f0503", "fg": "#fef0e0", "dim": "#a07050",
        "card": "#1c0806", "panel": "#160605", "sel": "#3d120a",
        "acc": "#ff6b35", "bad": "#ff2e00", "warn": "#ffc107", "good": "#4caf50",
    },
    "arctic": {
        "bg": "#0a1628", "fg": "#e8f4ff", "dim": "#7a9cc0",
        "card": "#122440", "panel": "#0e1e34", "sel": "#1e4570",
        "acc": "#64d8ff", "bad": "#ff4d6d", "warn": "#ffd166", "good": "#4ade80",
    },
    "toxic": {
        "bg": "#080c02", "fg": "#e8ffd0", "dim": "#7a9050",
        "card": "#101804", "panel": "#0c1203", "sel": "#20380a",
        "acc": "#aaff00", "bad": "#ff3300", "warn": "#ffdd00", "good": "#00ff88",
    },
    "phantom": {
        "bg": "#0a0a12", "fg": "#e8e8f8", "dim": "#7070a0",
        "card": "#14141f", "panel": "#0f0f18", "sel": "#282840",
        "acc": "#9d7aff", "bad": "#ff2a6d", "warn": "#ffb86c", "good": "#50fa7b",
    },
}
THEME_ORDER = tuple(THEMES.keys())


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


def sha256_bytes(data):
    return hashlib.sha256(data).hexdigest()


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


def post_json(url, payload, timeout=30, headers=None):
    data = _json.dumps(payload).encode("utf-8")
    hdrs = {"Content-Type": "application/json", "User-Agent": f"{APP}/{VERSION}"}
    if headers:
        hdrs.update(headers)
    req = urllib.request.Request(url, data=data, headers=hdrs, method="POST")
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return _json.loads(r.read().decode("utf-8", "replace"))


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
