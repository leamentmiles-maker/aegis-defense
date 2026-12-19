"""Config load/save."""
import json
import os
import secrets

from .util import BASE, CFG_PATH, ensure_dirs

DEFAULTS = {
    "theme": "midnight",
    "quar_key": "",
    "abuse_key": "",
    "auto_quarantine": True,
    "rt_guard": True,
    "scan_on_write": True,
    "auto_update": True,
    "feed_interval_h": 6,
    "last_feed": 0,
    "excludes": [],
    "max_size_mb": 64,
    # self-update
    "update_manifest": "",
    "update_channel": "stable",
    "auto_self_update": False,
    "update_check_h": 24,
}


def load_cfg():
    ensure_dirs()
    cfg = dict(DEFAULTS)
    if CFG_PATH.exists():
        try:
            data = json.loads(CFG_PATH.read_text())
            if isinstance(data, dict):
                cfg.update(data)
        except Exception:
            pass
    if not cfg.get("quar_key"):
        cfg["quar_key"] = secrets.token_hex(32)
        save_cfg(cfg)
    return cfg


def save_cfg(cfg):
    ensure_dirs()
    tmp = CFG_PATH.with_suffix(".tmp")
    tmp.write_text(json.dumps(cfg, indent=2))
    os.replace(tmp, CFG_PATH)


def __getattr__(name):
    from .util import make_stub
    if name.startswith("__"):
        raise AttributeError(name)
    obj = make_stub(name)
    globals()[name] = obj
    return obj
