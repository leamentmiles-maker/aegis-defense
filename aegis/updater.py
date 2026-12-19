"""Self-update engine: check, download, verify, atomic swap, rollback.

Manifest example (per-file):

{
  "version": "0.2.1",
  "published": 1730000000,
  "notes": "Faster scans, new feeds",
  "files": [
    {"path": "aegis/engine.py",
     "url": "https://example.com/files/engine.py",
     "sha256": "<hex>"}
  ]
}

Or ZIP form:

{
  "version": "0.2.1",
  "zip_url": "https://example.com/aegis-0.2.1.zip",
  "zip_sha256": "<hex>",
  "notes": "..."
}

The ZIP must contain an `aegis/` package (optionally with `run.py`).
Files are validated with py_compile before swap; a timestamped backup of
the previous install is kept for rollback.
"""
import hashlib
import json
import os
import py_compile
import shutil
import time
import zipfile
from pathlib import Path

from .util import APP, BASE, VERSION, get_text, now, ui_log

UPDATE_STATE = BASE / "update_state.json"
BACKUP_DIR = BASE / "backups"
STAGING_DIR = BASE / "staging"
CHANNELS = ("stable", "beta")


def version_tuple(v):
    try:
        parts = []
        for p in str(v).strip().lstrip("vV").split("."):
            num = ""
            for ch in p:
                if ch.isdigit():
                    num += ch
                else:
                    break
            parts.append(int(num) if num else 0)
        while len(parts) < 3:
            parts.append(0)
        return tuple(parts[:3])
    except Exception:
        return (0, 0, 0)


def load_state():
    try:
        if UPDATE_STATE.exists():
            data = json.loads(UPDATE_STATE.read_text())
            if isinstance(data, dict):
                return data
    except Exception:
        pass
    return {"last_check": 0, "last_update": 0, "installed_version": VERSION,
            "backups": [], "channel": "stable"}


def save_state(state):
    try:
        UPDATE_STATE.parent.mkdir(parents=True, exist_ok=True)
        tmp = UPDATE_STATE.with_suffix(".tmp")
        tmp.write_text(json.dumps(state, indent=2))
        os.replace(tmp, UPDATE_STATE)
    except Exception as e:
        ui_log(f"save_state failed: {e}")


def fetch_manifest(url, channel="stable"):
    if not url:
        raise ValueError("no manifest URL configured")
    raw = get_text(url, timeout=30)
    data = json.loads(raw.decode("utf-8", "replace"))
    if not isinstance(data, dict):
        raise ValueError("manifest is not a JSON object")
    if "channels" in data and isinstance(data["channels"], dict):
        ch = data["channels"].get(channel) or data["channels"].get("stable")
        if ch is None:
            raise ValueError(f"channel {channel!r} missing in manifest")
        data = ch
    return data


def check_for_update(url, channel="stable"):
    manifest = fetch_manifest(url, channel)
    remote_ver = manifest.get("version") or "0.0.0"
    remote_t = version_tuple(remote_ver)
    cur_t = version_tuple(VERSION)
    newer = remote_t > cur_t
    return {
        "current": VERSION,
        "remote": remote_ver,
        "newer": newer,
        "published": manifest.get("published", 0),
        "notes": manifest.get("notes", ""),
        "files": manifest.get("files", []),
        "zip_url": manifest.get("zip_url"),
        "zip_sha256": manifest.get("zip_sha256"),
        "min_version": manifest.get("min_version", "0.0.0"),
        "manifest": manifest,
    }


def _download(url, dest, timeout=120):
    data = get_text(url, timeout=timeout)
    dest = Path(dest)
    dest.parent.mkdir(parents=True, exist_ok=True)
    dest.write_bytes(data)
    return hashlib.sha256(data).hexdigest()


def _stage_files(files):
    STAGING_DIR.mkdir(parents=True, exist_ok=True)
    staged = []
    for entry in files:
        rel = entry.get("path") or ""
        url = entry.get("url") or ""
        want = (entry.get("sha256") or "").lower()
        if not rel or not url:
            raise ValueError(f"bad file entry: {entry!r}")
        rel = rel.replace("\\", "/").lstrip("/")
        if ".." in Path(rel).parts:
            raise ValueError(f"unsafe path: {rel}")
        target = STAGING_DIR / rel
        got = _download(url, target)
        if want and got.lower() != want:
            raise ValueError(f"sha256 mismatch for {rel}: got {got}, want {want}")
        staged.append(rel)
    return staged


def _stage_zip(zip_url, zip_sha256):
    STAGING_DIR.mkdir(parents=True, exist_ok=True)
    zpath = STAGING_DIR / "_download.zip"
    got = _download(zip_url, zpath, timeout=180)
    if zip_sha256 and got.lower() != zip_sha256.lower():
        raise ValueError("zip sha256 mismatch")
    with zipfile.ZipFile(zpath) as zf:
        for info in zf.infolist():
            name = info.filename
            if name.endswith("/"):
                continue
            parts = Path(name).parts
            if ".." in parts or name.startswith("/"):
                raise ValueError(f"unsafe zip entry: {name}")
            target = STAGING_DIR / name
            target.parent.mkdir(parents=True, exist_ok=True)
            with zf.open(info) as src, open(target, "wb") as dst:
                shutil.copyfileobj(src, dst)
    try:
        os.remove(zpath)
    except OSError:
        pass
    return STAGING_DIR


def _find_stage_root():
    candidates = [STAGING_DIR]
    try:
        for child in STAGING_DIR.iterdir():
            if child.is_dir():
                candidates.append(child)
    except OSError:
        pass
    for c in candidates:
        if (c / "aegis").is_dir() and (c / "aegis" / "__init__.py").is_file():
            return c
    return None


def _validate_stage(stage_root):
    pkg = stage_root / "aegis"
    if not pkg.is_dir():
        raise ValueError("stage missing aegis/ package")
    if not (pkg / "__init__.py").is_file():
        raise ValueError("stage missing aegis/__init__.py")
    for py in pkg.rglob("*.py"):
        try:
            py_compile.compile(str(py), doraise=True)
        except py_compile.PyCompileError as e:
            raise ValueError(f"compile failed: {py}: {e}")
    rp = stage_root / "run.py"
    if rp.is_file():
        try:
            py_compile.compile(str(rp), doraise=True)
        except py_compile.PyCompileError as e:
            raise ValueError(f"compile failed: {rp}: {e}")
    return True


def _project_dir():
    import aegis as _pkg
    return Path(_pkg.__file__).resolve().parent.parent


def _backup_current(project_dir):
    BACKUP_DIR.mkdir(parents=True, exist_ok=True)
    ts = time.strftime("%Y%m%d-%H%M%S")
    dest = BACKUP_DIR / f"aegis-{VERSION}-{ts}"
    dest.mkdir(parents=True, exist_ok=True)
    shutil.copytree(project_dir / "aegis", dest / "aegis",
                    ignore=shutil.ignore_patterns("__pycache__", "*.pyc"))
    if (project_dir / "run.py").is_file():
        shutil.copy2(project_dir / "run.py", dest / "run.py")
    return dest


def _apply_stage(stage_root, project_dir):
    backup = _backup_current(project_dir)
    live_pkg = project_dir / "aegis"
    new_pkg = stage_root / "aegis"

    tmp_old = project_dir / f".aegis-old-{int(time.time())}"
    if live_pkg.exists():
        os.replace(live_pkg, tmp_old)
    try:
        shutil.copytree(new_pkg, live_pkg,
                        ignore=shutil.ignore_patterns("__pycache__", "*.pyc"))
        new_run = stage_root / "run.py"
        if new_run.is_file():
            shutil.copy2(new_run, project_dir / "run.py")
        shutil.rmtree(tmp_old, ignore_errors=True)
    except Exception as e:
        if live_pkg.exists():
            shutil.rmtree(live_pkg, ignore_errors=True)
        if tmp_old.exists():
            os.replace(tmp_old, live_pkg)
        raise RuntimeError(f"apply failed, rolled back: {e}")
    return backup


def perform_update(url, channel="stable", progress=None):
    info = check_for_update(url, channel)
    if not info["newer"]:
        return {"ok": True, "up_to_date": True,
                "current": VERSION, "remote": info["remote"]}
    manifest = info["manifest"]

    if STAGING_DIR.exists():
        shutil.rmtree(STAGING_DIR, ignore_errors=True)
    STAGING_DIR.mkdir(parents=True, exist_ok=True)

    if manifest.get("zip_url"):
        if progress:
            progress("Downloading package…")
        _stage_zip(manifest["zip_url"], manifest.get("zip_sha256", ""))
    else:
        files = manifest.get("files") or []
        if not files:
            raise ValueError("manifest has neither zip_url nor files")
        if progress:
            progress(f"Downloading {len(files)} file(s)…")
        _stage_files(files)

    stage_root = _find_stage_root()
    if stage_root is None:
        raise ValueError("staged update missing aegis package")
    if progress:
        progress("Validating…")
    _validate_stage(stage_root)

    project_dir = _project_dir()
    if progress:
        progress("Installing…")
    backup = _apply_stage(stage_root, project_dir)

    state = load_state()
    state["last_update"] = now()
    state["installed_version"] = info["remote"]
    backups = (state.get("backups") or [])[-10:]
    backups.append({"path": str(backup), "version": VERSION, "ts": now()})
    state["backups"] = backups
    state["channel"] = channel
    save_state(state)
    ui_log(f"self-update applied {VERSION} -> {info['remote']} (backup {backup})")
    return {"ok": True, "updated": True, "from": VERSION, "to": info["remote"],
            "backup": str(backup), "notes": info.get("notes", "")}


def rollback(backup_path=None):
    state = load_state()
    backups = state.get("backups") or []
    if backup_path is None:
        if not backups:
            raise ValueError("no backups recorded")
        backup_path = backups[-1]["path"]
    backup = Path(backup_path)
    if not backup.is_dir():
        raise ValueError(f"backup not found: {backup}")
    project_dir = _project_dir()
    live_pkg = project_dir / "aegis"
    old_pkg = backup / "aegis"
    if not old_pkg.is_dir():
        raise ValueError("backup missing aegis/ directory")
    tmp_old = project_dir / f".aegis-pre-rollback-{int(time.time())}"
    if live_pkg.exists():
        os.replace(live_pkg, tmp_old)
    try:
        shutil.copytree(old_pkg, live_pkg,
                        ignore=shutil.ignore_patterns("__pycache__", "*.pyc"))
        run_b = backup / "run.py"
        if run_b.is_file():
            shutil.copy2(run_b, project_dir / "run.py")
        shutil.rmtree(tmp_old, ignore_errors=True)
    except Exception:
        if live_pkg.exists():
            shutil.rmtree(live_pkg, ignore_errors=True)
        if tmp_old.exists():
            os.replace(tmp_old, live_pkg)
        raise
    ui_log(f"rollback applied from {backup}")
    return {"ok": True, "restored_from": str(backup)}


def list_backups():
    state = load_state()
    return list(state.get("backups") or [])


def __getattr__(name):
    from .util import make_stub
    if name.startswith("__"):
        raise AttributeError(name)
    obj = make_stub(name)
    globals()[name] = obj
    return obj
