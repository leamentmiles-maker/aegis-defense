"""Privilege and filesystem helpers."""
import os
import shutil
import subprocess
from pathlib import Path


def which(name):
    return shutil.which(name)


def needs_elevation(path):
    p = Path(path)
    while not p.exists() and p != p.parent:
        p = p.parent
    return not os.access(str(p), os.W_OK)


def _run(cmd, data=None):
    return subprocess.run(cmd, input=data, capture_output=True)


def sudo_write(path, data, password=None):
    if os.geteuid() == 0:
        with open(path, "wb") as fh:
            fh.write(data)
        return True, "root write"
    if password and which("sudo"):
        p = _run(["sudo", "-S", "tee", path], data)
        p2 = _run(["sudo", "-S", "chmod", "644", path], (password + "\n").encode())
        if p.returncode == 0:
            return True, "sudo"
        return False, p.stderr.decode("utf-8", "replace").strip()
    if which("pkexec"):
        p = _run(["pkexec", "tee", path], data)
        if p.returncode == 0:
            return True, "pkexec"
        return False, p.stderr.decode("utf-8", "replace").strip()
    return False, "no sudo or pkexec available"


def sudo_mkdir(path):
    if os.geteuid() == 0:
        os.makedirs(path, exist_ok=True)
        return True
    for cmd in (["sudo", "-n", "mkdir", "-p", path], ["pkexec", "mkdir", "-p", path]):
        if which(cmd[0]) and _run(cmd).returncode == 0:
            return True
    return False


def have_sudo():
    return bool(which("sudo") or which("pkexec")) or os.geteuid() == 0


def shutil_which(name):
    return shutil.which(name)


def __getattr__(name):
    from .util import make_stub
    if name.startswith("__"):
        raise AttributeError(name)
    obj = make_stub(name)
    globals()[name] = obj
    return obj
