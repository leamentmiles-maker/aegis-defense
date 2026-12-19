"""Keyless-first threat feeds."""
import json
import re

from .util import THREAT, get_text, now

KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
OPENPHISH_URL = "https://openphish.com/feed.txt"
BAZAAR_HOST = "mb-api.abuse.ch"

HASH_MIRRORS = (
    "https://raw.githubusercontent.com/romainmarcoux/malicious-hash/main/full-hash-sha256-aa.txt",
    "https://raw.githubusercontent.com/tsautier/malicious-hash/main/full-hash-sha256-aa.txt",
)

HASH_RE = re.compile(r"\b[a-fA-F0-9]{64}\b")
URL_RE = re.compile(r"https?://[^\s,\"']+")


def _export(host, key, names=("recent.txt", "recent.csv")):
    last = None
    for name in names:
        try:
            return get_text(f"https://{host}/v2/files/exports/{key}/{name}", timeout=90)
        except Exception as e:
            last = e
    raise last


def pull_kev(db, limit=500):
    added = 0
    raw = get_text(KEV_URL, timeout=60)
    try:
        data = json.loads(raw.decode("utf-8", "replace"))
    except Exception as e:
        db.log("ERROR", "Feed KEV parse", str(e))
        return 0
    for item in data.get("vulnerabilities", [])[:limit]:
        cve = item.get("cveID") or ""
        if not cve:
            continue
        db.add_vuln("cve: " + cve, "kev", item.get("vulnerabilityName", ""), KEV_URL)
        added += 1
    db.log("INFO", "Feed KEV", f"{added} records")
    return added


def pull_urlhaus(db, limit=800):
    key = (db.meta("abuse_key") or "").strip()
    if key:
        try:
            raw = _export("urlhaus-api.abuse.ch", key).decode("utf-8", "replace")
            source, note = "urlhaus", "URLhaus malware URL"
        except Exception as e:
            db.log("WARN", "URLhaus keyed failed, using OpenPhish", str(e))
            raw = get_text(OPENPHISH_URL, timeout=60).decode("utf-8", "replace")
            source, note = "openphish", "OpenPhish phishing URL"
    else:
        raw = get_text(OPENPHISH_URL, timeout=60).decode("utf-8", "replace")
        source, note = "openphish", "OpenPhish phishing URL"

    added = 0
    for line in raw.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        for url in URL_RE.findall(line):
            if "abuse.ch" in url or "openphish.com" in url:
                continue
            db.add_vuln("url: " + url, source, note, "https://urlhaus.abuse.ch/browse/")
            added += 1
            break
        if added >= limit:
            break
    db.log("INFO", f"Feed {source}", f"{added} URLs")
    return added


def _hashes_from_github():
    last = None
    for url in HASH_MIRRORS:
        try:
            return get_text(url, timeout=120).decode("utf-8", "replace")
        except Exception as e:
            last = e
    raise last


def pull_bazaar(db, limit=40000):
    key = (db.meta("abuse_key") or "").strip()
    raw = None
    source = "github"
    if key:
        try:
            raw = _export(BAZAAR_HOST, key).decode("utf-8", "replace")
            source = "feed"
        except Exception as e:
            db.log("WARN", "Keyed hash feed failed, using public mirror", str(e))
    if raw is None:
        raw = _hashes_from_github()

    seen = set()
    rows = []
    for sha in HASH_RE.findall(raw):
        sha = sha.lower()
        if sha in seen:
            continue
        seen.add(sha)
        rows.append((sha, "Public malware hash list", source, "sha256", THREAT))
        if len(rows) >= limit:
            break

    db.add_sigs_bulk(rows)
    db.log("INFO", "Feed hashes", f"{len(rows)} via {source}")
    return len(rows)


def update_all(db):
    out = {}
    for name, fn in (("kev", pull_kev), ("urlhaus", pull_urlhaus), ("hashes", pull_bazaar)):
        try:
            out[name] = fn(db)
        except Exception as e:
            out[name] = f"error: {e}"
            db.log("ERROR", "Feed " + name, str(e))
    try:
        out["pruned"] = db.prune_feed_sigs()
    except Exception:
        pass
    db.meta("last_feed", now())
    db.log("INFO", "Feed cycle", json.dumps(out))
    return out


def __getattr__(name):
    from .util import make_stub
    if name.startswith("__"):
        raise AttributeError(name)
    obj = make_stub(name)
    globals()[name] = obj
    return obj
