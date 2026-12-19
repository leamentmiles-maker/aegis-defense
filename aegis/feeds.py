"""Keyless-first threat feeds (expanded sources)."""
import json
import re

from .util import THREAT, get_text, now, post_json

KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
OPENPHISH_URL = "https://openphish.com/feed.txt"
BAZAAR_HOST = "mb-api.abuse.ch"
FEODO_URL = "https://feodotracker.abuse.ch/downloads/ipblocklist.txt"
SSLBL_URL = "https://sslbl.abuse.ch/blacklist/sslblacklist.csv"
THREATFOX_API = "https://threatfox-api.abuse.ch/api/v1/"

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


def pull_feodo(db, limit=5000):
    """Feodo Tracker botnet C2 IP blocklist (keyless)."""
    raw = get_text(FEODO_URL, timeout=60).decode("utf-8", "replace")
    added = 0
    for line in raw.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        ip = line.split()[0]
        if not ip:
            continue
        if "." not in ip and ":" not in ip:
            continue
        db.add_vuln("ip: " + ip, "feodo", "Feodo C2 IP",
                    "https://feodotracker.abuse.ch/browse/")
        added += 1
        if added >= limit:
            break
    db.log("INFO", "Feed feodo", f"{added} C2 IPs")
    return added


def pull_sslbl(db, limit=5000):
    """SSLBL malicious TLS certificate SHA1s (keyless CSV)."""
    raw = get_text(SSLBL_URL, timeout=60).decode("utf-8", "replace")
    added = 0
    for line in raw.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split(",")
        if len(parts) < 2:
            continue
        sha1 = parts[1].strip().lower()
        if len(sha1) != 40:
            continue
        reason = parts[2].strip() if len(parts) > 2 else "SSL blacklist"
        db.add_vuln("cert: " + sha1, "sslbl", reason,
                    "https://sslbl.abuse.ch/blacklist/")
        added += 1
        if added >= limit:
            break
    db.log("INFO", "Feed sslbl", f"{added} bad certs")
    return added


def pull_threatfox(db, limit=2000):
    """ThreatFox IOC API (keyless POST) for the last 1 day."""
    try:
        data = post_json(THREATFOX_API, {"query": "get_iocs", "days": 1}, timeout=60)
    except Exception as e:
        db.log("WARN", "ThreatFox failed", str(e))
        return 0
    iocs = data.get("data") or []
    added = 0
    for ioc in iocs:
        if added >= limit:
            break
        t = (ioc.get("ioc_type") or "").lower()
        v = ioc.get("ioc") or ""
        if not v:
            continue
        note = ioc.get("malware_printable") or "ThreatFox IOC"
        ref = ioc.get("reference") or "https://threatfox.abuse.ch/browse/"
        if t == "url":
            db.add_vuln("url: " + v, "threatfox", note, ref)
        elif t == "domain":
            db.add_vuln("domain: " + v, "threatfox", note, ref)
        elif t == "ip:port":
            db.add_vuln("ip: " + v, "threatfox", note, ref)
        elif t == "sha256_hash":
            db.add_sig("ThreatFox IOC", v.lower(), "sha256", "threatfox", THREAT)
        else:
            continue
        added += 1
    db.log("INFO", "Feed threatfox", f"{added} IOCs")
    return added


def update_all(db):
    out = {}
    for name, fn in (
        ("kev", pull_kev),
        ("urlhaus", pull_urlhaus),
        ("hashes", pull_bazaar),
        ("feodo", pull_feodo),
        ("sslbl", pull_sslbl),
        ("threatfox", pull_threatfox),
    ):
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
