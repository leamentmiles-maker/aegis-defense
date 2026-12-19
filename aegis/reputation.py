"""Reputation scoring for files and URLs."""
import json
import os
from urllib.parse import urlsplit

from .util import CLEAN, SUSPECT, THREAT, get_text, hash_file, normalize

LIVE_API = "https://urlhaus-api.abuse.ch/v1/url/"

BAD_EXT = {".exe", ".scr", ".pif", ".com", ".bat", ".cmd", ".vbs", ".js", ".jse",
           ".wsf", ".hta", ".ps1", ".msi", ".jar", ".lnk", ".iso", ".img", ".apk"}
DOUBLE_EXT = {".pdf.exe", ".jpg.exe", ".doc.exe", ".txt.exe", ".zip.exe",
              ".pdf.scr", ".jpg.scr", ".png.scr"}


class Reputation:
    def __init__(self, db, cfg=None):
        self.db = db
        self.cfg = cfg or {}
        self._host_blocklist = set()
        self._ip_blocklist = set()
        self._cert_blocklist = set()

    def refresh_blocklist(self):
        """Rebuild blocklists from vulns table (hosts, IPs, certs)."""
        hosts, ips, certs = set(), set(), set()
        try:
            rows = self.db.many("SELECT url FROM vulns")
            for r in rows:
                u = str(r["url"] or "")
                if u.startswith("url: "):
                    try:
                        h = urlsplit(u[5:]).hostname
                        if h:
                            hosts.add(h.lower())
                    except Exception:
                        pass
                elif u.startswith("domain: "):
                    hosts.add(u[8:].strip().lower())
                elif u.startswith("ip: "):
                    ips.add(u[4:].strip())
                elif u.startswith("cert: "):
                    certs.add(u[6:].strip().lower())
        except Exception:
            pass
        self._host_blocklist = hosts
        self._ip_blocklist = ips
        self._cert_blocklist = certs
        return len(hosts | ips | certs)

    def score(self, url):
        parts = urlsplit(url)
        host = parts.hostname or ""
        reasons = []
        score = 0
        if parts.scheme != "https":
            score += 10
            reasons.append("not https")
        if host.startswith("xn--"):
            score += 10
            reasons.append("punycode host")
        if host.count(".") > 3:
            score += 10
            reasons.append("deep subdomain chain")
        if len(url) > 100:
            score += 5
            reasons.append("long url")
        if "@" in url:
            score += 10
            reasons.append("credential obfuscation")
        if host and host.lower() in self._host_blocklist:
            score += 25
            reasons.append("host in live blocklist")
        if host and host in self._ip_blocklist:
            score += 25
            reasons.append("IP in live blocklist")
        if self.db.is_vuln("url: " + url):
            score += 40
            reasons.append("in local blocklist")
        return score, reasons, host

    def live_check(self, url):
        try:
            raw = get_text(LIVE_API + "?url=" + url, timeout=15)
            data = json.loads(raw.decode("utf-8", "replace"))
        except Exception:
            return []
        out = []
        if data.get("query_status") == "ok":
            out.append("urlhaus knows this url")
            for tag in (data.get("tags") or [])[:3]:
                out.append(f"tag: {tag}")
        return out

    def api_lookup(self, raw):
        try:
            raw = normalize(raw)
            req = get_text(LIVE_API + "?url=" + raw, timeout=15)
            j = json.loads(req.decode("utf-8", "replace"))
            if j.get("query_status") == "ok":
                return j.get("threat") or "malware", j.get("url_status") or ""
        except Exception:
            pass
        return None, ""

    def check_url(self, raw):
        url = normalize(raw)
        score, reasons, host = self.score(url)
        reasons += self.live_check(url)
        score += 18 * max(len(reasons) - 1, 0)

        threat, status = self.api_lookup(url)
        if threat:
            score += 40
            reasons.append(f"URLhaus lists it as {threat} ({status or 'listed'})")

        if score >= 60:
            verdict = THREAT
        elif score >= 30:
            verdict = SUSPECT
        else:
            verdict = CLEAN
        self.db.log("WARN" if verdict == THREAT else "INFO", "URL " + verdict,
                    f"{url} :: score {score}")
        return {"url": url, "host": host, "verdict": verdict, "score": score,
                "reasons": reasons}

    def classify_file(self, path, name=None):
        name = (name or os.path.basename(path)).lower()
        for ext in DOUBLE_EXT:
            if name.endswith(ext):
                return f"double extension ({ext})"
        ext = os.path.splitext(name)[1]
        if ext in BAD_EXT:
            return f"executable payload ({ext})"
        if name.startswith("~$"):
            return None
        return None

    def remember_file(self, path, label=""):
        try:
            sha = hash_file(path)
        except OSError:
            return None
        name = os.path.basename(path)
        self.db.remember_badfile(sha, name, label or self.classify_file(path, name) or "known bad")
        return sha

    def known_file(self, sha):
        row = self.db.known_badfile(sha)
        return row["label"] if row else None


def __getattr__(name):
    from .util import make_stub
    if name.startswith("__"):
        raise AttributeError(name)
    obj = make_stub(name)
    globals()[name] = obj
    return obj
