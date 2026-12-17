"""Static scanner: files, directories, stdin text, or one authorized URL."""
import os
import re
import urllib.request
from dataclasses import dataclass, field, asdict

from .rules import RULES, LIBRARIES, SEVERITY_ORDER, redact

JS_EXTENSIONS = (".js", ".mjs", ".cjs", ".jsx", ".ts", ".tsx", ".map", ".json", ".html")


@dataclass
class Finding:
    rule: str
    title: str
    severity: str
    file: str
    line: int
    evidence: str
    redacted: str

    def to_dict(self):
        return asdict(self)


@dataclass
class ScanResult:
    files_scanned: int = 0
    findings: list = field(default_factory=list)
    endpoints: list = field(default_factory=list)

    @property
    def highest(self):
        if not self.findings:
            return "none"
        return min((f.severity for f in self.findings), key=lambda s: SEVERITY_ORDER[s])


ENDPOINT_RE = re.compile(r"""["'`]((?:/api/|/v\d+/|https?://[^\s"'`]+/api/)[A-Za-z0-9/_\-.{}$:]*)["'`]""")


def scan_text(text: str, filename: str) -> ScanResult:
    result = ScanResult(files_scanned=1)
    lines = text.splitlines()
    # line-offset index for match -> line number on minified single-line bundles
    offsets, pos = [], 0
    for ln in lines:
        offsets.append(pos)
        pos += len(ln) + 1

    def line_of(index):
        lo, hi = 0, len(offsets) - 1
        while lo <= hi:
            mid = (lo + hi) // 2
            if offsets[mid] <= index:
                lo = mid + 1
            else:
                hi = mid - 1
        return hi + 1

    for rule_id, title, severity, pattern, evidence, group in RULES:
        for m in pattern.finditer(text):
            secret = m.group(group) if group and m.lastindex and group <= m.lastindex else m.group(0)
            result.findings.append(Finding(
                rule=rule_id, title=title, severity=severity, file=filename,
                line=line_of(m.start()), evidence=evidence, redacted=redact(secret or m.group(0)),
            ))

    for name, pattern, note in LIBRARIES:
        for m in pattern.finditer(text):
            version = next((g for g in m.groups() if g), "unknown")
            result.findings.append(Finding(
                rule="BS-030", title=f"Library fingerprint: {name} {version}", severity="info",
                file=filename, line=line_of(m.start()), evidence=note, redacted=f"{name} {version}",
            ))

    seen = set()
    for m in ENDPOINT_RE.finditer(text):
        ep = m.group(1)
        if ep not in seen:
            seen.add(ep)
            result.endpoints.append(ep)

    result.findings.sort(key=lambda f: (SEVERITY_ORDER[f.severity], f.file, f.line, f.rule))
    return result


def collect_files(paths):
    files = []
    for p in paths:
        if os.path.isdir(p):
            for root, _dirs, names in os.walk(p):
                for n in sorted(names):
                    if n.lower().endswith(JS_EXTENSIONS):
                        files.append(os.path.join(root, n))
        elif os.path.isfile(p):
            files.append(p)
        else:
            raise FileNotFoundError(p)
    return files


def scan_paths(paths) -> ScanResult:
    total = ScanResult()
    for path in collect_files(paths):
        with open(path, "r", encoding="utf-8", errors="replace") as fh:
            r = scan_text(fh.read(), path)
        total.files_scanned += 1
        total.findings.extend(r.findings)
        for ep in r.endpoints:
            if ep not in total.endpoints:
                total.endpoints.append(ep)
    total.findings.sort(key=lambda f: (SEVERITY_ORDER[f.severity], f.file, f.line, f.rule))
    return total


def fetch_url(url: str, timeout=15) -> str:
    """Fetch ONE bundle URL the user owns / has written permission to test."""
    req = urllib.request.Request(url, headers={"User-Agent": "BundleSeeker/1.0 (authorized testing)"})
    with urllib.request.urlopen(req, timeout=timeout) as resp:  # noqa: S310 - user-supplied authorized URL
        return resp.read().decode("utf-8", errors="replace")
