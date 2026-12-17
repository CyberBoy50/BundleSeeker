"""Numbered detection rules for BundleSeeker. Original code, stdlib only."""
import re

# (id, title, severity, regex, evidence, redact_group)
# redact_group: group index whose value must never be printed in full (0 = whole match)
RULES = [
    ("BS-001", "Private key block", "critical",
     re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |PGP )?PRIVATE KEY-----"),
     "A private key header is embedded in client-side JavaScript. Anyone who downloads the bundle owns the key.", 0),
    ("BS-002", "AWS access key id", "critical",
     re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
     "AWS access key id pattern in the bundle; pair it with a secret key and the account is exposed.", 0),
    ("BS-003", "GitHub token", "critical",
     re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36,}\b|\bgithub_pat_[A-Za-z0-9_]{20,}\b"),
     "GitHub personal/OAuth token pattern shipped to the browser.", 0),
    ("BS-004", "OpenAI-style API key", "critical",
     re.compile(r"\bsk-(?:proj-)?[A-Za-z0-9_-]{20,}\b"),
     "OpenAI-style secret key (sk-...) in client code; browser keys can be copied and billed to you.", 0),
    ("BS-005", "Google API key", "high",
     re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b"),
     "Google API key pattern; check it is restricted by referrer/API, otherwise quota theft is trivial.", 0),
    ("BS-006", "Slack token", "critical",
     re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b"),
     "Slack token pattern in the bundle.", 0),
    ("BS-007", "Stripe live secret key", "critical",
     re.compile(r"\b[sr]k_live_[A-Za-z0-9]{16,}\b"),
     "Stripe LIVE secret/restricted key in client code — publishable keys (pk_live_) belong in browsers, secret keys never do.", 0),
    ("BS-008", "JWT token", "high",
     re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b"),
     "Hardcoded JSON Web Token; if it is a real session/service token it works for whoever copies it until expiry.", 0),
    ("BS-009", "Generic secret assignment", "high",
     re.compile(r"""(?i)\b(?:api[_-]?key|secret|password|passwd|auth[_-]?token|access[_-]?token|client[_-]?secret)\b\s*[:=]\s*["']([^"']{8,})["']"""),
     "A secret-looking variable is assigned a literal string value in the bundle.", 1),
    ("BS-010", "Internal / staging URL", "medium",
     re.compile(r"https?://[A-Za-z0-9.-]*(?:internal|staging|stage|dev|test|corp|local|intranet)[A-Za-z0-9.-]*\.[A-Za-z]{2,}(?::\d+)?(?:/[^\s\"'`)\\]*)?"),
     "Internal or staging hostname leaked in production JavaScript — useful recon for an attacker.", 0),
    ("BS-011", "Private IP address", "medium",
     re.compile(r"\b(?:10\.\d{1,3}\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3}|172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3})(?::\d+)?\b"),
     "Private (RFC1918) IP address hardcoded in the bundle.", 0),
    ("BS-012", "Source map reference", "medium",
     re.compile(r"//#\s*sourceMappingURL=(\S+)"),
     "Bundle references a source map; if the .map file is publicly served, your original source is downloadable.", 1),
    ("BS-013", "eval() sink", "high",
     re.compile(r"\beval\s*\("),
     "eval() executes strings as code — a classic DOM-XSS / code-injection sink if any input reaches it.", 0),
    ("BS-014", "innerHTML sink", "medium",
     re.compile(r"\.innerHTML\s*\+?="),
     "Assignment to innerHTML; unsafe if the value contains user-controlled data (DOM XSS).", 0),
    ("BS-015", "document.write sink", "medium",
     re.compile(r"\bdocument\.write(?:ln)?\s*\("),
     "document.write is a legacy injection sink and blocks parsing.", 0),
    ("BS-016", "new Function() sink", "high",
     re.compile(r"\bnew\s+Function\s*\("),
     "new Function() compiles strings into code, same risk class as eval().", 0),
    ("BS-017", "setTimeout/setInterval with string", "medium",
     re.compile(r"\bset(?:Timeout|Interval)\s*\(\s*[\"']"),
     "Timer called with a string argument is evaluated like eval().", 0),
    ("BS-018", "Debug console leftover", "low",
     re.compile(r"\bconsole\.(?:log|debug|trace)\s*\("),
     "console logging left in production bundle; can leak data and hints at debug code paths.", 0),
    ("BS-019", "Sensitive TODO/FIXME", "low",
     re.compile(r"(?i)\b(?:TODO|FIXME|XXX|HACK)\b[^\n]{0,120}?(?:password|secret|token|auth|security|vulnerab|bypass|admin|backdoor)[^\n]{0,60}"),
     "Developer note mentioning security-sensitive work left in shipped code.", 0),
    ("BS-020", "Debug / admin endpoint string", "medium",
     re.compile(r"""["'`](/[A-Za-z0-9/_-]*(?:debug|admin|internal|actuator|phpinfo|wp-admin|graphql-playground)[A-Za-z0-9/_-]*)["'`]"""),
     "Path string pointing at a debug/admin-style endpoint inside the bundle.", 1),
    ("BS-021", "Bearer token literal", "high",
     re.compile(r"""(?i)\bBearer\s+([A-Za-z0-9._-]{16,})"""),
     "Hardcoded Authorization Bearer token value.", 1),
    ("BS-022", "Basic-auth credentials in URL", "high",
     re.compile(r"https?://[^/\s\"':@]+:([^/\s\"'@]{3,})@"),
     "URL contains embedded username:password credentials.", 1),
]

# Library banner fingerprints: (name, regex capturing version, note)
LIBRARIES = [
    ("jQuery", re.compile(r"jQuery(?: JavaScript Library)? v(\d+\.\d+\.\d+)"),
     "jQuery older than 3.5.0 has known XSS issues (CVE-2020-11022/11023); 1.x/2.x are long EOL."),
    ("AngularJS", re.compile(r"AngularJS v(\d+\.\d+\.\d+)"),
     "AngularJS 1.x reached end-of-life in 2021 and receives no security fixes."),
    ("Lodash", re.compile(r"lodash[^\n]{0,40}?(\d+\.\d+\.\d+)"),
     "Lodash older than 4.17.21 has prototype-pollution / ReDoS advisories."),
    ("Moment.js", re.compile(r"moment\.js[^\n]{0,40}?(\d+\.\d+\.\d+)|version\s*:\s*[\"'](\d+\.\d+\.\d+)[\"'][^\n]{0,30}moment", re.I),
     "Moment.js is in maintenance mode; older versions had ReDoS (CVE-2022-31129)."),
    ("Bootstrap", re.compile(r"Bootstrap v(\d+\.\d+\.\d+)"),
     "Bootstrap 3.x / early 4.x have known XSS advisories; check the version against current releases."),
]

SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}


def redact(value: str) -> str:
    """Never print a full secret: keep a short prefix/suffix only."""
    value = value.strip()
    if len(value) <= 8:
        return value[:2] + "***"
    return value[:4] + "***" + value[-2:] + f" ({len(value)} chars)"
