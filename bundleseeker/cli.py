"""BundleSeeker CLI. AUTHORIZED USE ONLY: scan bundles you own or may test."""
import argparse
import json
import sys

from . import __version__
from .rules import RULES, LIBRARIES, SEVERITY_ORDER
from .scanner import scan_paths, scan_text, fetch_url

FAIL_LEVELS = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4, "none": 99}


def render_text(result) -> str:
    out = [f"BundleSeeker v{__version__} — JS Bundle Security Report",
           "AUTHORIZED USE ONLY: scan only bundles you own or have written permission to test.",
           "",
           f"Files scanned:      {result.files_scanned}",
           f"Total findings:     {len(result.findings)}",
           f"Highest severity:   {result.highest}",
           f"API endpoints seen: {len(result.endpoints)}",
           ""]
    if result.endpoints:
        out.append("Endpoints (recon, verify scope before testing any of them):")
        out += [f"  {ep}" for ep in result.endpoints[:50]]
        out.append("")
    for f in result.findings:
        out.append(f"[{f.severity.upper()}] {f.rule} {f.title}")
        out.append(f"  {f.file}:{f.line}  value: {f.redacted}")
        out.append(f"  {f.evidence}")
    if not result.findings:
        out.append("No findings. Static scan only — absence of findings is not proof of safety.")
    return "\n".join(out)


def render_json(result) -> str:
    return json.dumps({
        "tool": "BundleSeeker", "version": __version__,
        "files_scanned": result.files_scanned,
        "highest_severity": result.highest,
        "endpoints": result.endpoints,
        "findings": [f.to_dict() for f in result.findings],
    }, indent=2)


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(prog="bundleseeker",
        description="Scan JavaScript bundles for secrets, sinks and leaks. AUTHORIZED USE ONLY.")
    parser.add_argument("--version", action="version", version=f"BundleSeeker {__version__}")
    sub = parser.add_subparsers(dest="command")

    p_scan = sub.add_parser("scan", help="scan bundle files or directories")
    p_scan.add_argument("paths", nargs="+", help="JS files or directories")
    p_scan.add_argument("--format", choices=["text", "json"], default="text")
    p_scan.add_argument("--fail-on", choices=list(FAIL_LEVELS), default="high",
                        help="exit 1 if a finding at/above this severity exists (CI gate, default high)")

    p_url = sub.add_parser("url", help="fetch and scan ONE bundle URL you own / may test")
    p_url.add_argument("url")
    p_url.add_argument("--format", choices=["text", "json"], default="text")
    p_url.add_argument("--fail-on", choices=list(FAIL_LEVELS), default="high")

    sub.add_parser("rules", help="list all detection rules")

    args = parser.parse_args(argv)
    if args.command == "rules":
        for rid, title, sev, _p, ev, _g in RULES:
            print(f"{rid} [{sev}] {title} — {ev}")
        print(f"BS-030 [info] Library fingerprint — banner versions for: "
              + ", ".join(n for n, _p, _note in LIBRARIES))
        return 0
    if args.command in ("scan", "url"):
        try:
            result = scan_paths(args.paths) if args.command == "scan" else scan_text(fetch_url(args.url), args.url)
        except FileNotFoundError as e:
            print(f"error: no such file or directory: {e}", file=sys.stderr)
            return 2
        except Exception as e:  # network errors etc.
            print(f"error: {e}", file=sys.stderr)
            return 2
        print(render_json(result) if args.format == "json" else render_text(result))
        if args.fail_on == "none":
            return 0
        worst = SEVERITY_ORDER.get(result.highest, 99)
        return 1 if worst <= FAIL_LEVELS[args.fail_on] else 0
    parser.print_help()
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
