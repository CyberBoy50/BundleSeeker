# BundleSeeker

**JavaScript bundle security scanner — find the secrets, sinks and internal URLs your production bundle is shipping to every visitor.**

BundleSeeker is a zero-dependency Python CLI that statically scans JavaScript bundle files (local files/directories first, or one bundle URL you own) and reports, with numbered rules, severity, file + line and plain-language evidence:

- **Hardcoded secrets**: private keys, AWS/GitHub/OpenAI/Google/Slack/Stripe keys, JWTs, bearer tokens, generic `apiKey = "..."` assignments, credentials embedded in URLs
- **DOM-XSS / code-injection sinks**: `eval()`, `new Function()`, string timers, `innerHTML`, `document.write`
- **Recon leaks**: internal/staging hostnames, private IPs, debug/admin endpoint strings, sensitive TODO/FIXME notes, console leftovers
- **Source-map exposure** hints (`sourceMappingURL`) and **library version fingerprints** from banner comments (jQuery, AngularJS, Lodash, Moment, Bootstrap) with known-risk notes
- **API endpoint extraction** (`/api/...` paths) for authorized recon

**Redacted by default** — secret values are never printed in full, in text or JSON, so reports are safe to share with your team. Exit codes make it a CI gate (`--fail-on`).

> **AUTHORIZED USE ONLY** — scan only bundles you own or have written permission to test (your own site, your employer's, or an in-scope bug-bounty program). Endpoint lists are recon hints; verify scope before testing anything they point at.

## Upstream

BundleSeeker is an independent upgrade inspired by the public concept of **[g2hsec/bundleInspector](https://github.com/g2hsec/bundleInspector)** (MIT License, 17 stars when scanned 2026-12-17) — a static + dynamic JS-bundle scanner with crawling, rendering and dataflow. BundleSeeker keeps the "inspect the bundle before an attacker does" idea and rewrites it from scratch as a small, local-file-first, dependency-free Python tool that runs anywhere (Windows/Kali) with no Playwright and no network by default. Its safety upgrade: **reports redact secret values by default** (the upstream retains original credential values). **No upstream code is copied** — every rule, regex and report line here is original.

## Quick start (step by step)

You need: Python 3.10 or newer. Nothing else — no `pip install`, no API key, fully offline for local scans.

**Step 1 — Download the tool**

```bash
git clone https://github.com/CyberBoy50/BundleSeeker.git
cd BundleSeeker
```

**Step 2 — Check it runs**

```bash
python3 -m bundleseeker --version
```

You should see:

```
BundleSeeker 1.0.0
```

**Step 3 — Run the included example**

```bash
python3 -m bundleseeker scan examples/sample-bundle.js
```

You should see (first lines; exit code 1 because critical findings exist — that is the CI gate working):

```
BundleSeeker v1.0.0 — JS Bundle Security Report
AUTHORIZED USE ONLY: scan only bundles you own or have written permission to test.

Files scanned:      1
Total findings:     12
Highest severity:   critical
API endpoints seen: 3
```

The sample plants fake issues on purpose: a Stripe live key and AWS key (critical, values shown redacted like `sk_l***34 (28 chars)`), an `eval()` sink, a staging internal URL, a private IP, a source-map reference, and jQuery 1.12.4 fingerprinted from its banner.

**Step 4 — Scan your own bundle or build folder**

```bash
python3 -m bundleseeker scan dist/
python3 -m bundleseeker scan main.bundle.js --format json
```

**Step 5 — Use it as a CI gate**

```bash
python3 -m bundleseeker scan dist/ --fail-on high
echo $?
```

Exit `1` means a finding at/above the chosen severity exists (build should fail); `0` means clean at that level; `2` means a usage/file error. `--fail-on none` always exits 0 (report only).

**Step 6 — (Optional) Scan one bundle URL you own**

```bash
python3 -m bundleseeker url https://your-own-site.example/assets/main.js
```

Only for sites you own or have written permission to test.

## Usage

```
python3 -m bundleseeker scan <file-or-dir> [...] [--format text|json] [--fail-on critical|high|medium|low|info|none]
python3 -m bundleseeker url <bundle-url> [--format text|json] [--fail-on ...]
python3 -m bundleseeker rules
python3 -m bundleseeker --version
```

Directories are scanned recursively for `.js .mjs .cjs .jsx .ts .tsx .map .json .html` files.

## Rules

23 numbered rules (BS-001 … BS-022 plus BS-030 library fingerprints). Run `python3 -m bundleseeker rules` for the full list with severities and evidence text. Highlights: BS-001 private keys, BS-002–BS-009 cloud/provider secrets, BS-010/BS-011 internal hosts & private IPs, BS-012 source maps, BS-013–BS-017 injection sinks, BS-018/BS-019 debug leftovers, BS-020 debug/admin endpoints, BS-021/BS-022 bearer & URL credentials, BS-030 library banners.

## Tests

```bash
python3 -m unittest discover -s tests
```

11 tests, all passing — including a guarantee test that planted secret values never appear in full in either report format.

## Honest limits

- **Static scan only.** No crawling, rendering, dataflow or reachability analysis — a sink finding means "this dangerous function exists", not "user input provably reaches it". Verify manually before reporting.
- **Minified bundles** put everything on one line; line numbers stay correct but context is thin. Source maps (if you have them legitimately) make manual review easier.
- **Pattern-based secrets**: obfuscated, split or encoded secrets (base64 chunks, string concatenation) can evade rules, and look-alike strings can false-positive. Treat findings as leads.
- **Library fingerprints** only fire when a version banner survives bundling; absence proves nothing.
- The `url` command fetches exactly one URL and does not crawl a site.

## License

MIT — see [LICENSE](LICENSE). Built by [CyberBoy50](https://github.com/CyberBoy50).
