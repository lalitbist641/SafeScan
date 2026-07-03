# SafeScan

A malware/phishing analysis platform with multi-user accounts, real static-analysis
forensics, an analytics dashboard, and dual-mode (Normal/Analyst) reports — all running
on local heuristics with no external API keys required.

## Run locally

```
npm install
npm start
```

Open http://localhost:3000 — you'll be redirected to create an account, then land on the scanner.

## Deploying publicly

See [DEPLOYMENT.md](DEPLOYMENT.md) for a step-by-step VPS deployment guide (systemd
service, nginx reverse proxy, HTTPS via Let's Encrypt, firewall).

## Features

**Scanning**
- URL/link analysis (IP-literal hosts, punycode, typosquatting, URL shorteners, suspicious TLDs, phishing keywords)
- File/attachment analysis: dangerous extensions, double-extension masquerading, magic-byte/extension mismatch, macro-enabled Office files, real PE structure parsing (sections, entropy, import table, embedded-signature presence)
- Email sender verification (display-name spoofing, domain typosquatting, urgency language)
- 0–100 risk scoring with Safe / Low Risk / Suspicious / Malicious verdicts, MITRE ATT&CK technique mapping with real reference detail (description/detection/mitigation)

**Reporting**
- Normal view: plain-language verdict, "what to do now" checklist, one-click actions (delete guidance, report phishing, open in VirusTotal)
- Analyst view: severity-scored detections, risk summary, IOC table, imported-API table, evidence-only "technical capabilities" (never a behavioral claim — nothing here is executed or observed, only what static analysis actually found), three-tier action plan
- Downloadable PDF report mirroring the Analyst view, and JSON/shareable-summary export

**Accounts & dashboard**
- Multi-user accounts (scrypt-hashed passwords) with strictly per-user scan history and dashboard — no shared/global data between accounts
- Real-time analytics dashboard (Socket.IO live counter, trend chart, verdict breakdown, top malicious domains, MITRE heatmap, severity matrix, CSV/PDF export)

**Honesty by design**
- No fabricated threat intelligence: VirusTotal/AbuseIPDB/URLhaus/sandbox/YARA are explicitly labeled "Not connected" rather than simulated
- Every forensic claim (hashes, entropy, PE structure, imports, signature presence) is computed from the actual file, not invented

## Testing

```
npm test
```

Runs the full unit + integration suite (`node:test`, no extra dependencies) — analyzer
correctness, PE parsing, per-user data isolation, and auth enforcement.

## Security

Rate limiting on auth and scan endpoints, `helmet` security headers with a CSP scoped to
what the app actually loads, `httpOnly`/`sameSite=lax` session cookies (`secure` in
production), and a data directory that never gets committed to git (see `.gitignore`).
