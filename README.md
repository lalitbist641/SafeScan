# SafeScan (Phase 1)

Local, heuristic-based malware/phishing analysis tool. Scans URLs, files, and email senders entirely offline — no external API keys required.

## Run

```
npm install
npm start
```

Open http://localhost:3000

## Features

- URL/link analysis (IP-literal hosts, punycode, typosquatting, URL shorteners, suspicious TLDs, phishing keywords)
- File/attachment analysis (dangerous extensions, double-extension masquerading, magic-byte/extension mismatch, macro-enabled Office files)
- Email sender verification (display-name spoofing, domain typosquatting, urgency language)
- 0–100 risk scoring with Safe / Low Risk / Suspicious / Malicious verdicts
- MITRE ATT&CK technique mapping
- Scan history (browser localStorage, last 50 scans)
- Export as JSON or a shareable text summary
- Normal and Expert views
