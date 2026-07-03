const TEMPLATES = {
  file: {
    malicious: {
      whatItCould: [
        'Steal your passwords and personal data',
        'Encrypt your files and hold them for ransom',
        'Give an attacker remote control of your computer',
        'Spread to other files or devices on your network'
      ],
      immediate: [
        'Delete this file immediately — do not open it',
        'Run a full antivirus/antimalware scan on your device',
        'If you already opened it, disconnect from the internet and contact IT/security support',
        'Change passwords for important accounts from a different, clean device'
      ],
      ifYouNeedToProceed: [
        'Upload it to VirusTotal or a similar service to cross-check with other engines first',
        'Run it only in an isolated sandbox (e.g. Windows Sandbox), never on your primary device',
        'Have a backup/recovery plan ready before proceeding'
      ],
      forSecurityProfessionals: [
        'Submit the file and its hashes to your SIEM/SOC',
        'Add the extracted IOCs (hashes, network indicators) to your threat intelligence platform',
        'Monitor for related activity across your environment'
      ]
    },
    suspicious: {
      whatItCould: [
        'Contains signs commonly associated with malware (e.g. disguised file type, high-entropy/packed content)',
        'Could still be a false positive — verify before trusting it'
      ],
      immediate: [
        "Avoid opening this file until you've verified it with another tool (e.g. your antivirus or VirusTotal)",
        'If it came from an unexpected sender, treat it as suspicious',
        'When in doubt, delete it'
      ],
      ifYouNeedToProceed: [
        'Upload it to VirusTotal first for a second opinion',
        'If you must open it, do so only in an isolated sandbox environment'
      ],
      forSecurityProfessionals: [
        'Consider submitting it to your SOC for review before allowing it into the environment'
      ]
    },
    low: {
      whatItCould: ['A minor risk indicator was detected, but nothing conclusive'],
      immediate: ['Proceed with normal caution', 'Keep your antivirus up to date'],
      ifYouNeedToProceed: [],
      forSecurityProfessionals: []
    },
    safe: {
      whatItCould: ['No risk indicators were detected in this file'],
      immediate: ['No action needed — file appears safe based on this scan', 'Still exercise normal caution with attachments from unknown senders'],
      ifYouNeedToProceed: [],
      forSecurityProfessionals: []
    }
  },
  url: {
    malicious: {
      whatItCould: [
        'Steal your login credentials via a fake login page',
        'Install malware on your device automatically',
        'Trick you into giving away financial information'
      ],
      immediate: [
        'Do NOT click this link',
        'Do not enter any personal or login information',
        'If you already clicked it, change your passwords immediately'
      ],
      ifYouNeedToProceed: [
        'If you must investigate the destination, do so in an isolated browser/VM, never with real credentials'
      ],
      forSecurityProfessionals: [
        'Report it as phishing',
        'Block the domain at your DNS/proxy layer',
        'Add the domain to your threat intelligence feed'
      ]
    },
    suspicious: {
      whatItCould: ['Shows signs commonly used in phishing links (e.g. lookalike domain, urgency keywords)'],
      immediate: [
        'Avoid clicking unless you can verify the sender/source',
        'Type the website address manually instead of clicking'
      ],
      ifYouNeedToProceed: [
        'Check the domain against a URL reputation service before visiting'
      ],
      forSecurityProfessionals: [
        'Report it if it appears to impersonate a known brand'
      ]
    },
    low: {
      whatItCould: ['A minor risk indicator was detected, but nothing conclusive'],
      immediate: ['Proceed with caution', 'Verify the destination before entering any information'],
      ifYouNeedToProceed: [],
      forSecurityProfessionals: []
    },
    safe: {
      whatItCould: ['No risk indicators were detected in this URL'],
      immediate: ['No action needed based on this scan', 'Always verify before entering sensitive information on any site'],
      ifYouNeedToProceed: [],
      forSecurityProfessionals: []
    }
  },
  email: {
    malicious: {
      whatItCould: [
        'Impersonate a trusted brand or colleague to steal information',
        'Pressure you into urgent action (wire transfers, gift cards, password resets)',
        'Deliver a malicious attachment or link'
      ],
      immediate: [
        'Do not reply, click links, or open attachments',
        'Delete the email'
      ],
      ifYouNeedToProceed: [
        'If you must verify legitimacy, contact the sender through a separate, known channel (e.g. call the company directly) — never reply to the email itself'
      ],
      forSecurityProfessionals: [
        'Report it as phishing to your security team',
        'Check for similar messages sent to other users in your organization'
      ]
    },
    suspicious: {
      whatItCould: ['Shows signs of sender spoofing or social-engineering language'],
      immediate: [
        "Verify the sender's identity independently before acting",
        'Do not click links or open attachments until verified'
      ],
      ifYouNeedToProceed: [],
      forSecurityProfessionals: [
        'Consider reporting it to your security team for review'
      ]
    },
    low: {
      whatItCould: ['A minor risk indicator was detected, but nothing conclusive'],
      immediate: ['Proceed with normal caution', 'Verify unexpected requests through another channel'],
      ifYouNeedToProceed: [],
      forSecurityProfessionals: []
    },
    safe: {
      whatItCould: ['No risk indicators were detected in this email'],
      immediate: ['No action needed based on this scan', 'Stay alert for unexpected requests even from known contacts'],
      ifYouNeedToProceed: [],
      forSecurityProfessionals: []
    }
  }
};

// Capability statements only fire when tied to a specific finding — confirmed PE
// imports are authoritative (a real import can't be a coincidental text match);
// string-heuristic hits are a fallback (used for packed/obfuscated files where the
// import table itself may be hidden) and are labeled as such, never asserted as fact.
const CAPABILITY_HINTS = [
  {
    apis: ['CreateRemoteThread', 'WriteProcessMemory', 'VirtualAllocEx'],
    text: found => `References ${found.join(' and ')} — commonly used together for process injection into another running process.`
  },
  {
    apis: ['InternetOpenUrlA', 'InternetOpenUrlW', 'URLDownloadToFileA', 'URLDownloadToFileW'],
    text: found => `References ${found.join(' and ')} — commonly used to download additional content from the internet.`
  },
  {
    apis: ['RegSetValueExA', 'RegSetValueExW', 'RegCreateKeyExA'],
    text: found => `References ${found.join(' and ')} — commonly used to write persistent registry entries.`
  },
  {
    apis: ['CryptEncrypt'],
    text: found => `References ${found.join(' and ')} — commonly used for encrypting data, as seen in ransomware.`
  },
  {
    apis: ['SetWindowsHookExA', 'SetWindowsHookExW', 'GetAsyncKeyState'],
    text: found => `References ${found.join(' and ')} — commonly used for keystroke monitoring.`
  },
  {
    apis: ['ShellExecuteA', 'ShellExecuteW', 'WinExec', 'CreateProcessA', 'CreateProcessW'],
    text: found => `References ${found.join(' and ')} — commonly used to launch additional processes.`
  }
];

function build(type, level, forensics) {
  const template = (TEMPLATES[type] && TEMPLATES[type][level]) || TEMPLATES.url.low;
  const whatItCould = [...template.whatItCould];
  const immediate = [...template.immediate];
  const ifYouNeedToProceed = [...template.ifYouNeedToProceed];
  const forSecurityProfessionals = [...template.forSecurityProfessionals];

  if (forensics && (level === 'suspicious' || level === 'malicious')) {
    const registryHit = forensics.strings?.categories?.registry?.[0];
    if (registryHit) {
      immediate.push(`This file references the registry path "${registryHit}" — if you already ran it, check whether that key now exists on your system.`);
    }
    const networkHit = forensics.strings?.categories?.network?.[0];
    if (networkHit) {
      immediate.push(`This file references the network address "${networkHit}" — if you already ran it, consider blocking that address on your firewall as a precaution.`);
    }
  }

  return { whatItCould, immediate, ifYouNeedToProceed, forSecurityProfessionals };
}

function buildCapabilities(forensics) {
  if (!forensics) return [];

  const importedFunctions = new Set();
  if (forensics.pe && Array.isArray(forensics.pe.imports)) {
    for (const entry of forensics.pe.imports) {
      for (const fn of entry.functions) importedFunctions.add(fn);
    }
  }
  const stringHits = new Set(forensics.strings?.categories?.suspiciousApis || []);

  const capabilities = [];
  for (const hint of CAPABILITY_HINTS) {
    const foundImported = hint.apis.filter(api => importedFunctions.has(api));
    if (foundImported.length > 0) {
      capabilities.push({ text: hint.text(foundImported), source: 'confirmed import' });
      continue;
    }
    const foundStrings = hint.apis.filter(api => stringHits.has(api));
    if (foundStrings.length > 0) {
      capabilities.push({ text: hint.text(foundStrings), source: 'string reference (unconfirmed — may be from a packed/obfuscated section)' });
    }
  }
  return capabilities;
}

module.exports = { build, buildCapabilities };
