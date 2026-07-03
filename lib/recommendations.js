const TEMPLATES = {
  file: {
    malicious: {
      whatItCould: [
        'Steal your passwords and personal data',
        'Encrypt your files and hold them for ransom',
        'Give an attacker remote control of your computer',
        'Spread to other files or devices on your network'
      ],
      actions: [
        'Delete this file immediately — do not open it',
        'Run a full antivirus/antimalware scan on your device',
        'If you already opened it, disconnect from the internet and contact IT/security support',
        'Change passwords for important accounts from a different, clean device'
      ]
    },
    suspicious: {
      whatItCould: [
        'Contains signs commonly associated with malware (e.g. disguised file type, high-entropy/packed content)',
        'Could still be a false positive — verify before trusting it'
      ],
      actions: [
        "Avoid opening this file until you've verified it with another tool (e.g. your antivirus or VirusTotal)",
        'If it came from an unexpected sender, treat it as suspicious',
        'When in doubt, delete it'
      ]
    },
    low: {
      whatItCould: ['A minor risk indicator was detected, but nothing conclusive'],
      actions: ['Proceed with normal caution', 'Keep your antivirus up to date']
    },
    safe: {
      whatItCould: ['No risk indicators were detected in this file'],
      actions: ['No action needed — file appears safe based on this scan', 'Still exercise normal caution with attachments from unknown senders']
    }
  },
  url: {
    malicious: {
      whatItCould: [
        'Steal your login credentials via a fake login page',
        'Install malware on your device automatically',
        'Trick you into giving away financial information'
      ],
      actions: [
        'Do NOT click this link',
        'Do not enter any personal or login information',
        'Report it as phishing',
        'If you already clicked it, change your passwords immediately'
      ]
    },
    suspicious: {
      whatItCould: ['Shows signs commonly used in phishing links (e.g. lookalike domain, urgency keywords)'],
      actions: [
        'Avoid clicking unless you can verify the sender/source',
        'Type the website address manually instead of clicking',
        'Report it if it appears to impersonate a known brand'
      ]
    },
    low: {
      whatItCould: ['A minor risk indicator was detected, but nothing conclusive'],
      actions: ['Proceed with caution', 'Verify the destination before entering any information']
    },
    safe: {
      whatItCould: ['No risk indicators were detected in this URL'],
      actions: ['No action needed based on this scan', 'Always verify before entering sensitive information on any site']
    }
  },
  email: {
    malicious: {
      whatItCould: [
        'Impersonate a trusted brand or colleague to steal information',
        'Pressure you into urgent action (wire transfers, gift cards, password resets)',
        'Deliver a malicious attachment or link'
      ],
      actions: [
        'Do not reply, click links, or open attachments',
        'Verify the sender through a separate, known channel (e.g. call the company directly)',
        'Report it as phishing',
        'Delete the email'
      ]
    },
    suspicious: {
      whatItCould: ['Shows signs of sender spoofing or social-engineering language'],
      actions: [
        "Verify the sender's identity independently before acting",
        'Do not click links or open attachments until verified'
      ]
    },
    low: {
      whatItCould: ['A minor risk indicator was detected, but nothing conclusive'],
      actions: ['Proceed with normal caution', 'Verify unexpected requests through another channel']
    },
    safe: {
      whatItCould: ['No risk indicators were detected in this email'],
      actions: ['No action needed based on this scan', 'Stay alert for unexpected requests even from known contacts']
    }
  }
};

function build(type, level, forensics) {
  const template = (TEMPLATES[type] && TEMPLATES[type][level]) || TEMPLATES.url.low;
  const whatItCould = [...template.whatItCould];
  const actions = [...template.actions];

  if (forensics && (level === 'suspicious' || level === 'malicious')) {
    const registryHit = forensics.strings?.categories?.registry?.[0];
    if (registryHit) {
      actions.push(`This file references the registry path "${registryHit}" — if you already ran it, check whether that key now exists on your system.`);
    }
    const networkHit = forensics.strings?.categories?.network?.[0];
    if (networkHit) {
      actions.push(`This file references the network address "${networkHit}" — if you already ran it, consider blocking that address on your firewall as a precaution.`);
    }
  }

  return { whatItCould, actions };
}

module.exports = { build };
