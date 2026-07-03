const dangerousExtensions = require('../data/dangerous-extensions.json');

const BENIGN_LOOKING_EXTENSIONS = ['.pdf', '.doc', '.docx', '.jpg', '.jpeg', '.png', '.txt', '.xls', '.xlsx', '.mp3', '.mp4', '.gif'];

const SUSPICIOUS_FILENAME_KEYWORDS = ['invoice', 'receipt', 'payment', 'urgent', 'statement', 'refund', 'ticket', 'order'];

// signature bytes -> { label, isExecutable }
const MAGIC_SIGNATURES = [
  { bytes: [0x4d, 0x5a], label: 'Windows executable (PE/MZ)', isExecutable: true },
  { bytes: [0x7f, 0x45, 0x4c, 0x46], label: 'Linux executable (ELF)', isExecutable: true },
  { bytes: [0x50, 0x4b, 0x03, 0x04], label: 'ZIP-based archive (zip/docx/xlsx/jar/apk)', isExecutable: false },
  { bytes: [0x25, 0x50, 0x44, 0x46], label: 'PDF document', isExecutable: false },
  { bytes: [0xd0, 0xcf, 0x11, 0xe0], label: 'Legacy Office document (OLE)', isExecutable: false },
  { bytes: [0xff, 0xd8, 0xff], label: 'JPEG image', isExecutable: false },
  { bytes: [0x89, 0x50, 0x4e, 0x47], label: 'PNG image', isExecutable: false },
  { bytes: [0x52, 0x61, 0x72, 0x21], label: 'RAR archive', isExecutable: false },
  { bytes: [0x1f, 0x8b], label: 'GZIP archive', isExecutable: false }
];

function getExtension(filename) {
  const idx = filename.lastIndexOf('.');
  if (idx === -1) return '';
  return filename.slice(idx).toLowerCase();
}

function detectMagicSignature(buffer) {
  for (const sig of MAGIC_SIGNATURES) {
    if (buffer.length >= sig.bytes.length && sig.bytes.every((byte, i) => buffer[i] === byte)) {
      return sig;
    }
  }
  return null;
}

function analyzeFile({ originalName, buffer, size }) {
  const rules = [];
  const ext = getExtension(originalName);
  const nameParts = originalName.split('.').filter(Boolean);

  if (dangerousExtensions.critical.includes(ext)) {
    rules.push({
      id: 'file-critical-extension',
      description: `File extension "${ext}" is a high-risk executable/script type`,
      weight: 35,
      mitreIds: ['T1204.002']
    });
  } else if (dangerousExtensions.high.includes(ext)) {
    rules.push({
      id: 'file-high-risk-extension',
      description: `File extension "${ext}" is commonly used to deliver malicious payloads`,
      weight: 20,
      mitreIds: ['T1204.002']
    });
  } else if (dangerousExtensions.medium.includes(ext)) {
    rules.push({
      id: 'file-archive-extension',
      description: `File is an archive ("${ext}") which can conceal malicious content from casual inspection`,
      weight: 10,
      mitreIds: ['T1027']
    });
  }

  if (dangerousExtensions.macroEnabled.includes(ext)) {
    rules.push({
      id: 'file-macro-enabled',
      description: `File type "${ext}" supports embedded macros, a common malware delivery method`,
      weight: 20,
      mitreIds: ['T1059.005', 'T1204.002']
    });
  }

  if (nameParts.length >= 3) {
    const secondToLastExt = '.' + nameParts[nameParts.length - 2].toLowerCase();
    if (BENIGN_LOOKING_EXTENSIONS.includes(secondToLastExt) &&
        (dangerousExtensions.critical.includes(ext) || dangerousExtensions.high.includes(ext))) {
      rules.push({
        id: 'file-double-extension',
        description: `Filename masquerades as a "${secondToLastExt}" file but is actually "${ext}" (double extension trick)`,
        weight: 30,
        mitreIds: ['T1036', 'T1036.005']
      });
    }
  }

  const matchedKeyword = SUSPICIOUS_FILENAME_KEYWORDS.find(keyword => originalName.toLowerCase().includes(keyword));
  if (matchedKeyword && (dangerousExtensions.critical.includes(ext) || dangerousExtensions.high.includes(ext))) {
    rules.push({
      id: 'file-suspicious-name',
      description: `Filename uses a social-engineering lure ("${matchedKeyword}") paired with a risky file type`,
      weight: 10,
      mitreIds: ['T1566.001']
    });
  }

  if (buffer && buffer.length > 0) {
    const signature = detectMagicSignature(buffer);
    if (signature) {
      if (signature.isExecutable && !dangerousExtensions.critical.includes(ext)) {
        rules.push({
          id: 'file-magic-mismatch-executable',
          description: `File content is a ${signature.label} but the extension ("${ext || 'none'}") does not indicate an executable — likely disguised`,
          weight: 35,
          mitreIds: ['T1036']
        });
      } else if (!signature.isExecutable && dangerousExtensions.critical.includes(ext) && ext !== '.dll' && ext !== '.sys') {
        rules.push({
          id: 'file-magic-mismatch-benign',
          description: `File extension suggests an executable but content matches "${signature.label}" — extension/content mismatch`,
          weight: 15,
          mitreIds: ['T1036']
        });
      }
    } else if (ext === '' || !BENIGN_LOOKING_EXTENSIONS.concat(dangerousExtensions.critical, dangerousExtensions.high).includes(ext)) {
      rules.push({
        id: 'file-unknown-signature',
        description: 'File content does not match any recognized file signature',
        weight: 5,
        mitreIds: []
      });
    }
  }

  if (size === 0) {
    rules.push({
      id: 'file-empty',
      description: 'File is empty (0 bytes), which is unusual for a legitimate attachment',
      weight: 5,
      mitreIds: []
    });
  }

  return rules;
}

module.exports = { analyzeFile, getExtension, detectMagicSignature };
