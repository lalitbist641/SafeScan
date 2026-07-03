const MIN_LENGTH = 5;
const MAX_SCAN_BYTES = 10 * 1024 * 1024; // cap deep string scan at 10MB for responsiveness
const MAX_STRINGS_SCANNED = 200000;
const MAX_PER_CATEGORY = 15;

const NETWORK_RE = /^(https?:\/\/[^\s"']+|(\d{1,3}\.){3}\d{1,3}(:\d+)?)$/i;
const FILE_PATH_RE = /^[a-zA-Z]:\\[^\s"']+|^\/[a-zA-Z0-9_./-]+$/;
const REGISTRY_RE = /^(HKLM|HKCU|HKEY_[A-Z_]+)\\.+/i;

const COMMAND_KEYWORDS = ['cmd.exe', 'powershell', 'vssadmin', 'wscript.exe', 'cscript.exe', 'rundll32', 'regsvr32', 'mshta.exe', 'certutil', 'bitsadmin'];

const SUSPICIOUS_API_NAMES = [
  'CreateRemoteThread', 'WriteProcessMemory', 'VirtualAllocEx', 'VirtualAlloc',
  'InternetOpenUrlA', 'InternetOpenUrlW', 'URLDownloadToFileA', 'URLDownloadToFileW',
  'ShellExecuteA', 'ShellExecuteW', 'RegSetValueExA', 'RegSetValueExW', 'RegCreateKeyExA',
  'GetAsyncKeyState', 'SetWindowsHookExA', 'SetWindowsHookExW', 'CryptEncrypt',
  'CreateProcessA', 'CreateProcessW', 'WinExec', 'LoadLibraryA', 'GetProcAddress'
];

const SUSPICIOUS_KEYWORDS = ['ransom', 'bitcoin', 'encrypt', 'decrypt', 'wallet', 'readme', 'recover your files', 'pay the'];

function extractStrings(buffer, minLength = MIN_LENGTH) {
  const results = [];
  let current = [];
  const limit = Math.min(buffer.length, MAX_SCAN_BYTES);

  const flush = () => {
    if (current.length >= minLength) {
      results.push(String.fromCharCode(...current));
    }
    current = [];
  };

  for (let i = 0; i < limit; i++) {
    const byte = buffer[i];
    if (byte >= 0x20 && byte <= 0x7e) {
      current.push(byte);
    } else {
      flush();
    }
    if (results.length >= MAX_STRINGS_SCANNED) break;
  }
  flush();

  return results;
}

function classifyStrings(strings) {
  const categories = {
    network: new Set(),
    filePaths: new Set(),
    registry: new Set(),
    commands: new Set(),
    suspiciousApis: new Set(),
    suspiciousKeywords: new Set()
  };

  for (const str of strings) {
    if (NETWORK_RE.test(str)) categories.network.add(str);
    else if (REGISTRY_RE.test(str)) categories.registry.add(str);
    else if (FILE_PATH_RE.test(str)) categories.filePaths.add(str);

    const lower = str.toLowerCase();
    for (const cmd of COMMAND_KEYWORDS) {
      if (lower.includes(cmd)) categories.commands.add(str);
    }
    for (const api of SUSPICIOUS_API_NAMES) {
      if (str.includes(api)) categories.suspiciousApis.add(str);
    }
    for (const keyword of SUSPICIOUS_KEYWORDS) {
      if (lower.includes(keyword)) categories.suspiciousKeywords.add(str);
    }
  }

  const toArray = (set) => [...set].slice(0, MAX_PER_CATEGORY);
  return {
    network: toArray(categories.network),
    filePaths: toArray(categories.filePaths),
    registry: toArray(categories.registry),
    commands: toArray(categories.commands),
    suspiciousApis: toArray(categories.suspiciousApis),
    suspiciousKeywords: toArray(categories.suspiciousKeywords)
  };
}

function analyzeStrings(buffer) {
  const strings = extractStrings(buffer);
  return {
    totalExtracted: strings.length,
    categories: classifyStrings(strings)
  };
}

module.exports = { extractStrings, classifyStrings, analyzeStrings };
