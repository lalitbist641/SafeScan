const { spawn } = require('child_process');
const fs = require('fs');
const os = require('os');
const path = require('path');

async function waitForReady(baseUrl, proc, getStderr) {
  const deadline = Date.now() + 10000;
  while (Date.now() < deadline) {
    if (proc.exitCode !== null) {
      throw new Error(`Server process exited early (code ${proc.exitCode}): ${getStderr()}`);
    }
    try {
      const res = await fetch(`${baseUrl}/api/health`);
      if (res.ok) return;
    } catch {
      // not up yet, keep polling
    }
    await new Promise(resolve => setTimeout(resolve, 100));
  }
  throw new Error(`Server did not become ready in time: ${getStderr()}`);
}

async function startTestServer() {
  const dataDir = fs.mkdtempSync(path.join(os.tmpdir(), 'safescan-test-'));
  fs.writeFileSync(path.join(dataDir, 'users.json'), '[]');
  fs.writeFileSync(path.join(dataDir, 'user-history.json'), '{}');
  fs.writeFileSync(path.join(dataDir, 'analytics-log.json'), '[]');

  const port = 4100 + Math.floor(Math.random() * 5000);
  const serverRoot = path.join(__dirname, '..');
  const baseUrl = `http://localhost:${port}`;

  const proc = spawn(process.execPath, ['server.js'], {
    cwd: serverRoot,
    env: { ...process.env, PORT: String(port), SAFESCAN_DATA_DIR: dataDir },
    stdio: ['ignore', 'pipe', 'pipe']
  });

  let stderrOutput = '';
  proc.stderr.on('data', chunk => { stderrOutput += chunk.toString(); });

  await waitForReady(baseUrl, proc, () => stderrOutput);

  return {
    baseUrl,
    stop() {
      proc.kill();
      fs.rmSync(dataDir, { recursive: true, force: true });
    }
  };
}

module.exports = { startTestServer };
