// Builds Cotta and the fake SSH server from this checkout, once per run.
import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const repoRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');

export default async function globalSetup() {
  const binDir = fs.mkdtempSync(path.join(os.tmpdir(), 'cotta-e2e-bin-'));
  const ext = process.platform === 'win32' ? '.exe' : '';
  const remove = () => fs.rmSync(binDir, { recursive: true, force: true, maxRetries: 15, retryDelay: 100 });

  const build = (name) => {
    const out = path.join(binDir, name + ext);
    execFileSync('go', ['build', '-o', out, `./cmd/${name}`], { cwd: repoRoot, stdio: 'inherit' });
    return out;
  };

  try {
    process.env.COTTA_E2E_BIN = build('cotta');
    process.env.COTTA_E2E_DEVSSHD_BIN = build('devsshd');
  } catch (err) {
    remove();
    throw err;
  }
  return remove;
}
