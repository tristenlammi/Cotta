import { test as base, expect } from '@playwright/test';
import { spawn, spawnSync } from 'node:child_process';
import { once } from 'node:events';
import fs from 'node:fs/promises';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';

// Kill whatever is still running if a worker exits without its teardown.
const running = new Set();
process.on('exit', () => {
  for (const proc of running) proc.kill();
});

// The developer's own COTTA_* settings must not reach the servers under test.
function cleanEnv(overrides = {}) {
  const env = Object.fromEntries(Object.entries(process.env).filter(([k]) => !k.startsWith('COTTA_')));
  return { ...env, ...overrides };
}

// launch starts a program and resolves once its output matches ready.
async function launch(bin, args, env, ready) {
  const proc = spawn(bin, args, { env, stdio: ['ignore', 'pipe', 'pipe'] });
  running.add(proc);
  let logs = '';
  const closed = new Promise((resolve) => proc.once('close', resolve));
  const stop = async () => {
    if (proc.exitCode === null && proc.signalCode === null) {
      proc.kill('SIGTERM');
      const force = setTimeout(() => proc.kill('SIGKILL'), 8000);
      await closed;
      clearTimeout(force);
    }
    running.delete(proc);
  };

  let timer;
  try {
    const match = await new Promise((resolve, reject) => {
      const fail = (why) => reject(new Error(`${path.basename(bin)} ${why}:\n${logs}`));
      const read = (chunk) => {
        logs += chunk;
        const m = logs.match(ready);
        if (m) resolve(m);
      };
      proc.stdout.on('data', read);
      proc.stderr.on('data', read);
      proc.on('error', (err) => fail(`could not start (${err.message})`));
      closed.then((code) => fail(`exited early (code ${code})`));
      timer = setTimeout(() => fail('did not start in time'), 15_000);
    });
    return { match, stop };
  } catch (err) {
    await stop();
    throw err;
  } finally {
    clearTimeout(timer);
  }
}

// reservePort returns a port that was free a moment ago, for a test that has to
// name the SSH server's address before starting it.
async function reservePort() {
  const srv = net.createServer();
  srv.listen(0, '127.0.0.1');
  await once(srv, 'listening');
  const { port } = srv.address();
  await new Promise((resolve) => srv.close(resolve));
  return port;
}

// The browser logs every refused request as a console error. Refusals that the
// tests provoke are expected; anything else in the console fails the test.
function isExpectedConsoleError(msg) {
  const text = msg.text();
  if (/^Failed to load resource: .* status of (401|403|409|422|429)\b/.test(text)) {
    return (msg.location().url || '').includes('/api/');
  }
  return /^WebSocket connection to 'ws:\/\/127\.0\.0\.1:\d+\/api\/sessions\/[0-9a-f]+\/ws' failed/.test(text);
}

export const test = base.extend({
  // Asking for harness makes this finish before the servers are stopped.
  context: async ({ context, harness }, use) => {
    const errors = [];
    context.on('page', (page) => {
      page.on('pageerror', (err) => errors.push(`Uncaught: ${err.stack || err}`));
      page.on('console', (msg) => {
        if (msg.type() === 'error' && !isExpectedConsoleError(msg)) {
          errors.push(`Console error (${msg.location().url}): ${msg.text()}`);
        }
      });
    });
    await use(context);
    expect(errors, 'the browser console must have no errors').toEqual([]);
  },

  // harness starts real Cotta and fake SSH servers, and removes them afterwards.
  harness: async ({}, use) => {
    const stops = [];
    const dirs = [];
    const { COTTA_E2E_BIN: cottaBin, COTTA_E2E_DEVSSHD_BIN: sshdBin } = process.env;

    async function startCotta({ env = {} } = {}) {
      const dataDir = await fs.mkdtemp(path.join(os.tmpdir(), 'cotta-e2e-data-'));
      dirs.push(dataDir);
      const { match, stop } = await launch(
        cottaBin,
        ['-addr', '127.0.0.1:0', '-data', dataDir],
        cleanEnv(env),
        /Cotta listening on 127\.0\.0\.1:(\d+),/
      );
      stops.push(stop);
      const url = `http://127.0.0.1:${match[1]}`;

      // setupCode runs `cotta setup-code` as a person would in a terminal.
      const setupCode = () => {
        const res = spawnSync(cottaBin, ['setup-code'], { env: cleanEnv({ COTTA_DATA: dataDir }), encoding: 'utf8' });
        return { status: res.status, code: res.stdout.trim() };
      };

      // request calls the API from outside the browser.
      const request = (cookie, method, apiPath, body) =>
        fetch(url + apiPath, {
          method,
          headers: {
            'X-Cotta': '1',
            ...(body ? { 'Content-Type': 'application/json' } : {}),
            ...(cookie ? { Cookie: cookie } : {}),
          },
          body: body ? JSON.stringify(body) : undefined,
        });

      // signIn posts to setup or unlock and returns that sign-in's own cookie.
      const signIn = async (passphrase, apiPath = '/api/unlock', extra = {}) => {
        const res = await request('', 'POST', apiPath, { ...extra, passphrase });
        if (!res.ok) throw new Error(`${apiPath} failed (${res.status}): ${await res.text()}`);
        return res.headers.get('set-cookie').split(';')[0];
      };

      // setupVault does the first setup and, unless told otherwise, locks again.
      const setupVault = async (passphrase, { leaveLocked = true } = {}) => {
        const cookie = await signIn(passphrase, '/api/setup', { code: setupCode().code });
        if (leaveLocked) {
          const res = await request(cookie, 'POST', '/api/lock');
          if (!res.ok) throw new Error(`lock failed (${res.status})`);
        }
        return cookie;
      };

      return { url, setupCode, request, signIn, setupVault };
    }

    // questions is what it asks at sign-in, such as 'code'; see cmd/devsshd.
    async function startSSHD(port = 0, questions) {
      const { match, stop } = await launch(sshdBin, [`127.0.0.1:${port}`, ...(questions ? [questions] : [])],cleanEnv(), /fake SSH server on 127\.0\.0\.1:(\d+)/);
      stops.push(stop);
      return { host: '127.0.0.1', port: Number(match[1]), user: 'demo', password: 'demo-password' };
    }

    try {
      await use({ startCotta, startSSHD, reservePort });
    } finally {
      await Promise.all(stops.map((stop) => stop()));
      await Promise.all(dirs.map((dir) => fs.rm(dir, { recursive: true, force: true, maxRetries: 15, retryDelay: 100 })));
    }
  },
});

export { expect };

export const PASSPHRASE = 'correct-horse-battery';

// serverCard is one server's card under "All servers".
export const serverCard = (page, name) => page.getByRole('article', { name, exact: true });

export async function unlockInUI(page, url, passphrase = PASSPHRASE) {
  await page.goto(url);
  await expect(page.getByRole('heading', { name: 'Unlock Cotta' })).toBeVisible();
  await page.getByLabel('Master passphrase').fill(passphrase);
  await page.getByRole('button', { name: 'Unlock' }).click();
  await expect(page.getByRole('button', { name: 'Lock vault' })).toBeVisible();
}

// addServerInUI adds a password server through the dialog. With trust, the SSH
// server must already be running: its fingerprint is accepted in the dialog,
// which then connects. Without it the server is only saved. via is the jump
// host's option under "Connect through".
export async function addServerInUI(page, { name, host = '127.0.0.1', port, group, via, trust = false }) {
  await page.getByRole('button', { name: 'Add server' }).click();
  const dlg = page.getByRole('dialog').filter({ has: page.getByRole('heading', { name: 'Add a server' }) });
  await expect(dlg).toBeVisible();

  await dlg.getByLabel('User', { exact: true }).fill('demo');
  await dlg.getByLabel('Host', { exact: true }).fill(host);
  await dlg.getByLabel('Port', { exact: true }).fill(String(port));
  await dlg.getByRole('radio', { name: /^Password/ }).check();
  await dlg.locator('input[type="password"]:visible').fill('demo-password');
  await dlg.getByLabel('Name', { exact: true }).fill(name);
  if (group) await dlg.getByLabel('Group', { exact: true }).fill(group);
  if (via) {
    await dlg.getByLabel('Connect through').selectOption(via);
    await expect(dlg).toContainText("Cotta can't check this server from here");
  }

  if (trust) {
    await expect(dlg).toContainText('First time seeing this server');
    await expect(dlg).toContainText('SHA256:');
    await dlg.getByRole('button', { name: 'Trust, save & connect' }).click();
  } else {
    await dlg.getByRole('button', { name: 'Save', exact: true }).click();
  }
  await expect(dlg).toBeHidden();
}

// trustAndConnect answers the question asked on the first connection.
export async function trustAndConnect(page, name) {
  const dlg = page.getByRole('dialog').filter({
    has: page.getByRole('heading', { name: `First time connecting to ${name}` }),
  });
  await expect(dlg).toContainText('SHA256:');
  await dlg.getByRole('button', { name: 'Trust & connect' }).click();
  await expectConnected(page);
}

export async function expectConnected(page) {
  await expect(page.getByText(/^Connected/)).toBeVisible();
  await expect(page.getByRole('region', { name: 'Terminal' })).toContainText('Cotta test shell');
}

// typeLine types into the terminal and waits for the fake shell's answer.
export async function typeLine(page, text) {
  await page.keyboard.type(`${text}\r`);
  await expect(page.getByRole('region', { name: 'Terminal' })).toContainText(`you said: ${text}`);
}

// touchSwipe drags one finger through Chromium's input pipeline, so the page
// gets trusted touch events and really scrolls. The short pauses are the speed
// of the finger.
export async function touchSwipe(page, { x, startY, endY, steps = 14 }) {
  const cdp = await page.context().newCDPSession(page);
  const send = (type, y) =>
    cdp.send('Input.dispatchTouchEvent', {
      type,
      touchPoints: y === undefined ? [] : [{ x: Math.round(x), y: Math.round(y), id: 1 }],
    });
  try {
    await send('touchStart', startY);
    for (let i = 1; i <= steps; i++) {
      await page.waitForTimeout(12);
      await send('touchMove', startY + ((endY - startY) * i) / steps);
    }
    await send('touchEnd');
  } finally {
    await cdp.detach();
  }
}
