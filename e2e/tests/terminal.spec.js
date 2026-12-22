import {
  test,
  expect,
  unlockInUI,
  addServerInUI,
  serverCard,
  trustAndConnect,
  typeLine,
  PASSPHRASE,
} from '../fixtures.js';

test('terminal: add a server, trust it, type, leave the session and resume it', async ({ page, harness }) => {
  const cotta = await harness.startCotta();
  await cotta.setupVault(PASSPHRASE);
  await unlockInUI(page, cotta.url);

  // Nothing listens yet while the server is saved, so its identity is not
  // trusted in the add dialog and the first connection has to ask.
  const port = await harness.reservePort();
  const name = 'Demo Box';
  await addServerInUI(page, { name, port });
  await harness.startSSHD(port);

  await serverCard(page, name).getByRole('button', { name: 'Connect', exact: true }).click();
  await trustAndConnect(page, name);

  await page.getByLabel('Terminal input').focus();
  await typeLine(page, 'hello-from-browser-test');

  // Leave for the home page: the session is listed as still running.
  await page.getByRole('link', { name: 'All servers', exact: true }).click();
  const stillRunning = page.getByRole('region', { name: 'Still running' });
  await expect(stillRunning).toContainText(name);

  // Come back as a later visit would, and resume it with its earlier output.
  await page.reload();
  await stillRunning.getByRole('link', { name: 'Resume' }).click();
  await expect(page.getByText(/^Connected/)).toBeVisible();
  await expect(page.getByText(/Picked up where you left off/)).toBeVisible();
  await expect(page.getByRole('region', { name: 'Terminal' })).toContainText('you said: hello-from-browser-test');
  await typeLine(page, 'back-again');
});
