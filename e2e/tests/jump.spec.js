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

test('jump host: connect through another server and trust both', async ({ page, harness }) => {
  const cotta = await harness.startCotta();
  await cotta.setupVault(PASSPHRASE);
  await unlockInUI(page, cotta.url);

  // The jump host isn't running yet, so that its identity is asked about on the
  // first connection too.
  const port = await harness.reservePort();
  await addServerInUI(page, { name: 'Bastion', port });
  const inner = await harness.startSSHD();
  await addServerInUI(page, {
    name: 'Inner Box',
    host: 'inner.invalid', // only the jump host can make sense of it
    port: inner.port,
    via: `Bastion (demo@127.0.0.1:${port})`,
  });
  await harness.startSSHD(port);

  const card = serverCard(page, 'Inner Box');
  await expect(card).toContainText('via Bastion');
  await expect(serverCard(page, 'Bastion')).not.toContainText('via');
  await card.getByRole('button', { name: 'Connect', exact: true }).click();

  const first = page.getByRole('dialog').filter({
    has: page.getByRole('heading', { name: 'First time connecting to Bastion' }),
  });
  const fingerprint = first.getByText(/SHA256:/);
  await expect(fingerprint).toBeVisible();
  const bastionKey = await fingerprint.textContent();
  await first.getByRole('button', { name: 'Trust & connect' }).click();

  const second = page.getByRole('dialog').filter({
    has: page.getByRole('heading', { name: 'First time connecting to Inner Box' }),
  });
  await expect(second).toContainText('SHA256:');
  await expect(second).not.toContainText(bastionKey);
  await trustAndConnect(page, 'Inner Box');

  await page.getByLabel('Terminal input').focus();
  await typeLine(page, 'hello-through-the-bastion');
});
