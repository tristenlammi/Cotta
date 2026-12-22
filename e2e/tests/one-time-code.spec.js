import { test, expect, unlockInUI, addServerInUI, expectConnected, PASSPHRASE } from '../fixtures.js';

test('one-time code: a wrong code is asked for again, the right one connects', async ({ page, harness }) => {
  const cotta = await harness.startCotta();
  await cotta.setupVault(PASSPHRASE);
  await unlockInUI(page, cotta.url);

  const { port } = await harness.startSSHD(0, 'code');
  await addServerInUI(page, { name: 'Code Box', port, trust: true });

  const dlg = page.getByRole('dialog', { name: 'Sign in to Code Box' });
  const code = dlg.getByLabel('Verification code:');
  await expect(code).toBeFocused();
  await code.fill('000000');
  await dlg.getByRole('button', { name: 'Continue' }).click();

  await expect(dlg.getByRole('alert')).toContainText("didn't accept that");
  await code.fill('123456');
  await dlg.getByRole('button', { name: 'Continue' }).click();
  await expect(dlg).toBeHidden();
  await expectConnected(page);
});
