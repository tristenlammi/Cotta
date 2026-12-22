import fs from 'node:fs/promises';
import { test, expect, unlockInUI } from '../fixtures.js';

test('vault: download a backup, change the passphrase, old one refused and new one accepted', async ({
  page,
  harness,
}) => {
  const cotta = await harness.startCotta();
  const oldPassphrase = 'initial-master-passphrase';
  const newPassphrase = 'rotated-master-passphrase';
  await cotta.setupVault(oldPassphrase);
  await unlockInUI(page, cotta.url, oldPassphrase);

  await page.getByRole('link', { name: 'Vault & backup' }).click();
  await expect(page.getByRole('heading', { name: 'Vault & backup' })).toBeVisible();

  const event = page.waitForEvent('download');
  await page.getByRole('button', { name: 'Download backup' }).click();
  const download = await event;
  expect(download.suggestedFilename()).toMatch(/^cotta-backup-\d{4}-\d{2}-\d{2}\.db$/);
  const backup = await fs.readFile(await download.path());
  expect(backup.subarray(0, 16).toString('latin1')).toBe('SQLite format 3\0');

  await page.getByLabel('Current passphrase', { exact: true }).fill(oldPassphrase);
  await page.getByLabel('New passphrase', { exact: true }).fill(newPassphrase);
  await page.getByLabel('Type new passphrase again', { exact: true }).fill(newPassphrase);
  await page.getByRole('button', { name: 'Change passphrase' }).click();
  await expect(page.getByRole('status').filter({ hasText: 'Master passphrase changed' })).toBeVisible();

  await page.getByRole('button', { name: 'Lock vault' }).click();
  const heading = page.getByRole('heading', { name: 'Unlock Cotta' });
  await expect(heading).toBeVisible();

  await page.getByLabel('Master passphrase').fill(oldPassphrase);
  await page.getByRole('button', { name: 'Unlock' }).click();
  await expect(page.getByRole('alert')).toContainText("That passphrase isn't right.");
  await expect(heading).toBeVisible();

  await page.getByLabel('Master passphrase').fill(newPassphrase);
  await page.getByRole('button', { name: 'Unlock' }).click();
  await expect(page.getByRole('button', { name: 'Lock vault' })).toBeVisible();
});
