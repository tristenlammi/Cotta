import { test, expect, PASSPHRASE } from '../fixtures.js';

test('unlock: the wrong passphrase is refused, the right one unlocks, and Lock locks again', async ({
  page,
  harness,
}) => {
  const cotta = await harness.startCotta();
  await cotta.setupVault(PASSPHRASE);

  await page.goto(cotta.url);
  const heading = page.getByRole('heading', { name: 'Unlock Cotta' });
  await expect(heading).toBeVisible();

  await page.getByLabel('Master passphrase').fill('definitely-wrong-passphrase');
  await page.getByRole('button', { name: 'Unlock' }).click();
  await expect(page.getByRole('alert')).toContainText("That passphrase isn't right.");
  await expect(heading).toBeVisible();

  await page.getByLabel('Master passphrase').fill(PASSPHRASE);
  await page.getByRole('button', { name: 'Unlock' }).click();
  const lock = page.getByRole('button', { name: 'Lock vault' });
  await expect(lock).toBeVisible();

  await lock.click();
  await expect(heading).toBeVisible();
});
