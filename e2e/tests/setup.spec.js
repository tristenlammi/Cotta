import { test, expect, PASSPHRASE } from '../fixtures.js';

test('setup: a wrong code is refused, the real one creates the vault, and setup does not return', async ({
  page,
  harness,
}) => {
  const cotta = await harness.startCotta();
  const { code } = cotta.setupCode();
  expect(code).toMatch(/^[A-Z0-9-]+$/);
  const wrong = code.startsWith('AAAA') ? 'BBBB-BBBB-BBBB-BBBB' : 'AAAA-AAAA-AAAA-AAAA';

  await page.goto(cotta.url);
  const heading = page.getByRole('heading', { name: 'Choose a master passphrase' });
  await expect(heading).toBeVisible();

  const codeInput = page.getByLabel('Setup code');
  const passInput = page.getByLabel('Master passphrase');
  const againInput = page.getByLabel('Type it again');
  await codeInput.fill(wrong);
  await passInput.fill(PASSPHRASE);
  await againInput.fill(PASSPHRASE);
  await page.getByRole('button', { name: 'Create vault' }).click();

  await expect(page.getByRole('alert')).toContainText("That setup code isn't right.");
  // What was typed stays in the fields after a refusal.
  await expect(codeInput).toHaveValue(wrong);
  await expect(passInput).toHaveValue(PASSPHRASE);
  await expect(againInput).toHaveValue(PASSPHRASE);

  await codeInput.fill(code);
  await page.getByRole('button', { name: 'Create vault' }).click();
  await expect(page.getByRole('button', { name: 'Lock vault' })).toBeVisible();
  await expect(heading).toHaveCount(0);

  // The code is used up.
  expect(cotta.setupCode().status).not.toBe(0);

  await page.reload();
  await expect(page.getByRole('button', { name: 'Lock vault' })).toBeVisible();
  await expect(heading).toHaveCount(0);
});
