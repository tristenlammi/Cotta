import {
  test,
  expect,
  unlockInUI,
  addServerInUI,
  serverCard,
  trustAndConnect,
  PASSPHRASE,
} from '../fixtures.js';

test('groups and search: a fold is remembered, search looks inside it, "/" and Enter work', async ({
  page,
  harness,
}) => {
  const cotta = await harness.startCotta();
  await cotta.setupVault(PASSPHRASE);
  await unlockInUI(page, cotta.url);

  const port = await harness.reservePort();
  await addServerInUI(page, { name: 'Alpha Web', port, group: 'Work' });
  await addServerInUI(page, { name: 'Beta Nas', port: await harness.reservePort(), group: 'Home' });
  await harness.startSSHD(port);

  const work = page.getByRole('region', { name: 'Work', exact: true });
  const toggle = work.getByRole('button', { name: /^Work/ });
  await expect(toggle).toHaveAttribute('aria-expanded', 'true');
  await toggle.click();
  await expect(toggle).toHaveAttribute('aria-expanded', 'false');
  await expect(serverCard(page, 'Alpha Web')).toHaveCount(0);
  await expect(serverCard(page, 'Beta Nas')).toBeVisible();

  await page.reload();
  await expect(toggle).toHaveAttribute('aria-expanded', 'false');
  await expect(serverCard(page, 'Alpha Web')).toHaveCount(0);

  // The page focuses quick connect once it has loaded; "/" is ignored inside a
  // field, so wait for that and then click away from it.
  await expect(page.getByRole('textbox', { name: 'Quick connect' })).toBeFocused();
  await page.getByRole('heading', { name: 'Where to?' }).click();
  const search = page.getByRole('searchbox', { name: 'Search servers' });
  await expect(search).not.toBeFocused();
  await page.keyboard.press('/');
  await expect(search).toBeFocused();
  await expect(search).toHaveValue('');

  await page.keyboard.type('alpha');
  await expect(serverCard(page, 'Alpha Web')).toBeVisible();
  await expect(serverCard(page, 'Beta Nas')).toHaveCount(0);
  await expect(page.getByText('1 of 2 servers · Press Enter to connect to Alpha Web')).toBeVisible();

  await page.keyboard.press('Enter');
  await trustAndConnect(page, 'Alpha Web');
});
