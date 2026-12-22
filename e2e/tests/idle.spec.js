import {
  test,
  expect,
  unlockInUI,
  addServerInUI,
  trustAndConnect,
  serverCard,
  typeLine,
  PASSPHRASE,
} from '../fixtures.js';

// One minute is the shortest idle lock the server accepts, so these take that long.
test.describe('idle lock (COTTA_IDLE_LOCK=1m)', () => {
  test.setTimeout(130_000);
  const env = { COTTA_IDLE_LOCK: '1m' };

  test('an open tab that nobody touches locks after a minute', async ({ page, harness }) => {
    const cotta = await harness.startCotta({ env });
    await cotta.setupVault(PASSPHRASE);

    const before = Date.now();
    await unlockInUI(page, cotta.url);

    // The page keeps asking for its servers meanwhile; that must not count as use.
    await expect(page.getByRole('heading', { name: 'Unlock Cotta' })).toBeVisible({ timeout: 90_000 });
    expect(Date.now() - before).toBeGreaterThanOrEqual(60_000);
  });

  test('typing in the terminal keeps Cotta unlocked', async ({ page, harness }) => {
    const cotta = await harness.startCotta({ env });
    await cotta.setupVault(PASSPHRASE);
    await unlockInUI(page, cotta.url);

    const port = await harness.reservePort();
    await addServerInUI(page, { name: 'Idle Box', port });
    await harness.startSSHD(port);
    await serverCard(page, 'Idle Box').getByRole('button', { name: 'Connect', exact: true }).click();
    await trustAndConnect(page, 'Idle Box');
    await page.getByLabel('Terminal input').focus();

    // A second sign-in that nobody uses, made after the last click here. Once it
    // has expired, the browser's older sign-in is only alive if typing renewed it.
    const unused = await cotta.signIn(PASSPHRASE);
    let line = 0;
    await expect
      .poll(
        async () => {
          await typeLine(page, `keepalive-${++line}`);
          return (await cotta.request(unused, 'GET', '/api/hosts')).status;
        },
        { intervals: [5000], timeout: 90_000 }
      )
      .toBe(401);

    await typeLine(page, 'still-unlocked');
    await expect(page.getByRole('heading', { name: 'Unlock Cotta' })).toHaveCount(0);
  });
});
