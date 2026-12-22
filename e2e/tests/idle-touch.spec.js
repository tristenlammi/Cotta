import { test, expect, unlockInUI, touchSwipe, serverCard, PASSPHRASE } from '../fixtures.js';

const scrolled = (page) => page.evaluate(() => window.scrollY + [...document.querySelectorAll('.main')].reduce((n, el) => n + el.scrollTop, 0));

test('idle lock: scrolling with a finger on a phone keeps Cotta unlocked', async ({ page, harness }) => {
  test.setTimeout(130_000);
  const cotta = await harness.startCotta({ env: { COTTA_IDLE_LOCK: '1m' } });
  const cookie = await cotta.setupVault(PASSPHRASE, { leaveLocked: false });

  // Enough servers that the list is much taller than the screen.
  for (let i = 1; i <= 30; i++) {
    const res = await cotta.request(cookie, 'POST', '/api/hosts', {
      name: `Phone Server ${i}`,
      user: 'demo',
      host: `10.0.0.${i}`,
      port: 22,
      authType: 'ask',
    });
    expect(res.status).toBe(201);
  }
  await cotta.request(cookie, 'POST', '/api/lock');

  await unlockInUI(page, cotta.url);
  await expect(serverCard(page, 'Phone Server 1')).toBeVisible();

  const { width, height } = page.viewportSize();
  let down = false;
  const swipe = async () => {
    const from = await scrolled(page);
    down = !down;
    await touchSwipe(page, { x: width / 2, startY: height * (down ? 0.72 : 0.28), endY: height * (down ? 0.28 : 0.72) });
    // The finger really moves the page.
    await expect.poll(async () => Math.abs((await scrolled(page)) - from)).toBeGreaterThan(50);
  };

  // A second sign-in that nobody uses, made after the last tap here. Once it has
  // expired, the browser's older sign-in is only alive if the swipes renewed it.
  const unused = await cotta.signIn(PASSPHRASE);
  await expect
    .poll(
      async () => {
        await swipe();
        return (await cotta.request(unused, 'GET', '/api/hosts')).status;
      },
      { intervals: [5000], timeout: 90_000 }
    )
    .toBe(401);

  // The next background refresh still succeeds.
  const refresh = await page.waitForResponse((res) => res.url().endsWith('/api/hosts'));
  expect(refresh.status()).toBe(200);
  await expect(page.getByRole('heading', { name: 'Unlock Cotta' })).toHaveCount(0);
});
