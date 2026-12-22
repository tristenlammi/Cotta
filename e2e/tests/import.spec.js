import {
  test,
  expect,
  unlockInUI,
  serverCard,
  trustAndConnect,
  typeLine,
  PASSPHRASE,
} from '../fixtures.js';

test('import from an SSH config, then connect through the imported jump host', async ({ page, harness }) => {
  const cotta = await harness.startCotta();
  await cotta.setupVault(PASSPHRASE);
  const bastion = await harness.startSSHD();
  const inner = await harness.startSSHD();
  await unlockInUI(page, cotta.url);

  const config = [
    'Host inner',
    '  HostName inner.invalid', // only the jump host can make sense of it
    `  Port ${inner.port}`,
    '  ProxyJump bastion',
    'Host bastion',
    '  HostName 127.0.0.1',
    `  Port ${bastion.port}`,
    '  IdentityFile ~/.ssh/id_bastion',
    'Host broken',
    '  ProxyCommand nc %h %p',
    'Host *.example.com',
    '  User nobody',
    'Host *',
    '  ForwardAgent no',
    'Include <img src=x onerror=alert(1)>',
  ].join('\r\n');

  await page.getByRole('button', { name: 'Import from SSH config' }).first().click();
  const dlg = page.getByRole('dialog', { name: 'Import from SSH config' });
  // Choosing the file reads it in the browser and goes on to the list.
  await dlg.locator('input[type="file"]').setInputFiles({ name: 'config', mimeType: 'application/octet-stream', buffer: Buffer.from(config) });

  const box = (name) => dlg.getByRole('checkbox', { name, exact: true });
  await expect(box('inner')).toBeChecked();
  await expect(box('bastion')).toBeChecked();
  await expect(box('broken')).toBeDisabled();
  await expect(dlg).toContainText('ProxyCommand that Cotta can\'t follow');
  await expect(dlg).toContainText('Include wasn\'t followed');
  await expect(dlg).toContainText('Key file: id_bastion');
  await expect(dlg).toContainText('via bastion');

  await box('bastion').uncheck();
  await expect(box('inner')).not.toBeChecked();
  await expect(dlg).toContainText('Also unticked inner');
  await expect(dlg.getByRole('button', { name: 'Add servers' })).toBeDisabled();
  await box('inner').check();
  await expect(box('bastion')).toBeChecked();
  await expect(dlg).toContainText('Also ticked bastion');

  // No user name in the config: nothing is added without one.
  await dlg.getByLabel('Group').fill('Imported');
  await dlg.getByRole('button', { name: 'Add 2 servers' }).click();
  await expect(dlg).toContainText('Enter the user name');
  await dlg.getByLabel(/User name for servers/).fill('demo');
  await expect(dlg.getByRole('radio', { name: /^Ask each time/ })).toBeChecked();
  await dlg.getByRole('button', { name: 'Add 2 servers' }).click();

  await expect(dlg).toBeHidden();
  await expect(page.getByText('Added 2 servers.')).toBeVisible();
  await expect(serverCard(page, 'inner')).toContainText('via bastion');
  await expect(serverCard(page, 'bastion')).not.toContainText('via');

  // What is saved now is shown as such, and left unticked.
  await page.getByRole('button', { name: 'Import from SSH config' }).click();
  await dlg.getByLabel('Paste your config').fill(config);
  await dlg.getByRole('button', { name: 'Find servers' }).click();
  await dlg.getByLabel(/User name for servers/).fill('demo');
  await expect(dlg.getByText('Already saved', { exact: true })).toHaveCount(2);
  await expect(box('inner')).not.toBeChecked();
  await page.keyboard.press('Escape');
  await expect(dlg).toBeHidden();

  await serverCard(page, 'inner').getByRole('button', { name: 'Connect', exact: true }).click();
  const password = async (name) => {
    const ask = page.getByRole('dialog').filter({ has: page.getByRole('heading', { name: `Password for ${name}` }) });
    await ask.locator('input[type="password"]').fill('demo-password');
    await ask.getByRole('button', { name: 'Connect' }).click();
  };
  const trust = async (name) => {
    const first = page.getByRole('dialog').filter({ has: page.getByRole('heading', { name: `First time connecting to ${name}` }) });
    await first.getByRole('button', { name: 'Trust & connect' }).click();
  };
  await password('bastion');
  await password('inner');
  await trust('bastion');
  await trustAndConnect(page, 'inner');
  await page.getByLabel('Terminal input').focus();
  await typeLine(page, 'hello-through-the-import');
});

const NO_USER = [
  'Host app',
  '  HostName app.example.com',
  '  ProxyJump bastion',
  'Host bastion',
  '  HostName gate.example.com',
].join('\n');

async function openList(page, config) {
  await page.getByRole('button', { name: 'Import from SSH config' }).first().click();
  const dlg = page.getByRole('dialog', { name: 'Import from SSH config' });
  await dlg.getByLabel('Paste your config').fill(config);
  await dlg.getByRole('button', { name: 'Find servers' }).click();
  await expect(dlg.getByRole('list', { name: 'Servers found' })).toBeVisible();
  return dlg;
}

async function importAsDemo(page, config, count) {
  const dlg = await openList(page, config);
  await dlg.getByLabel(/User name for servers/).fill('demo');
  await dlg.getByRole('button', { name: `Add ${count} servers` }).click();
  await expect(dlg).toBeHidden();
}

test('import: servers found to be saved already are not added again', async ({ page, harness }) => {
  const cotta = await harness.startCotta();
  await cotta.setupVault(PASSPHRASE);
  await unlockInUI(page, cotta.url);
  await importAsDemo(page, NO_USER, 2);

  const dlg = await openList(page, `${NO_USER}\nHost extra\n  HostName extra.example.com\n  ProxyJump bastion`);
  const box = (name) => dlg.getByRole('checkbox', { name, exact: true });
  // Ticks made before anything is known to be saved, by hand and by the button.
  await box('app').uncheck();
  await box('app').check();
  await dlg.getByRole('button', { name: 'Select all' }).click();
  await dlg.getByLabel(/User name for servers/).fill('demo');
  await expect(dlg.getByText('Already saved', { exact: true })).toHaveCount(2);
  await expect(box('app')).not.toBeChecked();
  await expect(box('bastion')).not.toBeChecked();
  await expect(box('extra')).toBeChecked();

  // Ticked on purpose once it says so, a saved server stays ticked.
  await box('app').check();
  await dlg.getByLabel(/User name for servers/).fill('other');
  await expect(dlg.getByText('Already saved', { exact: true })).toHaveCount(0);
  await dlg.getByLabel(/User name for servers/).fill('demo');
  await expect(dlg.getByText('Already saved', { exact: true })).toHaveCount(2);
  await expect(box('app')).toBeChecked();
  await box('app').uncheck();

  await dlg.getByRole('button', { name: 'Add 1 server' }).click();
  await expect(dlg).toBeHidden();
  await expect(serverCard(page, 'extra')).toContainText('via bastion');
  await expect(serverCard(page, 'app')).toHaveCount(1);
  await expect(serverCard(page, 'bastion')).toHaveCount(1);
});

test('import: Add pressed while the list is still being brought up to date', async ({ page, harness }) => {
  const cotta = await harness.startCotta();
  await cotta.setupVault(PASSPHRASE);
  await unlockInUI(page, cotta.url);

  let slow = 0, refuse = false, imports = 0;
  await page.route('**/api/import/preview', async (route) => {
    await new Promise((resolve) => setTimeout(resolve, slow));
    if (refuse) return route.fulfill({ status: 422, json: { error: 'No list this time.', code: 'unparseable' } });
    return route.continue();
  });
  page.on('request', (r) => { if (r.url().endsWith('/api/import')) imports++; });

  const dlg = await openList(page, NO_USER);
  const user = dlg.getByLabel(/User name for servers/);
  slow = 1000;
  refuse = true;
  await user.fill('demo');
  await user.press('Enter');
  await expect(dlg.getByRole('alert')).toHaveText('No list this time.');
  await expect(dlg.getByRole('button', { name: 'Add 2 servers' })).toBeEnabled();
  expect(imports).toBe(0);

  refuse = false;
  await user.fill('demo2');
  await user.press('Enter');
  await expect(dlg.getByRole('button', { name: 'Adding…' })).toBeDisabled();
  await expect(dlg.getByRole('button', { name: 'Back' })).toBeDisabled();
  await page.keyboard.press('Enter');
  await expect(dlg).toBeHidden();
  await expect(serverCard(page, 'app')).toContainText('demo2@app.example.com');
  expect(imports).toBe(1);

  // By the time the answer is in, everything ticked turns out to be saved.
  slow = 0;
  await openList(page, NO_USER);
  slow = 1000;
  await user.fill('demo2');
  await user.press('Enter');
  await expect(dlg.getByRole('alert')).toContainText('Nothing left to add');
  await expect(dlg.getByRole('checkbox', { name: 'app', exact: true })).not.toBeChecked();
  expect(imports).toBe(1);
});
