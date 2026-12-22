import fs from 'node:fs/promises';
import { test, expect, unlockInUI, addServerInUI, expectConnected, PASSPHRASE } from '../fixtures.js';

test('files: upload, download byte for byte, and keep or replace a file that exists', async ({ page, harness }) => {
  const cotta = await harness.startCotta();
  const sshd = await harness.startSSHD();
  await cotta.setupVault(PASSPHRASE);
  await unlockInUI(page, cotta.url);

  // The other way of trusting a server: in the add dialog, before connecting.
  await addServerInUI(page, { name: 'Files Box', port: sshd.port, trust: true });
  await expectConnected(page);

  await page.getByRole('link', { name: 'Files', exact: true }).click();
  const files = page.getByRole('region', { name: 'Files on the server' });
  await expect(files.getByText('This folder is empty')).toBeVisible();

  const fileName = 'sample.bin';
  const transfers = page.getByRole('complementary', { name: 'Transfers' });

  async function upload(buffer) {
    const chooser = page.waitForEvent('filechooser');
    await files.getByRole('button', { name: 'Upload' }).click();
    await (await chooser).setFiles({ name: fileName, mimeType: 'application/octet-stream', buffer });
  }

  async function download() {
    await files.getByRole('checkbox', { name: `Select ${fileName}` }).check();
    const event = page.waitForEvent('download');
    await files.getByRole('button', { name: 'Download' }).click();
    const file = await event;
    expect(file.suggestedFilename()).toBe(fileName);
    return fs.readFile(await file.path());
  }

  const first = Buffer.from([0x00, 0x01, 0xfe, 0xff, 0x0d, 0x0a, 0x42, 0x00]);
  await upload(first);
  await expect(transfers.getByText('All finished')).toBeVisible();
  await expect(files.getByRole('button', { name: fileName })).toBeVisible();
  expect(await download()).toEqual(first);
  await transfers.getByRole('button', { name: 'Clear finished' }).click();

  const replace = page.getByRole('dialog').filter({
    has: page.getByRole('heading', { name: `Replace ${fileName}?` }),
  });

  // Skip: nothing is sent and the file is as it was.
  await upload(Buffer.from('must not arrive'));
  await replace.getByRole('button', { name: 'Skip' }).click();
  await expect(replace).toBeHidden();
  await expect(transfers).toBeHidden();
  expect(await download()).toEqual(first);

  // Replace: the new content arrives.
  const second = Buffer.from([0xde, 0xad, 0xbe, 0xef, 0x00, 0x11, 0x22]);
  await upload(second);
  await replace.getByRole('button', { name: 'Replace' }).click();
  await expect(transfers.getByText('All finished')).toBeVisible();
  expect(await download()).toEqual(second);
});
