import { AxeBuilder } from '@axe-core/playwright';
import { expect, test } from '@playwright/test';

test('the ordinary full-basis demonstration discloses its empty-input sample', async ({ page }) => {
  test.setTimeout(90_000);
  await page.goto('.');
  await page.locator('#message-input').fill('');
  await expect(page.locator('#td-sign')).toHaveAccessibleDescription(/field is empty.*literal text Falcon/);
  await page.locator('#td-keygen').click();
  await expect(page.locator('#td-key')).toContainText('Key generated', { timeout: 60_000 });
  await page.locator('#td-sign').click();
  await expect(page.locator('#td-sign-out')).toContainText('VALID', { timeout: 60_000 });
  await expect(page.locator('#td-sign-out').getByRole('table', { name: /Signing “Falcon”/ })).toBeVisible();
  await expect(page.locator('#message-input')).toHaveValue('');
});

test('an empty message has different rules in the illustrative and WebAssembly panels', async ({ page }) => {
  await page.goto('./');
  const message = page.getByRole('textbox', { name: 'Message to sign', exact: true });
  await message.fill('');
  await expect(message).not.toHaveAttribute('required', '');
  await expect(message).toHaveAccessibleDescription(
    /Illustrative Sign needs at least one non-whitespace character.*Panel 6 accepts a zero-byte message/,
  );

  await page.locator('#keygen-btn').click();
  await expect(page.locator('#key-info')).toContainText('encoded Falcon private key');
  await page.getByRole('button', { name: 'Sign message with illustrative Falcon flow' }).press('Enter');
  await expect(page.locator('#verify-info')).toContainText(
    'Illustrative Sign needs at least one non-whitespace character.',
  );
  await expect(page.locator('#sign-info')).toBeEmpty();

  const run = page.locator('#real-falcon-btn');
  await run.press('Enter');
  const output = page.locator('#real-falcon-info');
  await expect(output.getByText('✅ valid', { exact: true })).toBeVisible({ timeout: 60_000 });
  await expect(output.locator('caption')).toContainText('0-byte message');
  await expect(run).toBeFocused();
  const { violations } = await new AxeBuilder({ page })
    .include('#panel-3').include('#panel-6')
    .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa']).analyze();
  expect(violations).toEqual([]);
  await message.fill(' ');
  await expect(output).toBeEmpty();
});
