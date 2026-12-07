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
