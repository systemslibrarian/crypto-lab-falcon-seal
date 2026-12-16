import { expect, test } from '@playwright/test';
import AxeBuilder from '@axe-core/playwright';

test('the keyboard parameter selector keeps focus on the newly selected set', async ({ page }) => {
  await page.goto('.');
  const selector = page.getByRole('group', { name: 'Falcon parameter set selector' });
  const falcon512 = selector.getByRole('radio', { name: /Falcon-512/ });
  const falcon1024 = selector.getByRole('radio', { name: /Falcon-1024/ });

  await expect(falcon512).toBeChecked();
  await falcon512.press('ArrowRight');
  await expect(falcon1024).toBeChecked();
  await expect(falcon1024).toBeFocused({ timeout: 1500 });
  await expect(page.getByRole('button', { name: 'Generate Falcon-1024 keypair' })).toBeVisible();

  await page.keyboard.press('ArrowLeft');
  await expect(falcon512).toBeChecked();
  await expect(falcon512).toBeFocused();
  await expect(page.getByRole('button', { name: 'Generate Falcon-512 keypair' })).toBeVisible();
  const results = await new AxeBuilder({ page }).include('.paramset')
    .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa']).analyze();
  expect(results.violations).toEqual([]);
});
