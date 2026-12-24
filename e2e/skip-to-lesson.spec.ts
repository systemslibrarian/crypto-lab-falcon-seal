import { expect, test } from '@playwright/test';

for (const width of [390, 1280]) {
  test(`skip to content focuses the Falcon Seal lesson at ${width}px`, async ({ page }) => {
    await page.setViewportSize({ width, height: 850 });
    await page.goto('./');
    const lesson = page.getByRole('main', { name: 'Falcon Seal interactive demo' });
    await expect(lesson).toBeVisible();
    const shared = page.getByRole('link', { name: 'Skip to content', exact: true });
    await page.keyboard.press('Tab');
    await expect(shared).toBeFocused();
    await page.keyboard.press('Enter');
    await expect(lesson).toBeFocused();
    await expect(page).toHaveURL(/#app$/);
    await expect(page.getByRole('link', { name: /^Skip to (main )?content$/i })).toHaveCount(1);
  });
}
