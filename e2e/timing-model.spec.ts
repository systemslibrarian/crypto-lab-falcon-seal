import { expect, test } from '@playwright/test';
import AxeBuilder from '@axe-core/playwright';

test('timing model labels synthetic values in the lesson and guided tour', async ({ page }) => {
  await page.goto('./');
  const panel = page.locator('#panel-5');
  await expect(panel).toContainText('No sampler runtime or browser timer resolution is measured');
  await expect(panel).toContainText('sample magnitudes already known to the simulator');
  await page.locator('#sample-btn').press('Enter');
  await expect(panel.getByRole('img', { name: 'Simulated timing histogram' })).toBeVisible();
  await panel.getByRole('radio', { name: 'Leaky (time ∝ |sample|)' }).check();
  await page.locator('#sample-btn').press('Enter');
  await expect(panel.locator('#timing-viz')).toContainText('by construction');
  const result = await new AxeBuilder({ page }).include('#timing-viz')
    .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa']).analyze();
  expect(result.violations).toEqual([]);

  // Inspect the tour narration with its unrelated automatic demonstrations disabled.
  await page.evaluate(() => {
    document.addEventListener('click', (event) => {
      if ((event.target as Element).closest('#forge-btn, #attack-btn')) {
        event.stopImmediatePropagation();
      }
    }, { capture: true });
  });
  await page.locator('#tour-btn').press('Enter');
  const tour = page.getByRole('dialog', { name: 'Guided tour' });
  const next = tour.locator('[data-tour="next"]');
  const heading = tour.getByRole('heading');
  for (let step = 0; step < 9 && await heading.textContent() !== 'Compare synthetic timing distributions'; step++) {
    await next.press('Enter');
  }
  await expect(heading).toHaveText('Compare synthetic timing distributions');
  await expect(tour).toContainText('This histogram shows simulated timing values.');
  await next.press('Enter');
  await expect(heading).toHaveText('What the timing model establishes');
  await expect(tour).toContainText('branch tracing and electromagnetic measurements');
});
