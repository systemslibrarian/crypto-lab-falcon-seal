import { expect, test } from '@playwright/test';
import AxeBuilder from '@axe-core/playwright';

test('the guided tour explains the toy retry and leaves success to the actual verdict', async ({ page }) => {
  await page.goto('./');
  await expect(page.locator('#td-retry-scope')).toContainText('Each toy attempt samples a 16-byte nonce');
  await expect(page.locator('#td-retry-scope')).toContainText('keeps the challenge fixed');
  // Read the tour without running any of its automatic demonstrations.
  await page.evaluate(() => {
    document.addEventListener('click', event => {
      if (!event.isTrusted && (event.target as Element).closest('button')) {
        event.preventDefault();
        event.stopImmediatePropagation();
      }
    }, { capture: true });
    document.addEventListener('submit', event => {
      event.preventDefault();
      event.stopImmediatePropagation();
    }, { capture: true });
  });
  await page.locator('#tour-btn').press('Enter');
  const tour = page.getByRole('dialog', { name: 'Guided tour' });
  const next = tour.locator('[data-tour="next"]');
  const heading = tour.getByRole('heading');
  for (let step = 0; step < 3; step++) await next.press('Enter');
  await expect(tour).toContainText('completed toy basis and Babai round-off');
  for (let step = 3; step < 10; step++) await next.press('Enter');
  await expect(heading).toHaveText('Sign with the trapdoor — the key is load-bearing');
  await expect(tour).toContainText('Read the result below to see whether it found a short pair');
  await expect(page.locator('#td-sign-out')).toBeEmpty();
  await next.press('Enter');
  await next.press('Enter');
  await expect(tour).toContainText('fixed 1,332-byte wrapper buffer');
  const scan = await new AxeBuilder({ page }).include('[role=dialog]')
    .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa']).analyze();
  expect(scan.violations).toEqual([]);
});

test('quiz and tour treat finite toy results as classroom evidence', async ({ page }) => {
  await page.goto('./');
  const quiz = page.locator('[data-quiz-id="q3"]');
  await quiz.locator('button[data-correct="true"]').press('Enter');
  const feedback = quiz.locator('[data-quiz-feedback]');
  await expect(feedback).toContainText('finite trials establish the displayed outcomes for those samples');
  await expect(feedback).toContainText('A security claim requires a separate argument');

  // Read the tour without executing its automatic demonstrations.
  await page.evaluate(() => {
    document.addEventListener('click', event => {
      if (!event.isTrusted && (event.target as Element).closest('button')) {
        event.preventDefault();
        event.stopImmediatePropagation();
      }
    }, { capture: true });
    document.addEventListener('submit', event => {
      event.preventDefault();
      event.stopImmediatePropagation();
    }, { capture: true });
  });
  await page.locator('#tour-btn').press('Enter');
  const tour = page.getByRole('dialog', { name: 'Guided tour' });
  const next = tour.locator('[data-tour="next"]');
  const heading = tour.getByRole('heading');
  for (let step = 0; step < 12 && await heading.textContent() !== 'What the public-only trial shows'; step++) {
    await next.press('Enter');
  }
  await expect(heading).toHaveText('What the public-only trial shows');
  await expect(tour).toContainText('separate acceptance conditions');
  await expect(tour).toContainText('sampled public-only attempts in this toy configuration');
  const { violations } = await new AxeBuilder({ page }).include('[role=dialog]')
    .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa']).analyze();
  expect(violations).toEqual([]);
});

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

test('sampler timing wording scopes the correlation to the model', async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 850 });
  await page.goto('./#panel-5');
  const scope = page.locator('#sampler-timing-scope');
  await expect(scope).toContainText('What real timings reveal depends on the implementation and the measurement setup');
  await expect(scope).toContainText('does not establish coefficient or key recovery');
  await expect(scope.getByRole('link', { name: 'Falcon v1.2, §2.7.2' })).toHaveAttribute('href', 'https://falcon-sign.info/falcon.pdf#page=20');

  const panel = page.locator('#panel-5');
  for (const mode of ['Constant-time timing model', 'Leaky (time ∝ |sample|)']) {
    await panel.getByRole('radio', { name: mode, exact: true }).check();
    await page.locator('#sample-btn').press('Enter');
    await expect(panel.getByRole('img', { name: 'Simulated timing histogram' })).toBeVisible();
  }
  const result = await new AxeBuilder({ page }).include('#sampler-timing-scope').include('#timing-viz')
    .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa']).analyze();
  expect(result.violations).toEqual([]);
});

test('timing preview and controls identify synthetic data throughout', async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 850 });
  await page.goto('./#panel-5');
  await expect(page.locator('.cl-hero-desc')).toContainText('compare synthetic sampler timings');
  for (const meta of ['meta[property="og:description"]', 'meta[name="twitter:description"]']) {
    await expect(page.locator(meta)).toHaveAttribute('content', /compare synthetic sampler timings/);
  }
  const panel = page.locator('#panel-5');
  const comparison = panel.getByRole('button', { name: 'Compare 25,600 synthetic samples' });
  await expect(comparison).toBeVisible();
  await expect(panel.locator('#attack-viz')).toContainText('sample magnitudes known to the model');
  await panel.getByRole('radio', { name: 'Leaky (time ∝ |sample|)' }).check();
  await panel.locator('#sample-btn').press('Enter');
  await expect(panel.locator('#timing-viz')).toContainText('The lab generated both values');
  const result = await new AxeBuilder({ page }).include('.cl-hero').include('#panel-5')
    .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa']).analyze();
  expect(result.violations).toEqual([]);
});
