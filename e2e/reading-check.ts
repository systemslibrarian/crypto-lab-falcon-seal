import { expect, type Page } from '@playwright/test';

// Independent full-copy expectations; do not import renderer data.
const expectedText = "Further reading Specification and standards already used by the signing and size-comparison exhibits. Falcon specification. Pierre-Alain Fouque, Jeffrey Hoffstein, Paul Kirchner, Vadim Lyubashevsky, Thomas Pornin, Thomas Prest, Thomas Ricosset, Gregor Seiler, William Whyte, Zhenfei Zhang. Falcon: Fast-Fourier Lattice-based Compact Signatures over NTRU. Specification v1.2, 2020. Official specification (no DOI listed). Defines the Falcon formats referenced by the lab. This citation identifies specification v1.2, separately from the ongoing FN-DSA standardization process. ML-DSA comparison standard. National Institute of Standards and Technology (US). Module-Lattice-Based Digital Signature Standard. FIPS 204, NIST, 2024. doi:10.6028/NIST.FIPS.204. Standard cited by the existing signature-size comparison. SLH-DSA comparison standard. National Institute of Standards and Technology (US). Stateless Hash-Based Digital Signature Standard. FIPS 205, NIST, 2024. doi:10.6028/NIST.FIPS.205. Standard cited by the existing signature-size comparison.";
const expectedLinks = [
  {
    "href": "https://falcon-sign.info/falcon.pdf",
    "text": "Official specification (no DOI listed)"
  },
  {
    "href": "https://doi.org/10.6028/NIST.FIPS.204",
    "text": "doi:10.6028/NIST.FIPS.204"
  },
  {
    "href": "https://doi.org/10.6028/NIST.FIPS.205",
    "text": "doi:10.6028/NIST.FIPS.205"
  }
];

export async function expectFurtherReading(page: Page): Promise<void> {
  const section = page.locator('#further-reading');
  await expect(section).toHaveCount(1);
  await expect(section).toBeVisible();
  await expect(section.getByRole('heading', { name: 'Further reading', exact: true })).toBeVisible();
  await expect(section).toHaveText(expectedText, { useInnerText: true });
  expect(await section.evaluate(el => el.closest('main, details, [hidden]') === null)).toBe(true);
  await expect(section.getByRole('listitem')).toHaveCount(3);
  const links = section.getByRole('link');
  await expect(links).toHaveCount(expectedLinks.length);
  for (const [i, link] of expectedLinks.entries()) {
    await expect(links.nth(i)).toHaveAttribute('href', link.href);
    await expect(links.nth(i)).toHaveText(link.text);
    await expect(links.nth(i)).toHaveAttribute('target', '_blank');
    await expect(links.nth(i)).toHaveAttribute('rel', 'noopener noreferrer');
  }
}
