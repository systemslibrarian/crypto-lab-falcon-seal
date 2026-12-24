import { expect, type Page } from '@playwright/test';

// Independent full-copy expectations; do not import renderer data.
const expectedText = "Further reading The research papers and specifications behind this lab: where each construction comes from, the attacks and analyses that test it, and the standards it follows. Each note says what that source adds to this lab. Falcon specification. Pierre-Alain Fouque, Jeffrey Hoffstein, Paul Kirchner, Vadim Lyubashevsky, Thomas Pornin, Thomas Prest, Thomas Ricosset, Gregor Seiler, William Whyte, Zhenfei Zhang. Falcon: Fast-Fourier Lattice-based Compact Signatures over NTRU. Specification v1.2, 2020. Official specification (no DOI listed). Defines the Falcon formats referenced by the lab. This citation identifies specification v1.2, separately from the ongoing FN-DSA standardization process. Origin of hash-and-sign lattice signatures. Craig Gentry, Chris Peikert, Vinod Vaikuntanathan. Trapdoors for Hard Lattices and New Cryptographic Constructions. Proceedings of the 40th Annual ACM Symposium on Theory of Computing (STOC 2008), ACM, 2008. doi:10.1145/1374376.1374407. Introduces hash-and-sign signatures from lattice trapdoors, signed with a Gaussian sampler whose output is oblivious to the geometry of the secret basis; Falcon instantiates this framework over NTRU lattices, and Panel 4's proof-boundary note refers to its proof. Origin of Fast Fourier Sampling. Léo Ducas, Thomas Prest. Fast Fourier Orthogonalization. Proceedings of the ACM International Symposium on Symbolic and Algebraic Computation (ISSAC 2016), ACM, 2016. doi:10.1145/2930889.2930923. Brings FFT ideas to the Gram–Schmidt orthogonalization of matrices with circulant blocks, giving a quasi-linear nearest-plane algorithm that adapts to Gaussian samplers; these are the algorithms behind the fast Fourier sampling that Panel 6's reference Falcon uses and that, as Panels 2 and 7 say, the lab's own toy signers do not. The analysis uses unit-cost real arithmetic. Floating-point precision, numerical stability, constant-time behavior and resistance to side channels require separate implementation evidence. Key-recovery attack on GGH and NTRUSign signatures. Phong Q. Nguyen, Oded Regev. Learning a Parallelepiped: Cryptanalysis of GGH and NTRU Signatures. Advances in Cryptology – EUROCRYPT 2006, Springer, 2006. doi:10.1007/11761679_17. Recovers the secret basis from a collection of signatures when each one is made by rounding with that basis, as in GGH and NTRUSign; Panel 7's toy signer uses the same Babai round-off, and this attack is why Falcon samples from a Gaussian instead. Cache-timing attack on a lattice signature's Gaussian sampler. Leon Groot Bruinderink, Andreas Hülsing, Tanja Lange, Yuval Yarom. Flush, Gauss, and Reload – A Cache Attack on the BLISS Lattice-Based Signature Scheme. Cryptographic Hardware and Embedded Systems – CHES 2016, Springer, 2016. doi:10.1007/978-3-662-53140-2_16. Recovers BLISS signing keys through a cache side channel on the scheme's Gaussian sampler; Panel 5's reference note names it as the statistical attack that the panel's synthetic timing model imitates. Electromagnetic key-recovery attack on Falcon. Emre Karabulut, Aydin Aysu. FALCON Down: Breaking FALCON Post-Quantum Signature Scheme through Side-Channel Attacks. Proceedings of the 58th ACM/IEEE Design Automation Conference (DAC 2021), 2021. doi:10.1109/dac18074.2021.9586131. Extracts Falcon signing keys from about 10,000 electromagnetic measurements of the reference software on an ARM Cortex-M4 by targeting the floating-point multiplications in its Fast Fourier Transform; the first physical attack of the kind Panel 5's research notes describe, which this lab's timing model does not reproduce. ML-DSA comparison standard. National Institute of Standards and Technology (US). Module-Lattice-Based Digital Signature Standard. FIPS 204, NIST, 2024. doi:10.6028/NIST.FIPS.204. Standard cited by the existing signature-size comparison. SLH-DSA comparison standard. National Institute of Standards and Technology (US). Stateless Hash-Based Digital Signature Standard. FIPS 205, NIST, 2024. doi:10.6028/NIST.FIPS.205. Standard cited by the existing signature-size comparison.";
const expectedLinks = [
  {
    "href": "https://falcon-sign.info/falcon.pdf",
    "text": "Official specification (no DOI listed)"
  },
  {
    "href": "https://doi.org/10.1145/1374376.1374407",
    "text": "doi:10.1145/1374376.1374407"
  },
  {
    "href": "https://doi.org/10.1145/2930889.2930923",
    "text": "doi:10.1145/2930889.2930923"
  },
  {
    "href": "https://doi.org/10.1007/11761679_17",
    "text": "doi:10.1007/11761679_17"
  },
  {
    "href": "https://doi.org/10.1007/978-3-662-53140-2_16",
    "text": "doi:10.1007/978-3-662-53140-2_16"
  },
  {
    "href": "https://doi.org/10.1109/dac18074.2021.9586131",
    "text": "doi:10.1109/dac18074.2021.9586131"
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
  await expect(section.getByRole('listitem')).toHaveCount(8);
  const links = section.getByRole('link');
  await expect(links).toHaveCount(expectedLinks.length);
  for (const [i, link] of expectedLinks.entries()) {
    await expect(links.nth(i)).toHaveAttribute('href', link.href);
    await expect(links.nth(i)).toHaveText(link.text);
    await expect(links.nth(i)).toHaveAttribute('target', '_blank');
    await expect(links.nth(i)).toHaveAttribute('rel', 'noopener noreferrer');
  }
}
