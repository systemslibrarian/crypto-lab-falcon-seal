export type SignatureRow = {
  parameterSet: string;
  /**
   * The NIST security strength category the scheme's own specification claims
   * for this parameter set. These do NOT line up across schemes: the smallest
   * ML-DSA set is category 2, not category 1 (FIPS 204), while Falcon-512 and
   * SLH-DSA-128s are category 1. Never present the three smallest sets as if
   * they sat at the same security level.
   */
  nistCategory: string;
  publicKeyBytes: number;
  signatureBytes: number;
  /**
   * Set ONLY where signatureBytes is not a fixed length. Falcon signatures are
   * variable-length: signatureBytes carries the PADDED constant the spec tables
   * quote, and this note records the raw compressed range actually produced.
   * ML-DSA and SLH-DSA signatures are exact and fixed, so their rows leave this
   * undefined and render bare — the asymmetry is the point.
   */
  signatureNote?: string;
  keygenTimeMs: number;
  signTimeMs: number;
  verifyTimeMs: number;
  securityAssumption: string;
  implementationComplexity: string;
  status: string;
};

export const comparisonRowsLevel1: SignatureRow[] = [
  {
    parameterSet: 'Falcon-512',
    nistCategory: '1',
    publicKeyBytes: 897,
    signatureBytes: 666,
    signatureNote: 'padded; raw is variable and ran 647–664 over 20,000 signatures',
    /* These three were unsourced constants described on the page as
       reference-software measurements, while sitting 25 to 60 times above the
       specification's own reference-implementation table. Replaced with that
       table (Falcon v1.2 §4.5, Intel Core i5-8259U at 2.3 GHz, TurboBoost
       disabled, fully constant-time AVX2/FMA build): keygen 8.64 ms, 5,948.1
       signatures/s -> 0.17 ms, 27,933.0 verifications/s -> 0.036 ms. */
    keygenTimeMs: 8.64,
    signTimeMs: 0.17,
    verifyTimeMs: 0.036,
    securityAssumption: 'Legacy Falcon: NTRU/R-SIS-family hardness; the 2026 proof is for modified Falcon+',
    implementationComplexity: 'High (FFT + Gaussian sampler)',
    status: 'Candidate when size dominates; requires a mature side-channel-hardened implementation'
  },
  {
    parameterSet: 'ML-DSA-44',
    nistCategory: '2',
    publicKeyBytes: 1312,
    signatureBytes: 2420,
    keygenTimeMs: 0.8,
    signTimeMs: 1.4,
    verifyTimeMs: 0.6,
    securityAssumption: 'Module lattice (Module-SIS / Module-LWE)',
    implementationComplexity: 'Medium',
    status: 'NIST primary lattice standard'
  },
  {
    parameterSet: 'SLH-DSA-128s',
    nistCategory: '1',
    publicKeyBytes: 32,
    signatureBytes: 7856,
    keygenTimeMs: 0.2,
    signTimeMs: 45,
    verifyTimeMs: 9.8,
    securityAssumption: 'Hash-based (stateless hypertree)',
    implementationComplexity: 'Medium-High',
    status: 'Conservative, large signatures'
  }
];

export const comparisonRowsLevel5: SignatureRow[] = [
  {
    parameterSet: 'Falcon-1024',
    nistCategory: '5',
    publicKeyBytes: 1793,
    signatureBytes: 1280,
    signatureNote: 'padded; raw is variable and can exceed it — 1,259–1,284 over 20,000 signatures',
    /* Same table, degree 1024: keygen 27.45 ms, 2,913.0 signatures/s ->
       0.34 ms, 13,650.0 verifications/s -> 0.073 ms. See the Falcon-512 row. */
    keygenTimeMs: 27.45,
    signTimeMs: 0.34,
    verifyTimeMs: 0.073,
    securityAssumption: 'Legacy Falcon: NTRU/R-SIS-family hardness; the 2026 proof is for modified Falcon+',
    implementationComplexity: 'High (sampler subtlety)',
    status: 'Compact at NIST Level 5'
  },
  {
    parameterSet: 'ML-DSA-87',
    nistCategory: '5',
    publicKeyBytes: 2592,
    signatureBytes: 4627,
    keygenTimeMs: 2.0,
    signTimeMs: 3.5,
    verifyTimeMs: 1.2,
    securityAssumption: 'Module lattice (Module-SIS / Module-LWE)',
    implementationComplexity: 'Medium',
    status: 'Broader implementation footprint'
  },
  {
    parameterSet: 'SLH-DSA-256s',
    nistCategory: '5',
    publicKeyBytes: 64,
    signatureBytes: 29792,
    keygenTimeMs: 0.3,
    signTimeMs: 145,
    verifyTimeMs: 31,
    securityAssumption: 'Hash-based (stateless hypertree)',
    implementationComplexity: 'Medium-High',
    status: 'Very large signatures'
  }
];

/**
 * The single wording for the variable-length caveat. Both comparison tables and
 * the published-sizes table resolve their marker to this, so the three cannot
 * drift apart.
 */
export const FALCON_SIG_FOOTNOTE =
  'Falcon signatures are variable-length. The quoted figures are the PADDED sizes, which are exact: falcon512padded returned 666 B and falcon1024padded 1,280 B on every signature measured. Raw compressed signatures are a distribution, not an interval — over 20,000 signatures each (@noble/post-quantum 0.7.1, 40 keys × 500) Falcon-512 ran 647–664 B and Falcon-1024 ran 1,259–1,284 B, and both extremes widened when the sample grew from 4,000 to 20,000, so these are observed ranges rather than bounds. Falcon-512 never reached its padded 666 B in 24,000 observations. Falcon-1024 EXCEEDED its padded 1,280 B in 20 of 20,000 (0.100%): raw is not always smaller than padded. ML-DSA and SLH-DSA signature sizes are exact and fixed.';

export const references = [
  'Falcon specification v1.2 (01/10/2020): Fouque, Hoffstein, Kirchner, Lyubashevsky, Pornin, Prest, Ricosset, Seiler, Whyte &amp; Zhang — the ten authors on its title page.',
  'Ducas &amp; Prest (2016): <a href="https://www.di.ens.fr/~prest/Publications/FFO.pdf" target="_blank" rel="noreferrer">Fast Fourier Orthogonalization</a> (ISSAC 2016) — the structured algorithms behind Falcon Fast Fourier Sampling. Its complexity analysis assumes unit-cost real arithmetic and explicitly does not study floating-point approximation or numerical stability; it does not establish a precision budget, constant-time behavior, or side-channel resistance.',
  'Fouque, Gajland, de Groote, Janneck &amp; Kiltz (2026): <a href="https://eprint.iacr.org/2024/1769" target="_blank" rel="noreferrer">A Closer Look at Falcon</a> — the original GPV proof does not carry over to legacy Falcon as claimed. The random-oracle proof is for modified Falcon+: UF-CMA is tied to multi-target R-ISIS and SUF-CMA also to R-SPISIS, conditionally assuming these tailored problems are as hard as SIS. The paper reports 113 bits for Falcon+-512 at 2^64 signing queries, 119 bits at 2^58, and 256 bits for Falcon+-1024.',
  'NIST PQC signature context: FIPS 204 (ML-DSA) and FIPS 205 (SLH-DSA) are published. NIST reports that a FIPS 206 (FN-DSA) draft has been under development internally; as checked 29 November 2026, no public draft appears in NIST\'s <a href="https://csrc.nist.gov/publications/fips" target="_blank" rel="noreferrer">FIPS listing</a>, and its <a href="https://csrc.nist.gov/projects/post-quantum-cryptography/post-quantum-cryptography-standardization" target="_blank" rel="noreferrer">PQC project page</a> still labels FIPS 206 “in development.”',
  'Halmans, Kumar &amp; Güneysu, <a href="https://eprint.iacr.org/2026/2431" target="_blank" rel="noreferrer">Flying, Not Floating</a> (ePrint 2026/2431, 12 October 2026): fixed-point Falcon-512/1024 on Cortex-M4; preprint, not a final standard or side-channel certification.',
  'Falcon timings are the specification\'s own reference-implementation figures (Falcon v1.2 §4.5, Intel Core i5-8259U at 2.3 GHz with TurboBoost disabled), converted from signatures and verifications per second. The ML-DSA and SLH-DSA timings are indicative only and are not quoted from any table cited here. All timings are hardware-dependent.'
];
