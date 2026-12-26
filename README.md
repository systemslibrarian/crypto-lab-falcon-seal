# crypto-lab-falcon-seal

## What It Is

crypto-lab-falcon-seal is a browser-based teaching demo for Falcon-512 and Falcon-1024 (selected by NIST for standardization as **FN-DSA**, to be published as **FIPS 206 (in development)**), a post-quantum asymmetric digital signature family built on the NTRU Lattice and Fast Fourier Sampling. It walks through key generation, signing, verification, and comparison with ML-DSA and SLH-DSA. The problem it solves is authenticity and tamper detection: a real signature verifies a particular message under a public key. Identifying who signed it requires a trusted association between that key and the signer. The repository is explicit about scope, and the scope is not uniform — the lab has three distinct signing layers, and a claim true of one is usually false of another:

- **Layer A — illustrative, full-size (Panels 2-3).** Nominal Falcon-512/1024 dimensions and real NTRU public-key arithmetic, but the signer is intentionally forgeable and never reads the private trapdoor. Labelled **Illustrative - not production Falcon** wherever it appears.
- **Layer B — a real NTRU trapdoor at toy scale (Panel 7).** At `n = 8` it samples `(f, g)` from Falcon's own key distribution, **solves the NTRU equation `f·G − g·F = q`** exactly in BigInt arithmetic for the completion `(F, G)`, signs by Babai round-off against the full 2n-dimensional basis, and verifies Falcon's real equation `s₁ + s₂·h ≡ c (mod q)` together with the norm bound. It illustrates how the completed basis helps the toy signer find a short vector that passes both checks. This finite classroom model uses round-off in place of Falcon's fast-Fourier Gaussian sampler.
- **Layer C — real Falcon-1024 (Panel 6).** The reference implementation compiled to WebAssembly, for real key generation, signing, verification, sizes and timings.

Every statement below about what the demo "does not have" is scoped to Layer A unless it says otherwise.

### What "illustrative" means for the Layer A signing path specifically

Sharper than the label suggests: **the Panel 2-3 signing flow does not use the private key.** `signFalconIllustrative` samples `s` from a centred Gaussian and loops on `‖s‖²` alone. The challenge `c` is computed but is not an input to the sampler, and `privateKey.f` / `privateKey.g` are never read — the message is bound afterwards, by publishing the digest of `u = h·s − c`. So the scheme is trivially forgeable, and the **Forge like a pro** button in Panel 3 runs the identical sampling loop with no private key and is accepted by the verifier. `tests/falcon.test.ts` asserts that the forgery succeeds.

This is not a small unimplemented corner. Real Falcon signs by using the full trapdoor basis (f, g, F, G) to sample a short (s₁, s₂) satisfying the fixed equation s₁ + s₂·h = c. Reaching that at Falcon's own dimensions needs two substantial pieces Layer A does not have: its keygen stops at (f, g, h) and never computes or retains a completion (F, G) by solving the NTRU equation f·G − g·F = q; and fast-Fourier sampling additionally needs an LDL tree and sufficiently precise real-number arithmetic over R = Z[x]/(xⁿ+1), implemented with floating point in the reference software. Fixed-point alternatives exist; an integer NTT mod q alone supplies neither form of Fast Fourier Sampling.

Panel 7 supplies the first of those two pieces, by dropping the dimension until an exact solve is cheap: at n = 8 it does compute (F, G), and it does sign with the completed basis. It does not supply the second — round-off stands in for the randomized Gaussian sampler. [Nguyen and Regev, §§5.1.1–5.1.2](https://doi.org/10.1007/s00145-008-9031-0), report two results for unperturbed NTRUSign-251: 90,000 signatures without using NTRU lattice symmetries, and as few as 400 signatures when those symmetries were used. Both counts describe the studied NTRUSign settings. Layer A stops before the NTRU solve at n = 512 or 1024. Layer C delegates full Falcon-1024 key generation to the reference WebAssembly implementation, which solves the NTRU equation. The encoded private key stores f, g and F, with G reconstructed when needed. See the [Falcon specification v1.2](https://falcon-sign.info/falcon.pdf).

What the Layer A flow still teaches honestly: computing the public polynomial `h` from `f` and `g` with a negacyclic NTT, one part of Falcon key generation, the hash-to-challenge step, the shape of a rejection loop, two separate classroom checks, and — via the forge button — what it looks like when a norm check is not tied to an equation. Editing only the message can fail the digest comparison while leaving the squared norm of the unchanged signature vector intact. Falcon v1.2 §3.10 reconstructs the first vector from the message-derived challenge and checks the norm of the pair. Panel 7 checks the equation and the norm bound together. Its finite trials show the outcomes of the sampled inputs. A security claim requires an argument about the full scheme and its parameters. One further calibration note: the rejection bound this demo enforces (800 for Falcon-512) is a demo constant tuned to its σ = 1.2 sampler, not Falcon-512's ⌊β²⌋ = 34,034,726; both are now shown side by side wherever the bound appears.

The pasted-JSON verifier checks consistency with the public key included in the same file. A passing illustrative result does not authenticate the author or prove possession of a private key. The WebAssembly panel runs real Falcon-1024 on the exact UTF-8 message in Panel 3, including an empty message. Shared classroom messages use the field’s LF line breaks and retain other UTF-8 characters, including U+0000.

Panel 7 draws a new 16-byte nonce before each toy round-off attempt. [Falcon v1.2 §3.9, Algorithm 10](https://falcon-sign.info/falcon.pdf#page=39) draws a 40-byte salt once and keeps the challenge fixed while resampling the signature pair. The guided tour uses the displayed result to tell the learner whether the toy accepted an attempt.

## When to Use It

- **Bandwidth-constrained certificate chains and handshakes** — Falcon's published signature sizes are much smaller than ML-DSA and SLH-DSA, so it fits when transmitted bytes are a hard limit.
- **IoT firmware signing and secure update delivery** — compact signatures reduce overhead on constrained devices, radios, and boot chains.
- **Signature-heavy systems that can afford implementation care** — Falcon is a strong fit when signature size matters most and you can depend on a constant-time, audited implementation.
- Do NOT use this in production — the repository intentionally uses educational approximations, so it is for learning and comparison rather than live deployment.

## Live Demo

**[systemslibrarian.github.io/crypto-lab-falcon-seal](https://systemslibrarian.github.io/crypto-lab-falcon-seal/)**

Panels 2–3 use the selected Falcon-512 or Falcon-1024 dimensions to illustrate key generation, signing, and verification. The illustrative signer does not use the private key. For genuine signatures, Panel 6 runs the reference Falcon-1024 implementation in WebAssembly to generate a keypair, sign your exact message bytes, and verify the signature. Press **▶ Walk me through it** for a guided tour from the lattice primer through the toy trapdoor mechanism to the WebAssembly finale. Beyond the core flow:

- **Babai lattice playground** — click to place a target on a 2D lattice, then decode it with the private short basis vs the public long basis (same lattice!) and compare coordinate round-off with an independently enumerated closest point. The short basis can still miss. The verdict compares exact squared distances on the integer grid and counts distinct points tied at the minimum as equally close. The text gives the target, the rounded point, and one closest point so the coordinates are available with keyboard and screen-reader use.
- **Forgery playground (classroom model)** — the controls check a stored digest and the squared norm of a single illustrative vector. The results describe this model. Falcon's actual verifier reconstructs the other component and checks the norm of the pair. Panel 6 runs genuine Falcon-1024 verification.
- **Timing model** — compare synthetic histograms with and without a dependence on sample magnitude. The simulator correlates its assigned timing values with the magnitudes used to generate them. A flat histogram here gives no assurance about real implementations or browser timing. Groot Bruinderink et al. (CHES 2016) studied BLISS using a cache side channel. Espitau et al. (ACM CCS 2017) used branch tracing and electromagnetic measurements.
- **Paste-to-verify** — signature exports embed the message, full vector s, and public key; trade JSON with a classmate and verify (or tamper with) it on the other end.
- **Real Falcon-1024 in WebAssembly** — real keygen, signing, verification, timings from the reference implementation, run on your machine. The panel reports the variable-length compressed signature separately from the wrapper’s fixed 1,332-byte buffer (2-byte length prefix and up to 1,330 signature bytes). The 1,280-byte padded format is a different encoding specified in Falcon v1.2, §3.11.3 and Table 3.3.
- **Comprehension quizzes** with a persistent score and review links.

Panel 4 compares the published sizes from Falcon v1.2, FIPS 204 (ML-DSA) and FIPS 205 (SLH-DSA). Timing figures are from the Falcon reference implementation on the system described in [Falcon v1.2, §4.5](https://falcon-sign.info/falcon.pdf#page=61). Dashes mark the missing ML-DSA and SLH-DSA timings. A cross-scheme speed comparison needs measurements under comparable conditions.

## What Can Go Wrong

- **Single-target-trace key-expansion leakage — revised 29 November 2026.** Li, Ma, Dou and Guo report complete key recovery from one *target* power trace on PQClean Falcon-512 `sign_dyn` on ARM Cortex-M4 at -O0, -Os and -O3. This is a profiled attack: first, a controlled clone with attacker-chosen keys and inputs supplies offline training traces; only the later target phase uses one trace from the unknown key. In their separate optimized assembly experiment, ten target traces recovered 53 of 100 test keys. The leakage occurs during secret-key expansion, before Gaussian sampling. These measured results require physical power observation of the evaluated implementations; they do not establish a mathematical break of Falcon or FN-DSA, or a vulnerability in this browser build. This lab does not reproduce the hardware attack. [Li et al., *One Fell Swoop*, ePrint 2025/2159](https://eprint.iacr.org/2025/2159), accepted to TCHES 2027. Demonstrated result under a specific profiled attack model. Visible in [Panel 5 — Single-trace key-expansion leakage](https://systemslibrarian.github.io/crypto-lab-falcon-seal/#single-trace-expansion).

- **One target trace still needs profiling — 13 November 2026.** [FALCON-PARE, ePrint 2026/2888](https://eprint.iacr.org/2026/2888) is a preprint reporting physical Falcon-512 recovery on STM32F407. Profiling on a controlled clone precedes the single target power trace: 40 profiling traces at -O0 and 120 at -O3 were the minimum tested budgets. The attack retains the full valid coefficient range; dropping rare valid coefficients can exclude the correct key. This differs from the other key-expansion and sampler studies, is not a mathematical break, and is not reproduced by the browser. See [Panel 5 — FALCON-PARE](https://systemslibrarian.github.io/crypto-lab-falcon-seal/#falcon-pare-research).

- **Combined sampler leakage — revised 29 November 2026.** Kim et al. combine several Gaussian-sampler power leaks in a profiled Falcon-512 (`n = 512`) attack. Their classifiers used five profiling keys, and the target traces used known GPIO markers around each `SamplerZ` call; extending the result to an uninstrumented binary would additionally require autonomous call segmentation. On c-fn-dsa, the reported 38-of-50 recovery within 200 signatures is the best of four explored post-processing configurations, despite a constant-time CLZ conversion instruction. Protecting one operation does not protect every leakage channel. This preprint requires physical power measurements and profiling; it does not establish a mathematical break of Falcon or vulnerability of this browser build. Panel 5 models timing and does not reproduce the hardware experiment. [Primary source: ePrint 2026/2656](https://eprint.iacr.org/2026/2656), received 27 October, approved 28 October 2026. Find the visible note in **Panel 5 — Side-Channels, Use Cases, and Warnings** ([direct link](https://systemslibrarian.github.io/crypto-lab-falcon-seal/#joint-sampler-leakage)).

- **Proof and implementation boundaries.** Ducas–Prest's Fast Fourier Orthogonalization paper supplies the structured algorithms and arithmetic-operation complexity, but explicitly uses a unit-cost real-arithmetic model and does not analyze floating-point approximation or numerical stability; it therefore does not by itself prove a precision budget, constant-time behavior, or side-channel resistance. Fouque et al.'s 2026 analysis says the original GPV-style proof does not carry over to legacy Falcon as claimed. Its random-oracle proof is for the conservatively modified **Falcon+** design incorporated into the forthcoming standard: UF-CMA reduces to multi-target R-ISIS and SUF-CMA also uses R-SPISIS, conditionally assuming these tailored problems are as hard as SIS. Under that assumption, the paper reports 113 bits for Falcon+-512 with at most 2^64 signing queries, 119 bits with 2^58 queries, and 256 bits for Falcon+-1024. These are conditional proof bounds, not measurements of this browser lesson or an unconditional statement about legacy Falcon. **Exact-signer proof gap — 8 December 2026 (theoretical preprint · bounds conditional on the stated query budget).** [Garg, *It Works in Practice, But Does It Work in Theory?*, ePrint 2026/3113](https://opencryptology.org/2026/3113.pdf) notes that lattice-signature proofs assume an exact signer, whereas the sampler Falcon's specification prescribes already approximates the one the proof analyzes, even with exact arithmetic. Composing every approximation for Falcon-512 at 2^64 signing queries, Table 4 reports 0.90 bits of approximation loss with 93 fractional bits on stored twiddle factors. Table 1 separately lists 4.19 bits of sampler loss and 3.5 bits of public-key uniformity loss, retaining about 112.3 bits under the model. The author also proposes a replacement for the specified one-dimensional Gaussian's acceptance step. This is an analysis of a gap in the proof, not a forgery, and not an adopted precision requirement; it is separate from the physical side-channel results above and from this lab's synthetic sampler.

- **Fault injection on verification — 8 December 2026 (preprint · demonstrated under a physical fault model).** [Falcon Punch, ePrint 2026/3095](https://eprint.iacr.org/2026/3095) (Billaud, Viandon and Cler) reports an electromagnetic fault-injection attack on FN-DSA *signature verification*: on an STM32F446 running the FN-DSA implementation from pqm4, faulting one overflow-guard branch got invalid signatures accepted, without key recovery and without decapsulating the chip. The authors report the same vulnerable code pattern in other FN-DSA implementations, including the latest c-fn-dsa and its Go port, and propose a 64-bit norm accumulator as a countermeasure for the targeted code. This is a fault on verification, unlike the signing-side leakage above, and it is not a mathematical break of Falcon or FN-DSA: it requires physical access to the verifying device. This browser lab does not reproduce it.

- **Non-constant-time Gaussian sampling** — Falcon's sampler must be constant-time because timing leakage can expose information about the private basis.
- **Physical leakage even without a timing branch** — [Zhou et al., ePrint 2026/2124 (September 22, 2026)](https://eprint.iacr.org/2026/2124) report power-based key recovery from PQClean Falcon signing on an ARM Cortex-M4, exploiting a conversion in Fast Fourier Sampling. Their measured target and physical-access assumptions differ from this page's synthetic timing model; a constant-time timing trace alone does not establish power resistance.
- **Sampler input-center sign leakage** — [Lin, Tibouchi and Yu, ePrint 2026/2170 (September 26, 2026)](https://eprint.iacr.org/2026/2170) analyze a distinct sign-leakage path in the one-dimensional Gaussian sampler; changing the base sampler's randomness does not remove leakage from its input center. They experimentally evaluate random-root twisting during recursive Fast Fourier Sampling as a mitigation for this class of attack, but describe it as heuristic, without a general masking guarantee. It does not establish resistance to the conversion leakage above or other physical attacks.
- **Partial masking can leave share-recombination leakage** — [Chen, ePrint 2026/2313 (submitted October 2, published October 4, 2026)](https://eprint.iacr.org/2026/2313) reports key recovery against a Falcon implementation with masked preimage computation, exploiting leakage when shares are recombined. The preprint evaluates chosen-message and filtered non-chosen-message attacks using the ELMO leakage simulator for ARM Cortex-M0, reporting 98.3% success with 4,000 simulated traces; these are not hardware measurements or a general mathematical break of Falcon. Its fully masked implementation prevents this particular attack, and it proposes a rejection-sampling countermeasure. This browser timing model neither reproduces the attack nor evaluates masking or power resistance.
- **Weak randomness for the nonce or sampler** — predictable randomness makes sampled values easier to analyze and undermines signature security.
- **Incorrect NTRU / FFT / rejection logic** — Falcon depends on precise lattice arithmetic and norm checks, so implementation mistakes can produce invalid or non-interoperable signatures.
- **Parameter-set or encoding mismatches** — mixing Falcon-512 and Falcon-1024 expectations or using nonstandard encodings will break verification across systems.
- **Treating the illustrative flow as production security** — this demo states that it is not the full reference implementation, so using it in a real protocol would create false confidence.

## Real-World Usage

Well-known production deployment is still limited, but these standardization efforts and interoperability stacks already carry the Falcon family today:

- **FN-DSA / NIST FIPS 206 (in development)** — NIST selected Falcon for its federal post-quantum signature track and will publish the Falcon-derived family as FN-DSA in FIPS 206. NIST's 2025–2026 reports and presentations describe a draft under development, so it is wrong to say no draft exists internally. As checked 29 November 2026, however, NIST's public FIPS listing still has no published FIPS 206 draft; the [PQC project page](https://csrc.nist.gov/projects/post-quantum-cryptography/post-quantum-cryptography-standardization) continues to label it “in development.”
- **Open Quantum Safe (`liboqs`, `OQS-OpenSSL`, and `oqs-provider`)** — these widely used migration projects expose Falcon for experimental TLS handshakes, X.509 chains, and interoperability testing.
- **PQClean** — the project maintains portable Falcon implementations that downstream researchers and engineers use for validation and integration work.
- **SUPERCOP / eBATS benchmarking** — Falcon is measured in the same benchmarking ecosystem used to compare real signature implementations across platforms.

## How to Run Locally

```bash
git clone https://github.com/systemslibrarian/crypto-lab-falcon-seal
cd crypto-lab-falcon-seal
npm install
npm run dev
```

Run the unit + integration suite (NTT round-trip against schoolbook multiplication, sign/verify/tamper/forgery properties, Babai miss-rate comparison, timing-attack convergence, and a jsdom walk of the whole UI):

```bash
npm test
```

Run the end-to-end suite in real Chromium (drives every panel including the WebAssembly Falcon-1024 run, and screenshots both themes into `test-results/`):

```bash
npm run build && npm run test:e2e
```

## References

- Halmans, Kumar and Güneysu, [*Flying, Not Floating: Precise Fixed-Point Falcon on Embedded Processors*](https://eprint.iacr.org/2026/2431), ePrint 2026/2431, released 12 October 2026 — preprint reporting fixed-point Falcon-512/1024 signing on Cortex-M4, with precision and memory tradeoffs. This does not certify side-channel resistance or finalize FN-DSA; the lab does not implement that signer.

- Falcon: Fast-Fourier Lattice-Based Compact Signatures over NTRU (official specification document, v1.2) — [falcon-sign.info](https://falcon-sign.info/)
- Zhou et al. (2026), [power side-channel analysis of Falcon's Fast Fourier Sampling](https://eprint.iacr.org/2026/2124) — preprint; measured PQClean on ARM Cortex-M4, not this browser simulation.
- Ducas, Prest (2016), [Fast Fourier Orthogonalization](https://www.di.ens.fr/~prest/Publications/FFO.pdf) (ISSAC 2016) — the structured algorithms behind Falcon's Fast Fourier Sampling; the paper explicitly leaves floating-point approximation and numerical stability outside its unit-cost real-arithmetic model
- Fouque, Gajland, de Groote, Janneck and Kiltz (2026), [*A Closer Look at Falcon*](https://eprint.iacr.org/2024/1769) — proof boundaries for legacy Falcon and the modified Falcon+ design, including the conditional concrete bounds above
- [NIST Post-Quantum Cryptography Standardization](https://csrc.nist.gov/projects/post-quantum-cryptography/post-quantum-cryptography-standardization) — the selection record and the status of FIPS 206 (in development), alongside the published ML-DSA (FIPS 204) and SLH-DSA (FIPS 205) standards

## Further reading

<!-- BEGIN GENERATED FURTHER READING -->

The research papers and specifications behind this lab: where each construction comes from, the attacks and analyses that test it, and the standards it follows. Each note says what that source adds to this lab.

- **Falcon specification.** Pierre-Alain Fouque, Jeffrey Hoffstein, Paul Kirchner, Vadim Lyubashevsky, Thomas Pornin, Thomas Prest, Thomas Ricosset, Gregor Seiler, William Whyte, Zhenfei Zhang. Falcon: Fast-Fourier Lattice-based Compact Signatures over NTRU. Specification v1.2, 2020. [Official specification (no DOI listed)](https://falcon-sign.info/falcon.pdf). Defines the Falcon formats referenced by the lab. This citation identifies specification v1.2, separately from the ongoing FN-DSA standardization process.
- **Origin of hash-and-sign lattice signatures.** Craig Gentry, Chris Peikert, Vinod Vaikuntanathan. Trapdoors for Hard Lattices and New Cryptographic Constructions. Proceedings of the 40th Annual ACM Symposium on Theory of Computing (STOC 2008), ACM, 2008. [doi:10.1145/1374376.1374407](https://doi.org/10.1145/1374376.1374407). Introduces hash-and-sign signatures from lattice trapdoors, signed with a Gaussian sampler whose output is oblivious to the geometry of the secret basis; Falcon instantiates this framework over NTRU lattices, and Panel 4's proof-boundary note refers to its proof.
- **Origin of Fast Fourier Sampling.** Léo Ducas, Thomas Prest. Fast Fourier Orthogonalization. Proceedings of the ACM International Symposium on Symbolic and Algebraic Computation (ISSAC 2016), ACM, 2016. [doi:10.1145/2930889.2930923](https://doi.org/10.1145/2930889.2930923). Brings FFT ideas to the Gram–Schmidt orthogonalization of matrices with circulant blocks, giving a quasi-linear nearest-plane algorithm that adapts to Gaussian samplers; these are the algorithms behind the fast Fourier sampling that Panel 6's reference Falcon uses and that, as Panels 2 and 7 say, the lab's own toy signers do not. The analysis uses unit-cost real arithmetic. Floating-point precision, numerical stability, constant-time behavior and resistance to side channels require separate implementation evidence.
- **Key-recovery attack on GGH and NTRUSign signatures.** Phong Q. Nguyen, Oded Regev. Learning a Parallelepiped: Cryptanalysis of GGH and NTRU Signatures. Advances in Cryptology – EUROCRYPT 2006, Springer, 2006. [doi:10.1007/11761679_17](https://doi.org/10.1007/11761679_17). Recovers the secret basis from a collection of signatures when each one is made by rounding with that basis, as in GGH and NTRUSign; Panel 7's toy signer uses the same Babai round-off, and this attack is why Falcon samples from a Gaussian instead.
- **Cache-timing attack on a lattice signature's Gaussian sampler.** Leon Groot Bruinderink, Andreas Hülsing, Tanja Lange, Yuval Yarom. Flush, Gauss, and Reload – A Cache Attack on the BLISS Lattice-Based Signature Scheme. Cryptographic Hardware and Embedded Systems – CHES 2016, Springer, 2016. [doi:10.1007/978-3-662-53140-2_16](https://doi.org/10.1007/978-3-662-53140-2_16). Recovers BLISS signing keys through a cache side channel on the scheme's Gaussian sampler; Panel 5's reference note names it as the statistical attack that the panel's synthetic timing model imitates.
- **Electromagnetic key-recovery attack on Falcon.** Emre Karabulut, Aydin Aysu. FALCON Down: Breaking FALCON Post-Quantum Signature Scheme through Side-Channel Attacks. Proceedings of the 58th ACM/IEEE Design Automation Conference (DAC 2021), 2021. [doi:10.1109/dac18074.2021.9586131](https://doi.org/10.1109/dac18074.2021.9586131). Extracts Falcon signing keys from about 10,000 electromagnetic measurements of the reference software on an ARM Cortex-M4 by targeting the floating-point multiplications in its Fast Fourier Transform; the first physical attack of the kind Panel 5's research notes describe, which this lab's timing model does not reproduce.
- **ML-DSA comparison standard.** National Institute of Standards and Technology (US). Module-Lattice-Based Digital Signature Standard. FIPS 204, NIST, 2024. [doi:10.6028/NIST.FIPS.204](https://doi.org/10.6028/NIST.FIPS.204). Standard cited by the existing signature-size comparison.
- **SLH-DSA comparison standard.** National Institute of Standards and Technology (US). Stateless Hash-Based Digital Signature Standard. FIPS 205, NIST, 2024. [doi:10.6028/NIST.FIPS.205](https://doi.org/10.6028/NIST.FIPS.205). Standard cited by the existing signature-size comparison.

<!-- END GENERATED FURTHER READING -->

The page and this list share `src/reading.json`. Run `npm run reading:write` after editing it; the build runs `npm run reading:check`. [The verification record](docs/doi-verification.json) covers bibliographic metadata and editions. Existing research notes and standardization-status review dates are unchanged.

## Related Demos

<!-- BEGIN GENERATED RELATED DEMOS -->

- [Dilithium Seal](https://systemslibrarian.github.io/crypto-lab-dilithium-seal/)
- [SPHINCS+ Ledger](https://systemslibrarian.github.io/crypto-lab-sphincs-ledger/)
- [GGH Trapdoor](https://systemslibrarian.github.io/crypto-lab-ggh-trapdoor/)
- [HAWK](https://systemslibrarian.github.io/crypto-lab-hawk/)
- [Dilithium Reject](https://systemslibrarian.github.io/crypto-lab-dilithium-reject/)
- [Multivariate UOV](https://systemslibrarian.github.io/crypto-lab-multivariate/)

<!-- END GENERATED RELATED DEMOS -->

**A note on HAWK.** [crypto-lab-hawk](https://systemslibrarian.github.io/crypto-lab-hawk/) — HAWK, a lattice signature once framed as Falcon's conceptual successor; [NIST lists it as withdrawn](https://csrc.nist.gov/projects/pqc-dig-sig/round-3-additional-signatures) after a key-recovery attack, and [its own submission team](https://hawk-sign.info/) dates the withdrawal 29 July 2026 and states that Hawk "is insecure and should not be used".

**Standards reviewed 15 November 2026:** the HAWK cross-reference above was re-checked. NIST's round-3 additional-signatures page states that the submission team has withdrawn HAWK; the team's own site dates that 29 July 2026 and carries the banner "Hawk is insecure and should not be used." The attack does not transfer to Falcon, and nothing about Falcon's own status changed in this pass.

---

*Part of the [Crypto Lab](https://crypto-lab.systemslibrarian.dev/) suite.*

*"So whether you eat or drink or whatever you do, do it all for the glory of God." — 1 Corinthians 10:31*
