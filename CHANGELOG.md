# Changelog

## Unreleased

These entries describe development after the unchanged `v0.1.0` prerelease tag
(`cc6c4689c312662dcd9157f3270e6ed8f2c509cb`). Package metadata still says
`0.1.0`; use a full source commit to identify an installation. The README's
fixed install snapshot is `59860c5d3180ac8bdc2e8b9df500af7ae2c162f7`,
which includes the `vcp seal` path checks from [PR #18](https://github.com/veritaschain/vcp-sdk/pull/18)
and the sealing corrections below.

* Documentation only: `INTERPRETATIONS.md` I-7 now states two behaviours it did
  not cover, both reported from outside VSO in
  [#32](https://github.com/veritaschain/vcp-sdk/issues/32). A `HashAlgo` string
  the SDK does not implement, including one outside the schema's enum, is
  `INDETERMINATE` (`ALGORITHM_UNSUPPORTED`) when `EventHash` is bare hex. The SDK
  does not apply the VCP v1.0 "Required Extensions" column to v1.2 events. The
  entry also notes that Python without the optional `blake3` package and
  TypeScript can differ on a `BLAKE3` event. No code, vector or expected result
  changes. Neither point is decided; the second is recorded as
  [vcp-spec#72](https://github.com/veritaschain/vcp-spec/issues/72).

* Sealing preserves the optional top-level `PolicyIdentification` object as unsigned
  metadata. A supplied block must carry the same `PolicyID` as the Header. The
  previous installation snapshot (`28d46e84`) discarded the block.

* Sealing checks the policy across the complete input before publishing, stages
  both output files, and rolls back the first replacement if the second fails.
  The earlier installation snapshot (`0832f1d8`) predates these fixes.

* Merkle proof-generation input correction ([PR #10](https://github.com/veritaschain/vcp-sdk/pull/10)):
  Python rejects non-integer leaf positions and first-tree sizes, including
  booleans; TypeScript requires safe-integer numbers. Checks occur before tree
  recursion. Existing range checks and valid integer proof construction remain.
* Added interoperability boundary vectors and Python/TypeScript checks, an
  offline Explorer evidence replay CLI, fail-closed handling of malformed replay
  inputs, and bounded public-endpoint probes. These remain first-party checks;
  an unavailable endpoint is not a successful verification result.
* Added the optional [wallet authorization evidence demo](examples/wallet-authorization-demo/README.md)
  and pinned its companion verifier to the signed-tuple correction. It separates
  SDK record integrity from authorization evidence; unavailable companion
  evidence remains INDETERMINATE. It does not change the SDK verification API.
* Added ignore rules and a CI guard for accidentally tracked local agent
  permission records ([PR #14](https://github.com/veritaschain/vcp-sdk/pull/14)).
  Later CI moved to pinned Node 24 Actions and the macOS 15 probe runner
  ([PR #15](https://github.com/veritaschain/vcp-sdk/pull/15)).
* Documentation correction (2026-11-10): describe the UUID check as an ASCII
  hexadecimal shape check without version/variant validation, and distinguish
  package metadata from the source revision. No schema or verifier behavior
  changes, new release or retagging are part of this correction.

* CI integrity correction (2026-11-02): pin the existing GitHub Actions major
  versions to verified official tag SHAs and disable checkout credential
  persistence. MQL5 bootstrap now requires a reviewed SHA-256 and successful
  MetaQuotes Authenticode verification before Wine starts. A missing pin stops
  the job. The initial revision remained blocked pending installer review.

* Installer acquisition and signer review (2026-11-03): download-only Windows
  and Linux jobs verified the same official installer and recorded its SHA-256
  and signing-certificate DER SHA-256. The production gate now binds native
  Authenticode verification to that exact certificate with `-require-leaf-hash`;
  Linux accepted the reviewed leaf hash and rejected a deliberately wrong one.
  The installer digest remains a separately reviewed repository variable, never
  an automatic acquisition output. Twelve synthetic regressions cover the gates;
  acquisition does not establish compilation or self-test success. Results are
  recorded separately in [PR #8 checks](https://github.com/veritaschain/vcp-sdk/pull/8/checks)
  for their exact source commits.

* Added a deterministic SDK → Explorer API → GUI evidence demo with Python-produced
  signed events, Merkle proofs, separate public-test-key trust configuration, and
  Python/TypeScript verification tests. Intact, tampered and missing-key cases
  preserve raw JSON and nanosecond integers. No external anchor is invented;
  the intact batch's full SDK result remains INDETERMINATE. This is non-normative
  first-party integration material, not certification or a new SDK release.
* MQL5 is now compiled and self-tested: `tools/mql5/compile-and-selftest.sh`
  installs MetaTrader 5 under Wine, compiles the self-test and the example EA
  with MetaEditor and runs the self-test in the terminal; the `mql5` CI workflow
  runs it. First run (2026-10-25, build 6283, Wine 11.20): 0 errors, 0 warnings;
  199 passed, 0 failed. No change to the MQL5 code.
* SECURITY.md: GitHub private vulnerability reporting is enabled.

## 0.1.0 — 2026-10-25 (pre-release)

First release. Targets VCP v1.2.0 (vcp-spec tag `v1.2.0`, commit `b23acb2`).

* Python package `veritaschain-vcp` with the `vcp` command line.
* TypeScript package `@veritaschain/vcp` (Node 20+, browsers).
* MQL5 library `VCP.mqh`, generated self-test script and example EA (not compiled in CI).
* Shared test vectors (`vectors.json`) and a hostile-input corpus (`hostile.json`)
  with hand-written expectations, run by both test suites.
* Cross-checks against RFC 8785/8032 vectors, Certificate Transparency roots,
  transparency-dev/merkle and the `rfc8785` package.
* Interpretations of ambiguous VCP v1.2 text, and the SDK's own verification
  decisions, are listed in INTERPRETATIONS.md (I-1 to I-7).

Changes made before release after three rounds of pre-publication review,
commissioned by VeritasChain Co., Ltd. and carried out by an AI assistant (not an
independent review):

* integers are canonicalised as exact digits in all three languages (an earlier
  draft let two different integers share a hash);
* Ed25519 verification is the same in Python and TypeScript and rejects
  small-order keys and keys with a torsion component;
* checks that are not performed are no longer reported as VALID, and the
  format-only AnchorRecord timestamp check is named `anchor_timestamp_format`;
* verifiers return a report instead of raising on hostile input, and an
  unexpected error no longer hides checks completed before it (an earlier draft
  could turn a tampered batch into INDETERMINATE);
* a malformed prior hash no longer hides a sequence gap;
* the CLI no longer accepts private keys as arguments; `vcp seal` gained
  `--prior-hash` for chains split across files;
* the MQL5 writer reads and writes bytes, resumes from the last line's own
  Security object, refuses a file whose last line is incomplete or belongs to
  another chain, detects short writes, and can continue a chain in a new file;
  the example EA writes one file per UTC day.
