# FIDOnt test attestation

This is an explicit opt-in lab feature. With no switch, Touch ID retains its
normal AAGUID, self-attestation and attestation-format capability behavior.
No FIDOnt attestation key is embedded in the browser or committed to the source.

Enable it with an absolute provisioning-directory path:

```text
--touch-id-fidont-test-attestation=/absolute/private/path/mldsa87
```

The directory contains:

- `aaguid.bin`: the 16 bytes of `deadbeef-0000-0000-0000-deadbeef0000`.
- `batch-key.bin`: the existing FIDOnt/OpenSK CBOR `[COSE alg, private-key bytes]`,
  legacy raw 32-byte P-256 scalar, or PKCS#8 DER. The implemented attestation
  signing algorithms are ES256, Ed25519 and ML-DSA-44/65/87.
- `batch-cert.bin`: the existing DER batch certificate, or FIDOnt's CBOR
  provisioning envelope `{fmt: "mtc", mtcCert, x5c?, cKey?, cX5c?, keyRef?}`.
- `batch-public-key.cbor`: optional for runtime, required by the explicit
  provisioning integration test; the matching published batch COSE public key.

Certificate public keys must match their configured private keys. Missing,
malformed or mismatched material with the switch enabled fails credential
creation before user verification and writes no credential. Provisioning is read
on a worker, and cancellation invalidates the reply before any user prompt.
Relative directory paths are rejected. The normal path does not read these files.

The flag exposes FIDOnt's AAGUID and uses the supplied batch attestation key only
for registration attestation. Credential signing and PRF continue to use the
native backend: ES256 or Secure Enclave ML-DSA credentials, with the appropriate
P-256 or ML-KEM PRF envelope. Attestation keys are deliberately shared lab keys;
these statements do not prove Apple-issued hardware attestation.

## Format and privacy behavior

Request `attestation: "direct"` (or indirect) and set `attestationFormats` in the
creation options when testing a particular format. `"none"` returns a none
statement and does not disclose an attestation signature/certificate. Chromium's
existing conveyance/erasure policy still applies.

- Packed batch attestation returns `{alg, sig, x5c}`.
- `mtc`, `mtc-keyref` and `mtc-mds` preferences select wire `fmt: "mtc"`, with
  `{alg, sig, mtcCert: {caId, serial}}`. There is no inline `pubKey` or `x5c` in
  the MTC statement. Resolve its signing key through the existing FIDOnt metadata
  trust anchor / batch-key record.
- Honor supported formats in the RP's requested order; `none` is supported.
- When no format is selected, retain FIDOnt's classical packed fallback and its
  7550-byte packed-size preference; otherwise use MTC when provisioned.
- Enterprise attestation and the `mtc-debug` extension are not enabled by this
  flag. No device serial is emitted.

## Session provisioning and validation

The source of the reused lab identity is the active Antigravity OpenSK checkout,
commit `484ff1e3ea91f8ecfd9581b98ed6c95ac2a5c780` plus its existing local
provisioning/metadata changes. Read its `tools/configure.py`,
`libraries/opensk/src/ctap/mtc.rs`, and `crypto_data*` material for the canonical
formats. The source checkout is not modified by the Chromium work.

For this session, exported private material is in the signing directory outside
the source repositories, with mode-0700 directories and mode-0600 files. The
ML-DSA-44, 65 and 87 public keys were each matched to the existing
`metadata/mtc_batch_trust_anchor.json` batch-key entries before export. No VM was
started or reconfigured to obtain the material.

Run the explicit provisioning test separately for each exported directory:

```text
device_unittests --gtest_filter=FidontProvisioningTest.ExportedMaterial \
  --touch-id-fidont-test-attestation=/absolute/private/path/mldsa87
```

All 37 selected flag/attestation/ML-DSA/PRF/Touch ID regression tests passed,
including cancellation; the full browser build and GN header dependency check
passed. The explicit real-provisioning test passed separately for all three
existing FIDOnt ML-DSA-44/65/87 bundles.

The test checks loading, certificate/key matching, the real MTC attestation
signature against the published public key, and packed output. Normal fixture
tests generate their own temporary keys and cover flag-off behavior, capability
advertisement, FIDOnt AAGUID, packed and MTC signatures, aliases and format order,
none conveyance, invalid material, and PRF independence. They do not claim a live
Touch ID / IWA attestation result.

Use a disposable browser profile for live tests. The new feature remains separate
from vault enrollment and from publication/distribution.
