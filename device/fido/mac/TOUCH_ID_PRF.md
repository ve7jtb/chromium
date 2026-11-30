# Touch ID PRF experiment

Branch: `codex/mac-touch-id-prf`, based on the package-only IWA test branch.

## Implemented

The native Touch ID authenticator advertises `supports_prf`, accepting Chromium's
existing `PRFInput` interface instead of implementing CTAP hmac-secret wire
messages. It supports enabling PRF at credential creation, optional evaluation
at creation, and evaluation on assertion. Credential-specific inputs take
precedence over default inputs regardless of vector ordering. Existing
credentials have no PRF seed and are not upgraded implicitly.

Each PRF credential receives a random 32-byte seed. Its public P-256 key wraps
that seed with Apple's ECIES cofactor/X9.63-SHA-256/AES-GCM algorithm. Only the
ciphertext is stored in version-5 credential metadata, which is additionally
sealed under the existing profile metadata key and RP ID. Version-4 non-PRF
credentials retain their existing behavior.

The same non-exportable Secure Enclave private key signs and unwraps the seed.
For PRF credentials its OS access control requires private-key usage plus user
presence, and the key is accessible only while unlocked on this device. Both
make and get require successful user verification. The HMAC calculation occurs
in Chromium after unwrapping; this is not a claim that the seed or HMAC remains
inside the Secure Enclave. The generated stack seed is explicitly cleared;
the Security framework owns the decrypted CFData allocation and its disposal.

The wrapped seed lives in the credential's Keychain item, so existing individual,
replacement and bulk-deletion paths remove it along with the private key. Rename
preserves it. Apple Passwords is not involved.

## Validation and remaining live check

The isolated `device_unittests` build and GN header dependency check passed.
All 24 selected PRF/Touch ID regression tests passed.

Automated operation tests use fake Keychain and Touch ID services. They exercise
make/get consistency, one/two inputs, credential selection, required UV despite
optional-UV policy, denied UV, and replacement. Store tests exercise reopen,
rename, profile separation, different credential keys, envelope corruption,
legacy behavior, individual deletion and bulk deletion.

A separate nonpersistent-key hardware probe on this arm64 Mac (macOS 27.2.1)
verified ECIES wrapping and unwrapping with a Secure Enclave P-256 key. This probe
did not use a user-presence ACL and does not replace the remaining live check:
a profile-backed signed browser must register and authenticate with Touch ID,
verify the assertion, compare PRF results across creation/assertion and browser
restart, and confirm that denying verification releases no result. No new signed
browser package has been produced by this patch.

## ML-DSA-65 and ML-DSA-87 assessment

The installed SDK exposes `SecureEnclave.MLDSA65.PrivateKey` and
`SecureEnclave.MLDSA87.PrivateKey` from macOS 26. A compiled Swift hardware probe
successfully generated each key, restored it from `dataRepresentation`, signed
with an empty context, and verified the signature with its public key:

| Algorithm | COSE algorithm | Public key bytes | Signature bytes |
| --- | --- | --- | --- |
| ML-DSA-65 | -49 | 1952 | 3309 |
| ML-DSA-87 | -50 | 2592 | 4627 |

These are hardware API feasibility results, not browser credential support. The
fork already has the algorithm constants and AKP public-key parsing/SPKI
conversion in `device/fido/public_key.cc`.

Remaining integration work:

1. Add a small Swift/CryptoKit bridge using Chromium's `swift_source_set`
   infrastructure, gated by macOS 26 API availability and actual platform
   support. Unsupported systems retain ES256; do not substitute software keys
   for a requested hardware credential silently.
2. Version credential storage to carry the selected algorithm and the wrapped
   CryptoKit key representation. The current store assumes every credential is a
   P-256 `SecKeyRef`. Preserve profile/RP binding, credential identity, rename and
   all deletion paths. Keep the PRF wrapping key separate from an ML-DSA signing
   key because ML-DSA is not an encryption algorithm.
3. Negotiate algorithms in the RP's requested order. Emit AKP COSE keys with
   `kty: 7`, `alg: -49/-50`, and raw public key in `-1`. Sign the full
   authenticatorData || clientDataHash message using pure ML-DSA with empty
   context, not HashML-DSA or an additional application prehash.
4. Dispatch self-attestation and assertion signing by credential algorithm.
   Validate interoperability independently with Chromium/BoringSSL verification,
   then perform a signed-IWA live test for each algorithm with and without PRF.
5. Test unsupported OS/hardware, denied verification, malformed persisted keys,
   ES256 regression, persistence and deletion. Check application-side verification
   support and response-size assumptions for the larger keys/signatures.

References:

- https://developer.apple.com/documentation/cryptokit/secureenclave/mldsa65
- https://developer.apple.com/documentation/cryptokit/secureenclave/mldsa87
- https://developer.apple.com/documentation/security/seckeyalgorithm/eciesencryptioncofactorx963sha256aesgcm
- https://www.rfc-editor.org/rfc/rfc9964.html
