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

## ML-DSA-65 and ML-DSA-87 implementation

Branch `codex/mac-touch-id-mldsa` adds native Secure Enclave ML-DSA credentials
on top of the verified PRF commit `c12009e8ecdd5`. The installed macOS SDK exposes
both algorithms from macOS 26. Older systems continue to offer ES256. Algorithm
selection follows the RP's requested order, and the authenticator advertises
only algorithms its native provider reports available. There is no production
software signing fallback.

| Algorithm | COSE algorithm | Public key bytes | Signature bytes |
| --- | --- | --- | --- |
| ML-DSA-65 | -49 | 1952 | 3309 |
| ML-DSA-87 | -50 | 2592 | 4627 |

Credential public keys use AKP COSE encoding (`kty: 7`, `alg: -49/-50`, raw public
key in `-1`). Self-attestation and assertion sign the complete
`authenticatorData || clientDataHash` using pure ML-DSA with an empty context.
Every ML-DSA signature is independently verified with Chromium/BoringSSL against
the credential's public key before it is returned.

### Storage and PRF

V6 metadata records the algorithm and public key, plus an optional encrypted PRF
seed. The ML-DSA key representation and optional ML-KEM-1024 key representation
are stored together in a generic-password item in the same provisioned Data
Protection Keychain access group. Its ACL requires user verification, it is
accessible only while unlocked on this device, and synchronization is disabled.
The Secure Enclave keys themselves also require user presence for private-key
operations. Profile-specific service names and credential IDs select the item.

The existing P-256 Keychain item remains only an enumeration/metadata index for
V6 credentials. It does not sign their messages or wrap any of their secrets.
This preserves the existing credential-management and browsing-data interfaces.
Individual deletion, replacement and bulk deletion remove the secret item before
the index, keeping a failed deletion visible for retry. Rename preserves keys.

For new ML-DSA credentials PRF uses a random 32-byte seed protected by an
ML-KEM-1024 / HKDF-SHA-256 / AES-256-GCM envelope. The KDF info and authenticated
data bind it to the profile, exact RP ID and credential ID. The envelope contains
1568 bytes of KEM ciphertext followed by the 60-byte AES-GCM combined
nonce/ciphertext/tag. Restoring the ML-KEM key and decapsulating requires the
Secure Enclave and its access-control checks. HMAC evaluation still occurs in
Chromium, and its owned recovered-seed buffer is cleared after evaluation.
Existing V4 ES256 and V5 ES256/PRF credentials retain their previous formats and
behavior; V5 retains its P-256 ECIES envelope.

Treat opaque key representations as secrets, not public handles. Apple documents
same-Secure-Enclave restoration; this does not establish that copied blobs are
exclusively bound to the creating application. The Keychain access group
restricts which signed applications can read the representations, and the key
ACL restricts use. Cross-application copied-blob behavior with user verification
has not been tested. Deleting the stored representation does not promise
revocation of copies previously obtained by an attacker.

Certificate renewal within the same team can retain access when the authorized
Keychain access group, App ID prefix and browser profile are preserved. A team
or App ID prefix change requires a migration review; it must not be treated as
ordinary certificate renewal.

### Validation

All 31 selected ML-DSA/PRF/Touch ID tests passed, the GN header dependency
check passed, and the full Chromium app built successfully. The operation tests explicitly inject software cryptography only
for tests, alongside fake Keychain and biometric services. They verify COSE
algorithm selection, self-attestation and assertion signatures, both algorithms
with/without PRF, first/second input consistency, UV, failures, malformed persisted
material, reopen/rename, profile/RP isolation and individual/bulk deletion.

A separate hardware probe using the actual Swift bridge verified native ML-DSA
sign/restore/verify (-49: 3309-byte signatures; -50: 4627-byte signatures), and
ML-KEM-1024 seed envelope restore/unwrap with tamper, wrong-binding and wrong-key
rejection. The probe uses temporary nonpersistent keys without a user-presence
ACL; it does not replace a live test of the signed browser's UV policy.

Remaining live validation: use a fresh browser profile with the signed IWA,
request each algorithm explicitly, independently verify registration/assertion,
compare creation/assertion PRF outputs and repeat after browser restart. The
vault remains outside this experiment.

References:

- https://developer.apple.com/documentation/cryptokit/secureenclave/mldsa65
- https://developer.apple.com/documentation/cryptokit/secureenclave/mldsa87
- https://developer.apple.com/documentation/cryptokit/secureenclave/mlkem1024
- https://developer.apple.com/documentation/cryptokit/storing-cryptokit-keys-in-the-keychain
- https://developer.apple.com/documentation/security/sharing-access-to-keychain-items-among-a-collection-of-apps/
- https://developer.apple.com/library/archive/qa/qa1726/_index.html
- https://www.rfc-editor.org/rfc/rfc9964.html
