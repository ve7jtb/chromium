// Copyright 2026 The Chromium Authors
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

#ifndef DEVICE_FIDO_MAC_FIDONT_TEST_ATTESTATION_H_
#define DEVICE_FIDO_MAC_FIDONT_TEST_ATTESTATION_H_

#include <array>
#include <memory>
#include <optional>
#include <vector>

#include "base/component_export.h"
#include "components/cbor/values.h"
#include "crypto/keypair.h"
#include "device/fido/attestation_statement.h"
#include "device/fido/authenticator_data.h"
#include "device/fido/ctap_make_credential_request.h"

namespace device::fido::mac {

inline constexpr char kFidontTestAttestationSwitch[] =
    "touch-id-fidont-test-attestation";
inline constexpr std::array<uint8_t, 16> kFidontTestAaguid = {
    0xde, 0xad, 0xbe, 0xef, 0, 0, 0, 0, 0, 0, 0xde, 0xad, 0xbe, 0xef, 0, 0};

// Explicitly opt-in lab identity. No attestation private key is compiled into
// the browser. Only reads the user-selected directory when the test switch is
// present. This is not an Apple hardware attestation or a production identity.
class COMPONENT_EXPORT(DEVICE_FIDO) FidontTestAttestation {
 public:
  static bool IsEnabled();
  // nullptr means absent/invalid provisioning; callers distinguish disabled
  // with IsEnabled(). Enabled but invalid configuration must fail closed.
  static std::unique_ptr<FidontTestAttestation> LoadFromCommandLine();
  ~FidontTestAttestation();

  std::unique_ptr<AttestationStatement> MakeStatement(
      const CtapMakeCredentialRequest& request,
      const AuthenticatorData& auth_data,
      int32_t credential_algorithm) const;

 private:
  struct Signer;
  FidontTestAttestation();
  std::unique_ptr<Signer> primary_;
  std::unique_ptr<Signer> classical_;
  std::optional<cbor::Value> mtc_key_ref_;
};

}  // namespace device::fido::mac

#endif  // DEVICE_FIDO_MAC_FIDONT_TEST_ATTESTATION_H_
