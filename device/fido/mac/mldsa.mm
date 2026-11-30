// Copyright 2026 The Chromium Authors
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

#include "device/fido/mac/mldsa.h"

#import <Foundation/Foundation.h>
#import <LocalAuthentication/LocalAuthentication.h>

#include "base/apple/foundation_util.h"
#include "base/check.h"
#include "base/containers/to_vector.h"
#include "base/no_destructor.h"
#include "device/fido/mac_mldsa_swift.h"

namespace device::fido::mac {
namespace {

MldsaProvider* g_test_provider = nullptr;

NSData* ToData(base::span<const uint8_t> bytes) {
  return [NSData dataWithBytes:bytes.data() length:bytes.size()];
}

std::vector<uint8_t> ToBytes(NSData* data) {
  return base::ToVector(base::apple::NSDataToSpan(data));
}

class NativeMldsaProvider final : public MldsaProvider {
 public:
  bool IsSupported(int32_t algorithm) const override {
    return [ChromiumSecureEnclaveMldsa supportsAlgorithm:algorithm];
  }

  std::optional<MldsaKey> Generate(int32_t algorithm,
                                   bool enable_prf,
                                   base::span<const uint8_t> binding,
                                   LAContext* context) override {
    ChromiumMldsaKey* key =
        [ChromiumSecureEnclaveMldsa generateAlgorithm:algorithm
                                            enablePrf:enable_prf
                                              binding:ToData(binding)
                                authenticationContext:context];
    if (!key) {
      return std::nullopt;
    }
    return MldsaKey{ToBytes(key.representation), ToBytes(key.publicKey),
                    ToBytes(key.prfKeyRepresentation),
                    ToBytes(key.wrappedPrfSeed)};
  }

  std::optional<std::vector<uint8_t>> UnwrapPrf(
      base::span<const uint8_t> representation,
      base::span<const uint8_t> envelope,
      base::span<const uint8_t> binding,
      LAContext* context) override {
    NSData* seed = [ChromiumSecureEnclaveMldsa
        unwrapPrfRepresentation:ToData(representation)
                       envelope:ToData(envelope)
                        binding:ToData(binding)
          authenticationContext:context];
    if (!seed || seed.length != 32) {
      return std::nullopt;
    }
    return ToBytes(seed);
  }

  std::optional<std::vector<uint8_t>> Sign(
      int32_t algorithm,
      base::span<const uint8_t> representation,
      base::span<const uint8_t> message,
      LAContext* context) override {
    NSData* signature =
        [ChromiumSecureEnclaveMldsa signAlgorithm:algorithm
                                   representation:ToData(representation)
                                          message:ToData(message)
                            authenticationContext:context];
    if (!signature) {
      return std::nullopt;
    }
    return ToBytes(signature);
  }
};

}  // namespace

MldsaProvider& MldsaProvider::Get() {
  if (g_test_provider) {
    return *g_test_provider;
  }
  static base::NoDestructor<NativeMldsaProvider> provider;
  return *provider;
}

ScopedMldsaProviderForTesting::ScopedMldsaProviderForTesting(
    MldsaProvider* provider) {
  CHECK(provider);
  CHECK(!g_test_provider);
  g_test_provider = provider;
}

ScopedMldsaProviderForTesting::~ScopedMldsaProviderForTesting() {
  CHECK(g_test_provider);
  g_test_provider = nullptr;
}

}  // namespace device::fido::mac
