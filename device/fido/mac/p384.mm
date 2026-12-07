// Copyright 2026 The Chromium Authors
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.
#include "device/fido/mac/p384.h"

#import <Foundation/Foundation.h>
#import <LocalAuthentication/LocalAuthentication.h>

#include "base/apple/foundation_util.h"
#include "base/check.h"
#include "base/containers/to_vector.h"
#include "base/no_destructor.h"
#include "device/fido/mac_mldsa_swift.h"
namespace device::fido::mac {
namespace {
P384Provider* g_test_provider = nullptr;
NSData* ToData(base::span<const uint8_t> bytes) {
  return [NSData dataWithBytes:bytes.data() length:bytes.size()];
}
std::vector<uint8_t> ToBytes(NSData* data) {
  return base::ToVector(base::apple::NSDataToSpan(data));
}
class NativeP384Provider final : public P384Provider {
 public:
  bool IsSupported() const override {
    return [ChromiumWrappedP384 isSupported];
  }
  std::optional<P384Key> Generate(bool prf,
                                  base::span<const uint8_t> binding,
                                  LAContext* context) override {
    ChromiumP384Key* key = [ChromiumWrappedP384 generateWithPrf:prf
                                                        binding:ToData(binding)
                                          authenticationContext:context];
    if (!key) {
      return std::nullopt;
    }
    return P384Key{ToBytes(key.wrappingKey), ToBytes(key.publicKey),
                   ToBytes(key.wrappedPrivateKey), ToBytes(key.wrappedPrfSeed)};
  }
  std::optional<std::vector<uint8_t>> Sign(
      base::span<const uint8_t> representation,
      base::span<const uint8_t> envelope,
      base::span<const uint8_t> binding,
      base::span<const uint8_t> message,
      LAContext* context) override {
    NSData* signature =
        [ChromiumWrappedP384 signRepresentation:ToData(representation)
                                       envelope:ToData(envelope)
                                        binding:ToData(binding)
                                        message:ToData(message)
                          authenticationContext:context];
    return signature ? std::make_optional(ToBytes(signature)) : std::nullopt;
  }
  std::optional<std::vector<uint8_t>> UnwrapPrf(
      base::span<const uint8_t> representation,
      base::span<const uint8_t> envelope,
      base::span<const uint8_t> binding,
      LAContext* context) override {
    NSData* seed =
        [ChromiumWrappedP384 unwrapPrfRepresentation:ToData(representation)
                                            envelope:ToData(envelope)
                                             binding:ToData(binding)
                               authenticationContext:context];
    return seed && seed.length == 32 ? std::make_optional(ToBytes(seed))
                                     : std::nullopt;
  }
};
}  // namespace
P384Provider& P384Provider::Get() {
  if (g_test_provider) {
    return *g_test_provider;
  }
  static base::NoDestructor<NativeP384Provider> provider;
  return *provider;
}
ScopedP384ProviderForTesting::ScopedP384ProviderForTesting(
    P384Provider* provider) {
  CHECK(provider);
  CHECK(!g_test_provider);
  g_test_provider = provider;
}
ScopedP384ProviderForTesting::~ScopedP384ProviderForTesting() {
  CHECK(g_test_provider);
  g_test_provider = nullptr;
}
}  // namespace device::fido::mac
