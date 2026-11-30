// Copyright 2026 The Chromium Authors
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

#ifndef DEVICE_FIDO_MAC_MLDSA_H_
#define DEVICE_FIDO_MAC_MLDSA_H_

#include <stdint.h>

#include <optional>
#include <vector>

#include "base/component_export.h"
#include "base/containers/span.h"

@class LAContext;

namespace device::fido::mac {

struct MldsaKey {
  std::vector<uint8_t> representation;
  std::vector<uint8_t> public_key;
  std::vector<uint8_t> prf_key_representation;
  std::vector<uint8_t> wrapped_prf_seed;
};

// Native Secure Enclave implementation, replaceable only by explicit test
// injection. Production does not fall back to software keys.
class COMPONENT_EXPORT(DEVICE_FIDO) MldsaProvider {
 public:
  static MldsaProvider& Get();
  virtual ~MldsaProvider() = default;
  virtual bool IsSupported(int32_t algorithm) const = 0;
  virtual std::optional<MldsaKey> Generate(int32_t algorithm,
                                           bool enable_prf,
                                           base::span<const uint8_t> binding,
                                           LAContext* context) = 0;
  virtual std::optional<std::vector<uint8_t>> UnwrapPrf(
      base::span<const uint8_t> representation,
      base::span<const uint8_t> envelope,
      base::span<const uint8_t> binding,
      LAContext* context) = 0;
  virtual std::optional<std::vector<uint8_t>> Sign(
      int32_t algorithm,
      base::span<const uint8_t> representation,
      base::span<const uint8_t> message,
      LAContext* context) = 0;
};

class COMPONENT_EXPORT(DEVICE_FIDO) ScopedMldsaProviderForTesting {
 public:
  explicit ScopedMldsaProviderForTesting(MldsaProvider* provider);
  ScopedMldsaProviderForTesting(const ScopedMldsaProviderForTesting&) = delete;
  ScopedMldsaProviderForTesting& operator=(
      const ScopedMldsaProviderForTesting&) = delete;
  ~ScopedMldsaProviderForTesting();
};

}  // namespace device::fido::mac

#endif  // DEVICE_FIDO_MAC_MLDSA_H_
