// Copyright 2026 The Chromium Authors
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.
#ifndef DEVICE_FIDO_MAC_P384_H_
#define DEVICE_FIDO_MAC_P384_H_
#include <optional>
#include <vector>

#include "base/component_export.h"
#include "base/containers/span.h"
@class LAContext;
namespace device::fido::mac {
struct P384Key {
  std::vector<uint8_t> wrapping_key;
  std::vector<uint8_t> public_key;
  std::vector<uint8_t> wrapped_private_key;
  std::vector<uint8_t> wrapped_prf_seed;
};
// P-384 signing runs in software. Only the ML-KEM wrapping key is in the
// enclave. Production never falls back to a software wrapping key.
class COMPONENT_EXPORT(DEVICE_FIDO) P384Provider {
 public:
  static P384Provider& Get();
  virtual ~P384Provider() = default;
  virtual bool IsSupported() const = 0;
  virtual std::optional<P384Key> Generate(bool enable_prf,
                                          base::span<const uint8_t> binding,
                                          LAContext* context) = 0;
  virtual std::optional<std::vector<uint8_t>> Sign(
      base::span<const uint8_t> representation,
      base::span<const uint8_t> envelope,
      base::span<const uint8_t> binding,
      base::span<const uint8_t> message,
      LAContext* context) = 0;
  virtual std::optional<std::vector<uint8_t>> UnwrapPrf(
      base::span<const uint8_t> representation,
      base::span<const uint8_t> envelope,
      base::span<const uint8_t> binding,
      LAContext* context) = 0;
};
class COMPONENT_EXPORT(DEVICE_FIDO) ScopedP384ProviderForTesting {
 public:
  explicit ScopedP384ProviderForTesting(P384Provider* provider);
  ScopedP384ProviderForTesting(const ScopedP384ProviderForTesting&) = delete;
  ScopedP384ProviderForTesting& operator=(const ScopedP384ProviderForTesting&) =
      delete;
  ~ScopedP384ProviderForTesting();
};
}  // namespace device::fido::mac
#endif  // DEVICE_FIDO_MAC_P384_H_
