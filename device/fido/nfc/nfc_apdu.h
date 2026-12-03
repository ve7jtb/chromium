// Copyright 2026 The Chromium Authors
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.
#ifndef DEVICE_FIDO_NFC_NFC_APDU_H_
#define DEVICE_FIDO_NFC_NFC_APDU_H_

#include <atomic>
#include <optional>
#include <vector>

#include "base/component_export.h"
#include "base/containers/span.h"
#include "base/functional/callback.h"

namespace device::nfc {
using Transmit = base::RepeatingCallback<std::optional<std::vector<uint8_t>>(
    std::vector<uint8_t>)>;

// Runs on a blocking sequence. Short APDUs work with readers that do not
// support extended APDUs. Bounds response chaining and keepalive processing.
COMPONENT_EXPORT(DEVICE_FIDO)
std::optional<std::vector<uint8_t>> Exchange(const Transmit& transmit,
                                             base::span<const uint8_t> command,
                                             bool ctap2,
                                             const std::atomic_bool& cancelled);

COMPONENT_EXPORT(DEVICE_FIDO)
bool SelectFidoApplet(const Transmit& transmit);
}  // namespace device::nfc
#endif  // DEVICE_FIDO_NFC_NFC_APDU_H_
