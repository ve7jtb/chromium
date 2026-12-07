// Copyright 2026 The Chromium Authors
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.
#ifndef DEVICE_FIDO_NFC_NFC_DISCOVERY_H_
#define DEVICE_FIDO_NFC_NFC_DISCOVERY_H_

#include <memory>
#include <string>
#include <vector>

#include "base/component_export.h"
#include "base/memory/scoped_refptr.h"
#include "base/memory/weak_ptr.h"
#include "base/timer/timer.h"
#include "device/fido/fido_device_discovery.h"

namespace smart_card::pcsc {
class PcscApi;
}
namespace device::nfc {
class Context;
struct CardInfo {
  std::string id;
  std::string reader;
};

// PC/SC cards are live request-scoped devices. Reader names and live IDs are
// routing information only; they are never remembered credential identities.
class COMPONENT_EXPORT(DEVICE_FIDO) Discovery final
    : public FidoDeviceDiscovery {
 public:
  Discovery();
  // The API must outlive the discovery, its devices, and queued worker tasks.
  explicit Discovery(const smart_card::pcsc::PcscApi& api);
  ~Discovery() override;
  void Stop() override;

 private:
  void StartInternal() override;
  void Poll();
  void OnDeviceLost(std::string id);
  void OnPolled(std::vector<CardInfo> cards);
  scoped_refptr<Context> context_;
  base::OneShotTimer poll_timer_;
  base::WeakPtrFactory<Discovery> weak_factory_{this};
};
}  // namespace device::nfc
#endif  // DEVICE_FIDO_NFC_NFC_DISCOVERY_H_
