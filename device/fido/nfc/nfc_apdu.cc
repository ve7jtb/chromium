// Copyright 2026 The Chromium Authors
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.
#include "device/fido/nfc/nfc_apdu.h"

#include <algorithm>
#include <string>

#include "base/time/time.h"
#include "components/apdu/apdu_command.h"

namespace device::nfc {
namespace {
constexpr size_t kMaxResponse = 65536;
uint16_t Status(const std::vector<uint8_t>& response) {
  return (response[response.size() - 2] << 8) | response.back();
}
}  // namespace

bool SelectFidoApplet(const Transmit& transmit) {
  auto response = transmit.Run({0x00, 0xa4, 0x04, 0x00, 0x08, 0xa0, 0x00, 0x00,
                                0x06, 0x47, 0x2f, 0x00, 0x01, 0x00});
  // Both CTAP1+CTAP2 and CTAP1-only authenticators return U2F_V2. GetInfo
  // subsequently determines the supported protocol, as on HID.
  if (!response || response->size() < 2 || Status(*response) != 0x9000) {
    return false;
  }
  const std::string version(response->begin(), response->end() - 2);
  return version == "U2F_V2" || version == "FIDO_2_0";
}

std::optional<std::vector<uint8_t>> Exchange(
    const Transmit& transmit,
    base::span<const uint8_t> command,
    bool ctap2,
    const std::atomic_bool& cancelled) {
  uint8_t cla = 0x80, ins = 0x10, p1 = 0x80, p2 = 0;
  std::optional<apdu::ApduCommand> u2f;
  if (!ctap2) {
    u2f = apdu::ApduCommand::CreateFromMessage(command);
    if (!u2f) {
      return std::nullopt;
    }
    cla = u2f->cla();
    ins = u2f->ins();
    p1 = u2f->p1();
    p2 = u2f->p2();
    command = u2f->data();
  }
  if (command.size() > 65535 || (ctap2 && command.empty())) {
    return std::nullopt;
  }
  const auto deadline = base::TimeTicks::Now() + base::Seconds(30);
  std::optional<std::vector<uint8_t>> response;
  do {
    if (base::TimeTicks::Now() >= deadline) {
      return std::nullopt;
    }
    if (cancelled.load()) {
      return std::vector<uint8_t>{0x2d};  // CTAP2_ERR_KEEPALIVE_CANCEL
    }
    const size_t count = std::min(command.size(), size_t{240});
    const bool more = command.size() > count;
    // CTAP 2.3 section 11.3.6 requires P1=0 for intermediate CTAP2
    // fragments. Only the final NFCCTAP_MSG advertises GETRESPONSE support.
    std::vector<uint8_t> apdu{static_cast<uint8_t>(cla | (more ? 0x10 : 0)),
                              ins, static_cast<uint8_t>(ctap2 && more ? 0 : p1),
                              p2};
    if (count) {
      apdu.push_back(static_cast<uint8_t>(count));
      apdu.insert(apdu.end(), command.begin(), command.begin() + count);
    }
    if (!more) {
      apdu.push_back(0);  // Le = 256
    }
    response = transmit.Run(std::move(apdu));
    if (!response || response->size() < 2) {
      return std::nullopt;
    }
    command = command.subspan(count);
    if (more && (*response != std::vector<uint8_t>{0x90, 0x00})) {
      return std::nullopt;
    }
  } while (!command.empty());

  std::vector<uint8_t> result;
  for (size_t round = 0; round < 4096; ++round) {
    if (cancelled.load()) {
      // The owner closes this card session on cancellation. In particular,
      // never consume a late result in a subsequent request.
      return std::vector<uint8_t>{0x2d};
    }
    if (base::TimeTicks::Now() >= deadline || !response ||
        response->size() < 2) {
      return std::nullopt;
    }
    const uint16_t status = Status(*response);
    if (status == 0x9100 && ctap2) {
      if (!result.empty() || response->size() != 3 ||
          ((*response)[0] != 1 && (*response)[0] != 2)) {
        return std::nullopt;
      }
      response = transmit.Run({0x80, 0x11, 0x00, 0x00, 0x00});
      continue;
    }
    if (result.size() + response->size() - 2 > kMaxResponse) {
      return std::nullopt;
    }
    result.insert(result.end(), response->begin(), response->end() - 2);
    if ((status & 0xff00) == 0x6100) {
      response =
          transmit.Run({cla, 0xc0, 0x00, 0x00, static_cast<uint8_t>(status)});
      continue;
    }
    if (!ctap2) {
      result.push_back(static_cast<uint8_t>(status >> 8));
      result.push_back(static_cast<uint8_t>(status));
      return result;
    }
    if (status == 0x6d00) {
      return std::vector<uint8_t>{0x01};  // GetInfo unsupported: try CTAP1.
    }
    return status == 0x9000 && !result.empty()
               ? std::make_optional(std::move(result))
               : std::nullopt;
  }
  return std::nullopt;
}
}  // namespace device::nfc
