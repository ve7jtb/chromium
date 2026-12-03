// Copyright 2026 The Chromium Authors
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.
#include "device/fido/nfc/nfc_discovery.h"

#include <algorithm>
#include <atomic>
#include <map>
#include <utility>

#include "base/functional/bind.h"
#include "base/memory/raw_ref.h"
#include "base/memory/ref_counted.h"
#include "base/task/thread_pool.h"
#include "base/threading/sequence_bound.h"
#include "base/unguessable_token.h"
#include "device/fido/fido_device.h"
#include "device/fido/fido_device_authenticator.h"
#include "device/fido/nfc/nfc_apdu.h"
#include "device/pcsc/pcsc_api.h"
#include "device/pcsc/pcsc_constants.h"

namespace device::nfc {
namespace {
using namespace smart_card::pcsc;
using CancelFlag = std::shared_ptr<std::atomic_bool>;

// A probe or Exchange owns exclusive access only while it is actually using
// the card. No handle is retained while the user chooses a sign-in method or
// enters a PIN. LeaveCard preserves card power; every operation reselects FIDO
// because another PC/SC client may have selected a different applet meanwhile.
class ScopedCard {
 public:
  ScopedCard(const PcscApi& api, PcscContext context, const std::string& reader)
      : api_(api) {
    uint32_t protocol = 0;
    valid_ =
        api_->Connect(context, reader, kSCardShareExclusive, kSCardProtocolT1,
                      &handle_, &protocol) == kSCardSSuccess &&
        protocol == kSCardProtocolT1;
  }
  ScopedCard(const ScopedCard&) = delete;
  ScopedCard& operator=(const ScopedCard&) = delete;
  ~ScopedCard() {
    if (handle_) {
      api_->Disconnect(handle_, kSCardLeaveCard);
    }
  }
  bool valid() const { return valid_; }
  PcscCard handle() const { return handle_; }

 private:
  const raw_ref<const PcscApi> api_;
  PcscCard handle_ = 0;
  bool valid_ = false;
};

// All OS handles, including their destruction, stay on this MayBlock sequence.
// Polling uses non-blocking GetStatusChange plus a timer so an empty reader or
// stopped PC/SC service never occupies a worker thread indefinitely.
class ReaderWorker {
 public:
  explicit ReaderWorker(const PcscApi* api) : api_(*api) {}
  ~ReaderWorker() { Reset(); }

  std::vector<CardInfo> Poll() {
    if (!context_ && api_->EstablishContext(kSCardScopeSystem, &context_) !=
                         kSCardSSuccess) {
      context_ = 0;
      return {};
    }
    std::vector<std::string> readers;
    auto result = api_->ListReaders(context_, &readers);
    if (result != kSCardSSuccess && result != kSCardENoReadersAvailable) {
      Reset();
      return {};
    }
    std::vector<PcscReaderState> states;
    for (const auto& reader : readers) {
      PcscReaderState state;
      state.reader = reader;
      states.push_back(std::move(state));
    }
    if (api_->GetStatusChange(context_, 0, &states) != kSCardSSuccess) {
      Reset();
      return {};
    }
    std::vector<std::string> present;
    for (const auto& state : states) {
      if (!(state.event_state & kSCardStatePresent) ||
          (state.event_state & (kSCardStateEmpty | kSCardStateUnknown |
                                kSCardStateUnavailable | kSCardStateMute))) {
        continue;
      }
      present.push_back(state.reader);
      // Ignore sharing/power flags changed by our own connection. The
      // upper event counter detects removal/re-tap between polls.
      const uint32_t stamp =
          state.event_state & (0xffff0000u | kSCardStatePresent);
      auto it = cards_.find(state.reader);
      if (it != cards_.end() && it->second.stamp == stamp &&
          it->second.atr == state.atr &&
          it->second.state != Card::State::kRetry) {
        continue;
      }
      Card& card = cards_[state.reader];
      card = Card();
      card.stamp = stamp;
      card.atr = state.atr;
      ScopedCard connection(*api_, context_, state.reader);
      if (!connection.valid()) {
        continue;  // Retry sharing conflicts without holding a handle.
      }
      bool transport_error = false;
      auto transmit = base::BindRepeating(
          &ReaderWorker::TransmitCard, base::Unretained(this),
          connection.handle(), &transport_error);
      if (SelectFidoApplet(transmit)) {
        card.state = Card::State::kFido;
        card.id = "nfc:" + base::UnguessableToken::Create().ToString();
      } else if (!transport_error) {
        // Only a completed negative probe is cached as non-FIDO. Transport
        // failures must be retried even if presence/ATR have not changed.
        card.state = Card::State::kNotFido;
      }
    }
    for (auto it = cards_.begin(); it != cards_.end();) {
      if (!std::ranges::contains(present, it->first)) {
        it = cards_.erase(it);
      } else {
        ++it;
      }
    }
    std::vector<CardInfo> cards;
    for (const auto& [reader, card] : cards_) {
      if (!card.id.empty()) {
        cards.push_back({card.id, reader});
      }
    }
    return cards;
  }

  std::optional<std::vector<uint8_t>> Transact(std::string id,
                                               std::vector<uint8_t> command,
                                               bool ctap2,
                                               CancelFlag cancelled) {
    for (auto& [reader, card] : cards_) {
      if (card.id != id) {
        continue;
      }
      auto retry = [&card] {
        card.state = Card::State::kRetry;
        card.id.clear();
      };
      if (cancelled->load()) {
        retry();
        return std::vector<uint8_t>{0x2d};
      }
      ScopedCard connection(*api_, context_, reader);
      bool transport_error = false;
      auto transmit = base::BindRepeating(
          &ReaderWorker::TransmitCard, base::Unretained(this),
          connection.handle(), &transport_error);
      if (!connection.valid() || !SelectFidoApplet(transmit)) {
        retry();
        return std::nullopt;
      }
      auto response = Exchange(transmit, command, ctap2, *cancelled);
      if (!response || cancelled->load()) {
        // Retire the failed live session, not the physical card. A later poll
        // probes again and assigns a fresh ID without replaying this command.
        retry();
      }
      return response;
    }
    return std::nullopt;
  }

 private:
  struct Card {
    enum class State { kRetry, kFido, kNotFido };
    State state = State::kRetry;
    uint32_t stamp = 0;
    std::vector<uint8_t> atr;
    std::string id;
  };
  std::optional<std::vector<uint8_t>> TransmitCard(
      PcscCard handle,
      bool* transport_error,
      std::vector<uint8_t> command) {
    std::vector<uint8_t> response;
    if (api_->Transmit(handle, PcscProtocolPci::kT1, command, &response) !=
        kSCardSSuccess) {
      *transport_error = true;
      return std::nullopt;
    }
    return response;
  }
  void Reset() {
    cards_.clear();
    if (context_) {
      api_->ReleaseContext(std::exchange(context_, 0));
    }
  }
  const raw_ref<const PcscApi> api_;
  PcscContext context_ = 0;
  std::map<std::string, Card> cards_;
};
}  // namespace

class Context : public base::RefCounted<Context> {
 public:
  explicit Context(const PcscApi& api)
      : worker(base::ThreadPool::CreateSequencedTaskRunner(
                   {base::MayBlock(), base::TaskPriority::USER_VISIBLE}),
               &api) {}
  base::SequenceBound<ReaderWorker> worker;
  base::RepeatingCallback<void(std::string)> device_lost;

 private:
  friend class base::RefCounted<Context>;
  ~Context() = default;
};

namespace {
class NfcDevice final : public FidoDevice {
 public:
  NfcDevice(scoped_refptr<Context> context, CardInfo info)
      : context_(std::move(context)), info_(std::move(info)) {}
  ~NfcDevice() override {
    for (const auto& [token, flag] : pending_) {
      flag->store(true);
    }
  }
  CancelToken DeviceTransact(std::vector<uint8_t> command,
                             DeviceCallback callback) override {
    const CancelToken token = next_cancel_token_++;
    auto cancelled = std::make_shared<std::atomic_bool>(false);
    pending_.emplace(token, cancelled);
    context_->worker.AsyncCall(&ReaderWorker::Transact)
        .WithArgs(info_.id, std::move(command),
                  supported_protocol_ != ProtocolVersion::kU2f, cancelled)
        .Then(base::BindOnce(&NfcDevice::OnResponse, weak_factory_.GetWeakPtr(),
                             token, std::move(callback)));
    return token;
  }
  void Cancel(CancelToken token) override {
    auto it = pending_.find(token);
    if (it != pending_.end()) {
      it->second->store(true);
    }
  }
  std::string GetId() const override { return info_.id; }
  std::string GetDisplayName() const override { return info_.reader; }
  FidoTransportProtocol DeviceTransport() const override {
    return FidoTransportProtocol::kNearFieldCommunication;
  }
  base::WeakPtr<FidoDevice> GetWeakPtr() override {
    return weak_factory_.GetWeakPtr();
  }

 private:
  void OnResponse(CancelToken token,
                  DeviceCallback callback,
                  std::optional<std::vector<uint8_t>> response) {
    auto it = pending_.find(token);
    const bool cancelled = it->second->load();
    pending_.erase(it);
    state_ = response && !cancelled ? State::kReady : State::kDeviceError;
    if (!response && !cancelled) {
      // Removal must reach the request handler before an invalid-response
      // callback could finish the ceremony. RemoveDevice destroys this object
      // and its pending tasks, as for unplugging a HID key.
      auto lost = context_->device_lost;
      lost.Run(info_.id);
      return;
    }
    if (cancelled) {
      response = std::vector<uint8_t>{0x2d};
    }
    std::move(callback).Run(std::move(response));
  }
  scoped_refptr<Context> context_;
  const CardInfo info_;
  std::map<CancelToken, CancelFlag> pending_;
  base::WeakPtrFactory<NfcDevice> weak_factory_{this};
};
}  // namespace

Discovery::Discovery() : Discovery(PcscApi::Get()) {}
Discovery::Discovery(const PcscApi& api)
    : FidoDeviceDiscovery(FidoTransportProtocol::kNearFieldCommunication),
      context_(base::MakeRefCounted<Context>(api)) {
  context_->device_lost =
      base::BindRepeating(&Discovery::OnDeviceLost, weak_factory_.GetWeakPtr());
}
Discovery::~Discovery() {
  Stop();
}
void Discovery::StartInternal() {
  // Report availability even with an empty reader (or no readers yet).
  // Card arrival later calls AddDevice through the same discovery.
  auto weak = weak_factory_.GetWeakPtr();
  NotifyDiscoveryStarted(true);
  if (weak && is_running()) {
    Poll();
  }
}
void Discovery::Stop() {
  FidoDeviceDiscovery::Stop();
  weak_factory_.InvalidateWeakPtrs();
  poll_timer_.Stop();
  // Stop only discovery. The request handler still owns non-owning pointers
  // to these authenticators and may cancel them after stopping discoveries.
  // Devices and OS handles are released when the discovery is destroyed.
}
void Discovery::OnDeviceLost(std::string id) {
  RemoveDevice(id);
}
void Discovery::Poll() {
  context_->worker.AsyncCall(&ReaderWorker::Poll)
      .Then(base::BindOnce(&Discovery::OnPolled, weak_factory_.GetWeakPtr()));
}
void Discovery::OnPolled(std::vector<CardInfo> cards) {
  std::vector<std::string> removed;
  for (const auto& [id, authenticator] : authenticators_) {
    if (std::ranges::none_of(cards,
                             [&](const auto& card) { return card.id == id; })) {
      removed.push_back(id);
    }
  }
  auto weak = weak_factory_.GetWeakPtr();
  for (const auto& id : removed) {
    RemoveDevice(id);
    if (!weak || !is_running()) {
      return;
    }
  }
  for (auto& card : cards) {
    if (!authenticators_.contains(card.id)) {
      AddDevice(std::make_unique<NfcDevice>(context_, std::move(card)));
      if (!weak || !is_running()) {
        return;
      }
    }
  }
  poll_timer_.Start(FROM_HERE, base::Milliseconds(250), this, &Discovery::Poll);
}
}  // namespace device::nfc
