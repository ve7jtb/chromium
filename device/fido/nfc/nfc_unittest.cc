// Copyright 2026 The Chromium Authors
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.
#include <array>
#include <atomic>
#include <deque>
#include <utility>

#include "base/functional/bind.h"
#include "base/test/task_environment.h"
#include "base/test/test_future.h"
#include "device/fido/fido_device.h"
#include "device/fido/fido_device_authenticator.h"
#include "device/fido/fido_discovery_factory.h"
#include "device/fido/fido_test_data.h"
#include "device/fido/mock_fido_discovery_observer.h"
#include "device/fido/nfc/nfc_apdu.h"
#include "device/fido/nfc/nfc_discovery.h"
#include "device/pcsc/pcsc_api.h"
#include "device/pcsc/pcsc_constants.h"
#include "testing/gmock/include/gmock/gmock.h"
#include "testing/gtest/include/gtest/gtest.h"

namespace device::nfc {
namespace {
using namespace smart_card::pcsc;
using testing::_;
using testing::ElementsAre;

class NfcApduTest : public testing::Test {
 public:
  std::optional<std::vector<uint8_t>> Run(std::vector<uint8_t> command,
                                          bool ctap2 = true) {
    return Exchange(
        base::BindRepeating(&NfcApduTest::Transmit, base::Unretained(this)),
        command, ctap2, cancelled_);
  }
  std::optional<std::vector<uint8_t>> Transmit(std::vector<uint8_t> apdu) {
    sent_.push_back(std::move(apdu));
    if (replies_.empty()) {
      return std::nullopt;
    }
    auto reply = std::move(replies_.front());
    replies_.pop_front();
    return reply;
  }
  std::atomic_bool cancelled_{false};
  std::deque<std::vector<uint8_t>> replies_;
  std::vector<std::vector<uint8_t>> sent_;
};

TEST_F(NfcApduTest, SelectChecksVersionAndStatus) {
  auto transmit =
      base::BindRepeating(&NfcApduTest::Transmit, base::Unretained(this));
  replies_ = {{'U', '2', 'F', '_', 'V', '2', 0x90, 0},
              {0x90, 0},
              {'F', 'I', 'D', 'O', '_', '2', '_', '0', 0x90, 0},
              {0x6a, 0x82}};
  EXPECT_TRUE(SelectFidoApplet(transmit));
  EXPECT_FALSE(SelectFidoApplet(transmit));
  EXPECT_TRUE(SelectFidoApplet(transmit));
  EXPECT_FALSE(SelectFidoApplet(transmit));
  EXPECT_THAT(sent_[0], ElementsAre(0, 0xa4, 4, 0, 8, 0xa0, 0, 0, 6, 0x47, 0x2f,
                                    0, 1, 0));
}
TEST_F(NfcApduTest, Ctap2AndIsoResponseChaining) {
  replies_ = {{0, 0xa1, 0x61, 0x02}, {0x01, 0x02, 0x90, 0}};
  EXPECT_EQ(Run({4}), (std::vector<uint8_t>{0, 0xa1, 1, 2}));
  EXPECT_THAT(sent_[0], ElementsAre(0x80, 0x10, 0x80, 0, 1, 4, 0));
  EXPECT_THAT(sent_[1], ElementsAre(0x80, 0xc0, 0, 0, 2));
}
TEST_F(NfcApduTest, RequestChaining) {
  replies_ = {{0x90, 0}, {0, 0x90, 0}};
  ASSERT_EQ(Run(std::vector<uint8_t>(256, 0x42)), (std::vector<uint8_t>{0}));
  ASSERT_EQ(sent_.size(), 2u);
  EXPECT_EQ(sent_[0].size(), 260u);
  EXPECT_EQ(sent_[0][0], 0x90);
  EXPECT_THAT(sent_[1], ElementsAre(0x80, 0x10, 0x80, 0, 1, 0x42, 0));
}
TEST_F(NfcApduTest, RejectsBadIntermediateResponse) {
  replies_ = {{0xaa, 0x90, 0}};
  EXPECT_FALSE(Run(std::vector<uint8_t>(256, 1)));
  EXPECT_EQ(sent_.size(), 1u);
}
TEST_F(NfcApduTest, KeepaliveAndGetResponse) {
  replies_ = {{1, 0x91, 0}, {2, 0x91, 0}, {0, 0x42, 0x90, 0}};
  EXPECT_EQ(Run({2}), (std::vector<uint8_t>{0, 0x42}));
  EXPECT_THAT(sent_[1], ElementsAre(0x80, 0x11, 0, 0, 0));
  EXPECT_EQ(sent_[1], sent_[2]);
}
TEST_F(NfcApduTest, CancelBeforeSend) {
  cancelled_.store(true);
  EXPECT_EQ(Run({2}), (std::vector<uint8_t>{0x2d}));
  EXPECT_TRUE(sent_.empty());
}
TEST_F(NfcApduTest, CancelDuringKeepalive) {
  int calls = 0;
  auto result = Exchange(
      base::BindRepeating(
          [](std::atomic_bool* cancelled, int* calls,
             std::vector<uint8_t>) -> std::optional<std::vector<uint8_t>> {
            ++*calls;
            cancelled->store(true);
            return std::vector<uint8_t>{2, 0x91, 0};
          },
          &cancelled_, &calls),
      std::array<uint8_t, 1>{2}, true, cancelled_);
  EXPECT_EQ(result, (std::vector<uint8_t>{0x2d}));
  EXPECT_EQ(calls, 1);
}
TEST_F(NfcApduTest, MalformedAndTransportErrors) {
  for (const auto& reply : std::vector<std::vector<uint8_t>>{
           {}, {0x90}, {0x6a, 0x82}, {0x90, 0}, {3, 0x91, 0}}) {
    replies_ = {reply};
    EXPECT_FALSE(Run({4}));
  }
  EXPECT_FALSE(Run({4}));
  EXPECT_FALSE(Run({}));
  EXPECT_FALSE(Run(std::vector<uint8_t>(65536, 1)));
}
TEST_F(NfcApduTest, BoundsResponseChaining) {
  for (size_t i = 0; i < 258; ++i) {
    std::vector<uint8_t> reply(256, 0x42);
    reply.insert(reply.end(), {0x61, 0});
    replies_.push_back(std::move(reply));
  }
  EXPECT_FALSE(Run({4}));
  EXPECT_LE(sent_.size(), 258u);
}
TEST_F(NfcApduTest, U2fPreservesStatusAndData) {
  replies_ = {{0xab, 0x61, 1}, {0xcd, 0x69, 0x85}};
  EXPECT_EQ(Run({0, 2, 3, 0, 0, 0, 1, 0x42, 0, 0}, false),
            (std::vector<uint8_t>{0xab, 0xcd, 0x69, 0x85}));
  EXPECT_THAT(sent_[0], ElementsAre(0, 2, 3, 0, 1, 0x42, 0));
  EXPECT_THAT(sent_[1], ElementsAre(0, 0xc0, 0, 0, 1));
}
TEST_F(NfcApduTest, UnsupportedGetInfoAllowsU2fFallback) {
  replies_ = {{0x6d, 0}};
  EXPECT_EQ(Run({4}), (std::vector<uint8_t>{1}));
}

class FakePcsc : public PcscApi {
 public:
  uint32_t EstablishContext(uint32_t, PcscContext* out) const override {
    if (!service.load()) {
      return kSCardENoService;
    }
    *out = 1;
    return kSCardSSuccess;
  }
  uint32_t ReleaseContext(PcscContext) const override { return kSCardSSuccess; }
  uint32_t ListReaders(PcscContext,
                       std::vector<std::string>* out) const override {
    if (!service.load()) {
      return kSCardEServiceStopped;
    }
    if (reader.load()) {
      *out = {"USB contactless reader"};
    }
    return kSCardSSuccess;
  }
  uint32_t GetStatusChange(
      PcscContext,
      uint32_t timeout,
      std::vector<PcscReaderState>* states) const override {
    EXPECT_EQ(timeout, 0u);
    for (auto& state : *states) {
      state.event_state = presence.load();
    }
    return kSCardSSuccess;
  }
  uint32_t Connect(PcscContext,
                   const std::string&,
                   uint32_t share,
                   uint32_t protocols,
                   PcscCard* out,
                   uint32_t* protocol) const override {
    EXPECT_EQ(share, kSCardShareExclusive);
    EXPECT_EQ(protocols, kSCardProtocolT1);
    if (busy.load()) {
      return kSCardESharingViolation;
    }
    *out = ++connections;
    *protocol = kSCardProtocolT1;
    return kSCardSSuccess;
  }
  uint32_t Disconnect(PcscCard, uint32_t disposition) const override {
    EXPECT_EQ(disposition, kSCardLeaveCard);
    ++disconnects;
    return kSCardSSuccess;
  }
  uint32_t Transmit(PcscCard,
                    PcscProtocolPci,
                    base::span<const uint8_t> send,
                    std::vector<uint8_t>* out) const override {
    if (send[1] == 0xa4) {
      *out = fido ? std::vector<uint8_t>{'U', '2', 'F', '_', 'V', '2', 0x90, 0}
                  : std::vector<uint8_t>{0x6a, 0x82};
    } else {
      ++commands;
      if (fail_transmit) {
        return kSCardWRemovedCard;
      }
      if (send.size() == 7 && send[1] == 0x10 && send[5] == 4) {
        out->assign(std::begin(test_data::kTestAuthenticatorGetInfoResponse),
                    std::end(test_data::kTestAuthenticatorGetInfoResponse));
        out->insert(out->end(), {0x90, 0});
      } else {
        *out = {0, 0xa0, 0x90, 0};
      }
    }
    return kSCardSSuccess;
  }
  std::atomic_bool service{true}, reader{true}, busy{false}, fido{true};
  std::atomic_bool fail_transmit{false};
  std::atomic_uint32_t presence{kSCardStateEmpty};
  mutable std::atomic_uint32_t connections{0}, disconnects{0}, commands{0};
};

class NfcDiscoveryTest : public testing::Test {
 protected:
  void Tick() { task_environment_.FastForwardBy(base::Milliseconds(250)); }
  FidoDevice* Device() {
    auto list = discovery_->GetAuthenticatorsForTesting();
    if (list.empty()) {
      return nullptr;
    }
    return discovery_->GetAuthenticatorForTesting(list[0]->GetId())->device();
  }
  void Insert(uint32_t generation = 1) {
    api_.presence = (generation << 16) | kSCardStatePresent;
    Tick();
  }
  void SetUp() override {
    discovery_ = std::make_unique<Discovery>(api_);
    discovery_->set_observer(&observer_);
    EXPECT_CALL(observer_, DiscoveryStarted(discovery_.get(), true, _));
    discovery_->Start();
    task_environment_.RunUntilIdle();
  }
  void TearDown() override {
    discovery_.reset();
    task_environment_.RunUntilIdle();
  }
  base::test::TaskEnvironment task_environment_{
      base::test::TaskEnvironment::TimeSource::MOCK_TIME};
  FakePcsc api_;
  testing::NiceMock<MockFidoDiscoveryObserver> observer_;
  std::unique_ptr<Discovery> discovery_;
};
TEST_F(NfcDiscoveryTest, EmptyReaderInsertionRemovalAndRetap) {
  EXPECT_TRUE(discovery_->is_running());
  EXPECT_FALSE(Device());
  EXPECT_CALL(observer_, AuthenticatorAdded(discovery_.get(), _)).Times(2);
  Insert();
  ASSERT_TRUE(Device());
  const auto first_id = Device()->GetId();
  EXPECT_EQ(Device()->DeviceTransport(),
            FidoTransportProtocol::kNearFieldCommunication);
  EXPECT_CALL(observer_, AuthenticatorRemoved(discovery_.get(), _));
  api_.presence = kSCardStateEmpty;
  Tick();
  EXPECT_FALSE(Device());
  EXPECT_EQ(api_.disconnects, 1u);
  Insert(2);
  ASSERT_TRUE(Device());
  EXPECT_NE(first_id, Device()->GetId());
}
TEST_F(NfcDiscoveryTest, DeviceInitializesCtap2ThroughNfcAdapter) {
  Insert();
  ASSERT_TRUE(Device());
  base::test::TestFuture<void> done;
  Device()->DiscoverSupportedProtocolAndDeviceInfo(done.GetCallback());
  EXPECT_FALSE(done.IsReady());
  ASSERT_TRUE(done.Wait());
  EXPECT_TRUE(Device()->SupportedProtocolIsInitialized());
  EXPECT_EQ(Device()->supported_protocol(), ProtocolVersion::kCtap2);
  ASSERT_TRUE(Device()->device_info());
  EXPECT_EQ(Device()->DeviceTransport(),
            FidoTransportProtocol::kNearFieldCommunication);
}
TEST_F(NfcDiscoveryTest, RetapBetweenPollsGetsNewId) {
  Insert();
  const auto id = Device()->GetId();
  Insert(3);
  ASSERT_TRUE(Device());
  EXPECT_NE(id, Device()->GetId());
}
TEST_F(NfcDiscoveryTest, OwnExclusiveConnectionDoesNotRediscoverCard) {
  Insert();
  const auto id = Device()->GetId();
  api_.presence = (1 << 16) | kSCardStatePresent | kSCardStateExclusive;
  Tick();
  ASSERT_TRUE(Device());
  EXPECT_EQ(id, Device()->GetId());
  EXPECT_EQ(api_.connections, 1u);
}
TEST_F(NfcDiscoveryTest, NonFidoCardIsNotAnAuthenticator) {
  api_.fido = false;
  Insert();
  EXPECT_FALSE(Device());
  Tick();
  EXPECT_EQ(api_.connections, 1u);
  EXPECT_EQ(api_.disconnects, 1u);
}
TEST_F(NfcDiscoveryTest, BusyReaderIsRetried) {
  api_.busy = true;
  Insert();
  EXPECT_FALSE(Device());
  api_.busy = false;
  Tick();
  EXPECT_TRUE(Device());
}
TEST_F(NfcDiscoveryTest, UnplugAndServiceRestart) {
  Insert();
  api_.service = false;
  Tick();
  EXPECT_FALSE(Device());
  api_.service = true;
  api_.reader = false;
  Tick();
  EXPECT_FALSE(Device());
  api_.reader = true;
  Tick();
  EXPECT_TRUE(Device());
}
TEST_F(NfcDiscoveryTest, TransactIsAsyncAndCancelledQueueDoesNotSend) {
  Insert();
  base::test::TestFuture<std::optional<std::vector<uint8_t>>> future;
  auto token = Device()->DeviceTransact({2}, future.GetCallback());
  EXPECT_FALSE(future.IsReady());
  Device()->Cancel(token);
  EXPECT_EQ(future.Get(), (std::vector<uint8_t>{0x2d}));
  Tick();
  EXPECT_FALSE(Device());
  EXPECT_EQ(api_.commands, 0u);
  Insert(2);
  ASSERT_TRUE(Device());
  base::test::TestFuture<std::optional<std::vector<uint8_t>>> second;
  Device()->DeviceTransact({2}, second.GetCallback());
  EXPECT_EQ(second.Get(), (std::vector<uint8_t>{0, 0xa0}));
}
TEST_F(NfcDiscoveryTest, RemovalDuringTransactionAndRetap) {
  Insert();
  api_.fail_transmit = true;
  base::test::TestFuture<std::optional<std::vector<uint8_t>>> future;
  Device()->DeviceTransact({2}, future.GetCallback());
  auto weak = Device()->GetWeakPtr();
  task_environment_.RunUntilIdle();
  EXPECT_FALSE(weak);
  EXPECT_FALSE(future.IsReady());
  EXPECT_FALSE(Device());
  api_.fail_transmit = false;
  Insert(2);
  EXPECT_TRUE(Device());
}
TEST_F(NfcDiscoveryTest, StopPreservesLiveAuthenticatorsUntilDestruction) {
  Insert();
  auto weak = Device()->GetWeakPtr();
  discovery_->Stop();
  task_environment_.RunUntilIdle();
  EXPECT_TRUE(weak);
  EXPECT_EQ(api_.disconnects, 0u);
  api_.presence = kSCardStateEmpty;
  Tick();
  EXPECT_EQ(Device(), weak.get());
  base::test::TestFuture<std::optional<std::vector<uint8_t>>> future;
  Device()->DeviceTransact({2}, future.GetCallback());
  EXPECT_EQ(future.Get(), (std::vector<uint8_t>{0, 0xa0}));
  discovery_.reset();
  task_environment_.RunUntilIdle();
  EXPECT_FALSE(weak);
  EXPECT_EQ(api_.disconnects, 1u);
}

}  // namespace
}  // namespace device::nfc
