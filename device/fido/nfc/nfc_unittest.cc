// Copyright 2026 The Chromium Authors
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.
#include <array>
#include <atomic>
#include <deque>
#include <string_view>
#include <utility>

#include "base/functional/bind.h"
#include "base/strings/string_number_conversions.h"
#include "base/task/execution_fence.h"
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

std::vector<uint8_t> Hex(std::string_view bytes) {
  std::vector<uint8_t> result;
  EXPECT_TRUE(base::HexStringToBytes(bytes, &result));
  return result;
}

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
TEST_F(NfcApduTest, Ctap23FragmentationExample) {
  // CTAP 2.3 section 11.3.6: the example makeCredential payload and first
  // outgoing APDU must match byte-for-byte. The final P1 opts into the
  // GETRESPONSE feature from section 11.3.7.1 (the example uses P1=0).
  // https://fidoalliance.org/specs/fido-v2.3-ps-20260226/fido-client-to-authenticator-protocol-v2.3-ps-20260226.html#fragmentation
  constexpr std::string_view first =
      "01A8015820687134968222EC17202E42505F8ED2B16AE22F16BB05B88C25DB9E"
      "602645F14102A262696469746573742E63746170646E616D6569746573742E63"
      "74617003A362696458202B6689BB18F4169F069FBCDF50CB6EA3C60A861B9A7B"
      "63946983E0B577B78C70646E616D6571746573746374617040637461702E636F"
      "6D6B646973706C61794E616D65695465737420437461700483A263616C672664"
      "747970656A7075626C69632D6B6579A263616C6739010064747970656A707562"
      "6C69632D6B6579A263616C67382464747970656A7075626C69632D6B657906A1"
      "6B686D61632D736563726574F507A162";
  constexpr std::string_view last =
      "726BF50850FC43AAA411D948CC6C37068B8DA1D5080901";
  auto command = Hex(std::string(first) + std::string(last));
  replies_ = {{0x90, 0}, {0, 0x90, 0}};
  ASSERT_EQ(Run(command), (std::vector<uint8_t>{0}));
  ASSERT_EQ(sent_.size(), 2u);
  EXPECT_EQ(sent_[0], Hex("90100000F0" + std::string(first)));
  EXPECT_EQ(sent_[1], Hex("8010800017" + std::string(last) + "00"));
}
TEST_F(NfcApduTest, EveryIntermediateFragmentHasZeroP1) {
  replies_ = {{0x90, 0}, {0x90, 0}, {0, 0x90, 0}};
  ASSERT_EQ(Run(std::vector<uint8_t>(481, 0x42)), (std::vector<uint8_t>{0}));
  ASSERT_EQ(sent_.size(), 3u);
  for (size_t i = 0; i < 2; ++i) {
    ASSERT_EQ(sent_[i].size(), 245u);
    EXPECT_THAT(base::span(sent_[i]).first(size_t{5}),
                ElementsAre(0x90, 0x10, 0, 0, 0xf0));
  }
  EXPECT_THAT(sent_[2], ElementsAre(0x80, 0x10, 0x80, 0, 1, 0x42, 0));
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
    *out = ++contexts;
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
    PcscCard candidate = ++next_handle;
    PcscCard expected = 0;
    if (!active_handle.compare_exchange_strong(expected, candidate)) {
      return kSCardESharingViolation;
    }
    ++connections;
    *out = candidate;
    *protocol = kSCardProtocolT1;
    return kSCardSSuccess;
  }
  uint32_t Disconnect(PcscCard handle, uint32_t disposition) const override {
    EXPECT_EQ(disposition, kSCardLeaveCard);
    EXPECT_EQ(active_handle.exchange(0), handle);
    ++disconnects;
    return kSCardSSuccess;
  }
  uint32_t Transmit(PcscCard handle,
                    PcscProtocolPci,
                    base::span<const uint8_t> send,
                    std::vector<uint8_t>* out) const override {
    EXPECT_EQ(active_handle.load(), handle);
    if (send[1] == 0xa4) {
      if (fail_select) {
        return kSCardFCommError;
      }
      *out = fido ? std::vector<uint8_t>{'U', '2', 'F', '_', 'V', '2', 0x90, 0}
                  : std::vector<uint8_t>{0x6a, 0x82};
    } else {
      ++commands;
      if (during_command) {
        during_command.Run();
      }
      if (fail_transmit) {
        return transmit_error;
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
  std::atomic_bool fail_transmit{false}, fail_select{false};
  std::atomic_uint32_t transmit_error{kSCardWRemovedCard};
  base::RepeatingClosure during_command;
  mutable std::atomic<PcscCard> active_handle{0}, next_handle{0};
  mutable std::atomic_uint32_t contexts{0};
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
  {
    base::ScopedThreadPoolExecutionFence fence;
    auto token = Device()->DeviceTransact({2}, future.GetCallback());
    EXPECT_FALSE(future.IsReady());
    Device()->Cancel(token);
  }
  EXPECT_EQ(future.Get(), (std::vector<uint8_t>{0x2d}));
  Tick();
  EXPECT_TRUE(Device());
  EXPECT_EQ(api_.commands, 0u);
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
TEST_F(NfcDiscoveryTest, TransientFailureRecoversWithoutRetap) {
  Insert();
  const auto id = Device()->GetId();
  const auto presence = api_.presence.load();
  api_.transmit_error = kSCardFCommError;
  api_.fail_transmit = true;
  base::test::TestFuture<std::optional<std::vector<uint8_t>>> failed;
  Device()->DeviceTransact({2}, failed.GetCallback());
  task_environment_.RunUntilIdle();
  EXPECT_FALSE(Device());
  EXPECT_FALSE(failed.IsReady());
  EXPECT_EQ(api_.active_handle, 0u);
  api_.fail_transmit = false;
  Tick();
  ASSERT_TRUE(Device());
  EXPECT_EQ(api_.presence, presence);
  EXPECT_NE(Device()->GetId(), id);
  base::test::TestFuture<void> initialized;
  Device()->DiscoverSupportedProtocolAndDeviceInfo(initialized.GetCallback());
  ASSERT_TRUE(initialized.Wait());
  EXPECT_TRUE(Device()->SupportedProtocolIsInitialized());
  EXPECT_EQ(api_.connections, api_.disconnects);
}
TEST_F(NfcDiscoveryTest, TransientProbeFailureIsRetried) {
  api_.fail_select = true;
  Insert();
  EXPECT_FALSE(Device());
  EXPECT_EQ(api_.active_handle, 0u);
  api_.fail_select = false;
  Tick();
  EXPECT_TRUE(Device());
}
TEST_F(NfcDiscoveryTest, DiscoveredCardDoesNotBlockAnotherPcscClient) {
  Insert();
  const auto id = Device()->GetId();
  PcscCard external = 0;
  uint32_t protocol = 0;
  ASSERT_EQ(api_.Connect(99, "USB contactless reader", kSCardShareExclusive,
                         kSCardProtocolT1, &external, &protocol),
            kSCardSSuccess);
  base::test::TestFuture<std::optional<std::vector<uint8_t>>> unavailable;
  Device()->DeviceTransact({2}, unavailable.GetCallback());
  task_environment_.RunUntilIdle();
  EXPECT_FALSE(Device());
  EXPECT_EQ(api_.active_handle, external);
  EXPECT_EQ(api_.commands, 0u);
  Tick();  // Discovery also cannot interrupt the other client's ownership.
  EXPECT_FALSE(Device());
  EXPECT_EQ(api_.active_handle, external);
  api_.Disconnect(external, kSCardLeaveCard);
  Tick();
  ASSERT_TRUE(Device());
  EXPECT_NE(Device()->GetId(), id);
  EXPECT_EQ(api_.active_handle, 0u);
}
TEST_F(NfcDiscoveryTest, ExclusiveAccessIsScopedToActiveExchange) {
  Insert();
  api_.during_command = base::BindRepeating(
      [](FakePcsc* api) {
        PcscCard external = 0;
        uint32_t protocol = 0;
        EXPECT_EQ(
            api->Connect(99, "USB contactless reader", kSCardShareExclusive,
                         kSCardProtocolT1, &external, &protocol),
            kSCardESharingViolation);
      },
      &api_);
  base::test::TestFuture<std::optional<std::vector<uint8_t>>> future;
  Device()->DeviceTransact({2}, future.GetCallback());
  EXPECT_EQ(future.Get(), (std::vector<uint8_t>{0, 0xa0}));
  EXPECT_EQ(api_.active_handle, 0u);
  PcscCard external = 0;
  uint32_t protocol = 0;
  ASSERT_EQ(api_.Connect(99, "USB contactless reader", kSCardShareExclusive,
                         kSCardProtocolT1, &external, &protocol),
            kSCardSSuccess);
  api_.Disconnect(external, kSCardLeaveCard);
  EXPECT_EQ(api_.connections, api_.disconnects);
}
TEST_F(NfcDiscoveryTest, TwoDiscoveriesCanUseTheSameReader) {
  Insert();
  testing::NiceMock<MockFidoDiscoveryObserver> observer;
  Discovery second(api_);
  second.set_observer(&observer);
  second.Start();
  task_environment_.RunUntilIdle();
  ASSERT_EQ(second.GetAuthenticatorsForTesting().size(), 1u);
  auto* other = second
                    .GetAuthenticatorForTesting(
                        second.GetAuthenticatorsForTesting()[0]->GetId())
                    ->device();
  EXPECT_EQ(api_.active_handle, 0u);
  base::test::TestFuture<void> first_ready, second_ready;
  Device()->DiscoverSupportedProtocolAndDeviceInfo(first_ready.GetCallback());
  ASSERT_TRUE(first_ready.Wait());
  other->DiscoverSupportedProtocolAndDeviceInfo(second_ready.GetCallback());
  ASSERT_TRUE(second_ready.Wait());
  EXPECT_TRUE(Device()->SupportedProtocolIsInitialized());
  EXPECT_TRUE(other->SupportedProtocolIsInitialized());
  EXPECT_EQ(api_.active_handle, 0u);
  EXPECT_EQ(api_.connections, api_.disconnects);
}
TEST_F(NfcDiscoveryTest, StopPreservesLiveAuthenticatorsUntilDestruction) {
  Insert();
  auto weak = Device()->GetWeakPtr();
  discovery_->Stop();
  task_environment_.RunUntilIdle();
  EXPECT_TRUE(weak);
  EXPECT_EQ(api_.active_handle, 0u);
  api_.presence = kSCardStateEmpty;
  Tick();
  EXPECT_EQ(Device(), weak.get());
  base::test::TestFuture<std::optional<std::vector<uint8_t>>> future;
  Device()->DeviceTransact({2}, future.GetCallback());
  EXPECT_EQ(future.Get(), (std::vector<uint8_t>{0, 0xa0}));
  discovery_.reset();
  task_environment_.RunUntilIdle();
  EXPECT_FALSE(weak);
  EXPECT_EQ(api_.active_handle, 0u);
  EXPECT_EQ(api_.connections, api_.disconnects);
}

}  // namespace
}  // namespace device::nfc
