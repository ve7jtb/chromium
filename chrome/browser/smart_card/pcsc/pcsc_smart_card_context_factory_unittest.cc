// Copyright 2026 The Chromium Authors
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

#include "chrome/browser/smart_card/pcsc/pcsc_smart_card_context_factory.h"

#include <utility>

#include "base/test/task_environment.h"
#include "base/test/test_future.h"
#include "mojo/public/cpp/bindings/receiver.h"
#include "mojo/public/cpp/bindings/remote.h"
#include "services/device/public/mojom/smart_card.mojom.h"
#include "testing/gtest/include/gtest/gtest.h"

namespace smart_card::pcsc {
namespace {

class ReleaseObserver : public device::mojom::SmartCardContextReleaseObserver {
 public:
  mojo::PendingRemote<device::mojom::SmartCardContextReleaseObserver> Bind() {
    return receiver_.BindNewPipeAndPassRemote();
  }

  void DidRelease(device::mojom::SmartCardResultPtr result) override {
    result_.SetValue(std::move(result));
  }

  base::test::TestFuture<device::mojom::SmartCardResultPtr>& result() {
    return result_;
  }

 private:
  mojo::Receiver<device::mojom::SmartCardContextReleaseObserver> receiver_{
      this};
  base::test::TestFuture<device::mojom::SmartCardResultPtr> result_;
};

TEST(PcscSmartCardContextFactoryTest, ReleaseClosesPipeAndReportsNativeResult) {
  base::test::TaskEnvironment task_environment;
  mojo::Remote<device::mojom::SmartCardContextFactory> factory(
      CreatePcscSmartCardContextFactory());
  base::test::TestFuture<device::mojom::SmartCardCreateContextResultPtr>
      created;
  factory->CreateContext(created.GetCallback());
  ASSERT_TRUE(created.Wait());
  auto result = created.Take();
  if (result->is_error() &&
      (result->get_error() == device::mojom::SmartCardError::kNoService ||
       result->get_error() == device::mojom::SmartCardError::kServiceStopped ||
       result->get_error() ==
           device::mojom::SmartCardError::kUnsupportedFeature)) {
    GTEST_SKIP() << "Native PC/SC service is unavailable";
  }
  ASSERT_TRUE(result->is_context());
  mojo::Remote<device::mojom::SmartCardContext> context(
      std::move(result->get_context()));
  base::test::TestFuture<void> disconnected;
  context.set_disconnect_handler(disconnected.GetCallback());
  ReleaseObserver observer;
  context->Release(observer.Bind());
  ASSERT_TRUE(disconnected.Wait());
  ASSERT_TRUE(observer.result().Wait());
  ASSERT_TRUE(observer.result().Get()->is_success());
  EXPECT_EQ(observer.result().Get()->get_success(),
            device::mojom::SmartCardSuccess::kOk);
  task_environment.RunUntilIdle();
}

}  // namespace
}  // namespace smart_card::pcsc
