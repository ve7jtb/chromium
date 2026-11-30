// Copyright 2018 The Chromium Authors
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

#include <Foundation/Foundation.h>
#include <Security/Security.h>

#include <array>
#include <optional>
#include <string>
#include <vector>

#include "base/base_paths.h"
#include "base/path_service.h"
#include "base/strings/string_number_conversions.h"
#include "base/test/task_environment.h"
#include "base/test/test_future.h"
#include "device/fido/authenticator_make_credential_response.h"
#include "device/fido/ctap_make_credential_request.h"
#include "device/fido/fido_test_data.h"
#include "device/fido/mac/credential_store.h"
#include "device/fido/mac/get_assertion_operation.h"
#include "device/fido/mac/make_credential_operation.h"
#include "device/fido/mac/scoped_touch_id_test_environment.h"
#include "device/fido/mac/util.h"
#include "device/fido/public/fido_constants.h"
#include "device/fido/public/public_key_credential_params.h"
#include "device/fido/public/public_key_credential_rp_entity.h"
#include "device/fido/public/public_key_credential_user_entity.h"
#include "testing/gtest/include/gtest/gtest.h"
#include "ui/base/resource/resource_bundle.h"

namespace device::fido::mac {
namespace {

using base::test::TestFuture;

const std::string kRpId = "rp.example.com";
const std::vector<uint8_t> kUserId = {10, 11, 12, 13, 14, 15};
const char kKeychainAccessGroup[] =
    "EQHXZ8M8AV.com.google.chrome.webauthn.test";

CtapMakeCredentialRequest MakeTestRequest() {
  return CtapMakeCredentialRequest(
      test_data::kClientDataJson, PublicKeyCredentialRpEntity(kRpId),
      PublicKeyCredentialUserEntity(kUserId),
      PublicKeyCredentialParams(
          {{PublicKeyCredentialParams::
                CredentialInfo() /* defaults to ES-256 */}}));
}

class TouchIdPrfTest : public testing::Test {
 public:
  static void SetUpTestSuite() {
    base::FilePath assets;
    ASSERT_TRUE(base::PathService::Get(base::DIR_ASSETS, &assets));
    ui::ResourceBundle::GetSharedInstance().AddDataPackFromPath(
        assets.AppendASCII("fido_test_strings.pak"), ui::kScaleFactorNone);
  }

 protected:
  std::optional<AuthenticatorMakeCredentialResponse>
  Create(bool evaluate, bool prompt_success = true, bool enable_prf = true) {
    if (prompt_success) {
      environment_.SimulateTouchIdPromptSuccess();
    } else {
      environment_.SimulateTouchIdPromptFailure();
    }
    auto request = MakeTestRequest();
    request.prf = enable_prf;
    request.user_verification = enable_prf
                                    ? UserVerificationRequirement::kDiscouraged
                                    : UserVerificationRequirement::kRequired;
    if (evaluate) {
      request.prf_input = input_;
    }
    TestFuture<MakeCredentialStatus,
               std::optional<AuthenticatorMakeCredentialResponse>>
        future;
    MakeCredentialOperation operation(std::move(request), &store_,
                                      future.GetCallback());
    operation.Run();
    EXPECT_TRUE(future.Wait());
    auto [status, response] = future.Take();
    EXPECT_EQ(status, prompt_success
                          ? MakeCredentialStatus::kSuccess
                          : MakeCredentialStatus::kUserConsentDenied);
    return std::move(response);
  }

  std::vector<AuthenticatorGetAssertionResponse> Assert(
      std::vector<PRFInput> inputs,
      bool prompt_success = true,
      bool require_uv = false) {
    if (prompt_success) {
      environment_.SimulateTouchIdPromptSuccess();
    } else {
      environment_.SimulateTouchIdPromptFailure();
    }
    CtapGetAssertionRequest request(kRpId, test_data::kClientDataJson);
    request.user_verification = require_uv
                                    ? UserVerificationRequirement::kRequired
                                    : UserVerificationRequirement::kDiscouraged;
    request.prf_inputs = std::move(inputs);
    TestFuture<GetAssertionStatus,
               std::vector<AuthenticatorGetAssertionResponse>>
        future;
    GetAssertionOperation operation(std::move(request), &store_,
                                    future.GetCallback());
    operation.Run();
    EXPECT_TRUE(future.Wait());
    auto [status, responses] = future.Take();
    EXPECT_EQ(status, prompt_success ? GetAssertionStatus::kSuccess
                                     : GetAssertionStatus::kUserConsentDenied);
    return std::move(responses);
  }

  base::test::SingleThreadTaskEnvironment task_environment_;
  AuthenticatorConfig config_{.keychain_access_group = "test-keychain-group",
                              .metadata_secret = "test-profile"};
  ScopedTouchIdTestEnvironment environment_{config_};
  TouchIdCredentialStore store_{config_};
  // PRF must require UV even when normal optional-UV policy would skip it.
  ScopedBiometricsOverride no_biometrics_{false};
  const std::array<uint8_t, 3> first_ = {1, 2, 3};
  const std::array<uint8_t, 3> second_ = {4, 5, 6};
  const PRFInput input_ = PRFInput::FromUnhashedInputs(first_, second_);
};

TEST_F(TouchIdPrfTest, MakeAndGetReturnSameResults) {
  auto created = Create(/*evaluate=*/true);
  ASSERT_TRUE(created);
  EXPECT_TRUE(created->prf_enabled);
  EXPECT_TRUE(created->attestation_object.authenticator_data()
                  .obtained_user_verification());
  ASSERT_TRUE(created->prf_results);
  EXPECT_EQ(created->prf_results->size(), 64u);
  auto responses = Assert({input_});
  ASSERT_EQ(responses.size(), 1u);
  EXPECT_EQ(responses[0].hmac_secret, created->prf_results);
  EXPECT_TRUE(responses[0].authenticator_data.obtained_user_verification());
  auto single = PRFInput::FromUnhashedInputs(first_, std::nullopt);
  responses = Assert({single});
  ASSERT_EQ(responses.size(), 1u);
  ASSERT_TRUE(responses[0].hmac_secret);
  EXPECT_EQ(base::span(*responses[0].hmac_secret),
            base::span(*created->prf_results).first<32>());
}

TEST_F(TouchIdPrfTest, EnableWithoutEvaluationAndCredentialSpecificInput) {
  auto created = Create(/*evaluate=*/false);
  ASSERT_TRUE(created);
  EXPECT_TRUE(created->prf_enabled);
  EXPECT_FALSE(created->prf_results);
  auto defaults = Assert({input_});
  ASSERT_EQ(defaults.size(), 1u);
  ASSERT_TRUE(defaults[0].hmac_secret);
  PRFInput specific = PRFInput::FromUnhashedInputs(second_, first_);
  specific.credential_id = defaults[0].credential->id;
  // Put the default after the specific input to catch precedence errors.
  auto responses = Assert({specific, input_});
  ASSERT_EQ(responses.size(), 1u);
  ASSERT_TRUE(responses[0].hmac_secret);
  EXPECT_EQ(base::span(*responses[0].hmac_secret).first<32>(),
            base::span(*defaults[0].hmac_secret).last<32>());
  specific.credential_id = std::vector<uint8_t>{99};
  responses = Assert({specific});
  ASSERT_EQ(responses.size(), 1u);
  EXPECT_FALSE(responses[0].hmac_secret);
}

TEST_F(TouchIdPrfTest, DeniedVerificationReturnsNoResultsOrCredential) {
  EXPECT_FALSE(Create(/*evaluate=*/true, /*prompt_success=*/false));
  auto found = store_.FindResidentCredentials(kRpId);
  ASSERT_TRUE(found);
  EXPECT_TRUE(found->empty());
  ASSERT_TRUE(Create(/*evaluate=*/true));
  EXPECT_TRUE(Assert({input_}, /*prompt_success=*/false).empty());
}

TEST_F(TouchIdPrfTest, ExistingNonPrfCredentialDoesNotAcquirePrf) {
  auto created = Create(/*evaluate=*/false, /*prompt_success=*/true,
                        /*enable_prf=*/false);
  ASSERT_TRUE(created);
  EXPECT_FALSE(created->prf_enabled);
  EXPECT_FALSE(created->prf_results);
  auto responses =
      Assert({input_}, /*prompt_success=*/true, /*require_uv=*/true);
  ASSERT_EQ(responses.size(), 1u);
  EXPECT_FALSE(responses[0].hmac_secret);
}

TEST_F(TouchIdPrfTest, ReplacementGetsNewSecret) {
  auto first = Create(/*evaluate=*/true);
  auto second = Create(/*evaluate=*/true);
  ASSERT_TRUE(first);
  ASSERT_TRUE(second);
  ASSERT_TRUE(first->prf_results);
  ASSERT_TRUE(second->prf_results);
  EXPECT_NE(first->prf_results, second->prf_results);
  auto found = store_.FindResidentCredentials(kRpId);
  ASSERT_TRUE(found);
  EXPECT_EQ(found->size(), 1u);
}

// For demo purposes only. This test does a Touch ID user prompt. It will fail
// on incompatible hardware and crash if not code signed or lacking the
// keychain-access-group entitlement.
TEST(MakeCredentialOperationTest, DISABLED_TestRun) {
  base::test::TaskEnvironment task_environment;
  TestFuture<MakeCredentialStatus,
             std::optional<AuthenticatorMakeCredentialResponse>>
      future;
  auto request = MakeTestRequest();
  TouchIdCredentialStore credential_store(
      AuthenticatorConfig{"test-profile", kKeychainAccessGroup});
  MakeCredentialOperation op(request, &credential_store, future.GetCallback());

  op.Run();
  ASSERT_TRUE(future.Wait());
  EXPECT_EQ(MakeCredentialStatus::kSuccess, std::get<0>(future.Get()));
  ASSERT_TRUE(std::get<1>(future.Get()));
}

}  // namespace
}  // namespace device::fido::mac
