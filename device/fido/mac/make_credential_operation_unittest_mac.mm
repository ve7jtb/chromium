// Copyright 2018 The Chromium Authors
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

#include <Foundation/Foundation.h>
#include <Security/Security.h>

#include <array>
#include <optional>
#include <string>
#include <vector>

#include "base/apple/foundation_util.h"
#include "base/base_paths.h"
#include "base/containers/to_vector.h"
#include "base/path_service.h"
#include "base/strings/string_number_conversions.h"
#include "base/test/task_environment.h"
#include "base/test/test_future.h"
#include "crypto/aead.h"
#include "crypto/apple/fake_keychain_v2.h"
#include "crypto/apple/scoped_fake_keychain_v2.h"
#include "crypto/keypair.h"
#include "crypto/random.h"
#include "crypto/sign.h"
#include "device/fido/attestation_statement.h"
#include "device/fido/authenticator_make_credential_response.h"
#include "device/fido/ctap_make_credential_request.h"
#include "device/fido/fido_test_data.h"
#include "device/fido/mac/authenticator.h"
#include "device/fido/mac/credential_store.h"
#include "device/fido/mac/get_assertion_operation.h"
#include "device/fido/mac/make_credential_operation.h"
#include "device/fido/mac/mldsa.h"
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
  std::optional<AuthenticatorMakeCredentialResponse> Create(
      bool evaluate,
      bool prompt_success = true,
      bool enable_prf = true,
      std::vector<int32_t> algorithms = {-7},
      std::optional<MakeCredentialStatus> expected_status = std::nullopt) {
    if (prompt_success) {
      environment_.SimulateTouchIdPromptSuccess();
    } else {
      environment_.SimulateTouchIdPromptFailure();
    }
    auto request = MakeTestRequest();
    request.prf = enable_prf;
    std::vector<PublicKeyCredentialParams::CredentialInfo> params;
    for (auto algorithm : algorithms) {
      params.push_back({.algorithm = algorithm});
    }
    request.public_key_credential_params =
        PublicKeyCredentialParams(std::move(params));
    request.user_verification =
        (enable_prf || algorithms != std::vector<int32_t>{-7})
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
    EXPECT_EQ(status,
              expected_status.value_or(
                  prompt_success ? MakeCredentialStatus::kSuccess
                                 : MakeCredentialStatus::kUserConsentDenied));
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

// Software cryptography is injected only in tests. Production uses CryptoKit
// Secure Enclave keys; this fake does not claim to test the hardware or its
// ACL.
class FakeMldsaProvider final : public MldsaProvider {
 public:
  bool supported = true;
  bool fail_generation = false;
  bool fail_signing = false;

  bool IsSupported(int32_t algorithm) const override {
    return supported && (algorithm == -49 || algorithm == -50);
  }
  std::optional<MldsaKey> Generate(int32_t algorithm,
                                   bool enable_prf,
                                   base::span<const uint8_t> binding,
                                   LAContext*) override {
    if (fail_generation || !IsSupported(algorithm)) {
      return std::nullopt;
    }
    auto key = algorithm == -49
                   ? crypto::keypair::PrivateKey::GenerateMldsa65()
                   : crypto::keypair::PrivateKey::GenerateMldsa87();
    auto seed = algorithm == -49 ? key.ToMldsa65PrivateKey()
                                 : key.ToMldsa87PrivateKey();
    MldsaKey result{.representation = base::ToVector(seed),
                    .public_key = algorithm == -49 ? key.ToMldsa65PublicKey()
                                                   : key.ToMldsa87PublicKey()};
    if (enable_prf) {
      result.prf_key_representation = crypto::RandBytesAsVector(32);
      auto prf_seed = crypto::RandBytesAsVector(32);
      std::array<uint8_t, 12> nonce = {};
      result.wrapped_prf_seed = crypto::aead::Seal(
          crypto::aead::AES_256_GCM, result.prf_key_representation, prf_seed,
          nonce, binding);
    }
    return result;
  }
  std::optional<std::vector<uint8_t>> Sign(
      int32_t algorithm,
      base::span<const uint8_t> representation,
      base::span<const uint8_t> message,
      LAContext*) override {
    if (fail_signing || !IsSupported(algorithm) ||
        representation.size() != 32) {
      return std::nullopt;
    }
    auto seed = representation.first<32>();
    auto key = algorithm == -49
                   ? crypto::keypair::PrivateKey::FromMldsa65PrivateKey(seed)
                   : crypto::keypair::PrivateKey::FromMldsa87PrivateKey(seed);
    return crypto::sign::Sign(
        algorithm == -49 ? crypto::sign::MLDSA_65 : crypto::sign::MLDSA_87, key,
        message);
  }
  std::optional<std::vector<uint8_t>> UnwrapPrf(
      base::span<const uint8_t> representation,
      base::span<const uint8_t> envelope,
      base::span<const uint8_t> binding,
      LAContext*) override {
    std::array<uint8_t, 12> nonce = {};
    return crypto::aead::Open(crypto::aead::AES_256_GCM, representation,
                              envelope, nonce, binding);
  }
};

class TouchIdMldsaTest : public TouchIdPrfTest {
 protected:
  FakeMldsaProvider provider_;
  ScopedMldsaProviderForTesting scoped_provider_{&provider_};

  void CheckSignature(int32_t algorithm,
                      const AuthenticatorMakeCredentialResponse& created,
                      const AuthenticatorGetAssertionResponse& assertion) {
    const auto& data =
        created.attestation_object.authenticator_data().attested_data();
    ASSERT_TRUE(data);
    ASSERT_TRUE(data->public_key());
    EXPECT_EQ(data->public_key()->algorithm, algorithm);
    auto credentials = store_.FindResidentCredentials(kRpId);
    ASSERT_TRUE(credentials);
    ASSERT_EQ(credentials->size(), 1u);
    const auto& metadata = credentials->front().metadata;
    EXPECT_EQ(metadata.version, CredentialMetadata::Version::kV6);
    auto key = algorithm == -49
                   ? crypto::keypair::PublicKey::FromMldsa65PublicKey(
                         metadata.mldsa_public_key)
                   : crypto::keypair::PublicKey::FromMldsa87PublicKey(
                         metadata.mldsa_public_key);
    ASSERT_TRUE(key);
    const auto kind =
        algorithm == -49 ? crypto::sign::MLDSA_65 : crypto::sign::MLDSA_87;
    auto message = assertion.authenticator_data.SerializeToByteArray();
    auto hash = MakeTestRequest().client_data_hash;
    message.insert(message.end(), hash.begin(), hash.end());
    EXPECT_TRUE(crypto::sign::Verify(kind, *key, message, assertion.signature));
    message[0] ^= 1;
    EXPECT_FALSE(
        crypto::sign::Verify(kind, *key, message, assertion.signature));
    const auto stmt =
        created.attestation_object.attestation_statement().AsCBOR();
    EXPECT_EQ(stmt.GetMap().at(cbor::Value("alg")).GetInteger(), algorithm);
    message =
        created.attestation_object.authenticator_data().SerializeToByteArray();
    message.insert(message.end(), hash.begin(), hash.end());
    EXPECT_TRUE(crypto::sign::Verify(
        kind, *key, message,
        stmt.GetMap().at(cbor::Value("sig")).GetBytestring()));
  }
};

TEST_F(TouchIdMldsaTest, AdvertisesOnlySupportedHardwareAlgorithms) {
  auto authenticator = TouchIdAuthenticator::Create(config_);
  auto algorithms = authenticator->GetAlgorithms();
  ASSERT_TRUE(algorithms);
  EXPECT_EQ(base::ToVector(*algorithms), (std::vector<int32_t>{-7, -49, -50}));
  provider_.supported = false;
  algorithms = authenticator->GetAlgorithms();
  ASSERT_TRUE(algorithms);
  EXPECT_EQ(base::ToVector(*algorithms), (std::vector<int32_t>{-7}));
}

TEST_F(TouchIdMldsaTest, BothAlgorithmsWithAndWithoutPrf) {
  for (int32_t algorithm : {-49, -50}) {
    for (bool prf : {false, true}) {
      SCOPED_TRACE(testing::Message() << algorithm << " PRF=" << prf);
      auto created = Create(prf, true, prf, {algorithm});
      ASSERT_TRUE(created);
      EXPECT_EQ(created->prf_enabled, prf);
      EXPECT_TRUE(created->attestation_object.authenticator_data()
                      .obtained_user_verification());
      auto responses =
          Assert(prf ? std::vector<PRFInput>{input_} : std::vector<PRFInput>{});
      ASSERT_EQ(responses.size(), 1u);
      EXPECT_TRUE(responses[0].authenticator_data.obtained_user_verification());
      EXPECT_EQ(responses[0].signature.size(),
                algorithm == -49 ? 3309u : 4627u);
      EXPECT_EQ(responses[0].hmac_secret, created->prf_results);
      CheckSignature(algorithm, *created, responses[0]);
    }
  }
}

TEST_F(TouchIdMldsaTest, RequestedOrderAndUnsupportedPlatform) {
  auto created = Create(false, true, false, {-50, -49, -7});
  ASSERT_TRUE(created);
  EXPECT_EQ(created->attestation_object.authenticator_data()
                .attested_data()
                ->public_key()
                ->algorithm,
            -50);
  created = Create(false, true, false, {-7, -49});
  ASSERT_TRUE(created);
  EXPECT_EQ(created->attestation_object.authenticator_data()
                .attested_data()
                ->public_key()
                ->algorithm,
            -7);
  provider_.supported = false;
  created = Create(false, true, false, {-49, -50, -7});
  ASSERT_TRUE(created);
  EXPECT_EQ(created->attestation_object.authenticator_data()
                .attested_data()
                ->public_key()
                ->algorithm,
            -7);
  EXPECT_FALSE(Create(false, true, false, {-49, -50},
                      MakeCredentialStatus::kNoCommonAlgorithms));
}

TEST_F(TouchIdMldsaTest, GenerationAndSigningFailuresCleanUp) {
  provider_.fail_generation = true;
  EXPECT_FALSE(Create(true, true, true, {-49},
                      MakeCredentialStatus::kAuthenticatorResponseInvalid));
  EXPECT_TRUE(environment_.keychain()->keychain()->items().empty());
  provider_.fail_generation = false;
  provider_.fail_signing = true;
  EXPECT_FALSE(Create(true, true, true, {-50},
                      MakeCredentialStatus::kAuthenticatorResponseInvalid));
  EXPECT_TRUE(environment_.keychain()->keychain()->items().empty());
}

TEST_F(TouchIdMldsaTest, CorruptStoredRepresentationCannotSign) {
  ASSERT_TRUE(Create(true, true, true, {-49}));
  auto credentials = store_.FindResidentCredentials(kRpId);
  ASSERT_TRUE(credentials);
  ASSERT_EQ(credentials->size(), 1u);
  for (const auto& item : environment_.keychain()->keychain()->items()) {
    CFStringRef item_class =
        base::apple::GetValueFromDictionary<CFStringRef>(item.get(), kSecClass);
    if (item_class && CFEqual(item_class, kSecClassGenericPassword)) {
      const uint8_t invalid[] = {0xff};
      base::apple::ScopedCFTypeRef<CFDataRef> data(
          CFDataCreate(nullptr, invalid, sizeof(invalid)));
      CFDictionarySetValue(const_cast<CFMutableDictionaryRef>(item.get()),
                           kSecValueData, data.get());
    }
  }
  const auto auth = MakeAuthenticatorData(
      CredentialMetadata::SignCounter::kZero, kRpId, std::nullopt, true);
  EXPECT_FALSE(store_.SignCredential(credentials->front(), auth,
                                     MakeTestRequest().client_data_hash));
  EXPECT_FALSE(store_.EvaluatePrf(credentials->front(), input_));
}

TEST_F(TouchIdMldsaTest, DeniedUvDoesNotCreateOrSign) {
  EXPECT_FALSE(Create(true, false, true, {-49}));
  EXPECT_TRUE(environment_.keychain()->keychain()->items().empty());
  ASSERT_TRUE(Create(true, true, true, {-50}));
  EXPECT_TRUE(Assert({input_}, false).empty());
}

TEST_F(TouchIdMldsaTest, PersistenceRenameIsolationAndDeletion) {
  auto created = Create(true, true, true, {-49});
  ASSERT_TRUE(created);
  auto credentials = store_.FindResidentCredentials(kRpId);
  ASSERT_TRUE(credentials);
  ASSERT_EQ(credentials->size(), 1u);
  auto credential = credentials->front();
  EXPECT_EQ(environment_.keychain()->keychain()->items().size(), 2u);
  ASSERT_TRUE(store_.UpdateCredential(credential.credential_id, "renamed"));
  TouchIdCredentialStore reopened(config_);
  credentials = reopened.FindResidentCredentials(kRpId);
  ASSERT_TRUE(credentials);
  ASSERT_EQ(credentials->size(), 1u);
  EXPECT_EQ(credentials->front().metadata.user_name, "renamed");
  EXPECT_EQ(reopened.EvaluatePrf(credentials->front(), input_),
            created->prf_results);
  auto wrong_rp = credential;
  wrong_rp.rp_id = "other.example";
  EXPECT_FALSE(reopened.EvaluatePrf(wrong_rp, input_));
  auto damaged = credential;
  damaged.metadata.wrapped_prf_seed[0] ^= 1;
  EXPECT_FALSE(reopened.EvaluatePrf(damaged, input_));
  auto other_config = config_;
  other_config.metadata_secret = "other-profile";
  EXPECT_FALSE(
      TouchIdCredentialStore(other_config).EvaluatePrf(credential, input_));
  ASSERT_TRUE(store_.DeleteCredentialById(credential.credential_id));
  EXPECT_TRUE(environment_.keychain()->keychain()->items().empty());
  // A stale in-memory credential cannot recover keys after deletion.
  EXPECT_FALSE(reopened.EvaluatePrf(credential, input_));
  ASSERT_TRUE(Create(true, true, true, {-50}));
  ASSERT_TRUE(
      store_.DeleteCredentialsSync(base::Time::Min(), base::Time::Max()));
  EXPECT_TRUE(environment_.keychain()->keychain()->items().empty());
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
