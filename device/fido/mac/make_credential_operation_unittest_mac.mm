// Copyright 2018 The Chromium Authors
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

#include <Foundation/Foundation.h>
#include <Security/Security.h>

#include <array>
#include <optional>
#include <string>
#include <vector>

#include "base/apple/bridging.h"
#include "base/apple/foundation_util.h"
#include "base/base_paths.h"
#include "base/command_line.h"
#include "base/containers/to_vector.h"
#include "base/files/file_util.h"
#include "base/files/scoped_temp_dir.h"
#include "base/path_service.h"
#include "base/strings/string_number_conversions.h"
#include "base/strings/sys_string_conversions.h"
#include "base/test/scoped_command_line.h"
#include "base/test/task_environment.h"
#include "base/test/test_future.h"
#include "components/cbor/reader.h"
#include "components/cbor/writer.h"
#include "crypto/aead.h"
#include "crypto/apple/fake_keychain_v2.h"
#include "crypto/apple/scoped_fake_keychain_v2.h"
#include "crypto/hash.h"
#include "crypto/keypair.h"
#include "crypto/random.h"
#include "crypto/sign.h"
#include "device/fido/attestation_statement.h"
#include "device/fido/authenticator_make_credential_response.h"
#include "device/fido/ctap_make_credential_request.h"
#include "device/fido/fido_test_data.h"
#include "device/fido/mac/authenticator.h"
#include "device/fido/mac/credential_store.h"
#include "device/fido/mac/fidont_test_attestation.h"
#include "device/fido/mac/get_assertion_operation.h"
#include "device/fido/mac/make_credential_operation.h"
#include "device/fido/mac/mldsa.h"
#include "device/fido/mac/p384.h"
#include "device/fido/mac/scoped_touch_id_test_environment.h"
#include "device/fido/mac/util.h"
#include "device/fido/public/fido_constants.h"
#include "device/fido/public/public_key_credential_params.h"
#include "device/fido/public/public_key_credential_rp_entity.h"
#include "device/fido/public/public_key_credential_user_entity.h"
#include "testing/gtest/include/gtest/gtest.h"
#include "third_party/boringssl/src/include/openssl/x509.h"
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
    request.attestation_preference = attestation_preference_;
    request.attestation_formats = attestation_formats_;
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

  AttestationConveyancePreference attestation_preference_ =
      AttestationConveyancePreference::kNone;
  std::vector<std::string> attestation_formats_;
  base::test::TaskEnvironment task_environment_;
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

// Browser/store tests inject this provider. It models opaque enclave key
// representations and domain-bound ciphertexts; it does not claim to exercise
// Secure Enclave hardware or its user-presence ACL.
class FakeP384Provider final : public P384Provider {
 public:
  bool supported = true, fail_generation = false, fail_signing = false;
  bool IsSupported() const override { return supported; }
  struct Record {
    crypto::keypair::PrivateKey key;
    std::vector<uint8_t> binding, envelope, prf_envelope, seed;
  };
  std::map<std::vector<uint8_t>, Record> records;
  // Also models already-issued V7 credentials for compatibility tests.
  struct LegacyMaterial {
    std::vector<uint8_t> wrapping_key, public_key, wrapped_private_key,
        wrapped_prf_seed;
  };
  std::optional<P384PrfKey> GeneratePrf(base::span<const uint8_t> binding,
                                        LAContext*) override {
    if (fail_generation) {
      return std::nullopt;
    }
    auto legacy = GenerateLegacy(binding);
    return P384PrfKey{legacy.wrapping_key, legacy.wrapped_prf_seed};
  }
  LegacyMaterial GenerateLegacy(base::span<const uint8_t> binding) {
    auto key = crypto::keypair::PrivateKey::GenerateEcP384();
    LegacyMaterial result;
    result.wrapping_key.resize(32);
    crypto::RandBytes(result.wrapping_key);
    result.public_key = crypto::keypair::PublicKey::FromPrivateKey(key)
                            .ToUncompressedX962Point();
    result.wrapped_private_key.resize(1644);
    crypto::RandBytes(result.wrapped_private_key);
    result.wrapped_prf_seed.resize(1628);
    crypto::RandBytes(result.wrapped_prf_seed);
    std::vector<uint8_t> seed(32);
    crypto::RandBytes(seed);
    records.emplace(result.wrapping_key,
                    Record{std::move(key), base::ToVector(binding),
                           result.wrapped_private_key, result.wrapped_prf_seed,
                           std::move(seed)});
    return result;
  }
  std::optional<std::vector<uint8_t>> SignLegacy(
      base::span<const uint8_t> representation,
      base::span<const uint8_t> envelope,
      base::span<const uint8_t> binding,
      base::span<const uint8_t> message,
      LAContext*) override {
    auto it = records.find(base::ToVector(representation));
    if (fail_signing || it == records.end() ||
        !std::ranges::equal(it->second.binding, binding) ||
        !std::ranges::equal(it->second.envelope, envelope)) {
      return std::nullopt;
    }
    return crypto::sign::Sign(crypto::sign::ECDSA_SHA384, it->second.key,
                              message);
  }
  std::optional<std::vector<uint8_t>> UnwrapPrf(
      base::span<const uint8_t> representation,
      base::span<const uint8_t> envelope,
      base::span<const uint8_t> binding,
      LAContext*) override {
    auto it = records.find(base::ToVector(representation));
    if (it == records.end() || envelope.empty() ||
        !std::ranges::equal(it->second.binding, binding) ||
        !std::ranges::equal(it->second.prf_envelope, envelope)) {
      return std::nullopt;
    }
    return it->second.seed;
  }
};

class TouchIdP384Test : public TouchIdPrfTest {
 protected:
  FakeP384Provider provider_;
  ScopedP384ProviderForTesting scoped_provider_{&provider_};
};
TEST_F(TouchIdP384Test, BothIdsRegisterPersistAndSignWithAndWithoutPrf) {
  for (int32_t algorithm : {-51, -35}) {
    for (bool prf : {false, true}) {
      auto created = Create(prf, true, prf, {algorithm});
      ASSERT_TRUE(created);
      EXPECT_TRUE(created->attestation_object.authenticator_data()
                      .obtained_user_verification());
      auto found = store_.FindResidentCredentials(kRpId);
      ASSERT_TRUE(found);
      ASSERT_EQ(found->size(), 1u);
      EXPECT_EQ(found->front().metadata.version,
                CredentialMetadata::Version::kV8);
      EXPECT_EQ(found->front().metadata.algorithm, algorithm);
      EXPECT_TRUE(found->front().metadata.wrapped_p384_key.empty());
      // The credential itself is a P-384 key, without a P-256 index. Only
      // PRF-enabled credentials have a second (ML-KEM) secret item.
      EXPECT_EQ(environment_.keychain()->keychain()->items().size(),
                prf ? 2u : 1u);
      auto attrs = environment_.keychain()->keychain()->KeyCopyAttributes(
          found->front().private_key.get());
      auto bits = base::apple::GetValueFromDictionary<CFNumberRef>(
          attrs.get(), kSecAttrKeySizeInBits);
      int size = 0;
      ASSERT_TRUE(bits && CFNumberGetValue(bits, kCFNumberIntType, &size));
      EXPECT_EQ(size, 384);
      auto private_params =
          base::apple::GetValueFromDictionary<CFDictionaryRef>(
              attrs.get(), kSecPrivateKeyAttrs);
      EXPECT_TRUE(base::apple::GetValueFromDictionary<SecAccessControlRef>(
          private_params, kSecAttrAccessControl));
      EXPECT_TRUE(found->front().RequiresUvForSignature());
      auto public_key = crypto::keypair::PublicKey::FromEcP384Point(
          found->front().metadata.p384_public_key);
      ASSERT_TRUE(public_key);
      const auto* cose = created->attestation_object.authenticator_data()
                             .attested_data()
                             ->public_key();
      EXPECT_EQ(cose->algorithm, algorithm);
      auto decoded = cbor::Reader::Read(cose->cose_key_bytes);
      ASSERT_TRUE(decoded);
      const auto& map = decoded->GetMap();
      EXPECT_EQ(map.at(cbor::Value(3)).GetInteger(), algorithm);
      EXPECT_EQ(map.at(cbor::Value(-1)).GetInteger(), 2);
      auto responses =
          Assert(prf ? std::vector<PRFInput>{input_} : std::vector<PRFInput>{});
      ASSERT_EQ(responses.size(), 1u);
      EXPECT_TRUE(responses[0].authenticator_data.obtained_user_verification());
      EXPECT_EQ(responses[0].hmac_secret, created->prf_results);
      auto message = responses[0].authenticator_data.SerializeToByteArray();
      auto hash = MakeTestRequest().client_data_hash;
      message.insert(message.end(), hash.begin(), hash.end());
      EXPECT_TRUE(crypto::sign::Verify(crypto::sign::ECDSA_SHA384, *public_key,
                                       message, responses[0].signature));
      EXPECT_FALSE(crypto::sign::Verify(crypto::sign::ECDSA_SHA256, *public_key,
                                        message, responses[0].signature));
      auto stmt = created->attestation_object.attestation_statement().AsCBOR();
      EXPECT_EQ(stmt.GetMap().at(cbor::Value("alg")).GetInteger(), algorithm);
      message = created->attestation_object.authenticator_data()
                    .SerializeToByteArray();
      message.insert(message.end(), hash.begin(), hash.end());
      EXPECT_TRUE(crypto::sign::Verify(
          crypto::sign::ECDSA_SHA384, *public_key, message,
          stmt.GetMap().at(cbor::Value("sig")).GetBytestring()));
      ASSERT_TRUE(store_.UpdateCredential(found->front().credential_id,
                                          "P384 renamed"));
      TouchIdCredentialStore reopened(config_);
      auto persisted = reopened.FindResidentCredentials(kRpId);
      ASSERT_TRUE(persisted);
      ASSERT_EQ(persisted->size(), 1u);
      EXPECT_EQ(persisted->front().metadata.user_name, "P384 renamed");
      auto persisted_auth = MakeAuthenticatorData(
          CredentialMetadata::SignCounter::kZero, kRpId, std::nullopt, true);
      EXPECT_TRUE(reopened.SignCredential(persisted->front(), persisted_auth,
                                          MakeTestRequest().client_data_hash));
      if (prf) {
        EXPECT_EQ(reopened.EvaluatePrf(persisted->front(), input_),
                  created->prf_results);
      }
    }
  }
}
TEST_F(TouchIdP384Test, BothIdsAreAdvertisedAndRpOrderIsRespected) {
  auto authenticator = TouchIdAuthenticator::Create(config_);
  auto algorithms = authenticator->GetAlgorithms();
  ASSERT_TRUE(algorithms);
  EXPECT_TRUE(std::ranges::contains(*algorithms, -35));
  EXPECT_TRUE(std::ranges::contains(*algorithms, -51));
  for (auto order :
       {std::vector<int32_t>{-35, -51, -7}, std::vector<int32_t>{-51, -35, -7},
        std::vector<int32_t>{-7, -51, -35}}) {
    auto created = Create(false, true, false, order);
    ASSERT_TRUE(created);
    EXPECT_EQ(created->attestation_object.authenticator_data()
                  .attested_data()
                  ->public_key()
                  ->algorithm,
              order[0]);
  }
  provider_.supported = false;
  algorithms = authenticator->GetAlgorithms();
  ASSERT_TRUE(algorithms);
  EXPECT_FALSE(std::ranges::contains(*algorithms, -35));
  EXPECT_FALSE(std::ranges::contains(*algorithms, -51));
  EXPECT_FALSE(Create(false, true, false, {-35, -51},
                      MakeCredentialStatus::kNoCommonAlgorithms));
  ASSERT_TRUE(Create(false, true, false, {-51, -35, -7}));
}
TEST_F(TouchIdP384Test, DeniedUvAndProviderFailuresDoNotLeaveCredentials) {
  EXPECT_FALSE(Create(true, false, true, {-51}));
  EXPECT_TRUE(environment_.keychain()->keychain()->items().empty());
  provider_.fail_generation = true;
  EXPECT_FALSE(Create(true, true, true, {-35},
                      MakeCredentialStatus::kAuthenticatorResponseInvalid));
  EXPECT_TRUE(environment_.keychain()->keychain()->items().empty());
  provider_.fail_generation = false;
  environment_.keychain()->keychain()->set_item_add_result(errSecAuthFailed);
  EXPECT_FALSE(Create(false, true, true, {-51},
                      MakeCredentialStatus::kAuthenticatorResponseInvalid));
  EXPECT_TRUE(environment_.keychain()->keychain()->items().empty());
  environment_.keychain()->keychain()->set_item_add_result(errSecSuccess);
  environment_.keychain()->keychain()->set_item_update_result(errSecAuthFailed);
  EXPECT_FALSE(Create(false, true, true, {-51},
                      MakeCredentialStatus::kAuthenticatorResponseInvalid));
  EXPECT_TRUE(environment_.keychain()->keychain()->items().empty());
  environment_.keychain()->keychain()->set_item_update_result(errSecSuccess);
  ASSERT_TRUE(Create(false, true, false, {-35}));
  EXPECT_TRUE(Assert({}, false).empty());
}
TEST_F(TouchIdP384Test, NativeSignerRejectsWrongTokenOrKeySize) {
  ASSERT_TRUE(Create(false, true, false, {-51}));
  auto found = store_.FindResidentCredentials(kRpId);
  ASSERT_TRUE(found);
  ASSERT_EQ(found->size(), 1u);
  auto auth = MakeAuthenticatorData(CredentialMetadata::SignCounter::kZero,
                                    kRpId, std::nullopt, true);
  auto hash = MakeTestRequest().client_data_hash;
  using base::apple::CFToNSPtrCast;
  NSDictionary* query = @{
    CFToNSPtrCast(kSecClass) : CFToNSPtrCast(kSecClassKey),
    CFToNSPtrCast(kSecAttrAccessGroup) :
        base::SysUTF8ToNSString(config_.keychain_access_group),
    CFToNSPtrCast(kSecAttrApplicationLabel) :
        [NSData dataWithBytes:found->front().credential_id.data()
                       length:found->front().credential_id.size()],
  };
  auto& keychain = *environment_.keychain()->keychain();
  for (NSDictionary* update in @[
         @{CFToNSPtrCast(kSecAttrTokenID) : @"software"}, @{
           CFToNSPtrCast(kSecAttrTokenID) :
               CFToNSPtrCast(kSecAttrTokenIDSecureEnclave),
           CFToNSPtrCast(kSecAttrKeySizeInBits) : @256
         }
       ]) {
    ASSERT_EQ(keychain.ItemUpdate(base::apple::NSToCFPtrCast(query),
                                  base::apple::NSToCFPtrCast(update)),
              errSecSuccess);
    EXPECT_FALSE(store_.SignCredential(found->front(), auth, hash));
  }
}

TEST_F(TouchIdP384Test, NativeSigningDoesNotUseWrappingOrLegacySigner) {
  provider_.fail_generation = true;
  provider_.fail_signing = true;
  ASSERT_TRUE(Create(false, true, false, {-51}));
  EXPECT_EQ(Assert({}).size(), 1u);
  EXPECT_TRUE(provider_.records.empty());
}

TEST_F(TouchIdP384Test, EnvelopesAndContextCannotBeSubstituted) {
  ASSERT_TRUE(Create(true, true, true, {-51}));
  auto found = store_.FindResidentCredentials(kRpId);
  ASSERT_TRUE(found);
  ASSERT_EQ(found->size(), 1u);
  auto credential = found->front();
  auto auth = MakeAuthenticatorData(CredentialMetadata::SignCounter::kZero,
                                    kRpId, std::nullopt, true);
  auto hash = MakeTestRequest().client_data_hash;
  auto bad = credential;
  bad.rp_id = "other.example";
  EXPECT_FALSE(store_.SignCredential(bad, auth, hash));
  bad = credential;
  bad.metadata.algorithm = -35;
  EXPECT_FALSE(store_.SignCredential(bad, auth, hash));
  bad = credential;
  bad.metadata.wrapped_p384_key.push_back(1);
  EXPECT_FALSE(store_.SignCredential(bad, auth, hash));
  bad = credential;
  bad.metadata.wrapped_prf_seed = std::vector<uint8_t>(1644, 1);
  EXPECT_FALSE(store_.EvaluatePrf(bad, input_));
  bad = credential;
  bad.metadata.wrapped_p384_key = bad.metadata.wrapped_prf_seed;
  EXPECT_FALSE(store_.SignCredential(bad, auth, hash));
  bad = credential;
  bad.metadata.p384_public_key =
      crypto::keypair::PublicKey::FromPrivateKey(
          crypto::keypair::PrivateKey::GenerateEcP384())
          .ToUncompressedX962Point();
  EXPECT_FALSE(store_.SignCredential(bad, auth, hash));
  auto other_config = config_;
  other_config.metadata_secret = "other profile";
  EXPECT_FALSE(TouchIdCredentialStore(other_config)
                   .SignCredential(credential, auth, hash));
  auto sealed = SealCredentialMetadata(config_.metadata_secret, kRpId,
                                       credential.metadata);
  auto decoded =
      UnsealMetadataFromApplicationTag(config_.metadata_secret, kRpId, sealed);
  ASSERT_TRUE(decoded);
  EXPECT_EQ(*decoded, credential.metadata);
  bad = credential;
  bad.metadata.algorithm = -7;
  sealed = SealCredentialMetadata(config_.metadata_secret, kRpId, bad.metadata);
  EXPECT_FALSE(
      UnsealMetadataFromApplicationTag(config_.metadata_secret, kRpId, sealed));
}
TEST_F(TouchIdP384Test,
       DeletionRemovesWrappingMaterialAndDisablesStaleCredentials) {
  ASSERT_TRUE(Create(true, true, true, {-35}));
  auto found = store_.FindResidentCredentials(kRpId);
  ASSERT_TRUE(found);
  ASSERT_EQ(found->size(), 1u);
  EXPECT_EQ(environment_.keychain()->keychain()->items().size(), 2u);
  auto credential = found->front();
  ASSERT_TRUE(store_.DeleteCredentialById(credential.credential_id));
  EXPECT_TRUE(environment_.keychain()->keychain()->items().empty());
  auto auth = MakeAuthenticatorData(CredentialMetadata::SignCounter::kZero,
                                    kRpId, std::nullopt, true);
  EXPECT_FALSE(store_.SignCredential(credential, auth,
                                     MakeTestRequest().client_data_hash));
  EXPECT_FALSE(store_.EvaluatePrf(credential, input_));
}

TEST_F(TouchIdP384Test, LegacyV7CredentialsStillSignAndEvaluatePrf) {
  for (int32_t algorithm : {-35, -51}) {
    auto indexed =
        store_.CreateCredential(kRpId, PublicKeyCredentialUserEntity(kUserId),
                                TouchIdCredentialStore::kDiscoverable);
    ASSERT_TRUE(indexed);
    auto credential = std::move(indexed->first);
    credential.metadata.version = CredentialMetadata::Version::kV7;
    credential.metadata.algorithm = algorithm;
    cbor::Value::ArrayValue fields;
    fields.emplace_back("Chromium WebAuthn P384 v1");
    fields.emplace_back(base::as_byte_span(config_.metadata_secret));
    fields.emplace_back(kRpId);
    fields.emplace_back(credential.credential_id);
    fields.emplace_back(algorithm);
    auto binding = crypto::hash::Sha256(
        *cbor::Writer::Write(cbor::Value(std::move(fields))));
    auto legacy = provider_.GenerateLegacy(binding);
    credential.metadata.p384_public_key = legacy.public_key;
    credential.metadata.wrapped_p384_key = legacy.wrapped_private_key;
    credential.metadata.wrapped_prf_seed = legacy.wrapped_prf_seed;
    auto sealed = SealCredentialMetadata(config_.metadata_secret, kRpId,
                                         credential.metadata);
    auto data = [](base::span<const uint8_t> bytes) {
      return [NSData dataWithBytes:bytes.data() length:bytes.size()];
    };
    using base::apple::CFToNSPtrCast;
    NSDictionary* query = @{
      CFToNSPtrCast(kSecClass) : CFToNSPtrCast(kSecClassKey),
      CFToNSPtrCast(kSecAttrAccessGroup) :
          base::SysUTF8ToNSString(config_.keychain_access_group),
      CFToNSPtrCast(kSecAttrApplicationLabel) : data(credential.credential_id),
    };
    NSDictionary* update =
        @{CFToNSPtrCast(kSecAttrApplicationTag) : data(sealed)};
    auto& keychain = *environment_.keychain()->keychain();
    ASSERT_EQ(keychain.ItemUpdate(base::apple::NSToCFPtrCast(query),
                                  base::apple::NSToCFPtrCast(update)),
              errSecSuccess);
    NSDictionary* secret = @{
      CFToNSPtrCast(kSecClass) : CFToNSPtrCast(kSecClassGenericPassword),
      CFToNSPtrCast(kSecAttrAccessGroup) :
          base::SysUTF8ToNSString(config_.keychain_access_group),
      CFToNSPtrCast(kSecAttrService) : base::SysUTF8ToNSString(EncodeRpId(
          config_.metadata_secret, "Chromium WebAuthn P384 MLKEM v1")),
      CFToNSPtrCast(kSecAttrAccount) :
          base::SysUTF8ToNSString(base::HexEncode(credential.credential_id)),
      CFToNSPtrCast(kSecUseDataProtectionKeychain) : @YES,
      CFToNSPtrCast(kSecValueData) : data(legacy.wrapping_key),
    };
    ASSERT_EQ(keychain.ItemAdd(base::apple::NSToCFPtrCast(secret), nullptr),
              errSecSuccess);
    TouchIdCredentialStore reopened(config_);
    auto found = reopened.FindResidentCredentials(kRpId);
    ASSERT_TRUE(found);
    ASSERT_EQ(found->size(), 1u);
    EXPECT_EQ(found->front().metadata, credential.metadata);
    auto auth = MakeAuthenticatorData(CredentialMetadata::SignCounter::kZero,
                                      kRpId, std::nullopt, true);
    auto hash = MakeTestRequest().client_data_hash;
    auto signature = reopened.SignCredential(found->front(), auth, hash);
    ASSERT_TRUE(signature);
    auto pub = crypto::keypair::PublicKey::FromEcP384Point(legacy.public_key);
    ASSERT_TRUE(pub);
    auto message = auth.SerializeToByteArray();
    message.insert(message.end(), hash.begin(), hash.end());
    EXPECT_TRUE(crypto::sign::Verify(crypto::sign::ECDSA_SHA384, *pub, message,
                                     *signature));
    auto expected =
        input_.EvaluateHMAC(provider_.records.at(legacy.wrapping_key).seed);
    EXPECT_EQ(reopened.EvaluatePrf(found->front(), input_), expected);
    auto corrupt = found->front();
    corrupt.metadata.wrapped_p384_key[0] ^= 1;
    EXPECT_FALSE(reopened.SignCredential(corrupt, auth, hash));
    ASSERT_TRUE(reopened.DeleteCredentialById(credential.credential_id));
    EXPECT_FALSE(reopened.SignCredential(credential, auth, hash));
    EXPECT_TRUE(keychain.items().empty());
  }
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
  FakeP384Provider p384;
  p384.supported = false;
  ScopedP384ProviderForTesting scoped_p384(&p384);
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

std::vector<uint8_t> TestCertificate(crypto::keypair::PrivateKey& key) {
  bssl::UniquePtr<X509> certificate(X509_new());
  CHECK(certificate);
  CHECK(X509_set_version(certificate.get(), 2));
  CHECK(ASN1_INTEGER_set(X509_get_serialNumber(certificate.get()), 1));
  CHECK(X509_gmtime_adj(X509_getm_notBefore(certificate.get()), -60));
  CHECK(X509_gmtime_adj(X509_getm_notAfter(certificate.get()), 86400));
  CHECK(X509_set_pubkey(certificate.get(), key.key()));
  auto* name = X509_get_subject_name(certificate.get());
  CHECK(X509_NAME_add_entry_by_txt(
      name, "CN", MBSTRING_ASC,
      reinterpret_cast<const uint8_t*>("FIDOnt lab unit test"), -1, -1, 0));
  CHECK(X509_set_issuer_name(certificate.get(), name));
  CHECK(X509_sign(certificate.get(), key.key(), EVP_sha256()));
  const int size = i2d_X509(certificate.get(), nullptr);
  CHECK_GT(size, 0);
  std::vector<uint8_t> bytes(size);
  uint8_t* cursor = bytes.data();
  CHECK_EQ(i2d_X509(certificate.get(), &cursor), size);
  return bytes;
}

class TouchIdFidontAttestationTest : public TouchIdMldsaTest {
 protected:
  void SetUp() override {
    command_line_.GetProcessCommandLine()->RemoveSwitch(
        kFidontTestAttestationSwitch);
    ASSERT_TRUE(directory_.CreateUniqueTempDir());
    Write("aaguid.bin", kFidontTestAaguid);
    certificate_ = TestCertificate(batch_key_);
    Write("batch-key.bin", batch_key_.ToPrivateKeyInfo());
    Write("batch-cert.bin", certificate_);
  }
  void Write(const char* name, base::span<const uint8_t> bytes) {
    ASSERT_TRUE(base::WriteFile(directory_.GetPath().AppendASCII(name), bytes));
  }
  void Enable() {
    command_line_.GetProcessCommandLine()->AppendSwitchPath(
        kFidontTestAttestationSwitch, directory_.GetPath());
  }
  void Mtc(bool with_classical = false) {
    batch_key_ = crypto::keypair::PrivateKey::GenerateMldsa65();
    cbor::Value::ArrayValue private_key;
    private_key.emplace_back(-49);
    private_key.emplace_back(base::ToVector(batch_key_.ToMldsa65PrivateKey()));
    Write("batch-key.bin",
          *cbor::Writer::Write(cbor::Value(std::move(private_key))));
    cbor::Value::MapValue descriptor;
    descriptor.emplace("caId", std::vector<uint8_t>{0x30, 0x01, 0x07});
    descriptor.emplace("serial", int64_t{1970324836974593});
    descriptor.emplace("notAfter", int64_t{253402300799});
    descriptor.emplace("mtcProof", std::vector<uint8_t>{1, 2, 3});
    cbor::Value::MapValue envelope;
    envelope.emplace("fmt", "mtc");
    envelope.emplace("mtcCert", std::move(descriptor));
    if (with_classical) {
      envelope.emplace("cKey", classical_key_.ToPrivateKeyInfo());
      envelope.emplace("cX5c", TestCertificate(classical_key_));
    }
    Write("batch-cert.bin",
          *cbor::Writer::Write(cbor::Value(std::move(envelope))));
  }
  void VerifyBatch(const AuthenticatorMakeCredentialResponse& response,
                   crypto::keypair::PrivateKey& key,
                   crypto::sign::SignatureKind kind) {
    const auto statement =
        response.attestation_object.attestation_statement().AsCBOR();
    auto message =
        response.attestation_object.authenticator_data().SerializeToByteArray();
    const auto hash = MakeTestRequest().client_data_hash;
    message.insert(message.end(), hash.begin(), hash.end());
    const auto public_key =
        crypto::keypair::PublicKey::FromSubjectPublicKeyInfo(
            key.ToSubjectPublicKeyInfo());
    ASSERT_TRUE(public_key);
    EXPECT_TRUE(crypto::sign::Verify(
        kind, *public_key, message,
        statement.GetMap().at(cbor::Value("sig")).GetBytestring()));
  }
  base::test::ScopedCommandLine command_line_;
  base::ScopedTempDir directory_;
  crypto::keypair::PrivateKey batch_key_ =
      crypto::keypair::PrivateKey::GenerateEcP256();
  crypto::keypair::PrivateKey classical_key_ =
      crypto::keypair::PrivateKey::GenerateEcP256();
  std::vector<uint8_t> certificate_;
};

TEST_F(TouchIdFidontAttestationTest, FlagOffPreservesSelfAttestation) {
  EXPECT_FALSE(FidontTestAttestation::IsEnabled());
  EXPECT_FALSE(FidontTestAttestation::LoadFromCommandLine());
  auto authenticator = TouchIdAuthenticator::Create(config_);
  EXPECT_FALSE(authenticator->Options().supports_attestation_formats);
  auto response = Create(false, true, false);
  ASSERT_TRUE(response);
  EXPECT_TRUE(
      response->attestation_object.attestation_statement().IsSelfAttestation());
  EXPECT_NE(response->attestation_object.authenticator_data()
                .attested_data()
                ->aaguid(),
            kFidontTestAaguid);
}

TEST_F(TouchIdFidontAttestationTest, PackedBatchIdentityAndConsent) {
  auto authenticator = TouchIdAuthenticator::Create(config_);
  EXPECT_FALSE(authenticator->Options().supports_attestation_formats);
  Enable();
  EXPECT_TRUE(authenticator->Options().supports_attestation_formats);
  attestation_preference_ = AttestationConveyancePreference::kDirect;
  attestation_formats_ = {"packed"};
  auto response = Create(false, true, false);
  ASSERT_TRUE(response);
  const auto& attestation = response->attestation_object;
  EXPECT_EQ(attestation.authenticator_data().attested_data()->aaguid(),
            kFidontTestAaguid);
  EXPECT_FALSE(attestation.attestation_statement().IsSelfAttestation());
  const auto statement = attestation.attestation_statement().AsCBOR();
  EXPECT_EQ(
      statement.GetMap().at(cbor::Value("x5c")).GetArray()[0].GetBytestring(),
      certificate_);
  VerifyBatch(*response, batch_key_, crypto::sign::ECDSA_SHA256);
  attestation_preference_ = AttestationConveyancePreference::kNone;
  response = Create(false, true, false);
  ASSERT_TRUE(response);
  EXPECT_TRUE(
      response->attestation_object.attestation_statement().IsNoneAttestation());
}

TEST_F(TouchIdFidontAttestationTest, MtcAliasesAndPrfRemainIndependent) {
  Mtc();
  Enable();
  attestation_preference_ = AttestationConveyancePreference::kDirect;
  for (const auto* format : {"mtc", "mtc-keyref", "mtc-mds"}) {
    attestation_formats_ = {format};
    auto response = Create(true, true, true, {-50});
    ASSERT_TRUE(response);
    EXPECT_EQ(
        response->attestation_object.attestation_statement().format_name(),
        "mtc");
    const auto statement =
        response->attestation_object.attestation_statement().AsCBOR();
    const auto& fields = statement.GetMap();
    EXPECT_EQ(fields.size(), 3u);
    EXPECT_EQ(fields.at(cbor::Value("alg")).GetInteger(), -49);
    EXPECT_EQ(fields.at(cbor::Value("mtcCert")).GetMap().size(), 2u);
    EXPECT_FALSE(fields.contains(cbor::Value("pubKey")));
    EXPECT_FALSE(fields.contains(cbor::Value("x5c")));
    VerifyBatch(*response, batch_key_, crypto::sign::MLDSA_65);
    auto assertions = Assert({input_});
    ASSERT_EQ(assertions.size(), 1u);
    EXPECT_EQ(assertions[0].hmac_secret, response->prf_results);
  }
}

TEST_F(TouchIdFidontAttestationTest,
       ClassicalFallbackExplicitMtcAndFormatOrder) {
  Mtc(true);
  Enable();
  attestation_preference_ = AttestationConveyancePreference::kDirect;
  auto response = Create(false, true, false);
  ASSERT_TRUE(response);
  EXPECT_EQ(response->attestation_object.attestation_statement().format_name(),
            "packed");
  VerifyBatch(*response, classical_key_, crypto::sign::ECDSA_SHA256);
  attestation_formats_ = {"mtc", "packed"};
  response = Create(false, true, false);
  ASSERT_TRUE(response);
  EXPECT_EQ(response->attestation_object.attestation_statement().format_name(),
            "mtc");
  VerifyBatch(*response, batch_key_, crypto::sign::MLDSA_65);
  attestation_formats_ = {"none", "mtc"};
  response = Create(false, true, false);
  ASSERT_TRUE(response);
  EXPECT_TRUE(
      response->attestation_object.attestation_statement().IsNoneAttestation());
}

TEST_F(TouchIdFidontAttestationTest, CancelledProvisioningCreatesNoCredential) {
  Enable();
  environment_.SimulateTouchIdPromptSuccess();
  TestFuture<MakeCredentialStatus,
             std::optional<AuthenticatorMakeCredentialResponse>>
      future;
  auto operation = std::make_unique<MakeCredentialOperation>(
      MakeTestRequest(), &store_, future.GetCallback());
  operation->Run();
  operation.reset();
  task_environment_.RunUntilIdle();
  EXPECT_FALSE(future.IsReady());
  EXPECT_TRUE(environment_.keychain()->keychain()->items().empty());
}

TEST_F(TouchIdFidontAttestationTest,
       InvalidProvisioningFailsBeforeCredentialCreation) {
  Enable();
  auto wrong_key = crypto::keypair::PrivateKey::GenerateEcP256();
  Write("batch-key.bin", wrong_key.ToPrivateKeyInfo());
  EXPECT_FALSE(Create(false, true, false, {-7},
                      MakeCredentialStatus::kAuthenticatorResponseInvalid));
  EXPECT_TRUE(environment_.keychain()->keychain()->items().empty());
  Write("batch-key.bin", batch_key_.ToPrivateKeyInfo());
  std::array<uint8_t, 16> invalid_aaguid = {};
  Write("aaguid.bin", invalid_aaguid);
  EXPECT_FALSE(FidontTestAttestation::LoadFromCommandLine());
  Write("aaguid.bin", kFidontTestAaguid);
  Write("batch-cert.bin", std::vector<uint8_t>{0xff});
  EXPECT_FALSE(FidontTestAttestation::LoadFromCommandLine());
  command_line_.GetProcessCommandLine()->RemoveSwitch(
      kFidontTestAttestationSwitch);
  EXPECT_FALSE(FidontTestAttestation::IsEnabled());
}

// Explicit integration run with an exported private lab directory. This test
// verifies real FIDOnt signatures against the exported published public key.
TEST(FidontProvisioningTest, ExportedMaterial) {
  if (!FidontTestAttestation::IsEnabled()) {
    GTEST_SKIP() << "Requires an explicit FIDOnt test provisioning directory";
  }
  auto material = FidontTestAttestation::LoadFromCommandLine();
  ASSERT_TRUE(material);
  const auto directory =
      base::CommandLine::ForCurrentProcess()->GetSwitchValuePath(
          kFidontTestAttestationSwitch);
  auto public_bytes =
      base::ReadFileToBytes(directory.AppendASCII("batch-public-key.cbor"));
  ASSERT_TRUE(public_bytes);
  auto public_cbor = cbor::Reader::Read(*public_bytes);
  ASSERT_TRUE(public_cbor && public_cbor->is_map());
  const auto algorithm = public_cbor->GetMap().at(cbor::Value(3)).GetInteger();
  auto public_key =
      PublicKey::FromCOSEKey(algorithm, *public_bytes, public_cbor->GetMap());
  ASSERT_TRUE(public_key && public_key->der_bytes);
  auto verifier_key = crypto::keypair::PublicKey::FromSubjectPublicKeyInfo(
      *public_key->der_bytes);
  ASSERT_TRUE(verifier_key);
  auto request = MakeTestRequest();
  request.attestation_preference = AttestationConveyancePreference::kDirect;
  request.attestation_formats = {"mtc"};
  auto auth_data = MakeAuthenticatorData(CredentialMetadata::SignCounter::kZero,
                                         kRpId, std::nullopt, true);
  auto statement = material->MakeStatement(request, auth_data, -50);
  ASSERT_TRUE(statement);
  EXPECT_EQ(statement->format_name(), "mtc");
  auto encoded = statement->AsCBOR();
  auto message = auth_data.SerializeToByteArray();
  message.insert(message.end(), request.client_data_hash.begin(),
                 request.client_data_hash.end());
  auto kind = algorithm == -48   ? crypto::sign::MLDSA_44
              : algorithm == -49 ? crypto::sign::MLDSA_65
                                 : crypto::sign::MLDSA_87;
  EXPECT_TRUE(crypto::sign::Verify(
      kind, *verifier_key, message,
      encoded.GetMap().at(cbor::Value("sig")).GetBytestring()));
  request.attestation_formats = {"packed"};
  statement = material->MakeStatement(request, auth_data, -50);
  ASSERT_TRUE(statement);
  EXPECT_EQ(statement->format_name(), "packed");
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
