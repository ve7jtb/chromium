// Copyright 2022 The Chromium Authors
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

#include "device/fido/mac/credential_store.h"

#include <Foundation/Foundation.h>
#include <Security/Security.h>

#include <array>
#include <optional>

#include "base/apple/foundation_util.h"
#include "crypto/apple/scoped_fake_keychain_v2.h"
#include "device/fido/mac/authenticator_config.h"
#include "device/fido/mac/credential_store.h"
#include "device/fido/public/public_key_credential_user_entity.h"
#include "testing/gmock/include/gmock/gmock.h"
#include "testing/gtest/include/gtest/gtest.h"

namespace device::fido::mac {
namespace {

using testing::UnorderedElementsAreArray;

static const PublicKeyCredentialUserEntity kUser({1, 2, 3},
                                                 "doe@example.com",
                                                 "John Doe");
constexpr char kRpId[] = "example.com";
constexpr char kOtherRpId[] = "foobar.com";

std::vector<PublicKeyCredentialDescriptor> AsDescriptors(
    base::span<Credential> credentials) {
  std::vector<PublicKeyCredentialDescriptor> descriptors;
  for (const auto& c : credentials) {
    descriptors.emplace_back(CredentialType::kPublicKey, c.credential_id);
  }
  return descriptors;
}

class CredentialStoreTest : public testing::Test {
 protected:
  std::vector<Credential> InsertCredentials(uint8_t count) {
    return InsertCredentialsForRp(kRpId, count);
  }

  Credential InsertLegacyCredential(CredentialMetadata::Version version,
                                    std::vector<uint8_t> user_id) {
    PublicKeyCredentialUserEntity user = kUser;
    user.id = std::move(user_id);
    return store_
        .CreateCredentialLegacyCredentialForTesting(
            version, kRpId, std::move(user),
            TouchIdCredentialStore::kNonDiscoverable)
        ->first;
  }

  std::vector<Credential> InsertCredentialsForRp(const std::string& rp_id,
                                                 uint8_t count) {
    std::vector<Credential> result;
    for (uint8_t i = 0; i < count; ++i) {
      PublicKeyCredentialUserEntity user = kUser;
      user.id = std::vector<uint8_t>({i});
      auto credential = store_.CreateCredential(
          rp_id, std::move(user), TouchIdCredentialStore::kDiscoverable);
      CHECK(credential) << "CreateCredential failed";
      result.emplace_back(std::move(credential->first));
    }
    return result;
  }

  AuthenticatorConfig config_{
      .keychain_access_group = "test-keychain-access-group",
      .metadata_secret = "TestMetadataSecret"};
  crypto::apple::ScopedFakeKeychainV2 keychain_{config_.keychain_access_group};
  TouchIdCredentialStore store_{config_};
};

TEST_F(CredentialStoreTest, CreateCredential) {
  auto result = store_.CreateCredential(kRpId, kUser,
                                        TouchIdCredentialStore::kDiscoverable);
  ASSERT_TRUE(result) << "CreateCredential failed";
  Credential credential = std::move(result->first);
  EXPECT_EQ(credential.credential_id.size(), 32u);
  EXPECT_TRUE(credential.private_key);
  base::apple::ScopedCFTypeRef<SecKeyRef> public_key =
      std::move(result->second);
  EXPECT_TRUE(public_key);
  EXPECT_EQ(
      credential.metadata,
      CredentialMetadata(CredentialMetadata::CurrentVersion(), kUser.id,
                         *kUser.name, *kUser.display_name, /*is_resident=*/true,
                         CredentialMetadata::SignCounter::kZero));
}

TEST_F(CredentialStoreTest, PrfPersistsAcrossStoreInstancesAndRename) {
  const std::array<uint8_t, 3> input = {1, 2, 3};
  auto prf_input = PRFInput::FromUnhashedInputs(input, input);
  auto created = store_.CreateCredential(
      kRpId, kUser, TouchIdCredentialStore::kDiscoverable, /*enable_prf=*/true);
  ASSERT_TRUE(created);
  EXPECT_TRUE(created->first.RequiresUvForSignature());
  auto expected = store_.EvaluatePrf(created->first, prf_input);
  ASSERT_TRUE(expected);
  ASSERT_EQ(expected->size(), 64u);
  EXPECT_EQ(base::span(*expected).first<32>(),
            base::span(*expected).last<32>());
  ASSERT_TRUE(store_.UpdateCredential(created->first.credential_id, "renamed"));

  TouchIdCredentialStore reopened(config_);
  auto found = reopened.FindResidentCredentials(kRpId);
  ASSERT_TRUE(found);
  ASSERT_EQ(found->size(), 1u);
  EXPECT_EQ(found->front().metadata.user_name, "renamed");
  EXPECT_EQ(reopened.EvaluatePrf(found->front(), prf_input), expected);

  auto other = store_.CreateCredential(kOtherRpId, kUser,
                                       TouchIdCredentialStore::kDiscoverable,
                                       /*enable_prf=*/true);
  ASSERT_TRUE(other);
  EXPECT_NE(store_.EvaluatePrf(other->first, prf_input), expected);
  // A wrapped seed cannot be moved to another credential's private key.
  other->first.metadata.wrapped_prf_seed =
      created->first.metadata.wrapped_prf_seed;
  EXPECT_FALSE(store_.EvaluatePrf(other->first, prf_input));

  auto other_config = config_;
  other_config.metadata_secret = "another-profile";
  auto other_profile =
      TouchIdCredentialStore(other_config).FindResidentCredentials(kRpId);
  ASSERT_TRUE(other_profile);
  EXPECT_TRUE(other_profile->empty());
  ASSERT_TRUE(store_.DeleteCredentialById(created->first.credential_id));
  found = reopened.FindResidentCredentials(kRpId);
  ASSERT_TRUE(found);
  EXPECT_TRUE(found->empty());
}

TEST_F(CredentialStoreTest, PrfBulkDeletion) {
  auto created = store_.CreateCredential(
      kRpId, kUser, TouchIdCredentialStore::kDiscoverable, /*enable_prf=*/true);
  ASSERT_TRUE(created);
  EXPECT_EQ(store_.CountCredentialsSync(base::Time::Min(), base::Time::Max()),
            1u);
  ASSERT_TRUE(
      store_.DeleteCredentialsSync(base::Time::Min(), base::Time::Max()));
  EXPECT_EQ(store_.CountCredentialsSync(base::Time::Min(), base::Time::Max()),
            0u);
  auto found = store_.FindResidentCredentials(kRpId);
  ASSERT_TRUE(found);
  EXPECT_TRUE(found->empty());
}

TEST_F(CredentialStoreTest, PrfLegacyAndDamagedEnvelope) {
  auto legacy = store_.CreateCredential(kRpId, kUser,
                                        TouchIdCredentialStore::kDiscoverable);
  ASSERT_TRUE(legacy);
  const std::array<uint8_t, 1> input = {42};
  auto prf_input = PRFInput::FromUnhashedInputs(input, std::nullopt);
  EXPECT_FALSE(store_.EvaluatePrf(legacy->first, prf_input));
  auto created = store_.CreateCredential(
      kRpId, kUser, TouchIdCredentialStore::kDiscoverable, /*enable_prf=*/true);
  ASSERT_TRUE(created);
  created->first.metadata.wrapped_prf_seed[0] ^= 1;
  EXPECT_FALSE(store_.EvaluatePrf(created->first, prf_input));
}

// FindCredentialsFromCredentialDescriptorList should find an inserted
// credential.
TEST_F(CredentialStoreTest, FindCredentialsFromCredentialDescriptorList_Basic) {
  std::vector<Credential> credentials = InsertCredentials(3);
  InsertCredentialsForRp("foo.com", 3);
  std::optional<std::list<Credential>> found =
      store_.FindCredentialsFromCredentialDescriptorList(
          kRpId, AsDescriptors(credentials));
  ASSERT_TRUE(found);
  EXPECT_THAT(*found, UnorderedElementsAreArray(credentials));

  found = store_.FindCredentialsFromCredentialDescriptorList(
      kRpId,
      std::vector<PublicKeyCredentialDescriptor>({PublicKeyCredentialDescriptor(
          CredentialType::kPublicKey, /*id=*/{})}));
  EXPECT_TRUE(found && found->empty());

  found = store_.FindCredentialsFromCredentialDescriptorList(
      kOtherRpId, AsDescriptors(credentials));
  EXPECT_TRUE(found && found->empty());
}

// FindCredentialsFromCredentialDescriptorList with empty descriptor list should
// return an empty list.
TEST_F(CredentialStoreTest,
       FindCredentialsFromCredentialDescriptorList_ReturnEmpty) {
  InsertCredentials(3);
  std::optional<std::list<Credential>> found =
      store_.FindCredentialsFromCredentialDescriptorList(
          kRpId, std::vector<PublicKeyCredentialDescriptor>());
  EXPECT_TRUE(found && found->empty());
}

// FindCredentialsFromCredentialDescriptorList should correctly return legacy
// credentials with IDs that have an old metadata version.
TEST_F(CredentialStoreTest,
       FindCredentialsFromCredentialDescriptorList_LegacyCredentials) {
  std::vector<Credential> credentials;
  for (const auto version :
       {CredentialMetadata::Version::kV0, CredentialMetadata::Version::kV1,
        CredentialMetadata::Version::kV2}) {
    credentials.emplace_back(InsertLegacyCredential(
        version,
        /*user_id=*/std::vector<uint8_t>({static_cast<uint8_t>(version)})));
  }

  std::optional<std::list<Credential>> found =
      store_.FindCredentialsFromCredentialDescriptorList(
          kRpId, AsDescriptors(credentials));
  ASSERT_TRUE(found);
  EXPECT_THAT(*found, UnorderedElementsAreArray(credentials));
}

// FindResidentCredentials should only return discoverable credentials.
TEST_F(CredentialStoreTest, FindResidentCredentials) {
  ASSERT_TRUE(store_.CreateCredential(
      kRpId, kUser, TouchIdCredentialStore::kNonDiscoverable));
  std::optional<std::list<Credential>> found =
      store_.FindResidentCredentials(kRpId);
  ASSERT_TRUE(found);
  EXPECT_EQ(found->size(), 0u);

  std::vector<Credential> credentials = InsertCredentials(10);
  found = store_.FindResidentCredentials(kRpId);
  ASSERT_TRUE(found);
  EXPECT_THAT(*found, UnorderedElementsAreArray(credentials));
}

TEST_F(CredentialStoreTest, UpdateCredentialRecorded) {
  auto credential = store_.CreateCredential(
      kRpId, kUser, TouchIdCredentialStore::kNonDiscoverable);
  ASSERT_TRUE(credential);
  std::optional<std::list<Credential>> found =
      store_.FindResidentCredentials(kRpId);
  ASSERT_TRUE(found);
  EXPECT_EQ(found->size(), 0u);
  ASSERT_TRUE(
      store_.UpdateCredential(credential->first.credential_id, "new-username"));
}

}  // namespace
}  // namespace device::fido::mac
