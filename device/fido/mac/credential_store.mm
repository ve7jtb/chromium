// Copyright 2018 The Chromium Authors
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

#include "device/fido/mac/credential_store.h"

#include <CoreFoundation/CoreFoundation.h>
#import <Foundation/Foundation.h>
#import <LocalAuthentication/LocalAuthentication.h>
#import <Security/Security.h>

#include <array>
#include <optional>
#include <vector>

#include "base/apple/bridging.h"
#include "base/apple/foundation_util.h"
#include "base/apple/osstatus_logging.h"
#include "base/apple/scoped_cftyperef.h"
#include "base/containers/to_vector.h"
#include "base/feature_list.h"
#include "base/functional/bind.h"
#include "base/functional/callback_helpers.h"
#include "base/logging.h"
#include "base/numerics/safe_conversions.h"
#include "base/strings/string_number_conversions.h"
#include "base/strings/sys_string_conversions.h"
#include "components/cbor/reader.h"
#include "components/cbor/writer.h"
#include "components/device_event_log/device_event_log.h"
#include "crypto/apple/keychain_v2.h"
#include "crypto/hash.h"
#include "crypto/keypair.h"
#include "crypto/random.h"
#include "crypto/sign.h"
#include "device/fido/authenticator_data.h"
#include "device/fido/mac/credential_metadata.h"
#include "device/fido/mac/mldsa.h"
#include "device/fido/mac/p384.h"
#include "device/fido/mac/touch_id_context.h"
#include "device/fido/mac/util.h"
#include "third_party/boringssl/src/include/openssl/mem.h"

using base::apple::CFToNSPtrCast;
using base::apple::NSToCFPtrCast;

namespace device::fido::mac {

namespace {

// DefaultKeychainQuery returns a default keychain query dictionary that has
// the keychain item class, keychain access group and RP ID (unless `rp_id` is
// `nullopt`) filled out. More fields can be set on the return value to refine
// the query.
NSMutableDictionary* DefaultKeychainQuery(const AuthenticatorConfig& config,
                                          std::optional<std::string> rp_id) {
  NSMutableDictionary* query = [NSMutableDictionary dictionary];
  query[CFToNSPtrCast(kSecClass)] = CFToNSPtrCast(kSecClassKey);
  query[CFToNSPtrCast(kSecUseDataProtectionKeychain)] = @YES;
  query[CFToNSPtrCast(kSecAttrAccessGroup)] =
      base::SysUTF8ToNSString(config.keychain_access_group);
  if (rp_id) {
    query[CFToNSPtrCast(kSecAttrLabel)] =
        base::SysUTF8ToNSString(EncodeRpId(config.metadata_secret, *rp_id));
  }
  return query;
}

// ML-DSA/ML-KEM representations are opaque device-bound blobs, stored as a
// device-only UV-protected secret. The existing P-256 item is only an index
// for enumeration/metadata/lifecycle; it never wraps or signs ML-DSA material.
NSMutableDictionary* MldsaKeychainQuery(
    const AuthenticatorConfig& config,
    base::span<const uint8_t> credential_id) {
  return [@{
    CFToNSPtrCast(kSecClass) : CFToNSPtrCast(kSecClassGenericPassword),
    CFToNSPtrCast(kSecAttrAccessGroup) :
        base::SysUTF8ToNSString(config.keychain_access_group),
    CFToNSPtrCast(kSecAttrService) : base::SysUTF8ToNSString(
        EncodeRpId(config.metadata_secret, "Chromium WebAuthn MLDSA v1")),
    CFToNSPtrCast(kSecAttrAccount) :
        base::SysUTF8ToNSString(base::HexEncode(credential_id)),
    CFToNSPtrCast(kSecUseDataProtectionKeychain) : @YES,
  } mutableCopy];
}

bool IsP384(int32_t algorithm) {
  return algorithm == -35 || algorithm == -51;
}

// The wrapper lets unit tests supply keys without weakening production checks.
bool IsNativeP384Key(SecKeyRef key) {
  auto attrs = crypto::apple::KeychainV2::GetInstance().KeyCopyAttributes(key);
  auto token = attrs ? base::apple::GetValueFromDictionary<CFStringRef>(
                           attrs.get(), kSecAttrTokenID)
                     : nullptr;
  auto bits = attrs ? base::apple::GetValueFromDictionary<CFNumberRef>(
                          attrs.get(), kSecAttrKeySizeInBits)
                    : nullptr;
  int size = 0;
  return token && CFEqual(token, kSecAttrTokenIDSecureEnclave) && bits &&
         CFNumberGetValue(bits, kCFNumberIntType, &size) && size == 384;
}

NSMutableDictionary* P384KeychainQuery(const AuthenticatorConfig& config,
                                       base::span<const uint8_t> id) {
  NSMutableDictionary* query = MldsaKeychainQuery(config, id);
  query[CFToNSPtrCast(kSecAttrService)] = base::SysUTF8ToNSString(
      EncodeRpId(config.metadata_secret, "Chromium WebAuthn P384 MLKEM v1"));
  return query;
}

// The wrapping domains additionally separate the signing key and PRF seed.
// Bind both envelopes to this profile, RP, credential ID and exact COSE ID.
std::array<uint8_t, 32> P384Binding(const AuthenticatorConfig& config,
                                    const Credential& credential) {
  cbor::Value::ArrayValue fields;
  fields.emplace_back("Chromium WebAuthn P384 v1");
  fields.emplace_back(base::as_byte_span(config.metadata_secret));
  fields.emplace_back(credential.rp_id);
  fields.emplace_back(credential.credential_id);
  fields.emplace_back(credential.metadata.algorithm);
  return crypto::hash::Sha256(
      *cbor::Writer::Write(cbor::Value(std::move(fields))));
}

bool UpdateMetadata(const AuthenticatorConfig& config,
                    const Credential& credential) {
  auto sealed = SealCredentialMetadata(config.metadata_secret, credential.rp_id,
                                       credential.metadata);
  NSMutableDictionary* query = DefaultKeychainQuery(config, credential.rp_id);
  query[CFToNSPtrCast(kSecAttrApplicationLabel)] =
      [NSData dataWithBytes:credential.credential_id.data()
                     length:credential.credential_id.size()];
  NSDictionary* update = @{
    CFToNSPtrCast(kSecAttrApplicationTag) : [NSData dataWithBytes:sealed.data()
                                                           length:sealed.size()]
  };
  return crypto::apple::KeychainV2::GetInstance().ItemUpdate(
             NSToCFPtrCast(query), NSToCFPtrCast(update)) == errSecSuccess;
}

std::unique_ptr<PublicKey> MldsaPublicKey(const CredentialMetadata& metadata) {
  cbor::Value::MapValue map;
  map.emplace(1, 7);  // COSE AKP
  map.emplace(3, metadata.algorithm);
  map.emplace(-1, metadata.mldsa_public_key);
  auto encoded = cbor::Writer::Write(cbor::Value(map));
  if (!encoded) {
    return nullptr;
  }
  return PublicKey::FromCOSEKey(metadata.algorithm, *encoded, map);
}

// Erase all keychain items with a creation date that is not within [not_before,
// not_after).
void FilterKeychainItemsByCreationDate(
    std::vector<base::apple::ScopedCFTypeRef<CFDictionaryRef>>* keychain_items,
    base::Time not_before,
    base::Time not_after) {
  std::erase_if(
      *keychain_items,
      [not_before, not_after](
          const base::apple::ScopedCFTypeRef<CFDictionaryRef>& attributes)
          -> bool {
        // If the creation date is missing for some obscure reason, treat as if
        // the date is inside the interval, i.e. keep it in the list.
        CFDateRef creation_date_cf =
            base::apple::GetValueFromDictionary<CFDateRef>(
                attributes.get(), kSecAttrCreationDate);
        if (!creation_date_cf) {
          return false;
        }
        base::Time creation_date = base::Time::FromCFAbsoluteTime(
            CFDateGetAbsoluteTime(creation_date_cf));
        return creation_date < not_before || creation_date >= not_after;
      });
}

std::optional<std::vector<base::apple::ScopedCFTypeRef<CFDictionaryRef>>>
QueryKeychainItemsForProfile(const std::string& keychain_access_group,
                             const std::string& metadata_secret,
                             base::Time created_not_before,
                             base::Time created_not_after) {
  // Query the keychain for all items tagged with the given access group, which
  // should in theory yield all WebAuthentication credentials (for all
  // profiles). Sadly, the kSecAttrAccessGroup filter doesn't quite work, and
  // so we also get results from the legacy keychain that are tagged with no
  // keychain access group.
  std::vector<base::apple::ScopedCFTypeRef<CFDictionaryRef>> result;

  NSDictionary* query = @{
    CFToNSPtrCast(kSecClass) : CFToNSPtrCast(kSecClassKey),
    CFToNSPtrCast(kSecAttrAccessGroup) :
        base::SysUTF8ToNSString(keychain_access_group),
    CFToNSPtrCast(kSecMatchLimit) : CFToNSPtrCast(kSecMatchLimitAll),
    // Return the key reference and its attributes.
    CFToNSPtrCast(kSecReturnRef) : @YES,
    CFToNSPtrCast(kSecReturnAttributes) : @YES,
  };

  base::apple::ScopedCFTypeRef<CFArrayRef> keychain_items;
  {
    OSStatus status = crypto::apple::KeychainV2::GetInstance().ItemCopyMatching(
        NSToCFPtrCast(query),
        reinterpret_cast<CFTypeRef*>(keychain_items.InitializeInto()));
    if (status == errSecItemNotFound) {
      DVLOG(1) << "no credentials found";
      return std::nullopt;
    }
    if (status != errSecSuccess) {
      OSSTATUS_DLOG(ERROR, status) << "SecItemCopyMatching failed";
      return std::nullopt;
    }
  }

  for (CFIndex i = 0; i < CFArrayGetCount(keychain_items.get()); ++i) {
    CFDictionaryRef attributes = base::apple::CFCast<CFDictionaryRef>(
        CFArrayGetValueAtIndex(keychain_items.get(), i));
    if (!attributes) {
      DLOG(ERROR) << "unexpected result type";
      return std::nullopt;
    }

    // Skip items that don't belong to the correct keychain access group
    // because the kSecAttrAccessGroup filter is broken.
    CFStringRef attr_access_group =
        base::apple::GetValueFromDictionary<CFStringRef>(attributes,
                                                         kSecAttrAccessGroup);
    if (!attr_access_group || base::SysCFStringRefToUTF8(attr_access_group) !=
                                  keychain_access_group) {
      DVLOG(1) << "missing/invalid access group";
      continue;
    }

    // If the RP ID, stored encrypted in the item's label, cannot be decrypted
    // with the given metadata secret, then the credential belongs to a
    // different profile and must be ignored.
    CFStringRef sec_attr_label =
        base::apple::GetValueFromDictionary<CFStringRef>(attributes,
                                                         kSecAttrLabel);
    if (!sec_attr_label) {
      DLOG(ERROR) << "missing label";
      continue;
    }
    std::optional<std::string> opt_rp_id =
        DecodeRpId(metadata_secret, base::SysCFStringRefToUTF8(sec_attr_label));
    if (!opt_rp_id) {
      DVLOG(1) << "key doesn't belong to this profile";
      continue;
    }

    result.emplace_back(attributes, base::scoped_policy::RETAIN);
  }

  FilterKeychainItemsByCreationDate(&result, created_not_before,
                                    created_not_after);
  return result;
}

std::vector<uint8_t> GenerateRandomCredentialId() {
  // The length of CredentialMetadata::Version::kV3 credentials. Older
  // credentials use the sealed metadata as the ID, which varies in size.
  constexpr size_t kCredentialIdLength = 32;
  return crypto::RandBytesAsVector(kCredentialIdLength);
}

}  // namespace

Credential::Credential(base::apple::ScopedCFTypeRef<SecKeyRef> private_key,
                       std::vector<uint8_t> credential_id,
                       CredentialMetadata metadata,
                       std::string rp_id)
    : private_key(std::move(private_key)),
      credential_id(std::move(credential_id)),
      metadata(std::move(metadata)),
      rp_id(rp_id) {}

Credential::Credential(const Credential& other) = default;

Credential::Credential(Credential&& other) = default;

Credential& Credential::operator=(const Credential& other) = default;

Credential& Credential::operator=(Credential&& other) = default;

Credential::~Credential() = default;

bool Credential::operator==(const Credential& other) const {
  return CFEqual(private_key.get(), other.private_key.get()) &&
         credential_id == other.credential_id && metadata == other.metadata;
}

bool Credential::RequiresUvForSignature() const {
  return metadata.version < CredentialMetadata::Version::kV4 ||
         metadata.version >= CredentialMetadata::Version::kV5;
}

struct TouchIdCredentialStore::ObjCStorage {
  LAContext* __strong authentication_context;
};

TouchIdCredentialStore::TouchIdCredentialStore(AuthenticatorConfig config)
    : config_(std::move(config)),
      objc_storage_(std::make_unique<ObjCStorage>()) {}
TouchIdCredentialStore::~TouchIdCredentialStore() = default;

void TouchIdCredentialStore::SetAuthenticationContext(
    LAContext* authentication_context) {
  objc_storage_->authentication_context = authentication_context;
}

std::optional<std::pair<Credential, base::apple::ScopedCFTypeRef<SecKeyRef>>>
TouchIdCredentialStore::CreateCredential(
    const std::string& rp_id,
    const PublicKeyCredentialUserEntity& user,
    Discoverable discoverable,
    bool enable_prf) const {
  return CreateEcCredential(rp_id, user, discoverable, enable_prf, false);
}

std::optional<std::pair<Credential, base::apple::ScopedCFTypeRef<SecKeyRef>>>
TouchIdCredentialStore::CreateEcCredential(
    const std::string& rp_id,
    const PublicKeyCredentialUserEntity& user,
    Discoverable discoverable,
    bool enable_prf,
    bool native_p384) const {
  CHECK(!enable_prf || !native_p384);
  NSMutableDictionary* private_key_params = [NSMutableDictionary dictionary];
  private_key_params[CFToNSPtrCast(kSecAttrIsPermanent)] = @YES;

  // The credential can only be used for signing, and the device needs to be in
  // an unlocked state.
  SecAccessControlCreateFlags flags = kSecAccessControlPrivateKeyUsage;
  if (enable_prf || native_p384) {
    flags |= kSecAccessControlUserPresence;
  }
  base::apple::ScopedCFTypeRef<SecAccessControlRef> access_control(
      SecAccessControlCreateWithFlags(
          kCFAllocatorDefault, kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
          flags, /*error=*/nullptr));
  if (!access_control) {
    return std::nullopt;
  }
  private_key_params[CFToNSPtrCast(kSecAttrAccessControl)] =
      (__bridge id)access_control.get();
  if (objc_storage_->authentication_context) {
    private_key_params[CFToNSPtrCast(kSecUseAuthenticationContext)] =
        objc_storage_->authentication_context;
  }

  auto credential_metadata =
      CredentialMetadata::FromPublicKeyCredentialUserEntity(
          user, discoverable == kDiscoverable);
  const std::vector<uint8_t> sealed_metadata = SealCredentialMetadata(
      config_.metadata_secret, rp_id, credential_metadata);

  const std::vector<uint8_t> credential_id = GenerateRandomCredentialId();

  NSDictionary* params = @{
    CFToNSPtrCast(kSecAttrAccessGroup) :
        base::SysUTF8ToNSString(config_.keychain_access_group),
    CFToNSPtrCast(kSecAttrKeyType) :
        CFToNSPtrCast(kSecAttrKeyTypeECSECPrimeRandom),
    CFToNSPtrCast(kSecAttrKeySizeInBits) : @(native_p384 ? 384 : 256),
    CFToNSPtrCast(kSecUseDataProtectionKeychain) : @YES,
    CFToNSPtrCast(kSecAttrSynchronizable) : @NO,
    CFToNSPtrCast(kSecAttrTokenID) :
        CFToNSPtrCast(kSecAttrTokenIDSecureEnclave),
    CFToNSPtrCast(kSecAttrLabel) :
        base::SysUTF8ToNSString(EncodeRpId(config_.metadata_secret, rp_id)),
    CFToNSPtrCast(kSecAttrApplicationTag) :
        [NSData dataWithBytes:sealed_metadata.data()
                       length:sealed_metadata.size()],
    CFToNSPtrCast(kSecAttrApplicationLabel) :
        [NSData dataWithBytes:credential_id.data() length:credential_id.size()],
    CFToNSPtrCast(kSecPrivateKeyAttrs) : private_key_params,
  };

  base::apple::ScopedCFTypeRef<CFErrorRef> cferr;
  base::apple::ScopedCFTypeRef<SecKeyRef> private_key =
      crypto::apple::KeychainV2::GetInstance().KeyCreateRandomKey(
          NSToCFPtrCast(params), cferr.InitializeInto());
  if (!private_key) {
    FIDO_LOG(ERROR) << "SecKeyCreateRandomKey failed: " << cferr.get();
    return std::nullopt;
  }
  base::apple::ScopedCFTypeRef<SecKeyRef> public_key(
      crypto::apple::KeychainV2::GetInstance().KeyCopyPublicKey(
          private_key.get()));
  if (!public_key) {
    FIDO_LOG(ERROR) << "SecKeyCopyPublicKey failed";
    DeleteCredentialById(credential_id);
    return std::nullopt;
  }

  if (enable_prf) {
    // Keep only an ECIES envelope in profile-encrypted metadata. Unwrapping
    // requires the non-exportable credential private key, whose OS ACL above
    // requires user verification. No seed is stored in profile preferences.
    std::array<uint8_t, 32> seed;
    crypto::RandBytes(seed);
    base::apple::ScopedCFTypeRef<CFDataRef> plaintext(
        CFDataCreateWithBytesNoCopy(kCFAllocatorDefault, seed.data(),
                                    seed.size(), kCFAllocatorNull));
    base::apple::ScopedCFTypeRef<CFDataRef> wrapped(SecKeyCreateEncryptedData(
        public_key.get(),
        kSecKeyAlgorithmECIESEncryptionCofactorX963SHA256AESGCM,
        plaintext.get(), cferr.InitializeInto()));
    plaintext.reset();
    OPENSSL_cleanse(seed.data(), seed.size());
    if (!wrapped) {
      DeleteCredentialById(credential_id);
      return std::nullopt;
    }
    credential_metadata.version = CredentialMetadata::Version::kV5;
    credential_metadata.wrapped_prf_seed =
        base::ToVector(base::apple::CFDataToSpan(wrapped.get()));
    const auto sealed_prf_metadata = SealCredentialMetadata(
        config_.metadata_secret, rp_id, credential_metadata);
    NSMutableDictionary* query = DefaultKeychainQuery(config_, rp_id);
    query[CFToNSPtrCast(kSecAttrApplicationLabel)] =
        [NSData dataWithBytes:credential_id.data() length:credential_id.size()];
    NSDictionary* update = @{
      CFToNSPtrCast(kSecAttrApplicationTag) :
          [NSData dataWithBytes:sealed_prf_metadata.data()
                         length:sealed_prf_metadata.size()],
    };
    if (crypto::apple::KeychainV2::GetInstance().ItemUpdate(
            NSToCFPtrCast(query), NSToCFPtrCast(update)) != errSecSuccess) {
      DeleteCredentialById(credential_id);
      return std::nullopt;
    }
  }

  return std::make_pair(
      Credential(std::move(private_key), std::move(credential_id),
                 std::move(credential_metadata), std::move(rp_id)),
      std::move(public_key));
}

// static
bool TouchIdCredentialStore::SupportsAlgorithm(int32_t algorithm) {
  return algorithm == static_cast<int32_t>(CoseAlgorithmIdentifier::kEs256) ||
         (IsP384(algorithm) && P384Provider::Get().IsSupported()) ||
         MldsaProvider::Get().IsSupported(algorithm);
}

std::array<uint8_t, 32> TouchIdCredentialStore::MldsaBinding(
    const Credential& credential) const {
  cbor::Value::ArrayValue fields;
  fields.emplace_back(base::as_byte_span(config_.metadata_secret));
  fields.emplace_back(credential.rp_id);
  fields.emplace_back(credential.credential_id);
  return crypto::hash::Sha256(
      *cbor::Writer::Write(cbor::Value(std::move(fields))));
}

std::optional<std::pair<Credential, std::unique_ptr<PublicKey>>>
TouchIdCredentialStore::CreateCredentialForAlgorithm(
    const std::string& rp_id,
    const PublicKeyCredentialUserEntity& user,
    Discoverable discoverable,
    int32_t algorithm,
    bool enable_prf) const {
  if (!SupportsAlgorithm(algorithm)) {
    return std::nullopt;
  }
  if (IsP384(algorithm)) {
    return CreateP384Credential(rp_id, user, discoverable, algorithm,
                                enable_prf);
  }
  const bool is_mldsa =
      algorithm != static_cast<int32_t>(CoseAlgorithmIdentifier::kEs256);
  auto indexed =
      CreateCredential(rp_id, user, discoverable, enable_prf && !is_mldsa);
  if (!indexed) {
    return std::nullopt;
  }
  auto [credential, index_public_key] = std::move(*indexed);
  if (!is_mldsa) {
    auto public_key = SecKeyRefToECPublicKey(index_public_key.get());
    if (!public_key) {
      DeleteCredentialById(credential.credential_id);
      return std::nullopt;
    }
    return std::make_pair(std::move(credential), std::move(public_key));
  }
  base::ScopedClosureRunner cleanup(base::BindOnce(
      [](const TouchIdCredentialStore* store, std::vector<uint8_t> id) {
        store->DeleteCredentialById(id);
      },
      base::Unretained(this), credential.credential_id));
  auto key = MldsaProvider::Get().Generate(
      algorithm, enable_prf, MldsaBinding(credential),
      objc_storage_->authentication_context);
  if (!key || key->representation.empty() ||
      (enable_prf && (key->prf_key_representation.empty() ||
                      key->wrapped_prf_seed.empty()))) {
    return std::nullopt;
  }
  credential.metadata.version = CredentialMetadata::Version::kV6;
  credential.metadata.algorithm = algorithm;
  credential.metadata.mldsa_public_key = std::move(key->public_key);
  credential.metadata.wrapped_prf_seed = std::move(key->wrapped_prf_seed);
  auto public_key = MldsaPublicKey(credential.metadata);
  if (!public_key) {
    return std::nullopt;
  }

  cbor::Value::ArrayValue material;
  material.emplace_back(std::move(key->representation));
  material.emplace_back(std::move(key->prf_key_representation));
  const auto encoded = cbor::Writer::Write(cbor::Value(std::move(material)));
  NSMutableDictionary* secret =
      MldsaKeychainQuery(config_, credential.credential_id);
  base::apple::ScopedCFTypeRef<SecAccessControlRef> access(
      SecAccessControlCreateWithFlags(
          kCFAllocatorDefault, kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
          kSecAccessControlUserPresence, nullptr));
  if (!access) {
    return std::nullopt;
  }
  secret[CFToNSPtrCast(kSecAttrAccessControl)] = (__bridge id)access.get();
  secret[CFToNSPtrCast(kSecAttrSynchronizable)] = @NO;
  secret[CFToNSPtrCast(kSecValueData)] = [NSData dataWithBytes:encoded->data()
                                                        length:encoded->size()];
  if (objc_storage_->authentication_context) {
    secret[CFToNSPtrCast(kSecUseAuthenticationContext)] =
        objc_storage_->authentication_context;
  }
  if (crypto::apple::KeychainV2::GetInstance().ItemAdd(
          NSToCFPtrCast(secret), nullptr) != errSecSuccess) {
    return std::nullopt;
  }
  const auto sealed = SealCredentialMetadata(config_.metadata_secret, rp_id,
                                             credential.metadata);
  NSMutableDictionary* query = DefaultKeychainQuery(config_, rp_id);
  query[CFToNSPtrCast(kSecAttrApplicationLabel)] =
      [NSData dataWithBytes:credential.credential_id.data()
                     length:credential.credential_id.size()];
  NSDictionary* update = @{
    CFToNSPtrCast(kSecAttrApplicationTag) : [NSData dataWithBytes:sealed.data()
                                                           length:sealed.size()]
  };
  if (crypto::apple::KeychainV2::GetInstance().ItemUpdate(
          NSToCFPtrCast(query), NSToCFPtrCast(update)) != errSecSuccess) {
    return std::nullopt;
  }
  (void)cleanup.Release();
  return std::make_pair(std::move(credential), std::move(public_key));
}

std::optional<std::pair<Credential, std::unique_ptr<PublicKey>>>
TouchIdCredentialStore::CreateP384Credential(
    const std::string& rp_id,
    const PublicKeyCredentialUserEntity& user,
    Discoverable discoverable,
    int32_t algorithm,
    bool enable_prf) const {
  // This item is the actual non-exportable signing key, as well as the
  // enumeration/metadata/lifecycle item. No P-256 index or software scalar.
  auto generated = CreateEcCredential(rp_id, user, discoverable, false, true);
  if (!generated) {
    return std::nullopt;
  }
  auto [credential, native_public_key] = std::move(*generated);
  base::ScopedClosureRunner cleanup(base::BindOnce(
      [](const TouchIdCredentialStore* store, std::vector<uint8_t> id) {
        store->DeleteCredentialById(id);
      },
      base::Unretained(this), credential.credential_id));
  // Verify the requested hardware key type and the exported public point.
  // Do not silently register a different curve or a software key.
  if (!IsNativeP384Key(credential.private_key.get())) {
    return std::nullopt;
  }
  auto point =
      crypto::apple::KeychainV2::GetInstance().KeyCopyExternalRepresentation(
          native_public_key.get(), nullptr);
  auto public_key = point
                        ? PublicKey::FromRawP384UncompressedPoint(
                              algorithm, base::apple::CFDataToSpan(point.get()))
                        : nullptr;
  if (!public_key) {
    return std::nullopt;
  }
  credential.metadata.version = CredentialMetadata::Version::kV8;
  credential.metadata.algorithm = algorithm;
  credential.metadata.p384_public_key =
      base::ToVector(base::apple::CFDataToSpan(point.get()));
  if (enable_prf) {
    auto key =
        P384Provider::Get().GeneratePrf(P384Binding(config_, credential),
                                        objc_storage_->authentication_context);
    if (!key || key->wrapping_key.empty() ||
        key->wrapped_prf_seed.size() != 1628) {
      return std::nullopt;
    }
    credential.metadata.wrapped_prf_seed = std::move(key->wrapped_prf_seed);
    NSMutableDictionary* secret =
        P384KeychainQuery(config_, credential.credential_id);
    base::apple::ScopedCFTypeRef<SecAccessControlRef> access(
        SecAccessControlCreateWithFlags(
            kCFAllocatorDefault, kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
            kSecAccessControlUserPresence, nullptr));
    if (!access) {
      return std::nullopt;
    }
    secret[CFToNSPtrCast(kSecAttrAccessControl)] = (__bridge id)access.get();
    secret[CFToNSPtrCast(kSecAttrSynchronizable)] = @NO;
    secret[CFToNSPtrCast(kSecValueData)] =
        [NSData dataWithBytes:key->wrapping_key.data()
                       length:key->wrapping_key.size()];
    if (objc_storage_->authentication_context) {
      secret[CFToNSPtrCast(kSecUseAuthenticationContext)] =
          objc_storage_->authentication_context;
    }
    if (crypto::apple::KeychainV2::GetInstance().ItemAdd(
            NSToCFPtrCast(secret), nullptr) != errSecSuccess) {
      return std::nullopt;
    }
  }
  if (!UpdateMetadata(config_, credential)) {
    return std::nullopt;
  }
  (void)cleanup.Release();
  return std::make_pair(std::move(credential), std::move(public_key));
}

std::optional<std::vector<uint8_t>> TouchIdCredentialStore::ReadP384WrappingKey(
    const Credential& credential) const {
  NSMutableDictionary* query =
      P384KeychainQuery(config_, credential.credential_id);
  query[CFToNSPtrCast(kSecReturnData)] = @YES;
  query[CFToNSPtrCast(kSecReturnAttributes)] = @YES;
  if (objc_storage_->authentication_context) {
    query[CFToNSPtrCast(kSecUseAuthenticationContext)] =
        objc_storage_->authentication_context;
  }
  base::apple::ScopedCFTypeRef<CFDictionaryRef> result;
  if (crypto::apple::KeychainV2::GetInstance().ItemCopyMatching(
          NSToCFPtrCast(query),
          reinterpret_cast<CFTypeRef*>(result.InitializeInto())) !=
      errSecSuccess) {
    return std::nullopt;
  }
  auto data = base::apple::GetValueFromDictionary<CFDataRef>(result.get(),
                                                             kSecValueData);
  return data ? std::make_optional(
                    base::ToVector(base::apple::CFDataToSpan(data)))
              : std::nullopt;
}

std::optional<std::pair<std::vector<uint8_t>, std::vector<uint8_t>>>
TouchIdCredentialStore::ReadMldsaKeyMaterial(
    const Credential& credential) const {
  NSMutableDictionary* query =
      MldsaKeychainQuery(config_, credential.credential_id);
  query[CFToNSPtrCast(kSecReturnData)] = @YES;
  query[CFToNSPtrCast(kSecReturnAttributes)] = @YES;
  if (objc_storage_->authentication_context) {
    query[CFToNSPtrCast(kSecUseAuthenticationContext)] =
        objc_storage_->authentication_context;
  }
  base::apple::ScopedCFTypeRef<CFDictionaryRef> result;
  if (crypto::apple::KeychainV2::GetInstance().ItemCopyMatching(
          NSToCFPtrCast(query),
          reinterpret_cast<CFTypeRef*>(result.InitializeInto())) !=
      errSecSuccess) {
    return std::nullopt;
  }
  CFDataRef data = base::apple::GetValueFromDictionary<CFDataRef>(
      result.get(), kSecValueData);
  if (!data) {
    return std::nullopt;
  }
  auto decoded = cbor::Reader::Read(base::apple::CFDataToSpan(data));
  if (!decoded || !decoded->is_array() || decoded->GetArray().size() != 2 ||
      !decoded->GetArray()[0].is_bytestring() ||
      !decoded->GetArray()[1].is_bytestring()) {
    return std::nullopt;
  }
  return std::make_pair(decoded->GetArray()[0].GetBytestring(),
                        decoded->GetArray()[1].GetBytestring());
}

std::optional<std::vector<uint8_t>> TouchIdCredentialStore::SignCredential(
    const Credential& credential,
    const AuthenticatorData& authenticator_data,
    base::span<const uint8_t, kClientDataHashLength> client_data_hash) const {
  if (credential.metadata.algorithm ==
      static_cast<int32_t>(CoseAlgorithmIdentifier::kEs256)) {
    return GenerateSignature(authenticator_data, client_data_hash,
                             credential.private_key.get());
  }
  auto message = authenticator_data.SerializeToByteArray();
  message.insert(message.end(), client_data_hash.begin(),
                 client_data_hash.end());
  if (IsP384(credential.metadata.algorithm)) {
    std::optional<std::vector<uint8_t>> signature;
    if (credential.metadata.version == CredentialMetadata::Version::kV8) {
      if (!credential.metadata.wrapped_p384_key.empty()) {
        return std::nullopt;
      }
      // Re-resolve the key by profile/RP/credential ID. Authenticate its
      // metadata and exact COSE ID before using a handle, including after
      // deletion.
      auto found =
          FindCredentialsImpl(credential.rp_id, {credential.credential_id});
      if (!found || found->size() != 1 ||
          found->front().metadata.version != CredentialMetadata::Version::kV8 ||
          found->front().metadata.algorithm != credential.metadata.algorithm ||
          found->front().metadata.p384_public_key !=
              credential.metadata.p384_public_key) {
        return std::nullopt;
      }
      if (!IsNativeP384Key(found->front().private_key.get())) {
        return std::nullopt;
      }
      base::apple::ScopedCFTypeRef<CFDataRef> data(
          CFDataCreate(kCFAllocatorDefault, message.data(), message.size()));
      auto sig = crypto::apple::KeychainV2::GetInstance().KeyCreateSignature(
          found->front().private_key.get(),
          kSecKeyAlgorithmECDSASignatureMessageX962SHA384, data.get(), nullptr);
      if (sig) {
        signature = base::ToVector(base::apple::CFDataToSpan(sig.get()));
      }
    } else if (credential.metadata.version ==
               CredentialMetadata::Version::kV7) {
      // Compatibility only: never create another wrapped software signer.
      auto material = ReadP384WrappingKey(credential);
      if (!material) {
        return std::nullopt;
      }
      signature = P384Provider::Get().SignLegacy(
          *material, credential.metadata.wrapped_p384_key,
          P384Binding(config_, credential), message,
          objc_storage_->authentication_context);
    } else {
      return std::nullopt;
    }
    auto public_key = crypto::keypair::PublicKey::FromEcP384Point(
        credential.metadata.p384_public_key);
    if (!signature || !public_key ||
        !crypto::sign::Verify(crypto::sign::ECDSA_SHA384, *public_key, message,
                              *signature)) {
      return std::nullopt;
    }
    return signature;
  }
  auto material = ReadMldsaKeyMaterial(credential);
  if (!material) {
    return std::nullopt;
  }
  auto signature =
      MldsaProvider::Get().Sign(credential.metadata.algorithm, material->first,
                                message, objc_storage_->authentication_context);
  // Bind the persisted opaque representation to the public key in metadata.
  auto key = credential.metadata.algorithm == -49
                 ? crypto::keypair::PublicKey::FromMldsa65PublicKey(
                       credential.metadata.mldsa_public_key)
                 : crypto::keypair::PublicKey::FromMldsa87PublicKey(
                       credential.metadata.mldsa_public_key);
  if (!signature || !key ||
      !crypto::sign::Verify(credential.metadata.algorithm == -49
                                ? crypto::sign::MLDSA_65
                                : crypto::sign::MLDSA_87,
                            *key, message, *signature)) {
    return std::nullopt;
  }
  return signature;
}

std::optional<std::vector<uint8_t>> TouchIdCredentialStore::EvaluatePrf(
    const Credential& credential,
    const PRFInput& input) const {
  if (credential.metadata.wrapped_prf_seed.empty()) {
    return std::nullopt;
  }
  if (credential.metadata.version == CredentialMetadata::Version::kV7 ||
      credential.metadata.version == CredentialMetadata::Version::kV8) {
    auto material = ReadP384WrappingKey(credential);
    if (!material) {
      return std::nullopt;
    }
    auto seed = P384Provider::Get().UnwrapPrf(
        *material, credential.metadata.wrapped_prf_seed,
        P384Binding(config_, credential),
        objc_storage_->authentication_context);
    if (!seed || seed->size() != 32) {
      return std::nullopt;
    }
    auto results = input.EvaluateHMAC(*seed);
    OPENSSL_cleanse(seed->data(), seed->size());
    return results;
  }
  if (credential.metadata.version == CredentialMetadata::Version::kV6) {
    auto material = ReadMldsaKeyMaterial(credential);
    if (!material || material->second.empty()) {
      return std::nullopt;
    }
    auto seed = MldsaProvider::Get().UnwrapPrf(
        material->second, credential.metadata.wrapped_prf_seed,
        MldsaBinding(credential), objc_storage_->authentication_context);
    if (!seed || seed->size() != 32) {
      return std::nullopt;
    }
    auto results = input.EvaluateHMAC(*seed);
    OPENSSL_cleanse(seed->data(), seed->size());
    return results;
  }
  const auto& envelope = credential.metadata.wrapped_prf_seed;
  base::apple::ScopedCFTypeRef<CFDataRef> ciphertext(
      CFDataCreateWithBytesNoCopy(kCFAllocatorDefault, envelope.data(),
                                  envelope.size(), kCFAllocatorNull));
  base::apple::ScopedCFTypeRef<CFErrorRef> error;
  base::apple::ScopedCFTypeRef<CFDataRef> seed(SecKeyCreateDecryptedData(
      credential.private_key.get(),
      kSecKeyAlgorithmECIESEncryptionCofactorX963SHA256AESGCM, ciphertext.get(),
      error.InitializeInto()));
  if (!seed || CFDataGetLength(seed.get()) != 32) {
    return std::nullopt;
  }
  return input.EvaluateHMAC(base::apple::CFDataToSpan(seed.get()));
}

std::optional<std::pair<Credential, base::apple::ScopedCFTypeRef<SecKeyRef>>>
TouchIdCredentialStore::CreateCredentialLegacyCredentialForTesting(
    CredentialMetadata::Version version,
    const std::string& rp_id,
    const PublicKeyCredentialUserEntity& user,
    Discoverable discoverable) const {
  DCHECK(discoverable == Discoverable::kNonDiscoverable ||
         version > CredentialMetadata::Version::kV0);

  const bool is_discoverable = discoverable == Discoverable::kDiscoverable;
  std::vector<uint8_t> credential_id = SealLegacyCredentialIdForTestingOnly(
      version, config_.metadata_secret, rp_id, user.id, user.name.value_or(""),
      user.display_name.value_or(""), is_discoverable);
  std::optional<CredentialMetadata> metadata =
      UnsealMetadataFromLegacyCredentialId(config_.metadata_secret, rp_id,
                                           credential_id);
  DCHECK(metadata);

  NSMutableDictionary* private_key_params = [NSMutableDictionary dictionary];
  private_key_params[CFToNSPtrCast(kSecAttrIsPermanent)] = @YES;

  // Credential can only be used when the device is unlocked. Private key is
  // available for signing after user authorization with biometrics or
  // password.
  base::apple::ScopedCFTypeRef<SecAccessControlRef> access_control(
      SecAccessControlCreateWithFlags(
          kCFAllocatorDefault, kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
          kSecAccessControlPrivateKeyUsage | kSecAccessControlUserPresence,
          /*error=*/nullptr));
  if (!access_control) {
    return std::nullopt;
  }
  private_key_params[CFToNSPtrCast(kSecAttrAccessControl)] =
      (__bridge id)access_control.get();
  if (objc_storage_->authentication_context) {
    private_key_params[CFToNSPtrCast(kSecUseAuthenticationContext)] =
        objc_storage_->authentication_context;
  }

  // Legacy credentials used to set kSecAttrApplicationTag to a CFStringRef
  // encoding the RP ID and user ID, but MacOS Sequoia returns an internal error
  // when setting an application tag of type CFStringRef. Skip the field in that
  // case, as application tags are ignored for legacy credentials anyway.
  NSDictionary* params = @{
    CFToNSPtrCast(kSecAttrAccessGroup) :
        base::SysUTF8ToNSString(config_.keychain_access_group),
    CFToNSPtrCast(kSecAttrKeyType) :
        CFToNSPtrCast(kSecAttrKeyTypeECSECPrimeRandom),
    CFToNSPtrCast(kSecAttrKeySizeInBits) : @256,
    CFToNSPtrCast(kSecUseDataProtectionKeychain) : @YES,
    CFToNSPtrCast(kSecAttrSynchronizable) : @NO,
    CFToNSPtrCast(kSecAttrTokenID) :
        CFToNSPtrCast(kSecAttrTokenIDSecureEnclave),
    CFToNSPtrCast(kSecAttrLabel) :
        base::SysUTF8ToNSString(EncodeRpId(config_.metadata_secret, rp_id)),
    CFToNSPtrCast(kSecAttrApplicationLabel) :
        [NSData dataWithBytes:credential_id.data() length:credential_id.size()],
    CFToNSPtrCast(kSecPrivateKeyAttrs) : private_key_params,
  };

  base::apple::ScopedCFTypeRef<CFErrorRef> cferr;
  base::apple::ScopedCFTypeRef<SecKeyRef> private_key =
      crypto::apple::KeychainV2::GetInstance().KeyCreateRandomKey(
          NSToCFPtrCast(params), cferr.InitializeInto());
  if (!private_key) {
    FIDO_LOG(ERROR) << "SecKeyCreateRandomKey failed: " << cferr.get();
    return std::nullopt;
  }
  base::apple::ScopedCFTypeRef<SecKeyRef> public_key(
      crypto::apple::KeychainV2::GetInstance().KeyCopyPublicKey(
          private_key.get()));
  if (!public_key) {
    FIDO_LOG(ERROR) << "SecKeyCopyPublicKey failed";
    return std::nullopt;
  }

  return std::make_pair(
      Credential(std::move(private_key), std::move(credential_id),
                 std::move(*metadata), std::move(rp_id)),
      std::move(public_key));
}

std::optional<std::list<Credential>>
TouchIdCredentialStore::FindCredentialsFromCredentialDescriptorList(
    const std::string& rp_id,
    const std::vector<PublicKeyCredentialDescriptor>& descriptors) const {
  std::set<std::vector<uint8_t>> credential_ids;
  for (const auto& descriptor : descriptors) {
    if (descriptor.credential_type == CredentialType::kPublicKey &&
        (descriptor.transports.empty() ||
         descriptor.transports.Has(FidoTransportProtocol::kInternal))) {
      credential_ids.insert(descriptor.id);
    }
  }
  if (credential_ids.empty()) {
    // Don't call FindCredentialsImpl(). Given an empty |credential_ids|, it
    // returns *all* credentials for |rp_id|.
    return std::list<Credential>();
  }
  return FindCredentialsImpl(rp_id, credential_ids);
}

std::optional<std::list<Credential>>
TouchIdCredentialStore::FindResidentCredentials(
    const std::optional<std::string>& rp_id) const {
  std::optional<std::list<Credential>> credentials =
      FindCredentialsImpl(rp_id, /*credential_ids=*/{});
  if (!credentials) {
    return std::nullopt;
  }
  credentials->remove_if([](const Credential& credential) {
    return !credential.metadata.is_resident;
  });
  return credentials;
}

bool TouchIdCredentialStore::DeleteCredentialsForUserId(
    const std::string& rp_id,
    const std::vector<uint8_t>& user_id) const {
  std::optional<std::list<Credential>> credentials =
      FindCredentialsImpl(rp_id, /*credential_ids=*/{});
  if (!credentials) {
    return false;
  }
  for (const Credential& credential : *credentials) {
    if (user_id != credential.metadata.user_id) {
      continue;
    }
    if (!DeleteCredentialById(credential.credential_id)) {
      return false;
    }
  }
  return true;
}

void TouchIdCredentialStore::DeleteCredentials(base::Time created_not_before,
                                               base::Time created_not_after,
                                               base::OnceClosure callback) {
  DeleteCredentialsSync(created_not_before, created_not_after);
  std::move(callback).Run();
}

void TouchIdCredentialStore::CountCredentials(
    base::Time created_not_before,
    base::Time created_not_after,
    base::OnceCallback<void(size_t)> callback) {
  std::move(callback).Run(
      CountCredentialsSync(created_not_before, created_not_after));
}

bool TouchIdCredentialStore::DeleteCredentialsSync(
    base::Time created_not_before,
    base::Time created_not_after) {
  std::optional<std::vector<base::apple::ScopedCFTypeRef<CFDictionaryRef>>>
      keychain_items = QueryKeychainItemsForProfile(
          config_.keychain_access_group, config_.metadata_secret,
          created_not_before, created_not_after);
  if (!keychain_items) {
    return false;
  }

  bool result = true;
  for (const base::apple::ScopedCFTypeRef<CFDictionaryRef>& attributes :
       *keychain_items) {
    // kSecAttrApplicationLabel stores the credential ID.
    CFDataRef credential_id_data =
        base::apple::GetValueFromDictionary<CFDataRef>(
            attributes.get(), kSecAttrApplicationLabel);
    if (!credential_id_data) {
      DLOG(ERROR) << "missing application label";
      continue;
    }
    if (!DeleteCredentialById(base::apple::CFDataToSpan(credential_id_data))) {
      // Indicate failure, but keep deleting remaining items.
      result = false;
    }
  }
  return result;
}

size_t TouchIdCredentialStore::CountCredentialsSync(
    base::Time created_not_before,
    base::Time created_not_after) {
  std::optional<std::vector<base::apple::ScopedCFTypeRef<CFDictionaryRef>>>
      keychain_items = QueryKeychainItemsForProfile(
          config_.keychain_access_group, config_.metadata_secret,
          created_not_before, created_not_after);
  if (!keychain_items) {
    DLOG(ERROR) << "Failed to query credentials in keychain";
    return 0;
  }
  return keychain_items->size();
}

// static
std::vector<Credential> TouchIdCredentialStore::FindCredentialsForTesting(
    AuthenticatorConfig config,
    std::string rp_id) {
  TouchIdCredentialStore store(std::move(config));
  std::optional<std::list<Credential>> credentials =
      store.FindCredentialsImpl(rp_id, /*credential_ids=*/{});
  DCHECK(credentials) << "FindCredentialsImpl shouldn't fail in tests";
  std::vector<Credential> result;
  for (Credential& credential : *credentials) {
    result.emplace_back(std::move(credential));
  }
  return result;
}

std::optional<std::list<Credential>>
TouchIdCredentialStore::FindCredentialsImpl(
    const std::optional<std::string>& rp_id,
    const std::set<std::vector<uint8_t>>& credential_ids) const {
  // Query all credentials for the RP. Filtering for `rp_id` here ensures we
  // don't retrieve credentials for other profiles, because their
  // `kSecAttrLabel` attribute wouldn't match the encoded RP ID.
  NSMutableDictionary* query = DefaultKeychainQuery(config_, rp_id);
  if (credential_ids.size() == 1) {
    const auto& id = *credential_ids.begin();
    query[CFToNSPtrCast(kSecAttrApplicationLabel)] =
        [NSData dataWithBytes:id.data() length:id.size()];
  }
  if (objc_storage_->authentication_context) {
    query[CFToNSPtrCast(kSecUseAuthenticationContext)] =
        objc_storage_->authentication_context;
  }
  query[CFToNSPtrCast(kSecReturnRef)] = @YES;
  query[CFToNSPtrCast(kSecReturnAttributes)] = @YES;
  query[CFToNSPtrCast(kSecMatchLimit)] = CFToNSPtrCast(kSecMatchLimitAll);

  base::apple::ScopedCFTypeRef<CFArrayRef> keychain_items;
  OSStatus status = crypto::apple::KeychainV2::GetInstance().ItemCopyMatching(
      NSToCFPtrCast(query),
      reinterpret_cast<CFTypeRef*>(keychain_items.InitializeInto()));
  if (status == errSecItemNotFound) {
    return std::list<Credential>();
  }
  if (status != errSecSuccess) {
    FIDO_LOG(ERROR) << "SecItemCopyMatching failed: "
                    << logging::DescriptionFromOSStatus(status);
    return std::nullopt;
  }

  // Filter credentials for the RP down to |credential_ids|, unless it's
  // empty in which case all credentials should be returned.
  std::list<Credential> credentials;
  for (CFIndex i = 0; i < CFArrayGetCount(keychain_items.get()); ++i) {
    CFDictionaryRef attributes = base::apple::CFCast<CFDictionaryRef>(
        CFArrayGetValueAtIndex(keychain_items.get(), i));
    if (!attributes) {
      FIDO_LOG(ERROR) << "credential with missing attributes";
      return std::nullopt;
    }
    // Skip items that don't belong to the correct keychain access group
    // because the kSecAttrAccessGroup filter is broken.
    CFStringRef attr_access_group =
        base::apple::GetValueFromDictionary<CFStringRef>(attributes,
                                                         kSecAttrAccessGroup);
    if (!attr_access_group || base::SysCFStringRefToUTF8(attr_access_group) !=
                                  config_.keychain_access_group) {
      continue;
    }
    std::string rp_id_value;
    if (!rp_id) {
      CFStringRef sec_attr_label =
          base::apple::GetValueFromDictionary<CFStringRef>(attributes,
                                                           kSecAttrLabel);
      if (!sec_attr_label) {
        FIDO_LOG(ERROR) << "credential with missing kSecAttrLabel_data";
        continue;
      }
      std::optional<std::string> opt_rp_id = DecodeRpId(
          config_.metadata_secret, base::SysCFStringRefToUTF8(sec_attr_label));
      if (!opt_rp_id) {
        FIDO_LOG(ERROR) << "could not decode RP ID";
        continue;
      }
      rp_id_value = *opt_rp_id;
    } else {
      rp_id_value = *rp_id;
    }
    CFDataRef application_label =
        base::apple::GetValueFromDictionary<CFDataRef>(
            attributes, kSecAttrApplicationLabel);
    if (!application_label) {
      FIDO_LOG(ERROR) << "credential with missing application label";
      return std::nullopt;
    }
    auto credential_id_span = base::apple::CFDataToSpan(application_label);
    const std::vector<uint8_t> credential_id(credential_id_span.begin(),
                                             credential_id_span.end());
    if (!credential_ids.empty() && !credential_ids.contains(credential_id)) {
      continue;
    }

    // Decode `CredentialMetadata` from the `kSecAttrApplicationTag` attribute
    // for V3 credentials, or from the credential ID for version <= 2.
    std::optional<CredentialMetadata> metadata;
    CFDataRef application_tag_ref =
        base::apple::GetValueFromDictionary<CFDataRef>(attributes,
                                                       kSecAttrApplicationTag);
    // On version < 3 credentials, kSecAttrApplicationTag is a CFStringRef,
    // which means `application_tag_ref` would be nullptr.
    if (application_tag_ref) {
      auto application_tag = base::apple::CFDataToSpan(application_tag_ref);
      metadata = UnsealMetadataFromApplicationTag(config_.metadata_secret,
                                                  rp_id_value, application_tag);
    } else {
      metadata = UnsealMetadataFromLegacyCredentialId(
          config_.metadata_secret, rp_id_value, credential_id);
    }
    if (!metadata) {
      FIDO_LOG(ERROR) << "credential with invalid metadata";
      return std::nullopt;
    }

    SecKeyRef key = base::apple::GetValueFromDictionary<SecKeyRef>(
        attributes, kSecValueRef);
    if (!key) {
      FIDO_LOG(ERROR) << "credential with missing value ref";
      return std::nullopt;
    }
    base::apple::ScopedCFTypeRef<SecKeyRef> private_key(
        key, base::scoped_policy::RETAIN);

    credentials.emplace_back(std::move(private_key), std::move(credential_id),
                             std::move(*metadata), std::move(rp_id_value));
  }
  return std::move(credentials);
}

bool TouchIdCredentialStore::DeleteCredentialById(
    base::span<const uint8_t> credential_id) const {
  OSStatus p384_status = crypto::apple::KeychainV2::GetInstance().ItemDelete(
      NSToCFPtrCast(P384KeychainQuery(config_, credential_id)));
  if (p384_status != errSecSuccess && p384_status != errSecItemNotFound) {
    return false;
  }
  // Remove the optional ML-DSA/ML-KEM secret before the index. On failure,
  // preserve the index so the user can retry deletion rather than orphaning it.
  OSStatus secret_status = crypto::apple::KeychainV2::GetInstance().ItemDelete(
      NSToCFPtrCast(MldsaKeychainQuery(config_, credential_id)));
  if (secret_status != errSecSuccess && secret_status != errSecItemNotFound) {
    return false;
  }
  // The reasonable way to delete a credential would be by SecKeyRef, like so:
  //
  //   NSDictionary* query = @{
  //     CFToNSPtrCast(kSecValueRef) : (__bridge id)sec_key_ref,
  //   };
  //   OSStatus status =
  //       KeychainV2::GetInstance().ItemDelete(NSToCFPtrCast(query));
  //
  // But on macOS that looks for `sec_key_ref` in the legacy keychain instead of
  // the "iOS" keychain that secure enclave credentials live in, and so the call
  // fails with `errSecItemNotFound`. macOS 10.15 added
  // `kSecUseDataProtectionKeychain` to force a query to the right keychain, but
  // we need to support older versions of macOS for now. Hence, we must delete
  // keychain items by credential ID (stored in `kSecAttrApplicationLabel`).
  // TODO(https://crbug.com/40275358): Update to this better approach that
  // requires 10.15 now that Chromium requires 10.15.
  NSDictionary* query = @{
    CFToNSPtrCast(kSecAttrAccessGroup) :
        base::SysUTF8ToNSString(config_.keychain_access_group),
    CFToNSPtrCast(kSecClass) : CFToNSPtrCast(kSecClassKey),
    CFToNSPtrCast(kSecAttrApplicationLabel) :
        [NSData dataWithBytes:credential_id.data() length:credential_id.size()],
    CFToNSPtrCast(kSecUseDataProtectionKeychain) : @YES,
  };

  OSStatus status =
      crypto::apple::KeychainV2::GetInstance().ItemDelete(NSToCFPtrCast(query));
  if (status != errSecSuccess) {
    OSSTATUS_DLOG(ERROR, status) << "SecItemDelete failed";
    return false;
  }
  return true;
}

bool TouchIdCredentialStore::UpdateCredential(
    base::span<uint8_t> credential_id_span,
    const std::string& username) {
  std::vector<uint8_t> credential_id = base::ToVector(credential_id_span);

  std::optional<std::list<Credential>> credentials = FindCredentialsImpl(
      /*rp_id=*/std::nullopt, {credential_id});
  if (!credentials) {
    FIDO_LOG(ERROR) << "no credentials found";
    return false;
  }

  NSData* sealed_metadata_data = nil;
  for (Credential& credential : *credentials) {
    if (credential.credential_id == credential_id) {
      credential.metadata.user_name = username;
      std::vector<uint8_t> sealed_metadata = SealCredentialMetadata(
          config_.metadata_secret, credential.rp_id, credential.metadata);
      sealed_metadata_data = [NSData dataWithBytes:sealed_metadata.data()
                                            length:sealed_metadata.size()];
      break;
    }
  }
  if (!sealed_metadata_data) {
    FIDO_LOG(ERROR) << "no credential with matching credential_id";
    return false;
  }

  NSDictionary* query = @{
    CFToNSPtrCast(kSecAttrAccessGroup) :
        base::SysUTF8ToNSString(config_.keychain_access_group),
    CFToNSPtrCast(kSecClass) : CFToNSPtrCast(kSecClassKey),
    CFToNSPtrCast(kSecAttrApplicationLabel) :
        [NSData dataWithBytes:credential_id.data() length:credential_id.size()],
  };
  NSDictionary* params =
      @{CFToNSPtrCast(kSecAttrApplicationTag) : sealed_metadata_data};
  OSStatus status = crypto::apple::KeychainV2::GetInstance().ItemUpdate(
      NSToCFPtrCast(query), NSToCFPtrCast(params));
  if (status != errSecSuccess) {
    OSSTATUS_DLOG(ERROR, status) << "SecItemUpdate failed";
    return false;
  }
  return true;
}

}  // namespace device::fido::mac
