// Copyright 2026 The Chromium Authors
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

#include "device/fido/mac/fidont_test_attestation.h"

#include <algorithm>
#include <utility>

#include "base/command_line.h"
#include "base/containers/to_vector.h"
#include "base/files/file_util.h"
#include "components/cbor/reader.h"
#include "crypto/sign.h"
#include "device/fido/attestation_statement_formats.h"
#include "device/fido/opaque_attestation_statement.h"
#include "third_party/boringssl/src/include/openssl/evp.h"
#include "third_party/boringssl/src/include/openssl/pool.h"
#include "third_party/boringssl/src/include/openssl/x509.h"

namespace device::fido::mac {
namespace {

using Key = crypto::keypair::PrivateKey;
using Value = cbor::Value;
constexpr size_t kMaxProvisioningBytes = 1024 * 1024;

const Value* Field(const Value& value, const char* key) {
  if (!value.is_map()) {
    return nullptr;
  }
  auto it = value.GetMap().find(Value(key));
  return it == value.GetMap().end() ? nullptr : &it->second;
}

std::optional<Key> ImportKey(base::span<const uint8_t> bytes) {
  // FIDOnt's native persisted representation is [COSE alg, key bytes]. Older
  // classical batch keys are raw 32-byte P-256 scalars.
  auto encoded = cbor::Reader::Read(bytes);
  if (encoded && encoded->is_array() && encoded->GetArray().size() == 2 &&
      encoded->GetArray()[0].is_integer() &&
      encoded->GetArray()[1].is_bytestring()) {
    auto material = base::span(encoded->GetArray()[1].GetBytestring());
    if (material.size() != 32) {
      return std::nullopt;
    }
    switch (encoded->GetArray()[0].GetInteger()) {
      case -7:
        return Key::FromEcP256PrivateScalar(material);
      case -8:
        return Key::FromEd25519PrivateKey(material.first<32>());
      case -48:
        return Key::FromMldsa44PrivateKey(material.first<32>());
      case -49:
        return Key::FromMldsa65PrivateKey(material.first<32>());
      case -50:
        return Key::FromMldsa87PrivateKey(material.first<32>());
      default:
        return std::nullopt;
    }
  }
  if (bytes.size() == 32) {
    return Key::FromEcP256PrivateScalar(bytes);
  }
  return Key::FromPrivateKeyInfo(bytes);
}

bool CertificateMatches(const std::vector<uint8_t>& der, const Key& key) {
  bssl::UniquePtr<CRYPTO_BUFFER> buffer(
      CRYPTO_BUFFER_new(der.data(), der.size(), nullptr));
  bssl::UniquePtr<X509> cert(buffer ? X509_parse_from_buffer(buffer.get())
                                    : nullptr);
  if (!cert) {
    return false;
  }
  bssl::UniquePtr<EVP_PKEY> public_key(X509_get_pubkey(cert.get()));
  return public_key && EVP_PKEY_cmp(public_key.get(), key.key()) == 1;
}

bool IsMtc(const std::string& format) {
  return format == "mtc" || format == "mtc-keyref" || format == "mtc-mds";
}

}  // namespace

struct FidontTestAttestation::Signer {
  Key key;
  int32_t algorithm;
  crypto::sign::SignatureKind kind;
  std::vector<std::vector<uint8_t>> certificates;

  static std::unique_ptr<Signer> Create(base::span<const uint8_t> bytes) {
    auto key = ImportKey(bytes);
    if (!key) {
      return nullptr;
    }
    int32_t algorithm;
    crypto::sign::SignatureKind kind;
    if (key->IsEcP256()) {
      algorithm = -7;
      kind = crypto::sign::ECDSA_SHA256;
    } else if (key->IsEd25519()) {
      algorithm = -8;
      kind = crypto::sign::ED25519;
    } else if (key->IsMldsa44()) {
      algorithm = -48;
      kind = crypto::sign::MLDSA_44;
    } else if (key->IsMldsa65()) {
      algorithm = -49;
      kind = crypto::sign::MLDSA_65;
    } else if (key->IsMldsa87()) {
      algorithm = -50;
      kind = crypto::sign::MLDSA_87;
    } else {
      return nullptr;
    }
    return std::make_unique<Signer>(
        Signer{std::move(*key), algorithm, kind, {}});
  }

  bool SetCertificate(const Value* certificate) {
    if (!certificate || !certificate->is_bytestring() ||
        !CertificateMatches(certificate->GetBytestring(), key)) {
      return false;
    }
    certificates.push_back(certificate->GetBytestring());
    return true;
  }
};

FidontTestAttestation::FidontTestAttestation() = default;
FidontTestAttestation::~FidontTestAttestation() = default;

// static
bool FidontTestAttestation::IsEnabled() {
  return base::CommandLine::ForCurrentProcess()->HasSwitch(
      kFidontTestAttestationSwitch);
}

// static
std::unique_ptr<FidontTestAttestation>
FidontTestAttestation::LoadFromCommandLine() {
  if (!IsEnabled()) {
    return nullptr;
  }
  const auto directory =
      base::CommandLine::ForCurrentProcess()->GetSwitchValuePath(
          kFidontTestAttestationSwitch);
  if (!directory.IsAbsolute()) {
    return nullptr;
  }
  const auto aaguid =
      base::ReadFileToBytesWithMaxSize(directory.AppendASCII("aaguid.bin"), 16);
  const auto key = base::ReadFileToBytesWithMaxSize(
      directory.AppendASCII("batch-key.bin"), kMaxProvisioningBytes);
  const auto certificate = base::ReadFileToBytesWithMaxSize(
      directory.AppendASCII("batch-cert.bin"), kMaxProvisioningBytes);
  if (!aaguid || *aaguid != base::ToVector(kFidontTestAaguid) || !key ||
      !certificate || certificate->empty()) {
    return nullptr;
  }
  auto result =
      std::unique_ptr<FidontTestAttestation>(new FidontTestAttestation);
  result->primary_ = Signer::Create(*key);
  if (!result->primary_) {
    return nullptr;
  }
  auto provisioned = cbor::Reader::Read(*certificate);
  if (!provisioned || !provisioned->is_map()) {
    Value der(*certificate);
    if (!result->primary_->SetCertificate(&der)) {
      return nullptr;
    }
    return result;
  }
  // Accept the existing FIDOnt provisioning envelope or a bare MTC descriptor.
  const Value* descriptor = &*provisioned;
  if (const auto* format = Field(*provisioned, "fmt")) {
    if (!format->is_string() || !IsMtc(format->GetString())) {
      return nullptr;
    }
    descriptor = Field(*provisioned, "mtcCert");
    if (!descriptor) {
      return nullptr;
    }
  }
  const auto* ca_id = Field(*descriptor, "caId");
  const auto* serial = Field(*descriptor, "serial");
  if (!ca_id || !ca_id->is_bytestring() || ca_id->GetBytestring().empty() ||
      !serial || !serial->is_unsigned()) {
    return nullptr;
  }
  Value::MapValue key_ref;
  key_ref.emplace("caId", ca_id->Clone());
  key_ref.emplace("serial", serial->Clone());
  result->mtc_key_ref_ = Value(std::move(key_ref));
  if (const auto* x5c = Field(*provisioned, "x5c")) {
    if (!result->primary_->SetCertificate(x5c)) {
      return nullptr;
    }
  }
  const auto* classical_key = Field(*provisioned, "cKey");
  const auto* classical_certificate = Field(*provisioned, "cX5c");
  if (classical_key || classical_certificate) {
    if (!classical_key || !classical_key->is_bytestring() ||
        !classical_certificate) {
      return nullptr;
    }
    result->classical_ = Signer::Create(classical_key->GetBytestring());
    if (!result->classical_ || result->classical_->algorithm != -7 ||
        !result->classical_->SetCertificate(classical_certificate)) {
      return nullptr;
    }
  }
  return result;
}

std::unique_ptr<AttestationStatement> FidontTestAttestation::MakeStatement(
    const CtapMakeCredentialRequest& request,
    const AuthenticatorData& auth_data,
    int32_t credential_algorithm) const {
  if (request.attestation_preference ==
      AttestationConveyancePreference::kNone) {
    return std::make_unique<NoneAttestationStatement>();
  }
  const bool classical_credential = credential_algorithm != -48 &&
                                    credential_algorithm != -49 &&
                                    credential_algorithm != -50;
  const Signer* packed_signer =
      classical_credential && classical_ ? classical_.get() : primary_.get();
  const bool packed_available = !packed_signer->certificates.empty();
  std::string format = mtc_key_ref_ ? "mtc" : "packed";
  bool explicit_mtc = false;
  bool selected = false;
  for (const auto& preference : request.attestation_formats) {
    if (IsMtc(preference) && mtc_key_ref_) {
      format = "mtc";
      explicit_mtc = true;
      selected = true;
      break;
    }
    if (preference == "packed" && packed_available) {
      format = "packed";
      selected = true;
      break;
    }
    if (preference == "none") {
      return std::make_unique<NoneAttestationStatement>();
    }
  }
  // Match FIDOnt's classical fallback and small-packed-response preference.
  if (!selected && mtc_key_ref_ && packed_available && !explicit_mtc) {
    const size_t estimated_signature = packed_signer->algorithm == -50   ? 4627
                                       : packed_signer->algorithm == -49 ? 3309
                                       : packed_signer->algorithm == -48 ? 2420
                                                                         : 72;
    if ((classical_credential && classical_) ||
        auth_data.SerializeToByteArray().size() + estimated_signature +
                packed_signer->certificates[0].size() + 60 <=
            7550) {
      format = "packed";
    }
  }
  auto message = auth_data.SerializeToByteArray();
  message.insert(message.end(), request.client_data_hash.begin(),
                 request.client_data_hash.end());
  const Signer* signer = format == "mtc" ? primary_.get() : packed_signer;
  if (format == "packed" && signer->certificates.empty()) {
    return nullptr;
  }
  auto signature = crypto::sign::Sign(signer->kind, signer->key, message);
  if (format == "packed") {
    return std::make_unique<PackedAttestationStatement>(
        static_cast<CoseAlgorithmIdentifier>(signer->algorithm),
        std::move(signature), signer->certificates);
  }
  Value::MapValue statement;
  statement.emplace("alg", signer->algorithm);
  statement.emplace("sig", std::move(signature));
  statement.emplace("mtcCert", mtc_key_ref_->Clone());
  return std::make_unique<OpaqueAttestationStatement>(
      "mtc", Value(std::move(statement)));
}

}  // namespace device::fido::mac
