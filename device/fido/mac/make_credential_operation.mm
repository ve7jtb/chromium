// Copyright 2018 The Chromium Authors
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

#include "device/fido/mac/make_credential_operation.h"

#import <Foundation/Foundation.h>

#include <algorithm>
#include <string>

#include "base/apple/foundation_util.h"
#include "base/apple/osstatus_logging.h"
#include "base/apple/scoped_cftyperef.h"
#include "base/functional/bind.h"
#include "base/functional/callback_helpers.h"
#include "base/strings/sys_string_conversions.h"
#include "base/strings/utf_string_conversions.h"
#include "base/task/thread_pool.h"
#include "components/device_event_log/device_event_log.h"
#include "device/fido/attestation_statement_formats.h"
#include "device/fido/attested_credential_data.h"
#include "device/fido/authenticator_data.h"
#include "device/fido/mac/credential_metadata.h"
#include "device/fido/mac/credential_store.h"
#include "device/fido/mac/fidont_test_attestation.h"
#include "device/fido/mac/util.h"
#include "device/fido/public/features.h"
#include "device/fido/public/fido_constants.h"
#include "device/fido/public/fido_transport_protocol.h"
#include "device/fido/public_key.h"
#include "device/fido/strings/grit/fido_strings.h"
#include "ui/base/l10n/l10n_util.h"

namespace device::fido::mac {

MakeCredentialOperation::MakeCredentialOperation(
    CtapMakeCredentialRequest request,
    TouchIdCredentialStore* credential_store,
    Callback callback)
    : request_(std::move(request)),
      credential_store_(credential_store),
      callback_(std::move(callback)) {}

MakeCredentialOperation::~MakeCredentialOperation() = default;

void MakeCredentialOperation::Run() {
  const auto& algorithms =
      request_.public_key_credential_params.public_key_credential_params();
  auto selected = std::ranges::find_if(algorithms, [](const auto& param) {
    return param.type == CredentialType::kPublicKey &&
           TouchIdCredentialStore::SupportsAlgorithm(param.algorithm);
  });
  if (selected == algorithms.end()) {
    std::move(callback_).Run(MakeCredentialStatus::kNoCommonAlgorithms,
                             std::nullopt);
    return;
  }
  algorithm_ = selected->algorithm;

  if (FidontTestAttestation::IsEnabled()) {
    base::ThreadPool::PostTaskAndReplyWithResult(
        FROM_HERE, {base::MayBlock()},
        base::BindOnce(&FidontTestAttestation::LoadFromCommandLine),
        base::BindOnce(&MakeCredentialOperation::OnTestAttestationLoaded,
                       weak_factory_.GetWeakPtr()));
    return;
  }
  StartUserVerification();
}

void MakeCredentialOperation::OnTestAttestationLoaded(
    std::unique_ptr<FidontTestAttestation> attestation) {
  if (!attestation) {
    std::move(callback_).Run(
        MakeCredentialStatus::kAuthenticatorResponseInvalid, std::nullopt);
    return;
  }
  test_attestation_ = std::move(attestation);
  StartUserVerification();
}

void MakeCredentialOperation::StartUserVerification() {
  const bool require_uv =
      request_.prf ||
      algorithm_ != static_cast<int32_t>(CoseAlgorithmIdentifier::kEs256) ||
      ProfileAuthenticatorWillDoUserVerification(
          request_.user_verification,
          device::fido::mac::DeviceHasBiometricsAvailable());
  if (require_uv) {
    touch_id_context_->PromptTouchId(
        l10n_util::GetStringFUTF16(IDS_WEBAUTHN_TOUCH_ID_PROMPT_REASON,
                                   base::UTF8ToUTF16(request_.rp.id)),
        base::BindOnce(&MakeCredentialOperation::PromptTouchIdDone,
                       base::Unretained(this)));
    return;
  }

  CreateCredential(/*has_uv=*/false);
}

void MakeCredentialOperation::PromptTouchIdDone(bool success) {
  if (!success) {
    std::move(callback_).Run(MakeCredentialStatus::kUserConsentDenied,
                             std::nullopt);
    return;
  }

  // Setting an authentication context authorizes credentials returned from the
  // credential store for signing without triggering yet another Touch ID
  // prompt.
  credential_store_->SetAuthenticationContext(
      touch_id_context_->authentication_context());

  CreateCredential(/*has_uv=*/true);
}

void MakeCredentialOperation::CreateCredential(bool has_uv) {
  if (!request_.exclude_list.empty()) {
    std::optional<std::list<Credential>> credentials =
        credential_store_->FindCredentialsFromCredentialDescriptorList(
            request_.rp.id, request_.exclude_list);
    if (!credentials) {
      FIDO_LOG(ERROR) << "Failed to check for excluded credentials";
      std::move(callback_).Run(
          MakeCredentialStatus::kAuthenticatorResponseInvalid, std::nullopt);
      return;
    }
    if (!credentials->empty()) {
      std::move(callback_).Run(
          MakeCredentialStatus::kUserConsentButCredentialExcluded,
          std::nullopt);
      return;
    }
  }

  // Delete the key pair for this RP + user handle if one already exists.
  if (!credential_store_->DeleteCredentialsForUserId(request_.rp.id,
                                                     request_.user.id)) {
    FIDO_LOG(ERROR) << "DeleteCredentialsForUserId() failed";
    std::move(callback_).Run(
        MakeCredentialStatus::kAuthenticatorResponseInvalid, std::nullopt);
    return;
  }

  // Generate the new key pair.
  //
  // New credentials are always discoverable. But older non-discoverable
  // credentials may exist.
  std::optional<std::pair<Credential, std::unique_ptr<PublicKey>>>
      credential_result = credential_store_->CreateCredentialForAlgorithm(
          request_.rp.id, request_.user, TouchIdCredentialStore::kDiscoverable,
          algorithm_, request_.prf);
  if (!credential_result) {
    FIDO_LOG(ERROR) << "CreateCredential() failed";
    std::move(callback_).Run(
        MakeCredentialStatus::kAuthenticatorResponseInvalid, std::nullopt);
    return;
  }
  auto [credential, public_key] = std::move(*credential_result);

  base::ScopedClosureRunner cleanup(base::BindOnce(
      [](TouchIdCredentialStore* store, std::vector<uint8_t> id) {
        store->DeleteCredentialById(id);
      },
      base::Unretained(credential_store_), credential.credential_id));
  std::optional<std::vector<uint8_t>> prf_results;
  if (request_.prf && request_.prf_input) {
    CHECK(has_uv);
    prf_results =
        credential_store_->EvaluatePrf(credential, *request_.prf_input);
    if (!prf_results) {
      cleanup.RunAndReset();
      std::move(callback_).Run(
          MakeCredentialStatus::kAuthenticatorResponseInvalid, std::nullopt);
      return;
    }
  }

  // Normally self-attest. An explicit lab flag selects the externally
  // provisioned FIDOnt test identity instead.
  std::optional<AttestedCredentialData> attested_credential_data =
      MakeAttestedCredentialData(
          credential.credential_id, std::move(public_key),
          test_attestation_ ? std::make_optional(kFidontTestAaguid)
                            : std::nullopt);
  if (!attested_credential_data) {
    FIDO_LOG(ERROR) << "MakeAttestedCredentialData failed";
    cleanup.RunAndReset();
    std::move(callback_).Run(
        MakeCredentialStatus::kAuthenticatorResponseInvalid, std::nullopt);
    return;
  }
  AuthenticatorData authenticator_data = MakeAuthenticatorData(
      credential.metadata.sign_counter_type, request_.rp.id,
      std::move(*attested_credential_data), has_uv);
  std::optional<std::vector<uint8_t>> signature =
      credential_store_->SignCredential(credential, authenticator_data,
                                        request_.client_data_hash);
  if (!signature) {
    FIDO_LOG(ERROR) << "MakeSignature failed";
    cleanup.RunAndReset();
    std::move(callback_).Run(
        MakeCredentialStatus::kAuthenticatorResponseInvalid, std::nullopt);
    return;
  }
  std::unique_ptr<AttestationStatement> statement;
  if (test_attestation_) {
    statement = test_attestation_->MakeStatement(request_, authenticator_data,
                                                 algorithm_);
  } else {
    statement = std::make_unique<PackedAttestationStatement>(
        static_cast<CoseAlgorithmIdentifier>(algorithm_), std::move(*signature),
        /*x509_certificates=*/std::vector<std::vector<uint8_t>>());
  }
  if (!statement) {
    cleanup.RunAndReset();
    std::move(callback_).Run(
        MakeCredentialStatus::kAuthenticatorResponseInvalid, std::nullopt);
    return;
  }
  AuthenticatorMakeCredentialResponse response(
      FidoTransportProtocol::kInternal,
      AttestationObject(std::move(authenticator_data), std::move(statement)));
  // New credentials are always discoverable.
  response.is_resident_key = true;
  response.prf_enabled = request_.prf;
  response.prf_results = std::move(prf_results);
  (void)cleanup.Release();
  response.transports = {FidoTransportProtocol::kInternal};
  std::move(callback_).Run(MakeCredentialStatus::kSuccess, std::move(response));
}

}  // namespace device::fido::mac
