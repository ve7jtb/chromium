// Copyright 2026 The Chromium Authors
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.
import CryptoKit
import Foundation
import LocalAuthentication
import Security

@objcMembers public final class ChromiumP384PrfKey: NSObject {
  public let wrappingKey: Data
  public let wrappedPrfSeed: Data
  init(wrappingKey: Data, wrappedPrfSeed: Data) {
    self.wrappingKey = wrappingKey
    self.wrappedPrfSeed = wrappedPrfSeed
  }
}

@objc public final class ChromiumWrappedP384: NSObject {
  // Preserve V7 domain separation for legacy signing envelopes. New V8
  // credentials use ML-KEM only for PRF seeds.
  static let signingDomain = Data("Chromium WebAuthn P384 signing ML-KEM-1024 v1\0".utf8)
  static let prfDomain = Data("Chromium WebAuthn P384 PRF ML-KEM-1024 v1\0".utf8)
  // Probe an ephemeral hardware key once. SecureEnclave.isAvailable alone
  // does not guarantee this Mac/OS supports native P-384. This key has no user
  // data or user-presence ACL; every credential gets the production ACL in
  // the credential store. No key is persisted and no software fallback occurs.
  static let nativeP384Supported: Bool = {
    guard #available(macOS 26.0, *), SecureEnclave.isAvailable,
          let access = SecAccessControlCreateWithFlags(nil,
            kSecAttrAccessibleWhenUnlockedThisDeviceOnly, [.privateKeyUsage], nil)
          else { return false }
    let attributes: [CFString: Any] = [
      kSecAttrKeyType: kSecAttrKeyTypeECSECPrimeRandom,
      kSecAttrKeySizeInBits: 384, kSecAttrTokenID: kSecAttrTokenIDSecureEnclave,
      kSecUseDataProtectionKeychain: true,
      kSecPrivateKeyAttrs: [kSecAttrIsPermanent: false, kSecAttrAccessControl: access]]
    guard let key = SecKeyCreateRandomKey(attributes as CFDictionary, nil),
          let attrs = SecKeyCopyAttributes(key) as? [CFString: Any],
          let token = attrs[kSecAttrTokenID] as? String,
          token == kSecAttrTokenIDSecureEnclave as String,
          let bits = attrs[kSecAttrKeySizeInBits] as? Int, bits == 384,
          let publicKey = SecKeyCopyPublicKey(key),
          let point = SecKeyCopyExternalRepresentation(publicKey, nil) as Data?,
          point.count == 97, point.first == 4,
          (try? P384.Signing.PublicKey(x963Representation: point)) != nil
          else { return false }
    return SecKeyIsAlgorithmSupported(key, .sign, .ecdsaSignatureMessageX962SHA384)
  }()
  @objc public static func isSupported() -> Bool { nativeP384Supported }
  static func wrappingKey(_ secret: SymmetricKey, binding: Data, domain: Data) -> SymmetricKey {
    HKDF<SHA384>.deriveKey(inputKeyMaterial: secret, salt: Data(),
                          info: domain + binding, outputByteCount: 32)
  }
  @available(macOS 26.0, *)
  static func wrap(_ data: Data, key: MLKEM1024.PublicKey, binding: Data, domain: Data) throws -> Data {
    let result = try key.encapsulate()
    let sealed = try AES.GCM.seal(data,
      using: wrappingKey(result.sharedSecret, binding: binding, domain: domain),
      authenticating: domain + binding)
    return result.encapsulated + sealed.combined!
  }
  @available(macOS 26.0, *)
  static func unwrap(_ envelope: Data, representation: Data, binding: Data,
                     domain: Data, length: Int, context: LAContext?) throws -> Data {
    guard envelope.count == 1568 + 12 + length + 16 else { throw Failure.invalidEnvelope }
    let key = try SecureEnclave.MLKEM1024.PrivateKey(
      dataRepresentation: representation, authenticationContext: context)
    let secret = try key.decapsulate(envelope.prefix(1568))
    let box = try AES.GCM.SealedBox(combined: envelope.dropFirst(1568))
    return try AES.GCM.open(box,
      using: wrappingKey(secret, binding: binding, domain: domain),
      authenticating: domain + binding)
  }
  enum Failure: Error { case invalidEnvelope }

  // New credentials generate only a PRF seed here. Their signing private key
  // is a permanent non-exportable SecKey created by the credential store.
  @objc(generatePrfWithBinding:authenticationContext:)
  public static func generatePrf(binding: Data,
                                authenticationContext: LAContext?) -> ChromiumP384PrfKey? {
    guard #available(macOS 26.0, *), SecureEnclave.isAvailable,
          let access = SecAccessControlCreateWithFlags(nil,
            kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
            [.privateKeyUsage, .userPresence], nil) else { return nil }
    do {
      let kem = try SecureEnclave.MLKEM1024.PrivateKey(
        accessControl: access, authenticationContext: authenticationContext)
      var seed = Data(count: 32)
      defer { seed.resetBytes(in: 0..<seed.count) }
      guard seed.withUnsafeMutableBytes({SecRandomCopyBytes(kSecRandomDefault,32,$0.baseAddress!)})
          == errSecSuccess else { return nil }
      let envelope = try wrap(seed, key: kem.publicKey, binding: binding, domain: prfDomain)
      return ChromiumP384PrfKey(wrappingKey: kem.dataRepresentation,
                               wrappedPrfSeed: envelope)
    } catch { return nil }
  }
  // V7 compatibility only. Never used to create new signing keys.
  @objc(signLegacyRepresentation:envelope:binding:message:authenticationContext:)
  public static func signLegacy(representation: Data, envelope: Data, binding: Data,
                          message: Data, authenticationContext: LAContext?) -> Data? {
    guard #available(macOS 26.0, *), SecureEnclave.isAvailable else { return nil }
    do {
      var raw = try unwrap(envelope, representation: representation, binding: binding,
                           domain: signingDomain, length: 48, context: authenticationContext)
      defer { raw.resetBytes(in: 0..<raw.count) }
      let key = try P384.Signing.PrivateKey(rawRepresentation: raw)
      // WebAuthn ECDSA signatures use ASN.1 DER. CryptoKit hashes the complete
      // authenticatorData || clientDataHash message with SHA-384.
      return try key.signature(for: message).derRepresentation
    } catch { return nil }
  }
  @objc(unwrapPrfRepresentation:envelope:binding:authenticationContext:)
  public static func unwrapPrf(representation: Data, envelope: Data, binding: Data,
                               authenticationContext: LAContext?) -> Data? {
    guard #available(macOS 26.0, *), SecureEnclave.isAvailable else { return nil }
    return try? unwrap(envelope, representation: representation, binding: binding,
                       domain: prfDomain, length: 32, context: authenticationContext)
  }
}
