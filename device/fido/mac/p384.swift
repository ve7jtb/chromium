// Copyright 2026 The Chromium Authors
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.
import CryptoKit
import Foundation
import LocalAuthentication
import Security

@objcMembers public final class ChromiumP384Key: NSObject {
  public let wrappingKey: Data
  public let publicKey: Data
  public let wrappedPrivateKey: Data
  public let wrappedPrfSeed: Data
  init(wrappingKey: Data, publicKey: Data, wrappedPrivateKey: Data, wrappedPrfSeed: Data) {
    self.wrappingKey = wrappingKey
    self.publicKey = publicKey
    self.wrappedPrivateKey = wrappedPrivateKey
    self.wrappedPrfSeed = wrappedPrfSeed
  }
}

@objc public final class ChromiumWrappedP384: NSObject {
  // Separate HKDF domains prevent a signing-key envelope being used as a PRF
  // seed, even though both operations use the credential's ML-KEM key.
  static let signingDomain = Data("Chromium WebAuthn P384 signing ML-KEM-1024 v1\0".utf8)
  static let prfDomain = Data("Chromium WebAuthn P384 PRF ML-KEM-1024 v1\0".utf8)
  @objc public static func isSupported() -> Bool {
    if #available(macOS 26.0, *) { return SecureEnclave.isAvailable }
    return false
  }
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

  @objc(generateWithPrf:binding:authenticationContext:)
  public static func generate(enablePrf: Bool, binding: Data,
                              authenticationContext: LAContext?) -> ChromiumP384Key? {
    guard #available(macOS 26.0, *), isSupported(),
          let access = SecAccessControlCreateWithFlags(nil,
            kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
            [.privateKeyUsage, .userPresence], nil) else { return nil }
    do {
      let kem = try SecureEnclave.MLKEM1024.PrivateKey(
        accessControl: access, authenticationContext: authenticationContext)
      let signing = P384.Signing.PrivateKey()
      var raw = signing.rawRepresentation
      defer { raw.resetBytes(in: 0..<raw.count) }
      let envelope = try wrap(raw, key: kem.publicKey, binding: binding, domain: signingDomain)
      var prf = Data()
      if enablePrf {
        var seed = Data(count: 32)
        defer { seed.resetBytes(in: 0..<seed.count) }
        guard seed.withUnsafeMutableBytes({SecRandomCopyBytes(kSecRandomDefault,32,$0.baseAddress!)})
            == errSecSuccess else { return nil }
        prf = try wrap(seed, key: kem.publicKey, binding: binding, domain: prfDomain)
      }
      return ChromiumP384Key(wrappingKey: kem.dataRepresentation,
        publicKey: signing.publicKey.x963Representation,
        wrappedPrivateKey: envelope, wrappedPrfSeed: prf)
    } catch { return nil }
  }
  @objc(signRepresentation:envelope:binding:message:authenticationContext:)
  public static func sign(representation: Data, envelope: Data, binding: Data,
                          message: Data, authenticationContext: LAContext?) -> Data? {
    guard #available(macOS 26.0, *), isSupported() else { return nil }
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
    guard #available(macOS 26.0, *), isSupported() else { return nil }
    return try? unwrap(envelope, representation: representation, binding: binding,
                       domain: prfDomain, length: 32, context: authenticationContext)
  }
}
