// Copyright 2026 The Chromium Authors
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

import CryptoKit
import Foundation
import LocalAuthentication
import Security

@objcMembers public final class ChromiumMldsaKey: NSObject {
  public let representation: Data
  public let publicKey: Data
  public let prfKeyRepresentation: Data
  public let wrappedPrfSeed: Data

  init(representation: Data, publicKey: Data,
       prfKeyRepresentation: Data = Data(), wrappedPrfSeed: Data = Data()) {
    self.representation = representation
    self.publicKey = publicKey
    self.prfKeyRepresentation = prfKeyRepresentation
    self.wrappedPrfSeed = wrappedPrfSeed
  }
}

// The C++ backend persists opaque key representations in a device-only,
// UV-protected Keychain secret. No software signing fallback exists.
@objc public final class ChromiumSecureEnclaveMldsa: NSObject {
  @objc(supportsAlgorithm:)
  public static func supportsAlgorithm(_ algorithm: Int32) -> Bool {
    if #available(macOS 26.0, *) {
      return (algorithm == -49 || algorithm == -50) && SecureEnclave.isAvailable
    }
    return false
  }

  @objc(generateAlgorithm:enablePrf:binding:authenticationContext:)
  public static func generate(algorithm: Int32, enablePrf: Bool, binding: Data,
                             authenticationContext: LAContext?)
    -> ChromiumMldsaKey?
  {
    guard #available(macOS 26.0, *), supportsAlgorithm(algorithm),
      let access = SecAccessControlCreateWithFlags(
        nil, kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
        [.privateKeyUsage, .userPresence], nil)
    else { return nil }
    do {
      var prfKeyRepresentation = Data()
      var wrappedPrfSeed = Data()
      if enablePrf {
        let kem = try SecureEnclave.MLKEM1024.PrivateKey(
          accessControl: access, authenticationContext: authenticationContext)
        var seed = Data(count: 32)
        guard seed.withUnsafeMutableBytes({
          SecRandomCopyBytes(kSecRandomDefault, 32, $0.baseAddress!)
        }) == errSecSuccess else { return nil }
        defer { seed.resetBytes(in: 0..<seed.count) }
        wrappedPrfSeed = try wrapSeed(seed, publicKey: kem.publicKey, binding: binding)
        prfKeyRepresentation = kem.dataRepresentation
      }
      switch algorithm {
      case -49:
        let key = try SecureEnclave.MLDSA65.PrivateKey(
          accessControl: access, authenticationContext: authenticationContext)
        return ChromiumMldsaKey(
          representation: key.dataRepresentation, publicKey: key.publicKey.rawRepresentation,
          prfKeyRepresentation: prfKeyRepresentation, wrappedPrfSeed: wrappedPrfSeed)
      case -50:
        let key = try SecureEnclave.MLDSA87.PrivateKey(
          accessControl: access, authenticationContext: authenticationContext)
        return ChromiumMldsaKey(
          representation: key.dataRepresentation, publicKey: key.publicKey.rawRepresentation,
          prfKeyRepresentation: prfKeyRepresentation, wrappedPrfSeed: wrappedPrfSeed)
      default:
        return nil
      }
    } catch {
      return nil
    }
  }

  // The envelope is ML-KEM-1024 ciphertext (1568 bytes) followed by the
  // AES-GCM combined nonce/ciphertext/tag. Bind it to profile, RP and credential.
  @available(macOS 26.0, *)
  static func wrapSeed(_ seed: Data, publicKey: MLKEM1024.PublicKey, binding: Data) throws -> Data {
    let encapsulation = try publicKey.encapsulate()
    let key = wrappingKey(encapsulation.sharedSecret, binding: binding)
    let sealed = try AES.GCM.seal(seed, using: key, authenticating: binding)
    return encapsulation.encapsulated + sealed.combined!
  }

  static func wrappingKey(_ secret: SymmetricKey, binding: Data) -> SymmetricKey {
    return HKDF<SHA256>.deriveKey(
      inputKeyMaterial: secret, salt: Data(),
      info: Data("Chromium WebAuthn PRF ML-KEM-1024 v1\0".utf8) + binding,
      outputByteCount: 32)
  }

  @objc(unwrapPrfRepresentation:envelope:binding:authenticationContext:)
  public static func unwrapPrf(representation: Data, envelope: Data, binding: Data,
                               authenticationContext: LAContext?) -> Data? {
    guard #available(macOS 26.0, *), SecureEnclave.isAvailable,
          envelope.count == 1568 + 12 + 32 + 16 else { return nil }
    do {
      let key = try SecureEnclave.MLKEM1024.PrivateKey(
        dataRepresentation: representation, authenticationContext: authenticationContext)
      let secret = try key.decapsulate(envelope.prefix(1568))
      let box = try AES.GCM.SealedBox(combined: envelope.dropFirst(1568))
      return try AES.GCM.open(box, using: wrappingKey(secret, binding: binding),
                              authenticating: binding)
    } catch { return nil }
  }

  @objc(signAlgorithm:representation:message:authenticationContext:)
  public static func sign(
    algorithm: Int32, representation: Data, message: Data,
    authenticationContext: LAContext?
  ) -> Data? {
    guard #available(macOS 26.0, *), supportsAlgorithm(algorithm) else { return nil }
    do {
      // COSE ML-DSA uses pure ML-DSA with an empty context. Sign the complete
      // WebAuthn message, without an additional application-level prehash.
      switch algorithm {
      case -49:
        let key = try SecureEnclave.MLDSA65.PrivateKey(
          dataRepresentation: representation, authenticationContext: authenticationContext)
        return try key.signature(for: message, context: Data())
      case -50:
        let key = try SecureEnclave.MLDSA87.PrivateKey(
          dataRepresentation: representation, authenticationContext: authenticationContext)
        return try key.signature(for: message, context: Data())
      default:
        return nil
      }
    } catch {
      return nil
    }
  }
}
