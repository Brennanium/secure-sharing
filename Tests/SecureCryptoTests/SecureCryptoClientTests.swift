import CryptoKit
import Foundation
import Testing

@testable import SecureCrypto

@Suite("Secure crypto client")
struct SecureCryptoClientTests {
  private var client: SecureCryptoClient {
    .aesGCM(keyStore: .inMemoryTestValue)
  }

  @Test("Round trips data with the same associated data")
  func roundTrip() throws {
    let clear = Data("secret".utf8)
    let associated = Data("key-name".utf8)

    let cipher = try client.encrypt(clear, associated)

    #expect(cipher != clear)
    #expect(try client.decrypt(cipher, associated) == clear)
  }

  @Test("Rejects different associated data")
  func associatedDataIsAuthenticated() throws {
    let cipher = try client.encrypt(Data("secret".utf8), Data("a".utf8))

    #expect(throws: SecureStorageError.decryptionFailed) {
      try client.decrypt(cipher, Data("b".utf8))
    }
  }

  @Test("Rejects tampered ciphertext")
  func tamperedCiphertext() throws {
    var cipher = try client.encrypt(Data("secret".utf8), Data())
    cipher[cipher.count - 1] ^= 0xFF

    #expect(throws: SecureStorageError.decryptionFailed) {
      try client.decrypt(cipher, Data())
    }
  }

  @Test("Fails with a missing key and does not create one on decrypt")
  func missingKey() throws {
    let created = Locked(false)
    let store = SecureKeyStoreClient(
      id: SecureKeyStoreID(service: "test", account: "missing"),
      loadSymmetricKey: { throw SecureStorageError.keyUnavailable },
      loadOrCreateSymmetricKey: {
        created.value = true
        return SymmetricKey(size: .bits256)
      }
    )
    let crypto = SecureCryptoClient.aesGCM(keyStore: store)

    #expect(throws: SecureStorageError.keyUnavailable) {
      try crypto.decrypt(Data(count: 40), Data())
    }
    #expect(created.value == false)
  }

  @Test("Clients with the same key store identity are equal")
  func identity() {
    let a = SecureCryptoClient.aesGCM(keyStore: .inMemoryTestValue)
    let b = SecureCryptoClient.aesGCM(keyStore: .inMemoryTestValue)

    #expect(a == b)
    #expect(a != SecureCryptoClient.unconfigured)
  }

  @Test("An unconfigured client throws")
  func unconfigured() {
    #expect(throws: SecureStorageError.cryptoNotConfigured) {
      try SecureCryptoClient.unconfigured.encrypt(Data(), Data())
    }
  }
}

private final class Locked<Value>: @unchecked Sendable {
  private let lock = NSLock()
  private var storage: Value

  init(_ value: Value) { storage = value }

  var value: Value {
    get { lock.withLock { storage } }
    set { lock.withLock { storage = newValue } }
  }
}
