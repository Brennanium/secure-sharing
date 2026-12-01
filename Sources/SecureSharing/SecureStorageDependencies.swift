@_exported import SecureCrypto
import ConcurrencyExtras
import CryptoKit
import Dependencies
import Foundation
import IssueReporting
import Security
#if os(macOS)
import AppKit
#else
import UIKit
#endif

/// What a `secureAppStorage` key does when its stored value can never be read again.
///
/// By default a key reports the error and refuses to save over the unreadable value, because
/// replacing it silently could hide data loss. An app that prefers to start over, for example
/// after a restore to a new device where the encryption key no longer exists, can opt in with
/// ``discardUnrecoverableValues(onDiscard:)``. Only errors where
/// ``SecureStorageError/isUnrecoverable`` is true cause a discard; a locked Keychain never does.
public struct SecureStorageRecovery: Sendable {
  enum Policy: Sendable {
    case fail
    case discard(onDiscard: (@Sendable (_ key: String, _ error: SecureStorageError) -> Void)?)
  }

  let policy: Policy

  /// Report unrecoverable values and block saves to them. This is the default.
  public static let failOnUnrecoverableValue = Self(policy: .fail)

  /// Remove an unrecoverable value and treat the key as empty, so it can be saved to again.
  ///
  /// - Parameter onDiscard: Called with the unprefixed key and the error that made the value
  ///   unrecoverable, for example to log it. It is called after the value was removed.
  public static func discardUnrecoverableValues(
    onDiscard: (@Sendable (_ key: String, _ error: SecureStorageError) -> Void)? = nil
  ) -> Self {
    Self(policy: .discard(onDiscard: onDiscard))
  }
}

private enum SecureStorageRecoveryKey: DependencyKey {
  static var liveValue: SecureStorageRecovery { .failOnUnrecoverableValue }
  static var testValue: SecureStorageRecovery { .failOnUnrecoverableValue }
}

extension DependencyValues {
  /// How `secureAppStorage` keys handle values that can never be read again.
  ///
  /// Set this in `prepareDependencies` before creating secure keys.
  public var secureAppStorageRecovery: SecureStorageRecovery {
    get { self[SecureStorageRecoveryKey.self] }
    set { self[SecureStorageRecoveryKey.self] = newValue }
  }
}

private enum SecureAppStorageCryptoKey: DependencyKey {
  static var liveValue: SecureCryptoClient {
    if shouldReportUnimplemented {
      reportIssue(
        """
        Secure app storage has no encryption client. Configure \
        'secureAppStorageCrypto' with 'prepareDependencies' before using \
        'secureAppStorage', or provide a per-key 'crypto' override.
        """
      )
    }
    return .unconfigured
  }
  static var testValue: SecureCryptoClient {
    AES.GCM.secureAppStorage(keyStore: .inMemoryTestValue)
  }
}

private enum ProtectedDataDidBecomeAvailableNotificationKey: DependencyKey {
  static var liveValue: Notification.Name {
    #if os(macOS)
    .NSApplicationProtectedDataDidBecomeAvailable
    #else
    UIApplication.protectedDataDidBecomeAvailableNotification
    #endif
  }

  static var testValue: Notification.Name {
    Notification.Name("SecureStorageProtectedDataDidBecomeAvailable")
  }
}

extension DependencyValues {
  /// The default encryption client used by `secureAppStorage` keys.
  ///
  /// Set this in `prepareDependencies` before creating secure keys. In a live app, a missing
  /// client reports an issue and causes loads and saves to fail. See <doc:GettingStarted>.
  public var secureAppStorageCrypto: SecureCryptoClient {
    get { self[SecureAppStorageCryptoKey.self] }
    set { self[SecureAppStorageCryptoKey.self] = newValue }
  }

  /// A notification that prompts active `secureAppStorage` keys to retry loading.
  ///
  /// The live value is posted when protected files become available. It is a retry signal,
  /// not proof that a particular Keychain item is accessible.
  /// Override this dependency in tests to simulate an unlock notification.
  /// See <doc:AvailabilityAndFailures>.
  public var protectedDataDidBecomeAvailableNotification: Notification.Name {
    get { self[ProtectedDataDidBecomeAvailableNotificationKey.self] }
    set { self[ProtectedDataDidBecomeAvailableNotificationKey.self] = newValue }
  }
}
