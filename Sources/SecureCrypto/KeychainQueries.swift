import Foundation
import Security

package func genericPasswordQuery(
  service: String, account: String, accessGroup: String?
) throws -> [String: Any] {
  try validateKeychainConfiguration(
    service: service, account: account, accessGroup: accessGroup)
  var query: [String: Any] = [
    kSecClass as String: kSecClassGenericPassword,
    kSecAttrService as String: service,
    kSecAttrAccount as String: account,
    kSecUseDataProtectionKeychain as String: true,
  ]
  if let accessGroup {
    query[kSecAttrAccessGroup as String] = accessGroup
  }
  return query
}

package func genericPasswordReadQuery(
  service: String, account: String, accessGroup: String?
) throws -> [String: Any] {
  var query = try genericPasswordQuery(
    service: service, account: account, accessGroup: accessGroup)
  query[kSecMatchLimit as String] = kSecMatchLimitOne
  query[kSecReturnData as String] = true
  return query
}

package func genericPasswordAddAttributes(
  service: String, account: String, accessGroup: String?,
  accessibility: SecureKeyStoreAccessibility, data: Data
) throws -> [String: Any] {
  var attributes = try genericPasswordQuery(
    service: service, account: account, accessGroup: accessGroup)
  attributes[kSecAttrAccessible as String] = accessibility.keychainValue
  attributes[kSecValueData as String] = data
  return attributes
}

package func validateKeychainConfiguration(
  service: String, account: String, accessGroup: String?
) throws {
  guard !service.isEmpty else {
    throw SecureStorageError.invalidKeychainConfiguration(field: .service)
  }
  guard !account.isEmpty else {
    throw SecureStorageError.invalidKeychainConfiguration(field: .account)
  }
  if let accessGroup, accessGroup.isEmpty {
    throw SecureStorageError.invalidKeychainConfiguration(field: .accessGroup)
  }
}

package func keychainStorageError(_ status: OSStatus) -> SecureStorageError {
  switch status {
  case errSecInteractionNotAllowed:
    return .keychainInteractionNotAllowed
  case errSecMissingEntitlement:
    return .keychainMissingEntitlement
  default:
    return .keychainFailure(status: status)
  }
}
