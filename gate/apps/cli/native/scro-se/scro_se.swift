// macOS Secure Enclave P-256 signing helper for the scro token forwarder.
// Uses CryptoKit SecureEnclave.P256.Signing.PrivateKey dataRepresentation so
// it works in an ad-hoc unsigned dylib with zero entitlements and zero Touch ID
// prompts (works identically under the root-owned _scro LaunchDaemon).
//
// Build (universal or native):
//   swiftc -O -emit-library -o libscro_se.dylib scro_se.swift

import CryptoKit
import Foundation

// Fixed 26-byte DER SubjectPublicKeyInfo prefix for ECDSA P-256 (prime256v1)
// followed by a 65-byte uncompressed SEC1 point (0x04 || X || Y) = 91 bytes.
private let p256SpkiPrefix: [UInt8] = [
  0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01,
  0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00,
]

private func allocCopy(_ bytes: Data) -> UnsafeMutablePointer<UInt8>? {
  guard !bytes.isEmpty else { return nil }
  let ptr = UnsafeMutablePointer<UInt8>.allocate(capacity: bytes.count)
  bytes.copyBytes(to: ptr, count: bytes.count)
  return ptr
}

private func spkiFromKey(_ key: SecureEnclave.P256.Signing.PrivateKey) -> Data? {
  let x963 = key.publicKey.x963Representation
  guard x963.count == 65, x963[0] == 0x04 else { return nil }
  var out = Data(capacity: p256SpkiPrefix.count + x963.count)
  out.append(contentsOf: p256SpkiPrefix)
  out.append(x963)
  return out
}

@_cdecl("scro_se_available")
public func scro_se_available() -> Int32 {
  return SecureEnclave.isAvailable ? 1 : 0
}

@_cdecl("scro_se_create")
public func scro_se_create(
  _ outBlob: UnsafeMutablePointer<UnsafeMutablePointer<UInt8>?>?,
  _ outBlobLen: UnsafeMutablePointer<Int>?,
  _ outPubSpki: UnsafeMutablePointer<UnsafeMutablePointer<UInt8>?>?,
  _ outPubSpkiLen: UnsafeMutablePointer<Int>?
) -> Int32 {
  guard SecureEnclave.isAvailable,
        let outBlob = outBlob,
        let outBlobLen = outBlobLen,
        let outPubSpki = outPubSpki,
        let outPubSpkiLen = outPubSpkiLen else {
    return -1
  }
  do {
    let key = try SecureEnclave.P256.Signing.PrivateKey()
    let blob = key.dataRepresentation
    guard let spki = spkiFromKey(key) else { return -2 }
    guard let blobPtr = allocCopy(blob) else { return -3 }
    guard let spkiPtr = allocCopy(spki) else {
      blobPtr.deallocate()
      return -3
    }
    outBlob.pointee = blobPtr
    outBlobLen.pointee = blob.count
    outPubSpki.pointee = spkiPtr
    outPubSpkiLen.pointee = spki.count
    return 0
  } catch {
    return -4
  }
}

@_cdecl("scro_se_pubkey_spki")
public func scro_se_pubkey_spki(
  _ blobPtr: UnsafePointer<UInt8>?,
  _ blobLen: Int,
  _ outPubSpki: UnsafeMutablePointer<UnsafeMutablePointer<UInt8>?>?,
  _ outPubSpkiLen: UnsafeMutablePointer<Int>?
) -> Int32 {
  guard SecureEnclave.isAvailable,
        let blobPtr = blobPtr,
        blobLen > 0,
        let outPubSpki = outPubSpki,
        let outPubSpkiLen = outPubSpkiLen else {
    return -1
  }
  let blob = Data(bytes: blobPtr, count: blobLen)
  do {
    let key = try SecureEnclave.P256.Signing.PrivateKey(dataRepresentation: blob)
    guard let spki = spkiFromKey(key), let spkiPtr = allocCopy(spki) else { return -2 }
    outPubSpki.pointee = spkiPtr
    outPubSpkiLen.pointee = spki.count
    return 0
  } catch {
    return -3
  }
}

@_cdecl("scro_se_sign")
public func scro_se_sign(
  _ blobPtr: UnsafePointer<UInt8>?,
  _ blobLen: Int,
  _ msgPtr: UnsafePointer<UInt8>?,
  _ msgLen: Int,
  _ outSig: UnsafeMutablePointer<UInt8>?,
  _ outSigCap: Int
) -> Int32 {
  guard SecureEnclave.isAvailable,
        let blobPtr = blobPtr,
        blobLen > 0,
        let msgPtr = msgPtr,
        msgLen >= 0,
        let outSig = outSig,
        outSigCap >= 64 else {
    return -1
  }
  let blob = Data(bytes: blobPtr, count: blobLen)
  let msg = Data(bytes: msgPtr, count: msgLen)
  do {
    let key = try SecureEnclave.P256.Signing.PrivateKey(dataRepresentation: blob)
    let sig = try key.signature(for: msg)
    let raw = sig.rawRepresentation
    guard raw.count == 64 else { return -2 }
    raw.copyBytes(to: outSig, count: 64)
    return 0
  } catch {
    return -3
  }
}

@_cdecl("scro_se_free")
public func scro_se_free(_ ptr: UnsafeMutablePointer<UInt8>?) {
  ptr?.deallocate()
}
