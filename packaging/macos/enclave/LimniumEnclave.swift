// LimniumEnclave.swift — Secure Enclave P-256 key-agreement shim for
// Limnium hardware key custody (#204).
//
// CryptoKit's SecureEnclave.P256.KeyAgreement owns the non-exportable
// P-256 key: the opaque `dataRepresentation` is bound to this device's
// Secure Enclave (it cannot be used on another device and the raw
// private key never leaves the enclave). The Rust side
// (limnium-core/src/keycustody/macos.rs) loads this file through
// limnium-core/build.rs (cargo builds) or is compiled into
// Contents/Frameworks/LimniumEnclave.dylib by scripts/package-macos-app.sh
// (packaged app), then calls it via dlopen() — no link-time dependency
// on CryptoKit or Security.framework.
//
// C ABI (all lengths in bytes; 0 = success):
//   int32 limnium_enclave_abi_version()
//   int32 limnium_enclave_available()           1 = Secure Enclave usable
//   int32 limnium_enclave_create(blob, blob_cap, blob_len_out,
//                                pub, pub_cap, err, err_len)
//        blob = opaque dataRepresentation (284 bytes today),
//        pub  = 65-byte uncompressed SEC1 P-256 public key (0x04 || x || y)
//   int32 limnium_enclave_ecdh(blob, blob_len, peer, peer_len,
//                              shared_out, err, err_len)
//        pinned blob + 65-byte peer SEC1 point -> 32-byte big-endian Z.x
//   Return codes: 0 ok, 1 Secure Enclave unavailable, 2 backend error,
//   3 invalid arguments, 4 blob buffer too small (blob_len_out updated).

import CryptoKit
import Foundation

private func limniumWriteError(
    _ message: String,
    _ out: UnsafeMutablePointer<CChar>?,
    _ length: Int
) {
    guard let out = out, length > 0 else { return }
    let utf8 = Array(message.utf8.prefix(length - 1))
    for (index, byte) in utf8.enumerated() {
        out[index] = CChar(bitPattern: byte)
    }
    out[utf8.count] = 0
}

@_cdecl("limnium_enclave_abi_version")
public func limniumEnclaveABIVersion() -> Int32 {
    return 1
}

@_cdecl("limnium_enclave_available")
public func limniumEnclaveAvailable() -> Int32 {
    return SecureEnclave.isAvailable ? 1 : 0
}

@_cdecl("limnium_enclave_create")
public func limniumEnclaveCreate(
    _ blobOut: UnsafeMutablePointer<UInt8>?,
    _ blobCap: Int,
    _ blobLenOut: UnsafeMutablePointer<Int>?,
    _ pubOut: UnsafeMutablePointer<UInt8>?,
    _ pubCap: Int,
    _ errOut: UnsafeMutablePointer<CChar>?,
    _ errLen: Int
) -> Int32 {
    guard SecureEnclave.isAvailable else {
        limniumWriteError("Secure Enclave is not available on this device", errOut, errLen)
        return 1
    }
    guard let blobOut = blobOut, let blobLenOut = blobLenOut, blobCap > 0,
          let pubOut = pubOut, pubCap >= 65 else {
        limniumWriteError("invalid output buffers", errOut, errLen)
        return 3
    }
    do {
        let key = try SecureEnclave.P256.KeyAgreement.PrivateKey()
        let publicKey = key.publicKey.rawRepresentation
        guard publicKey.count == 64 else {
            limniumWriteError("unexpected P-256 public key length \(publicKey.count)", errOut, errLen)
            return 2
        }
        let representation = key.dataRepresentation
        blobLenOut.pointee = representation.count
        guard representation.count <= blobCap else {
            limniumWriteError("Secure Enclave key blob exceeds caller buffer", errOut, errLen)
            return 4
        }
        representation.copyBytes(to: blobOut, count: representation.count)
        pubOut[0] = 0x04
        publicKey.withUnsafeBytes { raw in
            pubOut.advanced(by: 1).update(
                from: raw.bindMemory(to: UInt8.self).baseAddress!,
                count: 64
            )
        }
        return 0
    } catch {
        limniumWriteError("Secure Enclave key creation failed: \(error)", errOut, errLen)
        return 2
    }
}

@_cdecl("limnium_enclave_ecdh")
public func limniumEnclaveECDH(
    _ blob: UnsafePointer<UInt8>?,
    _ blobLen: Int,
    _ peer: UnsafePointer<UInt8>?,
    _ peerLen: Int,
    _ sharedOut: UnsafeMutablePointer<UInt8>?,
    _ errOut: UnsafeMutablePointer<CChar>?,
    _ errLen: Int
) -> Int32 {
    guard SecureEnclave.isAvailable else {
        limniumWriteError("Secure Enclave is not available on this device", errOut, errLen)
        return 1
    }
    guard let blob = blob, blobLen > 0,
          let peer = peer, peerLen == 65, peer[0] == 0x04,
          let sharedOut = sharedOut else {
        limniumWriteError("invalid Secure Enclave ECDH arguments", errOut, errLen)
        return 3
    }
    do {
        let representation = Data(bytes: blob, count: blobLen)
        let key = try SecureEnclave.P256.KeyAgreement.PrivateKey(
            dataRepresentation: representation
        )
        let peerData = Data(bytes: peer, count: peerLen)
        let peerKey = try P256.KeyAgreement.PublicKey(x963Representation: peerData)
        let shared = try key.sharedSecretFromKeyAgreement(with: peerKey)
        shared.withUnsafeBytes { raw in
            sharedOut.update(
                from: raw.bindMemory(to: UInt8.self).baseAddress!,
                count: 32
            )
        }
        return 0
    } catch {
        limniumWriteError("Secure Enclave ECDH failed: \(error)", errOut, errLen)
        return 2
    }
}
