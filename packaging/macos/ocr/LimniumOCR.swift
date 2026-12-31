// LimniumOCR.swift — on-device OCR shim for the opt-in search content
// index (#212).
//
// Uses Vision's `VNRecognizeTextRequest` to recognize text in image
// bytes supplied by the caller (scanned PNG/JPEG/TIFF/HEIF/…), fully
// on device: no network, no subprocess, no persisted image data. The
// Rust side (limnium-core/src/ocr/macos.rs) loads this file through
// limnium-core/build.rs (cargo builds) or `Contents/Frameworks/
// LimniumOcr.dylib` (packaged app), then calls it via dlopen() — no
// link-time dependency on Vision or Foundation.
//
// C ABI (all lengths in bytes; 0 = success):
//   int32 limnium_ocr_abi_version()
//   int32 limnium_ocr_available()            1 = Vision text recognition usable
//   int32 limnium_ocr_recognize(image, image_len, out, out_cap, out_len,
//                               err, err_len)
//        image = encoded image bytes (any format Vision can decode)
//        out   = caller buffer receiving UTF-8 recognized text (lines
//                joined with '\n'); out_len is set to the byte count the
//                text needs. When out_cap is too small the function
//                returns 4 without writing text and the caller retries
//                with out_len bytes.
//   Return codes: 0 ok, 1 OCR unavailable, 2 recognition error,
//   3 invalid arguments, 4 output buffer too small (out_len updated),
//   5 image could not be decoded or contains no text? (textless images
//   return 0 with out_len = 0).

import Foundation
import Vision

private func limniumOcrWriteError(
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

private func limniumOcrWriteText(
    _ text: String,
    _ out: UnsafeMutablePointer<UInt8>?,
    _ outCap: Int,
    _ outLen: UnsafeMutablePointer<Int>?
) -> Int32 {
    let bytes = Array(text.utf8)
    outLen?.pointee = bytes.count
    if bytes.isEmpty {
        return 0
    }
    guard let out = out, outCap >= bytes.count else {
        return 4
    }
    for (index, byte) in bytes.enumerated() {
        out[index] = byte
    }
    return 0
}

@_cdecl("limnium_ocr_abi_version")
public func limniumOcrABIVersion() -> Int32 {
    return 1
}

@_cdecl("limnium_ocr_available")
public func limniumOcrAvailable() -> Int32 {
    if #available(macOS 10.15, *) {
        let languages = (try? VNRecognizeTextRequest().supportedRecognitionLanguages()) ?? []
        return languages.isEmpty ? 0 : 1
    }
    return 0
}

@_cdecl("limnium_ocr_recognize")
public func limniumOcrRecognize(
    _ image: UnsafePointer<UInt8>?,
    _ imageLen: Int,
    _ out: UnsafeMutablePointer<UInt8>?,
    _ outCap: Int,
    _ outLen: UnsafeMutablePointer<Int>?,
    _ errOut: UnsafeMutablePointer<CChar>?,
    _ errLen: Int
) -> Int32 {
    guard #available(macOS 10.15, *) else {
        limniumOcrWriteError("Vision text recognition requires macOS 10.15 or later", errOut, errLen)
        return 1
    }
    guard let image = image, imageLen > 0, let outLen = outLen else {
        limniumOcrWriteError("invalid OCR arguments", errOut, errLen)
        return 3
    }
    let data = Data(bytes: image, count: imageLen)
    let request = VNRecognizeTextRequest()
    request.recognitionLevel = .accurate
    request.usesLanguageCorrection = true
    let handler = VNImageRequestHandler(data: data, options: [:])
    do {
        try handler.perform([request])
    } catch {
        limniumOcrWriteError("image OCR failed: \(error)", errOut, errLen)
        return 2
    }
    guard let observations = request.results, !observations.isEmpty else {
        outLen.pointee = 0
        return 0
    }
    // Reading order: top-to-bottom, then left-to-right.
    let sorted = observations.sorted { lhs, rhs in
        let ly = lhs.boundingBox.midY
        let ry = rhs.boundingBox.midY
        if abs(ly - ry) > 0.02 {
            return ly > ry
        }
        return lhs.boundingBox.minX < rhs.boundingBox.minX
    }
    let lines: [String] = sorted.compactMap { observation in
        observation.topCandidates(1).first?.string
    }
    let text = lines.joined(separator: "\n")
    return limniumOcrWriteText(text, out, outCap, outLen)
}
