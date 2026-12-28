//
//  MachOEntitlementsPatcher.swift
//  SideStore
//
//  Injects entitlement keys into an app binary's code signature so SideSign
//  will keep them when resigning. The subsequent resign rebuilds a valid signature.
//

import Foundation
import CodeSignKit

enum MachOEntitlementsPatcher {
    private static let fatMagic: UInt32 = 0xcafebabe
    private static let fatCigam: UInt32 = 0xbebafeca
    private static let fatMagic64: UInt32 = 0xcafebabf
    private static let fatCigam64: UInt32 = 0xbfbafeca

    private static let mhMagic: UInt32 = 0xfeedface
    private static let mhCigam: UInt32 = 0xcefaedfe
    private static let mhMagic64: UInt32 = 0xfeedfacf
    private static let mhCigam64: UInt32 = 0xcffaedfe

    private static let lcCodeSignature: UInt32 = 0x1d
    private static let lcSegment: UInt32 = 0x01
    private static let lcSegment64: UInt32 = 0x19

    private static let superBlobMagic: UInt32 = 0xfade0cc0
    private static let entitlementsMagic: UInt32 = 0xfade7172
    private static let csslotEntitlements: UInt32 = 5

    static func injectBooleanEntitlement(_ key: String, intoAppBundleAt bundleURL: URL) {
        guard let executableURL = executableURL(for: bundleURL) else {
            debugLog("[MachOEntitlementsPatcher] No executable found in \(bundleURL.lastPathComponent)")
            return
        }

        do {
            try injectBooleanEntitlement(key, intoBinaryAt: executableURL)
        } catch {
            debugLog("[MachOEntitlementsPatcher] Failed to inject \(key) into \(executableURL.lastPathComponent): \(error)")
        }
    }

    static func injectBooleanEntitlement(_ key: String, intoBinaryAt binaryURL: URL) throws {
        var fileData = try Data(contentsOf: binaryURL)
        let slices = try sliceRanges(in: fileData)

        for slice in slices.reversed() {
            try patchSlice(&fileData, sliceOffset: slice.offset, sliceSize: slice.size, entitlementKey: key)
        }

        try fileData.write(to: binaryURL, options: .atomic)
    }

    private static func executableURL(for bundleURL: URL) -> URL? {
        if let found = MachOParser.findExecutable(at: bundleURL) {
            return found
        }
        let infoPlist = bundleURL.appendingPathComponent("Info.plist")
        guard let info = NSDictionary(contentsOf: infoPlist),
              let name = info["CFBundleExecutable"] as? String else {
            return nil
        }
        let url = bundleURL.appendingPathComponent(name)
        return FileManager.default.fileExists(atPath: url.path) ? url : nil
    }

    private static func sliceRanges(in data: Data) throws -> [(offset: Int, size: Int)] {
        guard data.count >= 8 else { throw PatchError.invalidMachO }
        let magic = data.readUInt32LE(at: 0)

        if magic == fatMagic || magic == fatCigam || magic == fatMagic64 || magic == fatCigam64 {
            let swap = (magic == fatCigam || magic == fatCigam64)
            let is64 = (magic == fatMagic64 || magic == fatCigam64)
            let count = Int(data.readUInt32(at: 4, swap: swap))
            let headerSize = is64 ? 32 : 20
            var slices: [(Int, Int)] = []
            for i in 0..<count {
                let header = 8 + i * headerSize
                let offset: Int
                let size: Int
                if is64 {
                    offset = Int(data.readUInt64(at: header + 8, swap: swap))
                    size = Int(data.readUInt64(at: header + 16, swap: swap))
                } else {
                    offset = Int(data.readUInt32(at: header + 8, swap: swap))
                    size = Int(data.readUInt32(at: header + 12, swap: swap))
                }
                guard offset >= 0, size > 0, offset + size <= data.count else { throw PatchError.invalidMachO }
                slices.append((offset, size))
            }
            return slices
        }

        return [(0, data.count)]
    }

    private static func patchSlice(_ fileData: inout Data, sliceOffset: Int, sliceSize: Int, entitlementKey: String) throws {
        guard sliceOffset + 28 <= fileData.count else { throw PatchError.invalidMachO }
        let magic = fileData.readUInt32LE(at: sliceOffset)
        let swap = (magic == mhCigam || magic == mhCigam64)
        let is64 = (magic == mhMagic64 || magic == mhCigam64)
        guard magic == mhMagic || magic == mhCigam || magic == mhMagic64 || magic == mhCigam64 else {
            throw PatchError.invalidMachO
        }

        let ncmds = Int(fileData.readUInt32(at: sliceOffset + 16, swap: swap))
        let headerSize = is64 ? 32 : 28
        var cmdOffset = sliceOffset + headerSize
        var signatureCmdOffset: Int?

        for _ in 0..<ncmds {
            guard cmdOffset + 8 <= sliceOffset + sliceSize else { throw PatchError.invalidMachO }
            let cmd = fileData.readUInt32(at: cmdOffset, swap: swap)
            let cmdsize = Int(fileData.readUInt32(at: cmdOffset + 4, swap: swap))
            if cmd == lcCodeSignature {
                signatureCmdOffset = cmdOffset
                break
            }
            cmdOffset += cmdsize
        }

        var entitlements = currentEntitlements(fileData: fileData, sliceOffset: sliceOffset, sliceSize: sliceSize)
        entitlements[entitlementKey] = true

        let xmlData = try PropertyListSerialization.data(fromPropertyList: entitlements, format: .xml, options: 0)
        guard var xml = String(data: xmlData, encoding: .utf8) else { throw PatchError.invalidEntitlements }
        if !xml.hasSuffix("\n") { xml.append("\n") }
        let xmlBytes = Data(xml.utf8)

        var entitlementsBlob = Data()
        entitlementsBlob.appendUInt32BE(entitlementsMagic)
        entitlementsBlob.appendUInt32BE(UInt32(8 + xmlBytes.count))
        entitlementsBlob.append(xmlBytes)

        if let signatureCmdOffset {
            try replaceEntitlementsBlob(
                &fileData,
                sliceOffset: sliceOffset,
                sliceSize: sliceSize,
                signatureCmdOffset: signatureCmdOffset,
                swap: swap,
                is64: is64,
                entitlementsBlob: entitlementsBlob
            )
        } else {
            debugLog("[MachOEntitlementsPatcher] Binary has no code signature; skipping entitlement injection.")
        }
    }

    private static func currentEntitlements(fileData: Data, sliceOffset: Int, sliceSize: Int) -> [String: Any] {
        let slice = fileData.subdata(in: sliceOffset..<(sliceOffset + sliceSize))
        let tempURL = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        do {
            try slice.write(to: tempURL)
            defer { try? FileManager.default.removeItem(at: tempURL) }
            let xml = try MachOParser.entitlements(at: tempURL)
            guard let data = xml.data(using: .utf8),
                  let plist = try PropertyListSerialization.propertyList(from: data, options: [], format: nil) as? [String: Any] else {
                return [:]
            }
            return plist
        } catch {
            return [:]
        }
    }

    private static func replaceEntitlementsBlob(
        _ fileData: inout Data,
        sliceOffset: Int,
        sliceSize: Int,
        signatureCmdOffset: Int,
        swap: Bool,
        is64: Bool,
        entitlementsBlob: Data
    ) throws {
        let dataoff = Int(fileData.readUInt32(at: signatureCmdOffset + 8, swap: swap))
        let datasize = Int(fileData.readUInt32(at: signatureCmdOffset + 12, swap: swap))
        let absSigOffset = sliceOffset + dataoff
        guard absSigOffset + datasize <= fileData.count else { throw PatchError.invalidMachO }

        let signature = fileData.subdata(in: absSigOffset..<(absSigOffset + datasize))
        let rebuilt = try rebuildSuperBlob(signature, entitlementsBlob: entitlementsBlob)

        if rebuilt.count <= datasize {
            fileData.replaceSubrange(absSigOffset..<(absSigOffset + rebuilt.count), with: rebuilt)
            if rebuilt.count < datasize {
                let padding = Data(count: datasize - rebuilt.count)
                fileData.replaceSubrange((absSigOffset + rebuilt.count)..<(absSigOffset + datasize), with: padding)
            }
            return
        }

        // Expand only when the signature sits at the end of this slice and the slice is at the end of the file.
        let signatureAtSliceEnd = (dataoff + datasize) == sliceSize
        let sliceAtFileEnd = (sliceOffset + sliceSize) == fileData.count
        guard signatureAtSliceEnd && sliceAtFileEnd else {
            debugLog("[MachOEntitlementsPatcher] Not enough signature padding to inject entitlement; SideSign will keep the original app entitlements.")
            return
        }

        let extra = rebuilt.count - datasize
        fileData.replaceSubrange(absSigOffset..<(absSigOffset + datasize), with: rebuilt)
        fileData.writeUInt32(UInt32(rebuilt.count), at: signatureCmdOffset + 12, swap: swap)
        updateLinkeditSize(&fileData, sliceOffset: sliceOffset, swap: swap, is64: is64, extra: extra)
        updateFatSliceSizeIfNeeded(&fileData, sliceOffset: sliceOffset, newSliceSize: sliceSize + extra)
    }

    private static func rebuildSuperBlob(_ signature: Data, entitlementsBlob: Data) throws -> Data {
        guard signature.count >= 12 else { throw PatchError.invalidMachO }
        guard signature.readUInt32BE(at: 0) == superBlobMagic else { throw PatchError.invalidMachO }

        let count = Int(signature.readUInt32BE(at: 8))
        var slots: [(type: UInt32, blob: Data)] = []
        var replaced = false

        for i in 0..<count {
            let indexOffset = 12 + i * 8
            guard indexOffset + 8 <= signature.count else { throw PatchError.invalidMachO }
            let type = signature.readUInt32BE(at: indexOffset)
            let blobOffset = Int(signature.readUInt32BE(at: indexOffset + 4))
            guard blobOffset + 8 <= signature.count else { throw PatchError.invalidMachO }
            let length = Int(signature.readUInt32BE(at: blobOffset + 4))
            guard blobOffset + length <= signature.count else { throw PatchError.invalidMachO }
            if type == csslotEntitlements {
                slots.append((type, entitlementsBlob))
                replaced = true
            } else {
                slots.append((type, signature.subdata(in: blobOffset..<(blobOffset + length))))
            }
        }

        if !replaced {
            slots.append((csslotEntitlements, entitlementsBlob))
        }

        let headerSize = 12 + slots.count * 8
        var cursor = headerSize
        var blobs = Data()
        var index = Data()
        for slot in slots {
            index.appendUInt32BE(slot.type)
            index.appendUInt32BE(UInt32(cursor))
            blobs.append(slot.blob)
            cursor += slot.blob.count
        }

        var superBlob = Data()
        superBlob.appendUInt32BE(superBlobMagic)
        superBlob.appendUInt32BE(UInt32(headerSize + blobs.count))
        superBlob.appendUInt32BE(UInt32(slots.count))
        superBlob.append(index)
        superBlob.append(blobs)
        return superBlob
    }

    private static func updateLinkeditSize(_ fileData: inout Data, sliceOffset: Int, swap: Bool, is64: Bool, extra: Int) {
        let ncmds = Int(fileData.readUInt32(at: sliceOffset + 16, swap: swap))
        let headerSize = is64 ? 32 : 28
        var cmdOffset = sliceOffset + headerSize
        for _ in 0..<ncmds {
            let cmd = fileData.readUInt32(at: cmdOffset, swap: swap)
            let cmdsize = Int(fileData.readUInt32(at: cmdOffset + 4, swap: swap))
            if cmd == lcSegment || cmd == lcSegment64 {
                let nameData = fileData.subdata(in: (cmdOffset + 8)..<(cmdOffset + 24))
                let name = String(data: nameData.prefix(while: { $0 != 0 }), encoding: .utf8) ?? ""
                if name == "__LINKEDIT" {
                    if cmd == lcSegment64 {
                        let vmsize = fileData.readUInt64(at: cmdOffset + 32, swap: swap) + UInt64(extra)
                        let filesize = fileData.readUInt64(at: cmdOffset + 48, swap: swap) + UInt64(extra)
                        fileData.writeUInt64(vmsize, at: cmdOffset + 32, swap: swap)
                        fileData.writeUInt64(filesize, at: cmdOffset + 48, swap: swap)
                    } else {
                        let vmsize = fileData.readUInt32(at: cmdOffset + 28, swap: swap) + UInt32(extra)
                        let filesize = fileData.readUInt32(at: cmdOffset + 36, swap: swap) + UInt32(extra)
                        fileData.writeUInt32(vmsize, at: cmdOffset + 28, swap: swap)
                        fileData.writeUInt32(filesize, at: cmdOffset + 36, swap: swap)
                    }
                    return
                }
            }
            cmdOffset += cmdsize
        }
    }

    private static func updateFatSliceSizeIfNeeded(_ fileData: inout Data, sliceOffset: Int, newSliceSize: Int) {
        guard fileData.count >= 8 else { return }
        let magic = fileData.readUInt32LE(at: 0)
        guard magic == fatMagic || magic == fatCigam || magic == fatMagic64 || magic == fatCigam64 else { return }
        let swap = (magic == fatCigam || magic == fatCigam64)
        let is64 = (magic == fatMagic64 || magic == fatCigam64)
        let count = Int(fileData.readUInt32(at: 4, swap: swap))
        let headerSize = is64 ? 32 : 20
        for i in 0..<count {
            let header = 8 + i * headerSize
            let offset = is64 ? Int(fileData.readUInt64(at: header + 8, swap: swap)) : Int(fileData.readUInt32(at: header + 8, swap: swap))
            if offset == sliceOffset {
                if is64 {
                    fileData.writeUInt64(UInt64(newSliceSize), at: header + 16, swap: swap)
                } else {
                    fileData.writeUInt32(UInt32(newSliceSize), at: header + 12, swap: swap)
                }
                return
            }
        }
    }

    enum PatchError: Error {
        case invalidMachO
        case invalidEntitlements
    }
}

private extension Data {
    func readUInt32LE(at offset: Int) -> UInt32 {
        readUInt32(at: offset, swap: false)
    }

    func readUInt32BE(at offset: Int) -> UInt32 {
        UInt32(bigEndian: readUInt32(at: offset, swap: false))
    }

    func readUInt32(at offset: Int, swap: Bool) -> UInt32 {
        let value = self.subdata(in: offset..<(offset + 4)).withUnsafeBytes { $0.loadUnaligned(as: UInt32.self) }
        return swap ? value.byteSwapped : value
    }

    func readUInt64(at offset: Int, swap: Bool) -> UInt64 {
        let value = self.subdata(in: offset..<(offset + 8)).withUnsafeBytes { $0.loadUnaligned(as: UInt64.self) }
        return swap ? value.byteSwapped : value
    }

    mutating func writeUInt32(_ value: UInt32, at offset: Int, swap: Bool) {
        var encoded = swap ? value.byteSwapped : value
        Swift.withUnsafeBytes(of: &encoded) { buffer in
            replaceSubrange(offset..<(offset + 4), with: buffer)
        }
    }

    mutating func writeUInt64(_ value: UInt64, at offset: Int, swap: Bool) {
        var encoded = swap ? value.byteSwapped : value
        Swift.withUnsafeBytes(of: &encoded) { buffer in
            replaceSubrange(offset..<(offset + 8), with: buffer)
        }
    }

    mutating func appendUInt32BE(_ value: UInt32) {
        var encoded = value.bigEndian
        Swift.withUnsafeBytes(of: &encoded) { append(contentsOf: $0) }
    }
}
