import Foundation
import Darwin

// A batch-wide XOR permutation preserves address equality and prefix relationships.
// Only bits inside EVERY observed network mask may change, preserving host positions.
// This is structural pseudonymization, not cryptographic anonymization.
struct AddressSelection: Equatable {
    var privateIPv4 = true
    var otherIPv4 = true
    var ipv6 = true
    var all: Bool { privateIPv4 && otherIPv4 && ipv6 }
    func includes(_ bytes: [UInt8]) -> Bool {
        if bytes.count == 16 { return ipv6 }
        let isPrivate = bytes[0] == 10 || (bytes[0] == 172 && (16...31).contains(bytes[1])) || (bytes[0] == 192 && bytes[1] == 168)
        return isPrivate ? privateIPv4 : otherIPv4
    }
}

final class AddressScheme {
    struct Token {
        let range: NSRange
        let value: String
        let bytes: [UInt8]
        var marked = false
        var replacementRange: NSRange { marked ? NSRange(location:range.location - 1,length:range.length + 1) : range }
        var mask = false
        var wildcard = false
    }
    static let pattern = #"(?i)(?<![\w.:])(?:(?:[0-9a-f]{0,4}:){2,8}(?:[0-9]{1,3}\.){3}[0-9]{1,3}|(?:[0-9]{1,3}\.){3}[0-9]{1,3}|(?:[0-9a-f]{0,4}:){2,8}[0-9a-f:]{0,4})(?![\w.:])"#
    private static let tokenRegex = try! NSRegularExpression(pattern:pattern)
    var key4: UInt32 = 0
    var key6 = [UInt8](repeating:0,count:16)
    var has4 = false, has6 = false
    var warning: String {
        var parts: [String] = []
        if has4 && key4 == 0 { parts.append("IPv4 constraints require label replacements") }
        if has6 && key6.allSatisfy({ $0 == 0 }) { parts.append("IPv6 constraints require label replacements") }
        return parts.joined(separator:" · ")
    }
    static func bytes(_ value: String) -> [UInt8]? {
        let family = value.contains(":") ? AF_INET6 : AF_INET
        var buffer = [UInt8](repeating:0,count:family == AF_INET ? 4 : 16)
        let valid = value.withCString { pointer in buffer.withUnsafeMutableBytes { inet_pton(family,pointer,$0.baseAddress!) } }
        return valid == 1 ? buffer : nil
    }
    static func string(_ bytes: [UInt8]) -> String {
        var output = [CChar](repeating:0,count:Int(INET6_ADDRSTRLEN))
        _ = bytes.withUnsafeBytes { inet_ntop(bytes.count == 4 ? AF_INET : AF_INET6,$0.baseAddress!,&output,socklen_t(output.count)) }
        return String(cString:output)
    }
    static func number(_ bytes: [UInt8]) -> UInt32 { bytes.reduce(UInt32(0)) { ($0 << 8) | UInt32($1) } }
    static func octets(_ number: UInt32) -> [UInt8] { [24,16,8,0].map { UInt8((number >> $0) & 255) } }
    static func mask(_ prefix: Int) -> UInt32 { prefix == 0 ? 0 : UInt32.max << (32 - prefix) }
    static func contiguous(_ number: UInt32) -> Bool { let inverse = ~number; return inverse & (inverse &+ 1) == 0 }
    static func special(_ b: [UInt8]) -> Bool {
        if b.count == 4 { return b[0] == 0 || b[0] == 127 || b[0] >= 224 || (b[0] == 169 && b[1] == 254) }
        return b[0] == 255 || (b[0] == 254 && b[1] & 0xc0 == 0x80) || b.dropLast().allSatisfy { $0 == 0 } && b.last! <= 1
    }
    static func tokens(_ line: String) -> [Token] {
        let regex = tokenRegex
        let ns = line as NSString
        var result: [Token] = regex.matches(in:line,range:NSRange(location:0,length:ns.length)).compactMap { match in
            let value = ns.substring(with:match.range)
            guard let data = bytes(value) else { return nil }
            return Token(range:match.range,value:value,bytes:data,marked:match.range.location > 0 && ns.substring(with:NSRange(location:match.range.location - 1,length:1)) == "*")
        }
        let lower = line.lowercased()
        let acl = lower.contains("access-list") || lower.trimmingCharacters(in:.whitespaces).hasPrefix("permit ") || lower.trimmingCharacters(in:.whitespaces).hasPrefix("deny ")
        let addressList = lower.contains("name-server") || lower.contains("dns-server")
        for index in result.indices where result[index].bytes.count == 4 {
            var end = result[index].replacementRange.location
            while end > 0, ns.character(at:end - 1) == 32 || ns.character(at:end - 1) == 9 { end -= 1 }
            if end < result[index].replacementRange.location {
                var start = end
                while start > 0, end - start < 14 {
                    let unit = ns.character(at:start - 1)
                    if !(unit == 45 || (65...90).contains(unit) || (97...122).contains(unit)) { break }
                    start -= 1
                }
                let keyword = ns.substring(with:NSRange(location:start,length:end - start)).lowercased()
                if ["netmask","wildcard-mask","subnet-mask"].contains(keyword) {
                    result[index].mask = true
                    result[index].wildcard = keyword == "wildcard-mask"
                    continue
                }
            }
            guard index > 0, !addressList, !result[index-1].mask, result[index-1].bytes.count == 4 else { continue }
            let gap = NSRange(location:NSMaxRange(result[index-1].range),length:result[index].replacementRange.location - NSMaxRange(result[index-1].range))
            guard ns.substring(with:gap).trimmingCharacters(in:.whitespaces).isEmpty else { continue }
            let n = number(result[index].bytes)
            if contiguous(n) || contiguous(~n) || acl { result[index].mask = true; result[index].wildcard = acl || !contiguous(n) }
        }
        return result
    }
    init(_ configs: [String], cancelled: () -> Bool = { false }) {
        var allowed4 = UInt32.max
        var allowed6 = [UInt8](repeating:255,count:16)
        // Only the IPv4 high bytes and the IPv6 ::/16 class affect candidate safety.
        var firstOctets = Set<UInt8>()
        var firstPairs = Set<UInt16>()
        var lowIPv6 = Set<[UInt8]>()
        var ipv6LabelOnly = false
        var found4 = false, found6 = false
        for config in configs {
            for line in config.components(separatedBy:.newlines) {
                if cancelled() { return }
                let tokens = Self.tokens(line)
                let ns = line as NSString
                for token in tokens {
                    if token.mask {
                        let raw = Self.number(token.bytes)
                        // Command context distinguishes ACL wildcards from identically spelled netmasks.
                        let mask = token.wildcard ? ~raw : raw
                        if mask != 0 { allowed4 &= mask; found4 = true }
                        continue
                    }
                    if Self.special(token.bytes) { continue }
                    if token.bytes.count == 4 {
                        has4 = true
                        firstOctets.insert(token.bytes[0])
                        firstPairs.insert(UInt16(token.bytes[0]) << 8 | UInt16(token.bytes[1]))
                    } else {
                        has6 = true
                        if !ipv6LabelOnly, token.bytes[0] == 0, token.bytes[1] == 0 {
                            var pair = token.bytes
                            pair[15] &= 0xfe
                            lowIPv6.insert(pair)
                            if lowIPv6.count > 65_536 { ipv6LabelOnly = true; lowIPv6.removeAll() }
                        }
                    }
                    let offset = NSMaxRange(token.range)
                    let suffix = ns.substring(with:NSRange(location:offset,length:min(4,ns.length - offset)))
                    if let match = suffix.range(of:#"^/\d{1,3}"#,options:.regularExpression), let prefix = Int(suffix[match].dropFirst()), prefix > 0 {
                        if token.bytes.count == 4 && prefix <= 32 { allowed4 &= Self.mask(prefix); found4 = true }
                        if token.bytes.count == 16 && prefix <= 128 {
                            for i in 0..<16 { let bits = max(0,min(8,prefix - i*8)); allowed6[i] &= bits == 0 ? 0 : UInt8(255 << (8-bits) & 255) }
                            found6 = true
                        }
                    }
                }
            }
        }
        // Without a configured prefix, preserve at least /24 and /64 host portions.
        if !found4 { allowed4 &= Self.mask(24) }
        if !found6 { for i in 8..<16 { allowed6[i] = 0 } }
        // Preserve IPv6 address class and the global/ULA prefix's first 16 bits.
        allowed6[0] = 0; allowed6[1] = 0
        var rng = SystemRandomNumberGenerator()
        func randomByte() -> UInt8 { UInt8.random(in: UInt8.min...UInt8.max, using: &rng) }
        if has4 {
            let excluded: [UInt8] = [0,127] + Array(224...255)
            let blocked = Set(firstOctets.flatMap { source in excluded.map { source ^ $0 } })
            for _ in 0..<512 {
                if cancelled() { return }
                let candidate = Self.number((0..<4).map { _ in randomByte() }) & allowed4
                guard candidate != 0, !blocked.contains(UInt8(candidate >> 24)),
                      !firstPairs.contains(UInt16(candidate >> 16) ^ 0xa9fe) else { continue }
                key4 = candidate
                break
            }
        }
        if has6 && !ipv6LabelOnly {
            for _ in 0..<512 {
                if cancelled() { return }
                let candidate = allowed6.map { $0 & randomByte() }
                guard candidate.contains(where: { $0 != 0 }) else { continue }
                var pair = candidate
                pair[15] &= 0xfe
                if !lowIPv6.contains(pair) { key6 = candidate; break }
            }
        }
    }
    static func replacingAddresses(in line: String, where select: (Token) -> Bool, with replacement: (Token) -> String) -> String {
        let source = line as NSString
        var output = ""
        var offset = 0
        for token in tokens(line) where select(token) {
            let range = token.replacementRange
            output += source.substring(with:NSRange(location:offset,length:range.location - offset))
            output += replacement(token)
            offset = NSMaxRange(range)
        }
        return output + source.substring(from:offset)
    }
    func transform(_ text: String, label: (String) -> String) -> (String,Int) {
        var count = 0
        let lines = text.components(separatedBy:"\n").map { line -> String in
            Self.replacingAddresses(in:line, where: { !$0.mask && !Self.special($0.bytes) }) { token in
                let replacement: String
                if token.bytes.count == 4 {
                    replacement = key4 == 0 ? label(Self.string(token.bytes)) : Self.string(Self.octets(Self.number(token.bytes) ^ key4))
                } else {
                    replacement = key6.allSatisfy { $0 == 0 } ? label(Self.string(token.bytes)) : Self.string(zip(token.bytes,key6).map { $0 ^ $1 })
                }
                count += 1
                return "*" + replacement
            }
        }
        return (lines.joined(separator:"\n"),count)
    }
}
