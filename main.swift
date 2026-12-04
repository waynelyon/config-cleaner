import Cocoa
import Darwin
import SwiftUI
import UniformTypeIdentifiers

// Compiled into the executable so an already-running older process cannot report a newly installed version.
let appVersion = "27.0.4"
let appBuild = "11"
let appVersionLabel = "v\(appVersion) (build \(appBuild))"
let snmpPrivacyAlgorithmPattern = #"(?:des|3des|aes(?:-(?:128|192|256)|\h+(?:128|192|256))?)"#
let snmpPrivacyFieldPattern = #"\bpriv\h+"# + snmpPrivacyAlgorithmPattern + #"\h+(?:(?:0|6|7)\h+)?"#

func replace(_ text: String, _ pattern: String, _ transform: (String) -> String) -> String {
    guard let regex = try? NSRegularExpression(pattern: pattern) else { return text }
    var result = text
    for match in regex.matches(in: text, range: NSRange(text.startIndex..., in: text)).reversed() {
        if let range = Range(match.range, in: result) { result.replaceSubrange(range, with: transform(String(result[range]))) }
    }
    return result
}
final class Cleaner {
    private var expressions: [String:NSRegularExpression] = [:]
    private func expression(_ pattern: String) -> NSRegularExpression {
        if let cached = expressions[pattern] { return cached }
        let regex = try! NSRegularExpression(pattern:pattern)
        expressions[pattern] = regex
        return regex
    }
    var counts = [0, 0, 0, 0]
    var category = 0
    func tracked(_ text: String, _ pattern: String, _ transform: (String) -> String) -> String {
        replace(text, pattern) { value in
            let result = transform(value)
            if result != value { self.counts[self.category] += 1 }
            return result
        }
    }
    // Patterns capture only the sensitive value; surrounding syntax stays byte-for-byte intact.
    func redactValues(_ text: String, _ pattern: String) -> String {
        let regex = expression( pattern)
        var result = text
        for match in regex.matches(in: text, range: NSRange(text.startIndex..., in: text)).reversed() {
            guard let range = Range(match.range(withName: "value"), in: result) else { continue }
            if result[range] != "[REDACTED]" {
                result.replaceSubrange(range, with: "[REDACTED]")
                counts[2] += 1
            }
        }
        return result
    }
    func redactCredentialLine(_ line: String, keyChainID: Bool = false) -> String {
        let pattern = line.range(of:#"(?i)^\h*username\h+"#,options:.regularExpression) != nil ? #"(?i)^(\h*username\h+)(\S+)"# : hostnameValuePattern
        let regex = expression(pattern)
        guard let match = regex.firstMatch(in:line,range:NSRange(line.startIndex...,in:line)), let range = Range(match.range(at:2),in:line) else {
            return redactCredentialCommand(line,keyChainID:keyChainID)
        }
        let value = String(line[range])
        let token = "HOSTVALUE" + UUID().uuidString.replacingOccurrences(of:"-",with:"")
        var protected = line; protected.replaceSubrange(range,with:token)
        return redactCredentialCommand(protected,keyChainID:keyChainID).replacingOccurrences(of:token,with:value)
    }
    func redactCredentialCommand(_ line: String, keyChainID: Bool = false) -> String {
        // Ignore comments/descriptions and negative commands, which contain no configured secret.
        let trimmed = line.trimmingCharacters(in: .whitespacesAndNewlines)
        if trimmed.hasPrefix("!") || trimmed.hasPrefix("#") || trimmed.lowercased().hasPrefix("description ") || trimmed.lowercased().hasPrefix("no ") { return line }
        if trimmed.range(of: #"(?i)^password\h+encryption\h+aes\h*$"#, options:.regularExpression) != nil { return line }
        if trimmed.range(of: #"(?i)^(?:password\h+(?:strength|policy|minimum-length|min-length)\h+|key\h+chain\h+|authentication\h+(?:key-chain|mode)\h+)"#, options:.regularExpression) != nil { return line }
        let token = #"(?:"(?:\\[^\r\n]|[^"\\\r\n])*(?:"|\\?(?=\r?$))|'(?:\\[^\r\n]|[^'\\\r\n])*(?:'|\\?(?=\r?$))|[^ \t\r\n]+)"#
        let value = "(?<value>" + token + ")"
        var result = line
        if trimmed.range(of: #"(?i)^snmp-server\h+community\h+"#, options:.regularExpression) != nil {
            return redactValues(line, #"(?i)^\h*snmp-server\h+community\h+(?:(?:0|6|7)\h+)?"# + value)
        }
        if trimmed.range(of: #"(?i)^snmp-server\h+host\h+"#, options:.regularExpression) != nil {
            let prefix = #"(?i)^\h*snmp-server\h+host\h+(?:vrf\h+\S+\h+)?\S+\h+(?:vrf\h+\S+\h+)?(?:(?:traps|informs)\h+)?"#
            if line.range(of:prefix + #"version\h+3\b"#,options:.regularExpression) != nil { return line }
            return redactValues(line, prefix + #"(?:version\h+(?:1|2c)\h+)?"# + value)
        }
        // Commands with extra fields before the value must be handled before generic keywords.
        // MKA references are not secret values; retain the referenced key-chain name.
        if trimmed.range(of: #"(?i)^mka\h+pre-shared-key\h+key-chain\h+\S+\h*$"#, options:.regularExpression) != nil { return line }
        let specialPatterns = [
            #"(?i)\b(?:ntp\h+)?authentication-key\h+\d+\h+(?:md5|sha1|sha2|cmac-aes-128|hmac-sha1|hmac-sha2-256)\h+(?:(?:clear|encrypted|plain|hash)\h+)?"# + value,
            #"(?i)\bpre-shared-key\h+address\h+\S+(?:\h+\S+)?\h+key\h+(?:(?:0|6|7)\h+)?"# + value,
            #"(?i)\bpre-shared-key\h+(?:(?:local|remote)\h+)?(?:(?:0|6|7|hex|line)\h+)?"# + value,
            #"(?i)\b(?:ip\h+ospf|ospfv3)\h+message-digest-key\h+\d+\h+(?:(?:0|3|7)\h+)?md5\h+(?:(?:0|3|7)\h+)?"# + value,
            #"(?i)^\h*(?:standby|vrrp)\h+(?:\d+\h+)?authentication\h+(?:text\h+)?(?!(?:md5|key-chain)\b)"# + value,
            #"(?i)\b(?:radius-server|tacacs-server)\h+host\h+\S+[^\r\n]*?\h+key\h+(?:(?:0|6|7)\h+)?"# + value,
            #"(?i)^\h*(?:ldap-login-password|radius-common-pw|passwd|enable\h+passwd)\h+"# + value,
            #"(?i)\blicense\h+smart\h+(?:register|trust)\h+idtoken\h+"# + value,
            #"(?i)^\h*key\h+config-key\h+password-encrypt\h+"# + value
        ]
        for pattern in specialPatterns {
            let regex = expression(pattern)
            if regex.firstMatch(in:line,range:NSRange(line.startIndex...,in:line)) != nil {
                return redactValues(line,pattern)
            }
        }
        let patterns = [
            // IOS/IOS-XE/NX-OS and ASA password/secret commands, including type markers.
            #"(?i)\b(?:password|secret|key-string|pre-shared-key|authentication-key|encryption-key|encrypted-password|wpa-psk|pac-key)\h+(?:(?:level\h+\d+|(?:0|4|5|6|7|8|9)|sha512|sha256|md5|pbkdf2|scrypt|clear|encrypted|ascii|hex)\h+)*"# + value,
            #"(?i)\bsnmp-server\h+community\h+(?:(?:0|6|7)\h+)?"# + value,
            #"(?i)\b(?:tacacs-server|radius-server)\h+key\h+(?:(?:0|6|7)\h+)?"# + value,
            #"(?i)\bcrypto\h+isakmp\h+key\h+(?:(?:0|6|7)\h+)?"# + value,
            // RADIUS private-server keys occur after the address and optional ports/timeouts.
            #"(?i)\bserver-private\h+\S+(?:\h+[^\r\n]*?)?\h+key\h+(?:(?:0|6|7)\h+)?"# + value,
            // Server and key-chain subcommands; a bare 'key <id>' selects a key-chain entry.
            #"(?i)^\h*key\h+(?:(?:0|6|7)\h+)?"# + value + #"(?=\h|$)"#,
            #"(?i)\bsnmp-server\h+host\h+\S+\h+(?:(?:traps|informs)\h+)?version\h+(?:1|2c)\h+"# + value,
            #"(?i)\bauth\h+(?:md5|sha|sha-1|sha-224|sha-256|sha-384|sha-512|sha256|sha512)\h+(?:(?:0|6|7)\h+)?"# + value,
            #"(?i)"# + snmpPrivacyFieldPattern + value,
            #"(?i)\b(?:https?|ftp)://[^\s/:@]+:(?<value>[^\s/@]+)@"#
        ]
        for pattern in patterns {
            // Only numeric keys in a known key-chain block are identifiers.
            if keyChainID, pattern.hasPrefix(#"(?i)^\h*key"#), trimmed.range(of: #"(?i)^key\h+\d+$"#, options:.regularExpression) != nil { continue }
            result = redactValues(result, pattern)
        }
        return result
    }
    func stripIdentity(_ input: String, options: IdentityOptions = IdentityOptions()) -> String {
        let lines = input.components(separatedBy: "\n")
        var output: [String] = []
        var delimiter: String?
        for line in lines {
            if let end = delimiter {
                counts[3] += 1
                if line.contains(end) { delimiter = nil }
                continue
            }
            let trimmed = line.trimmingCharacters(in: .whitespacesAndNewlines)
            if options.banners, let range = trimmed.range(of: #"(?i)^banner\h+\S+\h+"#, options:.regularExpression) {
                counts[3] += 1
                let payload = String(trimmed[range.upperBound...])
                if !payload.isEmpty {
                    let end = payload.hasPrefix("^") && payload.count >= 2 ? String(payload.prefix(2)) : String(payload.prefix(1))
                    if !payload.dropFirst(end.count).contains(end) { delimiter = end }
                }
                continue
            }
            if options.location, trimmed.range(of: #"(?i)^(?:snmp-server\h+(?:location|contact|chassis-id)|location|system\h+location)\b"#,options:.regularExpression) != nil { counts[3] += 1; continue }
            var commands: [String] = []
            if options.domains { commands += [#"ip\h+domain(?:-|\h+)(?:name|list)(?:\h+vrf\h+\S+)?"#, "domain-name"] }
            if options.descriptions { commands += ["description"] }
            if options.location { commands += [#"snmp-server\h+(?:name|sysname)"#] }
            var cleaned = line
            if !commands.isEmpty {
                let regex = expression( #"(?i)^(\h*(?:"# + commands.joined(separator:"|") + #")\h+)([^\r\n]+)"#)
                if let match = regex.firstMatch(in:line,range:NSRange(line.startIndex...,in:line)), let r = Range(match.range(at:2),in:line) {
                    if line[r] != "[REDACTED]" { counts[3] += 1; cleaned.replaceSubrange(r,with:"[REDACTED]") }
                }
            }
            output.append(cleaned)
        }
        var result = output.joined(separator:"\n")
        if options.serials {
            // Find values only in explicit serial/UDI fields, then redact repeats of those values.
            let pattern = #"(?im)(?:\b(?:processor board id|(?:system |chassis |device )?serial(?:[- ]number| no\.?)|license\h+udi\h+pid\h+\S+\h+sn)\h*[:=]?\h+|\bSN\h*:\h*)(?<serial>[A-Za-z0-9][A-Za-z0-9._/-]*)"#
            let regex = expression(pattern)
            let ns = result as NSString
            let fields = regex.matches(in:result,range:NSRange(location:0,length:ns.length))
            let serials = Set(fields.map { ns.substring(with:$0.range(withName:"serial")) }).subtracting(["REDACTED"])
            var serialOutput = ""
            var offset = 0
            for match in fields {
                let field = match.range(withName:"serial")
                serialOutput += ns.substring(with:NSRange(location:offset,length:field.location - offset)) + "[REDACTED]"
                offset = NSMaxRange(field)
                counts[3] += 1
            }
            serialOutput += ns.substring(from:offset)
            let token = expression(#"[A-Za-z0-9._/-]+"#)
            let freeText = expression(#"(?i)^\h*(?:[!#]|description\h+|snmp-server\h+(?:location|contact)\h+)"#)
            if serials.isEmpty { return serialOutput }
            result = serialOutput.components(separatedBy:"\n").map { line in
                let source = line as NSString
                let full = NSRange(location:0,length:source.length)
                guard freeText.firstMatch(in:line,range:full) != nil else { return line }
                var cleaned = ""
                var offset = 0
                token.enumerateMatches(in:line,range:full) { match,_,_ in
                    guard let range = match?.range, serials.contains(source.substring(with:range)) else { return }
                    cleaned += source.substring(with:NSRange(location:offset,length:range.location - offset)) + "[REDACTED]"
                    offset = NSMaxRange(range)
                    self.counts[3] += 1
                }
                return cleaned + source.substring(from:offset)
            }.joined(separator:"\n")
        }
        return result
    }
    var hosts: [String:String] = [:], ips: [String:String] = [:]
    func alias(_ value: String, host: Bool) -> String {
        if host { let value = value.lowercased(); if hosts[value] == nil { hosts[value] = "DEVICE_\(hosts.count + 1)" }; return hosts[value]! }
        if let existing = ips[value] { return existing }
        guard ips.count < 100_000 else { return "[IP REDACTED]" }
        let next = "IP_\(ips.count + 1)"
        ips[value] = next
        return next
    }
    func discoverHosts(_ input: String) {
        let regex = expression( #"(?im)^\x{FEFF}?\h*(?:hostname|switchname)\h+(\S+)"#)
        for match in regex.matches(in:input,range:NSRange(input.startIndex...,in:input)) {
            if let range = Range(match.range(at:1),in:input) { _ = alias(String(input[range]),host:true) }
        }
    }
    let hostnameValuePattern = #"(?im)^(\h*(?:hostname|switchname|logging\h+host|ntp\h+(?:server|peer)|snmp-server\h+host|neighbor)\h+(?:vrf\h+\S+\h+)?)(\S+)"#
    func clean(_ input: String, hostname: Bool, addresses: Bool, secrets: Bool, scheme: AddressScheme? = nil, marked: Bool = false, identity: Bool = false, identityOptions: IdentityOptions? = nil, addressSelection: AddressSelection = AddressSelection()) -> String {
        counts = [0, 0, 0, 0]
        category = 0
        let metadataOptions = identityOptions ?? (identity ? IdentityOptions() : .none)
        guard hostname || addresses || secrets || metadataOptions != .none else { return input }
        let crOnly = input.contains("\r") && !input.contains("\n")
        var text = replace(input.hasPrefix("\u{FEFF}") ? String(input.dropFirst()) : input, #"\r(?!\n)"#) { _ in "\n" }
        // Remove banners before parsing commands so their arbitrary payload cannot alter parsing.
        if metadataOptions.banners {
            var bannersOnly = IdentityOptions.none; bannersOnly.banners = true
            text = stripIdentity(text, options:bannersOnly)
        }
        category = 2
        if secrets {
            // Keep multiline block headers/terminators while removing their payloads.
            text = redactValues(text, #"(?ms)^\h*-----BEGIN [^\r\n]*PRIVATE KEY-----\r?\n(?<value>.*?)(?=\r?\n\h*-----END [^\r\n]*PRIVATE KEY-----|\z)"#)
            text = redactValues(text, #"(?ims)^\h*certificate(?: ca| self-signed)?(?: [^\r\n]+)?\r?\n(?<value>.*?)(?=\r?\n\h*quit\h*\r?$|\z)"#)
            var chainIndent: Int?
            text = text.components(separatedBy: "\n").map { line in
                let command = line.trimmingCharacters(in: .whitespacesAndNewlines)
                let indent = line.prefix { $0 == " " || $0 == "\t" }.count
                if command == "!" || command.lowercased() == "end" { chainIndent = nil }
                if let depth = chainIndent, !command.isEmpty, !command.hasPrefix("!"), indent <= depth { chainIndent = nil }
                if command.range(of: #"(?i)^key\h+chain\h+\S+(?:\h+macsec)?\h*$"#, options:.regularExpression) != nil { chainIndent = indent }
                return redactCredentialLine(line, keyChainID: chainIndent.map { indent > $0 } ?? false)
            }.joined(separator: "\n")
        }
        if let options = identityOptions { text = stripIdentity(text, options:options) }
        else if identity { text = stripIdentity(text) }
        category = 0
        if hostname {
            discoverHosts(input)
            // Replace only known hostname value positions; never command keywords or generated aliases.
            let regex = expression(hostnameValuePattern)
            for match in regex.matches(in:text,range:NSRange(text.startIndex...,in:text)).reversed() {
                guard let range = Range(match.range(at:2),in:text), let replacement = hosts[String(text[range]).lowercased()] else { continue }
                if text[range] != replacement { text.replaceSubrange(range,with:replacement); counts[0] += 1 }
            }
        }
        category = 1
        if addresses, addressSelection.all, let scheme = scheme {
            let result = scheme.transform(text) { self.alias($0, host:false) }
            text = result.0
            counts[1] = result.1
        } else if addresses {
            text = text.components(separatedBy:"\n").map { line in
                AddressScheme.replacingAddresses(in:line, where: {
                    addressSelection.includes($0.bytes) && !$0.mask && !AddressScheme.special($0.bytes)
                }) { token in
                    counts[1] += 1
                    return (marked || token.marked ? "*" : "") + alias(AddressScheme.string(token.bytes),host:false)
                }
            }.joined(separator:"\n")
        }
        return crOnly ? text.replacingOccurrences(of:"\n",with:"\r") : text
    }
}
func cleanName(_ url: URL) -> String {
    let ext = url.pathExtension
    let stem = url.deletingPathExtension().lastPathComponent
    return stem + "-clean" + (ext.isEmpty ? "" : "." + ext)
}

private func posixError(_ code: Int32 = errno) -> NSError {
    NSError(domain:NSPOSIXErrorDomain,code:Int(code),userInfo:nil)
}

// Keep export authorization attached to the directory object that was opened,
// rather than resolving the user-selected pathname again for every file.
private final class ExportDirectory {
    private let descriptor: Int32
    private let url: URL
    private let device: dev_t
    private let inode: ino_t

    init(_ folder: URL) throws {
        guard folder.isFileURL else { throw CocoaError(.fileNoSuchFile) }
        let url = folder.standardizedFileURL
        let descriptor = url.withUnsafeFileSystemRepresentation { path -> Int32 in
            guard let path else { errno = EINVAL; return -1 }
            return Darwin.open(path,O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW)
        }
        guard descriptor >= 0 else { throw posixError() }

        var opened = stat()
        guard fstat(descriptor,&opened) == 0 else {
            let error = posixError(); Darwin.close(descriptor); throw error
        }
        guard (opened.st_mode & S_IFMT) == S_IFDIR else {
            Darwin.close(descriptor); throw posixError(ENOTDIR)
        }

        var current = stat()
        let pathResult = url.withUnsafeFileSystemRepresentation { path -> Int32 in
            guard let path else { errno = EINVAL; return -1 }
            return lstat(path,&current)
        }
        guard pathResult == 0, (current.st_mode & S_IFMT) == S_IFDIR,
              current.st_dev == opened.st_dev, current.st_ino == opened.st_ino else {
            let error = pathResult == 0 ? posixError(ESTALE) : posixError()
            Darwin.close(descriptor); throw error
        }

        self.descriptor = descriptor
        self.url = url
        self.device = opened.st_dev
        self.inode = opened.st_ino
    }

    deinit { Darwin.close(descriptor) }

    private func validatePath() throws {
        var current = stat()
        let result = url.withUnsafeFileSystemRepresentation { path -> Int32 in
            guard let path else { errno = EINVAL; return -1 }
            return lstat(path,&current)
        }
        guard result == 0 else { throw posixError() }
        guard (current.st_mode & S_IFMT) == S_IFDIR,
              current.st_dev == device, current.st_ino == inode else { throw posixError(ESTALE) }
    }

    // Returns false for a collision so callers can preserve the existing numbered-name behavior.
    func create(_ data: Data, named name: String) throws -> Bool {
        guard !name.isEmpty, name != ".", name != "..", !name.contains("/"), !name.contains("\0") else {
            throw posixError(EINVAL)
        }
        try validatePath()
        let fileDescriptor = name.withCString {
            openat(descriptor,$0,O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC,mode_t(0o600))
        }
        guard fileDescriptor >= 0 else {
            if errno == EEXIST { return false }
            throw posixError()
        }
        defer { Darwin.close(fileDescriptor) }

        try data.withUnsafeBytes { bytes in
            var offset = 0
            while offset < bytes.count {
                let written = Darwin.write(fileDescriptor,bytes.baseAddress!.advanced(by:offset),bytes.count - offset)
                if written < 0 {
                    if errno == EINTR { continue }
                    throw posixError()
                }
                guard written > 0 else { throw posixError(EIO) }
                offset += written
            }
        }
        try validatePath()
        return true
    }
}

struct ConfigFile: Identifiable {
    let id = UUID()
    let url: URL
    var original = ""
    var cleaned = ""
    var error: String?
    var counts = [0, 0, 0, 0]
    var outputName: String
    var flaggedLines: [Int] = []
    var total: Int { counts.reduce(0,+) }
}
final class Model: ObservableObject {
    @Published var files: [ConfigFile] = []
    @Published var selected: UUID?
    @Published var targeted = false
    @Published var isProcessing = false
    @Published var host = true { didSet { optionsChanged() } }
    @Published var ip = true { didSet { optionsChanged() } }
    @Published var addressSelection = AddressSelection() { didSet { optionsChanged() } }
    @Published var schemeMode = true { didSet { optionsChanged() } }
    @Published var mappingNote = ""
    @Published var secret = true { didSet { optionsChanged() } }
    @Published var anonymousNames = false { didSet { optionsChanged() } }
    @Published var redactUsernames = false { didSet { optionsChanged() } }
    @Published var redactMACs = false { didSet { optionsChanged() } }
    @Published var redactCircuitIDs = false { didSet { optionsChanged() } }
    var removeExtraIdentities: Bool { redactUsernames && redactMACs && redactCircuitIDs }
    func aiSafePreset() {
        restoringOptions = true
        host = true; ip = true; secret = true; schemeMode = false
        addressSelection = AddressSelection()
        identityOptions = IdentityOptions()
        anonymousNames = true; redactUsernames = true; redactMACs = true; redactCircuitIDs = true
        restoringOptions = false
        saveOptions()
        refresh()
    }
    var weakenedProtection: Bool {
        !secret || !host || !ip || !addressSelection.all || schemeMode || identityOptions != IdentityOptions()
    }
    @Published var identityOptions = IdentityOptions() { didSet { optionsChanged() } }
    @Published var status = "Files stay on this Mac"
    private let defaults: UserDefaults?
    private let maximumBatchBytes: Int
    private let maximumFiles: Int
    private var restoringOptions = true
    private let backgroundCleaning: Bool
    private var generation = 0
    private var importNotice = ""
    private let cleaningQueue: OperationQueue = {
        let queue = OperationQueue(); queue.maxConcurrentOperationCount = 1
        queue.qualityOfService = .userInitiated
        return queue
    }()
    deinit { cleaningQueue.cancelAllOperations() }
    private func optionsChanged() {
        guard !restoringOptions else { return }
        saveOptions(); refresh()
    }
    // Tests use an isolated store (or no store); only the app uses standard preferences.
    init(defaults: UserDefaults? = nil, maximumBatchBytes: Int = 100_000_000, maximumFiles: Int = 500, backgroundCleaning: Bool = false) {
        self.defaults = defaults
        self.maximumBatchBytes = maximumBatchBytes
        self.maximumFiles = maximumFiles
        self.backgroundCleaning = backgroundCleaning
        func option(_ key: String) -> Bool { defaults?.object(forKey:"cleaning." + key) as? Bool ?? true }
        host = option("hostnames")
        ip = option("addresses")
        schemeMode = option("logicalScheme")
        secret = option("secrets")
        addressSelection = AddressSelection(privateIPv4:option("privateIPv4"),otherIPv4:option("otherIPv4"),ipv6:option("ipv6"))
        anonymousNames = defaults?.object(forKey:"cleaning.anonymousNames") as? Bool ?? false
        redactUsernames = defaults?.object(forKey:"cleaning.redactUsernames") as? Bool ?? false
        redactMACs = defaults?.object(forKey:"cleaning.redactMACs") as? Bool ?? false
        redactCircuitIDs = defaults?.object(forKey:"cleaning.redactCircuitIDs") as? Bool ?? false
        identityOptions = IdentityOptions(banners:option("banners"),location:option("location"),domains:option("domains"),descriptions:option("descriptions"),serials:option("serials"))
        restoringOptions = false
    }
    func resetOptions() {
        restoringOptions = true
        host = true
        ip = true
        addressSelection = AddressSelection()
        schemeMode = true
        secret = true
        identityOptions = IdentityOptions()
        anonymousNames = false
        redactUsernames = false; redactMACs = false; redactCircuitIDs = false
        restoringOptions = false
        saveOptions()
        refresh()
    }
    private func saveOptions() {
        guard !restoringOptions, let defaults = defaults else { return }
        let values = ["hostnames":host,"addresses":ip,"logicalScheme":schemeMode,"secrets":secret,
                      "banners":identityOptions.banners,"location":identityOptions.location,"domains":identityOptions.domains,
                      "descriptions":identityOptions.descriptions,"serials":identityOptions.serials,
                      "privateIPv4":addressSelection.privateIPv4,"otherIPv4":addressSelection.otherIPv4,"ipv6":addressSelection.ipv6,
                      "anonymousNames":anonymousNames,"redactUsernames":redactUsernames,"redactMACs":redactMACs,"redactCircuitIDs":redactCircuitIDs]
        for (key,value) in values { defaults.set(value,forKey:"cleaning." + key) }
    }
    enum FolderPurpose: String { case input, output }
    func rememberedFolder(_ purpose: FolderPurpose) -> URL? {
        guard let path = defaults?.string(forKey:"folders." + purpose.rawValue) else { return nil }
        var isDirectory: ObjCBool = false
        guard FileManager.default.fileExists(atPath:path,isDirectory:&isDirectory), isDirectory.boolValue,
              FileManager.default.isReadableFile(atPath:path) else { return nil }
        return URL(fileURLWithPath:path,isDirectory:true)
    }
    func rememberFolder(_ folder: URL, for purpose: FolderPurpose) {
        guard folder.isFileURL else { return }
        defaults?.set(folder.standardizedFileURL.path,forKey:"folders." + purpose.rawValue)
    }
    var ready: [ConfigFile] { files.filter { $0.error == nil } }
    var totals: [Int] { (0..<4).map { index in ready.reduce(0) { $0 + $1.counts[index] } } }
    static func readConfiguration(_ url: URL, limit: Int = 20_000_000, charge: (Int) -> Void = { _ in }) throws -> String {
        let attrs = try url.resourceValues(forKeys:[.isRegularFileKey,.fileSizeKey])
        guard attrs.isRegularFile == true, (attrs.fileSize ?? 0) <= limit else { throw CocoaError(.fileReadTooLarge) }
        let handle = try FileHandle(forReadingFrom:url)
        defer { try? handle.close() }
        var data = Data()
        while data.count <= limit {
            guard let chunk = try handle.read(upToCount:min(65536,limit + 1 - data.count)), !chunk.isEmpty else { break }
            charge(chunk.count)
            data.append(chunk)
        }
        guard data.count <= limit else { throw CocoaError(.fileReadTooLarge) }
        guard !data.contains(0), let text = String(data:data,encoding:.utf8) ?? String(data:data,encoding:.isoLatin1) else { throw CocoaError(.fileReadInapplicableStringEncoding) }
        return text
    }
    func add(_ urls: [URL]) {
        var queuedBytes = ready.reduce(0) { $0 + $1.original.utf8.count }
        var remainingWork = max(0,maximumBatchBytes - queuedBytes)
        var limitNotice = ""
        for url in urls where url.isFileURL && !files.contains(where: { $0.url == url }) {
            guard files.count < maximumFiles else { limitNotice = "Queue"; break }
            guard remainingWork > 0, queuedBytes < maximumBatchBytes else { limitNotice = "Import"; break }
            var file = ConfigFile(url:url,outputName:cleanName(url))
            do {
                let text = try Self.readConfiguration(url,limit:min(20_000_000,remainingWork,maximumBatchBytes - queuedBytes)) {
                    remainingWork = max(0,remainingWork - $0)
                }
                var lineBytes = 0, lineCount = 1
                for byte in text.utf8 {
                    if byte == 10 || byte == 13 { lineBytes = 0; lineCount += 1 }
                    else { lineBytes += 1 }
                    if lineBytes > 65_536 || lineCount > 400_000 { throw CocoaError(.fileReadTooLarge) }
                }
                if text.utf8.count > maximumBatchBytes - queuedBytes {
                    file.error = "Batch size limit reached. Remove files before adding this configuration."
                } else {
                    file.original = text; queuedBytes += text.utf8.count
                }
            } catch { file.error = "Could not read this file. Check file and line size. Batch limit may be reached." }
            files.append(file)
        }
        if selected == nil { selected = files.first?.id }
        importNotice = limitNotice.isEmpty ? "" : " • \(limitNotice) limit reached; remaining files were not added"
        refresh()
    }
    private static func cleanFiles(_ input: [ConfigFile], host: Bool, ip: Bool, schemeMode: Bool, secret: Bool, identityOptions: IdentityOptions, addressSelection: AddressSelection, anonymousNames: Bool, redactUsernames: Bool, redactMACs: Bool, redactCircuitIDs: Bool, cancelled: () -> Bool = { false }) -> ([ConfigFile],String) {
        var files = input
        let ready = files.filter { $0.error == nil }
        let cleaner = Cleaner()
        let scheme = ip && schemeMode && addressSelection.all ? AddressScheme(ready.map { $0.original },cancelled:cancelled) : nil
        let mappingNote = ip && schemeMode && !addressSelection.all ? "Selective IP redaction uses labels to avoid collisions with retained addresses." : (scheme?.warning ?? "")
        if host { for file in ready {
            if cancelled() { return (input,"") }; cleaner.discoverHosts(file.original)
        } }
        var names = Set<String>()
        var deviceNumber = 0
        for index in files.indices {
            if cancelled() { return (input,"") }
            guard files[index].error == nil else { continue }
            files[index].cleaned = cleaner.clean(files[index].original,hostname:host,addresses:ip,secrets:secret,scheme:scheme,marked:true,identityOptions:identityOptions,addressSelection:addressSelection)
            files[index].counts = cleaner.counts
            let extra = Self.extraIdentityResult(files[index].cleaned, usernames:redactUsernames, macs:redactMACs, circuits:redactCircuitIDs)
            files[index].cleaned = extra.0
            files[index].counts[3] += extra.1
            files[index].flaggedLines = Self.secretLineNumbers(extra.0)
            deviceNumber += 1
            let url = files[index].url
            var name = anonymousNames ? "device-\(deviceNumber)-clean.cfg" : cleanName(url); var suffix = 2
            while names.contains(name.lowercased()) {
                name = url.deletingPathExtension().lastPathComponent + "-\(suffix)-clean" + (url.pathExtension.isEmpty ? "" : "." + url.pathExtension); suffix += 1
            }
            names.insert(name.lowercased()); files[index].outputName = name
        }
        return (files,mappingNote)
    }
    func refresh() {
        generation += 1
        cleaningQueue.cancelAllOperations()
        let revision = generation, snapshot = files
        let host = self.host, ip = self.ip, schemeMode = self.schemeMode, secret = self.secret, identityOptions = self.identityOptions
        let addressSelection = self.addressSelection
        let anonymousNames = self.anonymousNames, redactUsernames = self.redactUsernames, redactMACs = self.redactMACs, redactCircuitIDs = self.redactCircuitIDs
        let apply: ([ConfigFile],String) -> Void = { [weak self] files, note in
            guard let self = self, self.generation == revision else { return }
            self.files = files; self.mappingNote = note; self.isProcessing = false
            self.status = (files.isEmpty ? "Files stay on this Mac" : "\(self.ready.count) ready • \(files.count - self.ready.count) unreadable") + self.importNotice
        }
        guard backgroundCleaning && !files.isEmpty else {
            let result = Self.cleanFiles(snapshot,host:host,ip:ip,schemeMode:schemeMode,secret:secret,identityOptions:identityOptions,addressSelection:addressSelection,anonymousNames:anonymousNames,redactUsernames:redactUsernames,redactMACs:redactMACs,redactCircuitIDs:redactCircuitIDs)
            apply(result.0,result.1); return
        }
        isProcessing = true; status = "Cleaning configurations…"
        for index in files.indices { files[index].cleaned = ""; files[index].counts = [0,0,0,0]; files[index].flaggedLines = [] }
        let operation = BlockOperation()
        operation.addExecutionBlock { [weak operation] in
            guard let operation = operation, !operation.isCancelled else { return }
            let result = Self.cleanFiles(snapshot,host:host,ip:ip,schemeMode:schemeMode,secret:secret,identityOptions:identityOptions,addressSelection:addressSelection,anonymousNames:anonymousNames,redactUsernames:redactUsernames,redactMACs:redactMACs,redactCircuitIDs:redactCircuitIDs,cancelled:{ operation.isCancelled })
            DispatchQueue.main.async {
                guard !operation.isCancelled else { return }
                apply(result.0,result.1)
            }
        }
        cleaningQueue.addOperation(operation)
    }
    func remove(_ id: UUID) {
        files.removeAll { $0.id == id }
        if selected == id { selected = files.first?.id }
        refresh()
    }
    func selectFiles() {
        let panel = NSOpenPanel(); panel.allowsMultipleSelection = true; panel.canChooseDirectories = false
        panel.message = "Choose Cisco configuration text files"
        panel.directoryURL = rememberedFolder(.input)
        if panel.runModal() == .OK {
            if let file = panel.urls.first { rememberFolder(file.deletingLastPathComponent(),for:.input) }
            add(panel.urls)
        }
    }
    func exportText(_ file: ConfigFile) -> String {
        let newline = file.cleaned.contains("\r\n") ? "\r\n" : "\n"
         return [
            "! ANONYMIZED REVIEW COPY — NOT A PRODUCTION CONFIGURATION",
            "! * before an address marks an anonymized value; remove only that leading * to restore IP syntax.",
            "! [REDACTED] replaces a secret. Supply appropriate lab credentials before use.",
            "! Markers block affected address commands only; other commands may still execute if pasted.",
            "! Synthetic addresses may be publicly routable. Validate all addressing and dependencies in an isolated lab.",
            "! IP mode: " + (ip ? (schemeMode && addressSelection.all ? "logical scheme; masks preserved" : "labels (not valid IP addresses)") : "original addresses retained"),
            "! IP selection: RFC1918 \(ip && addressSelection.privateIPv4 ? "replace" : "retain"); other IPv4 \(ip && addressSelection.otherIPv4 ? "replace" : "retain"); IPv6 \(ip && addressSelection.ipv6 ? "replace" : "retain").",
            "!"
        ].joined(separator:newline) + newline + file.cleaned
    }
    // These are explicit, bounded syntaxes, not a general diagnostic-output parser.
    static func extraIdentityRedaction(_ text: String, usernames: Bool = true, macs: Bool = true, circuits: Bool = true) -> String {
        extraIdentityResult(text,usernames:usernames,macs:macs,circuits:circuits).0
    }
    static func extraIdentityResult(_ text: String, usernames: Bool, macs: Bool, circuits: Bool) -> (String,Int) {
        var patterns: [String] = []
        let identity = #"(?:"[^"\r\n]*"|'[^'\r\n]*'|\S+)"#
        if usernames {
            patterns += [
                #"(?im)^\h*username\h+("# + identity + ")",
                #"(?im)^\h*snmp-server\h+user\h+("# + identity + ")",
                #"(?im)^\h*ppp\h+(?:pap\h+sent-username|chap\h+hostname)\h+("# + identity + ")",
                #"(?im)^\h*snmp-server\h+host\h+(?:vrf\h+\S+\h+)?\S+\h+(?:vrf\h+\S+\h+)?(?:(?:traps|informs)\h+)?version\h+3\h+(?:(?:auth|noauth|priv)\h+)?("# + identity + ")",
                #"(?im)^\h*(?:user(?:name)?|authenticated user|user[- ]name)\h*[:=]\h*("# + identity + ")"
            ]
        }
        if circuits { patterns.append(#"(?im)^\h*(?:circuit-id|circuit-identifier)\h+([^\r\n]+)"#) }
        var output = text
        var count = 0
        for pattern in patterns {
            let regex = try! NSRegularExpression(pattern:pattern)
            for match in regex.matches(in:output,range:NSRange(output.startIndex...,in:output)).reversed() {
                guard let range = Range(match.range(at:1),in:output), output[range] != "[REDACTED]" else { continue }
                output.replaceSubrange(range,with:"[REDACTED]"); count += 1
            }
        }
        if macs {
            output = replace(output, #"(?i)(?<![0-9a-f])(?:[0-9a-f]{4}\.){2}[0-9a-f]{4}(?![0-9a-f])|(?<![0-9a-f:])(?:[0-9a-f]{2}(?::|-)){5}[0-9a-f]{2}(?![0-9a-f:])"#) { _ in count += 1; return "[MAC_REDACTED]" }
        }
        return (output,count)
    }
    // Check each keyword's following value independently; never suppress an entire line
    // merely because an unrelated field was redacted. Only line numbers leave this helper.
    static func secretLineNumbers(_ text: String) -> [Int] {
        let genericField = #"\b(?:api[-_ ]?key|access[-_ ]?token|client[-_ ]?secret|password|secret|community|private[-_ ]?key|key-string|pre-shared-key|idtoken)\b(?:\h*[:=]\h*|\h+)(?:(?:0|3|4|5|6|7|8|9|ascii|hex|clear|encrypted|md5|sha256|scrypt)\h+)*"#
        let snmpPrivacyField = #"^\h*snmp-server\h+user\b[^\r\n]*?"# + snmpPrivacyFieldPattern
        let regex = try! NSRegularExpression(pattern:#"(?i)(?:"# + genericField + "|" + snmpPrivacyField + #")(\[REDACTED\](?=\h|$)|[^\h\r\n]+)"#)
        // A marker mistaken for the value can leave a second password/secret token after [REDACTED].
        let trailingValue = try! NSRegularExpression(pattern:#"(?i)\b(?:password|secret)\b(?:\h*[:=]\h*|\h+)(?:(?:0|3|4|5|6|7|8|9|ascii|hex|clear|encrypted|md5|sha256|scrypt)\h+)*\[REDACTED\]\h+\S+"#)
        let normalized = text.replacingOccurrences(of:"\r\n",with:"\n").replacingOccurrences(of:"\r",with:"\n")
        return normalized.components(separatedBy:"\n").enumerated().compactMap { index,line in
            let suspicious = regex.matches(in:line,range:NSRange(line.startIndex...,in:line)).contains { match in
                guard let range = Range(match.range(at:1),in:line) else { return true }
                return line[range] != "[REDACTED]"
            } || trailingValue.firstMatch(in:line,range:NSRange(line.startIndex...,in:line)) != nil
            return suspicious ? index + 1 : nil
        }
    }
    static func possibleSecretLines(_ text: String) -> Int { secretLineNumbers(text).count }
    func save() {
        guard !isProcessing else { return }
        let findings = ready.enumerated().map { (index,file) in (index + 1, Self.secretLineNumbers(file.cleaned)) }
        let possible = findings.reduce(0) { $0 + $1.1.count }
        if weakenedProtection || !anonymousNames || !removeExtraIdentities || possible > 0 {
            let warning = NSAlert()
            warning.messageText = "Review privacy options before exporting"
            warning.informativeText = "\(possible) lines matched the broad residual-secret heuristic. It can flag harmless commands and miss unsupported secrets. Review the complete output and any disabled protections before sharing."
            if possible > 0 {
                let list = findings.filter { !$0.1.isEmpty }.map { number,lines in
                    "File \(number): " + lines.map(String.init).joined(separator:", ")
                }.joined(separator:"\n")
                let scroll = NSScrollView(frame:NSRect(x:0,y:0,width:420,height:150))
                let view = NSTextView(frame:scroll.bounds)
                view.string = list; view.isEditable = false; view.isSelectable = true
                view.isVerticallyResizable = true; view.autoresizingMask = [.width]
                scroll.documentView = view; scroll.hasVerticalScroller = true
                warning.accessoryView = scroll
            }
            warning.addButton(withTitle:"Continue")
            warning.addButton(withTitle:"Cancel")
            guard warning.runModal() == .alertFirstButtonReturn else { return }
        }
        let panel = NSOpenPanel(); panel.canChooseFiles = false; panel.canChooseDirectories = true; panel.canCreateDirectories = true; panel.prompt = "Save clean files"
        panel.message = "Save \(ready.count) clean copies. Existing files will not be overwritten."
        panel.directoryURL = rememberedFolder(.output)
        guard panel.runModal() == .OK, let folder = panel.url else { return }
        do { NSWorkspace.shared.activateFileViewerSelecting(try export(to:folder)) }
        catch {
            let alert = NSAlert(); alert.messageText = status; alert.informativeText = error.localizedDescription; alert.runModal()
        }
    }
    func export(to folder: URL, afterFileSaved: ((Int) -> Void)? = nil) throws -> [URL] {
        guard !isProcessing else { throw CocoaError(.userCancelled) }
        var saved: [URL] = []
        do {
            let directory = try ExportDirectory(folder)
            for (fileIndex,file) in ready.enumerated() {
                let safeName = anonymousNames ? "device-\(fileIndex + 1)-clean.cfg" : file.outputName
                let contents = Data(exportText(file).utf8)
                var destinationName = safeName; var index = 2
                while try !directory.create(contents,named:destinationName) {
                    let ext = file.url.pathExtension
                    destinationName = anonymousNames ? "device-\(fileIndex + 1)-\(index)-clean.cfg" : file.url.deletingPathExtension().lastPathComponent + "-\(index)-clean" + (ext.isEmpty ? "" : "." + ext)
                    index += 1
                }
                let destination = folder.appendingPathComponent(destinationName)
                saved.append(destination)
                rememberFolder(folder,for:.output)
                if let i = files.firstIndex(where: { $0.id == file.id }) { files[i].outputName = destination.lastPathComponent }
                afterFileSaved?(saved.count)
            }
            status = "Saved \(saved.count) clean files to \(folder.lastPathComponent)"
            return saved
        } catch {
            status = "Saved \(saved.count) files before an error"
            throw error
        }
    }

}

struct DiffInfo {
    let original: [String]
    let cleaned: [String]
    var removed = Set<Int>()
    var inserted = Set<Int>()
    let truncated: Bool
    init(_ before: String, _ after: String) {
        // Bound diff work; exported files always contain the full output.
        func preview(_ text: String) -> ([String],Bool) {
            let bytes = text.utf8
            var end = bytes.index(bytes.startIndex,offsetBy:200_000,limitedBy:bytes.endIndex) ?? bytes.endIndex
            let hitByteLimit = end < bytes.endIndex
            // End at a complete Unicode scalar; never count unbounded grapheme clusters.
            while end < bytes.endIndex && bytes[end] & 0xc0 == 0x80 { end = bytes.index(before:end) }
            let normalized = String(decoding:bytes[..<end],as:UTF8.self).replacingOccurrences(of:"\r\n",with:"\n").replacingOccurrences(of:"\r",with:"\n")
            let lines = normalized.split(separator:"\n",maxSplits:2000,omittingEmptySubsequences:false)
            return (lines.prefix(2000).map(String.init),hitByteLimit || lines.count > 2000)
        }
        let a = preview(before), b = preview(after)
        original = a.0; cleaned = b.0; truncated = a.1 || b.1
        for change in cleaned.difference(from:original) {
            switch change {
            case .remove(let offset, _, _): removed.insert(offset)
            case .insert(let offset, _, _): inserted.insert(offset)
            }
        }
    }
}
final class ConfigurationTextView: NSTextView {
    var configurationLines: [String] = []
    static func copiedText(_ lines: [String], selection: NSRange) -> String {
        var offset = 0, output = ""
        for (index,line) in lines.enumerated() {
            let prefixLength = String(format:"%4d    ",index + 1).utf16.count
            let body = (line + "\n") as NSString
            let bodyRange = NSRange(location:offset + prefixLength,length:body.length)
            let overlap = NSIntersectionRange(selection,bodyRange)
            if overlap.length > 0 { output += body.substring(with:NSRange(location:overlap.location - bodyRange.location,length:overlap.length)) }
            offset += prefixLength + body.length
        }
        return output
    }
    override func copy(_ sender: Any?) {
        let copied = Self.copiedText(configurationLines,selection:selectedRange())
        NSPasteboard.general.clearContents()
        NSPasteboard.general.setString(copied,forType:.string)
    }
}
struct CodePane: NSViewRepresentable {
    let lines: [String]
    let changed: Set<Int>
    let isOriginal: Bool
    func makeNSView(context: Context) -> NSScrollView {
        let scroll = NSScrollView(); scroll.hasVerticalScroller = true; scroll.hasHorizontalScroller = true; scroll.autohidesScrollers = true
        let text = ConfigurationTextView(); text.isEditable = false; text.isRichText = false
        text.isHorizontallyResizable = true; text.isVerticallyResizable = true
        text.minSize = NSSize(width:0,height:0); text.maxSize = NSSize(width:CGFloat.greatestFiniteMagnitude,height:CGFloat.greatestFiniteMagnitude)
        text.textContainer?.containerSize = NSSize(width:CGFloat.greatestFiniteMagnitude,height:CGFloat.greatestFiniteMagnitude)
        text.textContainer?.widthTracksTextView = false
        text.textContainerInset = NSSize(width:12,height:12)
        text.setAccessibilityLabel(isOriginal ? "Original configuration" : "Cleaned configuration")
        scroll.documentView = text
        return scroll
    }
    func updateNSView(_ scroll: NSScrollView, context: Context) {
        guard let text = scroll.documentView as? ConfigurationTextView else { return }
        text.configurationLines = lines
        let rendered = NSMutableAttributedString()
        for (index,line) in lines.enumerated() {
            let marker = changed.contains(index) ? (isOriginal ? "−" : "+") : " "
            let prefix = String(format:"%4d %@  ",index + 1,marker)
            var attrs: [NSAttributedString.Key:Any] = [.font:NSFont.monospacedSystemFont(ofSize:12,weight:.regular),.foregroundColor:NSColor.labelColor]
            if changed.contains(index) { attrs[.backgroundColor] = (isOriginal ? NSColor.systemOrange : NSColor.systemGreen).withAlphaComponent(0.14) }
            let row = NSMutableAttributedString(string:prefix + line + "\n",attributes:attrs)
            row.addAttribute(.foregroundColor,value:NSColor.secondaryLabelColor,range:NSRange(location:0,length:prefix.utf16.count))
            rendered.append(row)
        }
        if text.attributedString() != rendered { text.textStorage?.setAttributedString(rendered); text.scrollToBeginningOfDocument(nil) }
    }
}
struct ReviewView: View {
    let file: ConfigFile
    var body: some View {
        let diff = DiffInfo(file.original,file.cleaned)
        VStack(alignment:.leading,spacing:12) {
            HStack {
                VStack(alignment:.leading,spacing:4) {
                    Text(file.url.lastPathComponent).font(.system(size:20,weight:.medium)).lineLimit(1).truncationMode(.middle)
                    Text("→ " + file.outputName).font(.system(size:12,design:.monospaced)).foregroundColor(.secondary).textSelection(.enabled)
                }
                Spacer()
                Text("\(file.total) replacements").font(.system(size:12,design:.monospaced)).foregroundColor(.secondary)
            }
            HStack(spacing:0) {
                pane("Original",subtitle:"− Replaced lines",lines:diff.original,changes:diff.removed,original:true)
                Divider()
                pane("Cleaned",subtitle:"+ Replacement lines",lines:diff.cleaned,changes:diff.inserted,original:false)
            }.background(Color(nsColor:.textBackgroundColor)).clipShape(RoundedRectangle(cornerRadius:8))
                .overlay(RoundedRectangle(cornerRadius:8).stroke(Color(nsColor:.separatorColor),lineWidth:1))
            if !file.flaggedLines.isEmpty {
                ScrollView {
                    Text("Possible secrets — cleaned line numbers: " + file.flaggedLines.map(String.init).joined(separator:", "))
                        .font(.system(size:11)).foregroundColor(.orange).textSelection(.enabled)
                        .frame(maxWidth:.infinity,alignment:.leading)
                }.frame(maxHeight:64)
            }
            if diff.truncated { Text("Preview limited to the first 2,000 lines / 200,000 UTF-8 bytes. Export includes the complete file.").font(.system(size:12)).foregroundColor(.secondary) }
        }
    }
    func pane(_ title: String, subtitle: String, lines: [String], changes: Set<Int>, original: Bool) -> some View {
        VStack(alignment:.leading,spacing:0) {
            HStack { Text(title).fontWeight(.medium); Spacer(); Text(subtitle).foregroundColor(.secondary).font(.system(size:11)) }.padding(12)
            Divider()
            CodePane(lines:lines,changed:changes,isOriginal:original)
        }.frame(maxWidth:.infinity)
    }
}
struct ContentView: View {
    @ObservedObject var model: Model
    var body: some View {
        HStack(spacing:0) {
            sidebar.frame(width:256)
            Divider()
            VStack(alignment:.leading,spacing:20) {
                HStack {
                    VStack(alignment:.leading,spacing:4) {
                        Text("Review configurations").font(.system(size:24,weight:.medium))
                        Text(appVersionLabel).font(.system(size:11,design:.monospaced)).foregroundColor(.secondary).textSelection(.enabled)
                    }
                    Spacer()
                    Label("On-device only",systemImage:"lock").font(.system(size:12)).foregroundColor(.secondary)
                }
                options
                if model.isProcessing {
                    ProgressView("Cleaning configurations…").frame(maxWidth:.infinity,maxHeight:.infinity)
                } else if let file = model.files.first(where: { $0.id == model.selected }) {
                    if let error = file.error {
                        empty(title:"Unable to read " + file.url.lastPathComponent,detail:error,icon:"doc.badge.ellipsis")
                    } else { ReviewView(file:file) }
                } else {
                    empty(title:"See what changes before you share",detail:"Add configuration files, choose what to remove, then compare the original and cleaned versions here.",icon:"doc.text.magnifyingglass")
                }
                footer
            }.padding(24).frame(maxWidth:.infinity,maxHeight:.infinity)
        }.frame(minWidth:1040,minHeight:700)
    }
    var sidebar: some View {
        VStack(alignment:.leading,spacing:16) {
            HStack { Text("Files").font(.system(size:16,weight:.medium)); Spacer(); Text("\(model.files.count)").foregroundColor(.secondary).monospacedDigit() }
            VStack(spacing:12) {
                Image(systemName:"tray.and.arrow.down").font(.system(size:20)).foregroundColor(model.targeted ? Color.accentColor : .secondary)
                Text(model.targeted ? "Release to add files" : "Drop configurations here").font(.system(size:13,weight:.medium))
                Button("Select files…") { model.selectFiles() }.keyboardShortcut("o",modifiers:.command)
                Text("Multiple text files supported").font(.system(size:11)).foregroundColor(.secondary)
            }.frame(maxWidth:.infinity).padding(.vertical,20)
                .background(model.targeted ? Color.accentColor.opacity(0.08) : Color(nsColor:.controlBackgroundColor))
                .clipShape(RoundedRectangle(cornerRadius:8))
                .overlay(RoundedRectangle(cornerRadius:8).strokeBorder(model.targeted ? Color.accentColor : Color(nsColor:.separatorColor),style:StrokeStyle(lineWidth:model.targeted ? 2 : 1,dash:[5,4])))
                .onDrop(of:[UTType.fileURL.identifier],isTargeted:$model.targeted) { providers in
                    let group = DispatchGroup(); let lock = NSLock(); var incoming: [(Int,URL)] = []
                    for (index,provider) in providers.enumerated() {
                        group.enter()
                        provider.loadItem(forTypeIdentifier:UTType.fileURL.identifier,options:nil) { item,_ in
                            defer { group.leave() }
                            let url = (item as? URL) ?? (item as? Data).flatMap { URL(dataRepresentation:$0,relativeTo:nil) }
                            if let url = url { lock.lock(); incoming.append((index,url)); lock.unlock() }
                        }
                    }
                    group.notify(queue:.main) { model.add(incoming.sorted { $0.0 < $1.0 }.map { $0.1 }) }
                    return !providers.isEmpty
                }
            if model.files.isEmpty {
                Text("Your file queue is empty").font(.system(size:12)).foregroundColor(.secondary).padding(.top,4)
                Spacer()
            } else {
                List(selection:$model.selected) {
                    ForEach(model.files) { file in
                        HStack(spacing:8) {
                            Image(systemName:file.error == nil ? "doc.text" : "exclamationmark.triangle").foregroundColor(.secondary)
                            VStack(alignment:.leading,spacing:4) {
                                Text(file.url.lastPathComponent).lineLimit(1).truncationMode(.middle)
                                Text(file.error == nil ? "Ready · \(file.total) replacements" : "Unreadable").font(.system(size:11)).foregroundColor(file.error == nil ? Color.secondary : .orange)
                            }
                            Spacer(minLength:0)
                            Button { model.remove(file.id) } label: { Image(systemName:"xmark").font(.system(size:10)) }.buttonStyle(.borderless).help("Remove " + file.url.lastPathComponent).accessibilityLabel("Remove " + file.url.lastPathComponent)
                        }.padding(.vertical,4).tag(file.id).help(file.url.path)
                    }
                }.listStyle(.sidebar)
                Button("Clear queue") { model.files = []; model.selected = nil; model.refresh() }.buttonStyle(.link)
            }
            Divider()
            Text("Originals stay intact").font(.system(size:12,weight:.medium))
            Text("Clean copies use -clean before the file extension").font(.system(size:12)).foregroundColor(.secondary)
        }.padding(16).background(Color(nsColor:.controlBackgroundColor).opacity(0.5))
    }
    var options: some View {
        VStack(alignment:.leading,spacing:12) {
            HStack {
                Text("Remove from every file").font(.system(size:13,weight:.medium))
                Spacer()
                Button("Reset to Defaults") { model.resetOptions() }
                    .controlSize(.small)
                    .help("Restore standard cleaning defaults and logical mapping. Use AI-safe preset for stricter identity removal. Remembered folders stay unchanged.")
            }
            HStack(alignment:.top,spacing:24) {
                option("Hostnames",detail:"Consistent device aliases",value:$model.host)
                VStack(alignment:.leading,spacing:4) {
                    Toggle("IP addresses",isOn:$model.ip).toggleStyle(.checkbox)
                    Group {
                        Toggle("RFC1918 IPv4",isOn:$model.addressSelection.privateIPv4)
                        Toggle("Other IPv4 (including public)",isOn:$model.addressSelection.otherIPv4)
                        Toggle("IPv6",isOn:$model.addressSelection.ipv6)
                    }.toggleStyle(.checkbox).disabled(!model.ip)
                    Picker("Mode",selection:$model.schemeMode) {
                        Text("Logical scheme").tag(true)
                        Text("Labels").tag(false)
                    }.labelsHidden().disabled(!model.ip || !model.addressSelection.all)
                }.frame(maxWidth:.infinity,alignment:.leading)
                option("Passwords & secrets",detail:"Secret values, keys and certificates",value:$model.secret)
            }
            Text("* = anonymized address · Masks stay valid in logical mode · Remove only the leading * for lab syntax").font(.system(size:11)).foregroundColor(.secondary)
            if !model.mappingNote.isEmpty { Text(model.mappingNote).font(.system(size:11)).foregroundColor(.orange) }
            Divider()
            HStack {
                Text("Additional redaction").font(.system(size:12,weight:.medium))
                Spacer()
                Button("AI-safe preset") { model.aiSafePreset() }.controlSize(.small)
            }
            Toggle("Anonymize export filenames",isOn:$model.anonymousNames).toggleStyle(.checkbox)
            Toggle("Usernames (known command fields)",isOn:$model.redactUsernames).toggleStyle(.checkbox)
            Toggle("MAC addresses",isOn:$model.redactMACs).toggleStyle(.checkbox)
            Toggle("Circuit IDs (explicit commands)",isOn:$model.redactCircuitIDs).toggleStyle(.checkbox)
            Text("Extra identity redactions appear in the preview and metadata count. Flagged lines require manual review.").font(.system(size:11)).foregroundColor(.secondary)
            LazyVGrid(columns:[GridItem(.flexible(),alignment:.leading),GridItem(.flexible(),alignment:.leading),GridItem(.flexible(),alignment:.leading)],alignment:.leading,spacing:8) {
                Toggle("Remove banners",isOn:$model.identityOptions.banners)
                Toggle("Location & contact",isOn:$model.identityOptions.location)
                Toggle("Domain names",isOn:$model.identityOptions.domains)
                Toggle("Descriptions",isOn:$model.identityOptions.descriptions)
                Toggle("Serial numbers",isOn:$model.identityOptions.serials)
            }.toggleStyle(.checkbox)
            if !model.secret { Label("Credential removal is off — exported files may contain secrets",systemImage:"exclamationmark.triangle").font(.system(size:12)).foregroundColor(.orange) }
        }.padding(16).frame(maxWidth:.infinity,alignment:.leading).background(Color(nsColor:.controlBackgroundColor)).cornerRadius(8)
    }
    func option(_ title: String, detail: String, value: Binding<Bool>) -> some View {
        VStack(alignment:.leading,spacing:4) {
            Toggle(title,isOn:value).toggleStyle(.checkbox)
            Text(detail).font(.system(size:11)).foregroundColor(.secondary).fixedSize(horizontal:false,vertical:true)
        }.frame(maxWidth:.infinity,alignment:.leading)
    }
    func empty(title: String, detail: String, icon: String) -> some View {
        VStack(spacing:16) {
            Image(systemName:icon).font(.system(size:28)).foregroundColor(.secondary)
            Text(title).font(.system(size:20,weight:.medium))
            Text(detail).font(.system(size:13)).foregroundColor(.secondary).multilineTextAlignment(.center).frame(maxWidth:400)
        }.frame(maxWidth:.infinity,maxHeight:.infinity)
    }
    var footer: some View {
        VStack(alignment:.leading,spacing:12) {
            Divider()
            HStack(alignment:.center,spacing:24) {
                VStack(alignment:.leading,spacing:4) {
                    Text("Export summary · \(model.ready.count) files").font(.system(size:13,weight:.medium))
                    Text("\(model.totals[0]) hostname · \(model.totals[1]) IP · \(model.totals[2]) credential · \(model.totals[3]) metadata changes").font(.system(size:12,design:.monospaced)).foregroundColor(.secondary)
                }
                Spacer(minLength:0)
                Button("Save clean files…") { model.save() }.buttonStyle(.borderedProminent).controlSize(.large).disabled(model.ready.isEmpty || model.isProcessing).keyboardShortcut("s",modifiers:.command)
            }
            Text(model.status).font(.system(size:12)).foregroundColor(.secondary).textSelection(.enabled)
            Text("Review before sharing. Unusual secrets and identifying descriptions may remain. Cleaned output is for analysis, not deployment.").font(.system(size:11)).foregroundColor(.secondary).fixedSize(horizontal:false,vertical:true)
        }
    }
}
final class App: NSObject, NSApplicationDelegate {
    var window: NSWindow!
    let model = Model(defaults: .standard, backgroundCleaning:true)
    func applicationDidFinishLaunching(_ notification: Notification) {
        window = NSWindow(contentRect:NSRect(x:0,y:0,width:1200,height:800),styleMask:[.titled,.closable,.miniaturizable,.resizable],backing:.buffered,defer:false)
        window.title = "Config Cleaner — " + appVersionLabel; window.minSize = NSSize(width:1040,height:740)
        window.contentView = NSHostingView(rootView:ContentView(model:model))
        let menu = NSMenu(); let appItem = NSMenuItem(); menu.addItem(appItem)
        let appMenu = NSMenu(); appItem.submenu = appMenu
        let licenseItem = appMenu.addItem(withTitle:"License…",action:#selector(showLicense(_:)),keyEquivalent:"")
        licenseItem.target = self
        let noticesItem = appMenu.addItem(withTitle:"Third-Party Notices…",action:#selector(showThirdPartyNotices(_:)),keyEquivalent:"")
        noticesItem.target = self
        appMenu.addItem(NSMenuItem.separator())
        appMenu.addItem(withTitle:"Quit Config Cleaner",action:#selector(NSApplication.terminate(_:)),keyEquivalent:"q")
        let edit = NSMenuItem(); menu.addItem(edit); let editMenu = NSMenu(title:"Edit"); edit.submenu = editMenu
        editMenu.addItem(withTitle:"Copy",action:#selector(NSText.copy(_:)),keyEquivalent:"c")
        editMenu.addItem(withTitle:"Select All",action:#selector(NSText.selectAll(_:)),keyEquivalent:"a")
        NSApp.mainMenu = menu
        window.center(); window.makeKeyAndOrderFront(nil); NSApp.activate(ignoringOtherApps:true)
    }
    @objc private func showLicense(_ sender: Any?) { openLicensingDocument("LICENSE") }
    @objc private func showThirdPartyNotices(_ sender: Any?) { openLicensingDocument("THIRD-PARTY-NOTICES") }
    private func openLicensingDocument(_ name: String) {
        if let url = Bundle.main.url(forResource:name,withExtension:"txt"), NSWorkspace.shared.open(url) { return }
        let alert = NSAlert()
        alert.messageText = "Cannot open licensing document"
        alert.informativeText = "\(name).txt is missing or could not be opened. Check the application bundle or the project source repository."
        alert.runModal()
    }
    func applicationShouldTerminateAfterLastWindowClosed(_ sender: NSApplication) -> Bool { true }
    func application(_ sender: NSApplication, openFiles filenames: [String]) { model.add(filenames.map { URL(fileURLWithPath:$0) }) }
}
if CommandLine.arguments.contains("--version") {
    print(appVersionLabel)
} else if CommandLine.arguments.contains("--self-test") {
    let c = Cleaner()
    let input = "hostname edge-1\nusername admin secret 9 HASH\nip address 10.0.0.1 255.255.255.0\nneighbor 10.0.0.1\nipv6 address 2001:db8::1/64\nsnmp-server community PRIVATE RO\ntacacs-server key 7 ABC\n"
    let output = c.clean(input,hostname:true,addresses:true,secrets:true)
    assert(!output.contains("HASH") && !output.contains("PRIVATE") && !output.contains("ABC"))
    assert(!output.contains("edge-1") && !output.contains("10.0.0.1") && !output.contains("2001:db8::1"))
    assert(output.contains("neighbor " + c.ips["10.0.0.1"]!))
    assert(Cleaner().clean(input,hostname:false,addresses:false,secrets:false) == input)
    assert(cleanName(URL(fileURLWithPath:"/tmp/router.cfg")) == "router-clean.cfg")
    assert(output.contains("255.255.255.0"), "Label mode preserves recognized masks")
    assert(c.counts == [1, 3, 3, 0], "Replacement counts must reflect actual substitutions")
    let cases: [(String,String)] = [
        ("username admin privilege 15 secret 9 HASH", "username admin privilege 15 secret 9 [REDACTED]"),
        (" enable password level 15 7 HASH", " enable password level 15 7 [REDACTED]"),
        (" password 0 \"two words\"", " password 0 [REDACTED]"),
        ("snmp-server community PRIVATE RO ACL", "snmp-server community [REDACTED] RO ACL"),
        ("crypto isakmp key PRIVATE address 192.0.2.1", "crypto isakmp key [REDACTED] address 192.0.2.1"),
        ("neighbor 192.0.2.1 password 7 HASH", "neighbor 192.0.2.1 password 7 [REDACTED]"),
        ("tacacs-server key 7 HASH", "tacacs-server key 7 [REDACTED]"),
        (" key 7 HASH", " key 7 [REDACTED]"),
        (" key 123", " key [REDACTED]"),
        ("snmp-server user admin group v3 auth sha AUTHVALUE priv aes 128 PRIVVALUE", "snmp-server user admin group v3 auth sha [REDACTED] priv aes 128 [REDACTED]"),
        ("snmp-server host 192.0.2.1 version 2c PRIVATE", "snmp-server host 192.0.2.1 version 2c [REDACTED]"),
        ("username admin password HASH encrypted privilege 15", "username admin password [REDACTED] encrypted privilege 15"),
        (" description password recovery interface", " description password recovery interface"),
        ("no enable password", "no enable password"),
        ("password 7 HASH\r\n", "password 7 [REDACTED]\r\n"),
        ("-----BEGIN PRIVATE KEY-----\nABC\nDEF\n-----END PRIVATE KEY-----", "-----BEGIN PRIVATE KEY-----\n[REDACTED]\n-----END PRIVATE KEY-----"),
        (" certificate ca 01\n ABC\n DEF\n quit", " certificate ca 01\n[REDACTED]\n quit")
    ]
    for (source,expected) in cases {
        let cleaner = Cleaner()
        let actual = cleaner.clean(source,hostname:false,addresses:false,secrets:true)
        assert(actual == expected, "Credential syntax preservation failed: \(source) => \(actual)")
        assert(cleaner.clean(actual,hostname:false,addresses:false,secrets:true) == actual)
        assert(cleaner.counts == [0,0,0,0], "Redacting an already cleaned config must be idempotent")
    }
    let diff = DiffInfo("one\ntwo\nthree", "one\nREPLACED\nthree")
    assert(diff.removed == Set([1]) && diff.inserted == Set([1]))
    let multiline = DiffInfo("one\nkey1\nkey2\nthree", "one\nREDACTED\nthree")
    assert(multiline.removed == Set([1,2]) && multiline.inserted == Set([1]))
    let unchanged = DiffInfo("one\ntwo", "one\ntwo")
    assert(unchanged.removed.isEmpty && unchanged.inserted.isEmpty)
    let model = Model()
    model.files = [ConfigFile(url: URL(fileURLWithPath:"/a/router.cfg"), original:"hostname first",outputName:""), ConfigFile(url: URL(fileURLWithPath:"/b/router.cfg"), original:"hostname second",outputName:"")]
    model.refresh()
    assert(model.files.map { $0.outputName } == ["router-clean.cfg", "router-2-clean.cfg"])
    assert(model.totals == [2,0,0,0])
    model.host = false; model.refresh()
    assert(model.totals == [0,0,0,0] && model.files[0].cleaned == "hostname first")
    model.selected = model.files[0].id; model.remove(model.files[0].id)
    assert(model.selected == model.files.first?.id && model.files.count == 1)
    let identitySource = "password encryption aes\nip domain name example.internal\nip domain-name example.internal\nsnmp-server location Some street, City\nsnmp-server contact Test Person\n description Building uplink\nbanner motd ^C\nPrivate organization\nOffice address\n^C\ninterface Vlan10\nbanner login #Private message#\nend\n"
    let identityResult = Cleaner().clean(identitySource,hostname:false,addresses:false,secrets:true,identity:true)
    assert(identityResult == "password encryption aes\nip domain name [REDACTED]\nip domain-name [REDACTED]\n description [REDACTED]\ninterface Vlan10\nend\n")
    let snmpCases = [
        ("snmp-server host *10.51.24.9 TEST_COMMUNITY!", "snmp-server host *10.51.24.9 [REDACTED]"),
        ("snmp-server host 192.0.2.1 traps TEST_COMMUNITY udp-port 162", "snmp-server host 192.0.2.1 traps [REDACTED] udp-port 162"),
        ("snmp-server host 192.0.2.1 version 2c TEST_COMMUNITY", "snmp-server host 192.0.2.1 version 2c [REDACTED]"),
        ("snmp-server host 192.0.2.1 version 3 priv myuser", "snmp-server host 192.0.2.1 version 3 priv myuser"),
        (" password encryption aes", " password encryption aes")
    ]
    for (source, expected) in snmpCases {
        assert(Cleaner().clean(source,hostname:false,addresses:false,secrets:true) == expected)
    }
    assert(Cleaner().stripIdentity("banner exec !notice!\r\nend\r\n") == "end\r\n")
    assert(Cleaner().stripIdentity("banner motd ^C\nunterminated private banner") == "")
    let radiusCases: [(String,String)] = [
        (" server-private 192.0.2.93 key 6 TEST_ENCRYPTED_KEY", " server-private 192.0.2.93 key 6 [REDACTED]"),
        ("aaa group server radius SSB_RAD_SERVERS server-private *10.50.20.93 key 6 TEST_ENCRYPTED_KEY", "aaa group server radius SSB_RAD_SERVERS server-private *10.50.20.93 key 6 [REDACTED]"),
        (" server-private 192.0.2.93 auth-port 1812 acct-port 1813 timeout 5 key 7 TEST_KEY", " server-private 192.0.2.93 auth-port 1812 acct-port 1813 timeout 5 key 7 [REDACTED]"),
        (" server-private 2001:db8::1 key TEST_KEY", " server-private 2001:db8::1 key [REDACTED]"),
        (" server-private 192.0.2.93 key 0 \"two words\"", " server-private 192.0.2.93 key 0 [REDACTED]"),
        (" server-private 192.0.2.93 key 6 [REDACTED]", " server-private 192.0.2.93 key 6 [REDACTED]"),
        (" description server-private key troubleshooting", " description server-private key troubleshooting")
    ]
    for (source, expected) in radiusCases {
        let cleaner = Cleaner()
        assert(cleaner.clean(source,hostname:false,addresses:false,secrets:true) == expected)
        assert(cleaner.clean(expected,hostname:false,addresses:false,secrets:true) == expected)
    }
    assert(appVersionLabel == "v27.0.4 (build 11)")
    let suite = "local.cisco.configcleaner.tests." + UUID().uuidString
    let store = UserDefaults(suiteName:suite)!
    let firstLaunch = Model(defaults:store)
    assert(firstLaunch.host && firstLaunch.ip && firstLaunch.secret && firstLaunch.schemeMode)
    firstLaunch.host = false; firstLaunch.ip = false; firstLaunch.secret = false; firstLaunch.schemeMode = false
    firstLaunch.identityOptions = .none
    let nextLaunch = Model(defaults:UserDefaults(suiteName:suite)!)
    assert(!nextLaunch.host && !nextLaunch.ip && !nextLaunch.secret && !nextLaunch.schemeMode)
    assert(nextLaunch.identityOptions == .none)
    nextLaunch.identityOptions.serials = true
    nextLaunch.identityOptions.domains = true
    nextLaunch.ip = true
    let thirdLaunch = Model(defaults:UserDefaults(suiteName:suite)!)
    assert(thirdLaunch.ip && !thirdLaunch.host && !thirdLaunch.secret && !thirdLaunch.schemeMode)
    assert(thirdLaunch.identityOptions.serials && thirdLaunch.identityOptions.domains && !thirdLaunch.identityOptions.banners)
    assert(thirdLaunch.files.isEmpty && thirdLaunch.selected == nil)
    assert(store.dictionaryRepresentation().keys.filter { $0.hasPrefix("cleaning.") }.count == 16)
    let folderRoot = FileManager.default.temporaryDirectory.appendingPathComponent("cisco-folders-" + UUID().uuidString)
    let inputFolder = folderRoot.appendingPathComponent("input")
    let outputFolder = folderRoot.appendingPathComponent("output")
    try! FileManager.default.createDirectory(at:inputFolder,withIntermediateDirectories:true)
    try! FileManager.default.createDirectory(at:outputFolder,withIntermediateDirectories:true)
    assert(thirdLaunch.rememberedFolder(.input) == nil && thirdLaunch.rememberedFolder(.output) == nil)
    thirdLaunch.rememberFolder(inputFolder,for:.input)
    thirdLaunch.rememberFolder(outputFolder,for:.output)
    let fourthLaunch = Model(defaults:UserDefaults(suiteName:suite)!)
    assert(fourthLaunch.rememberedFolder(.input)?.path == inputFolder.path)
    assert(fourthLaunch.rememberedFolder(.output)?.path == outputFolder.path)
    thirdLaunch.rememberFolder(URL(string:"https://example.com")!,for:.input)
    assert(thirdLaunch.rememberedFolder(.input)?.path == inputFolder.path)
    fourthLaunch.files = [ConfigFile(url:inputFolder.appendingPathComponent("reset.cfg"),original:"hostname reset-router\npassword 7 RESET_TEST_KEY\nip address 192.0.2.1 255.255.255.0\n",outputName:"")]
    fourthLaunch.selected = fourthLaunch.files[0].id
    let selectedBeforeReset = fourthLaunch.selected
    fourthLaunch.resetOptions()
    assert(fourthLaunch.host && fourthLaunch.ip && fourthLaunch.schemeMode && fourthLaunch.secret)
    assert(fourthLaunch.identityOptions == IdentityOptions())
    assert(fourthLaunch.files.count == 1 && fourthLaunch.selected == selectedBeforeReset)
    assert(!fourthLaunch.files[0].cleaned.contains("RESET_TEST_KEY"))
    let afterReset = Model(defaults:UserDefaults(suiteName:suite)!)
    assert(afterReset.host && afterReset.ip && afterReset.schemeMode && afterReset.secret)
    assert(afterReset.identityOptions == IdentityOptions())
    assert(afterReset.rememberedFolder(.input)?.path == inputFolder.path)
    assert(afterReset.rememberedFolder(.output)?.path == outputFolder.path)
    print("Reset defaults, persisted options, preview refresh and retained folders checks passed")
    try! FileManager.default.removeItem(at:folderRoot)
    assert(fourthLaunch.rememberedFolder(.input) == nil && fourthLaunch.rememberedFolder(.output) == nil)
    print("Separate input/output folder persistence and missing-folder fallback checks passed")
    store.removePersistentDomain(forName:suite)
    print("Option persistence, false values, nested toggles and clean startup checks passed")
    runCoverageTests()
    runSchemeTests()
    print("All sanitizer, counts, diff, queue and naming checks passed")
} else {
    let app = NSApplication.shared; let delegate = App(); app.setActivationPolicy(.regular); app.delegate = delegate; app.run()
}
