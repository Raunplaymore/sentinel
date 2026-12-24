import Foundation
import Darwin

// Both the running app and short-lived notification senders use this gate.
// Keep only recent request identifiers and times. A failed submission must
// never prevent a later retry, and a cache failure must not hide an alert.
struct DeliveryGate {
    let folder:URL
    static let local = DeliveryGate(folder:URL.cachesDirectory.appendingPathComponent("org.raunplaymore.sentinel.monitor"))
    var ledger:URL { folder.appendingPathComponent("recent-v1.json") }
    func acquire() async -> Int32? {
        do {
            try FileManager.default.createDirectory(at:folder,withIntermediateDirectories:true,
                attributes:[.posixPermissions:0o700])
        } catch { return nil }
        let fd = open(folder.appendingPathComponent("delivery.lock").path,O_CREAT | O_RDWR | O_NOFOLLOW | O_CLOEXEC,0o600)
        guard fd >= 0 else { return nil }
        // A busy sender isn't a cache failure. Never race it with an unlocked
        // submission. Wait off the main actor and Swift's cooperative executor.
        return await withCheckedContinuation { continuation in
            DispatchQueue.global(qos:.userInitiated).async {
                while flock(fd,LOCK_EX) != 0 {
                    if errno == EINTR { continue }
                    close(fd)
                    continuation.resume(returning:nil)
                    return
                }
                continuation.resume(returning:fd)
            }
        }
    }
    func recent(at now:Double) -> [String:Double] {
        guard let meta = try? ledger.resourceValues(forKeys:[.isRegularFileKey,.isSymbolicLinkKey,.fileSizeKey]),
              meta.isRegularFile == true, meta.isSymbolicLink != true, (meta.fileSize ?? .max) < 128*1024,
              let bytes = try? Data(contentsOf:ledger),
              let map = try? JSONDecoder().decode([String:Double].self,from:bytes) else { return [:] }
        return map.filter { key, stamp in
            let parts = key.split(separator:".",maxSplits:1)
            guard parts.count == 2, ["test","event"].contains(parts[0]),
                  UUID(uuidString:String(parts[1])) != nil else { return false }
            let age = now - stamp
            return age >= 0 && age < (parts[0] == "test" ? 15 : 180)
        }
    }
    func save(_ id:String, previous:[String:Double], at now:Double) {
        var entries = previous
        if entries.count >= 1024 {
            entries = Dictionary(uniqueKeysWithValues:entries.sorted { $0.value > $1.value }.prefix(1023).map { ($0.key,$0.value) })
        }
        entries[id] = now
        try? JSONEncoder().encode(entries).write(to:ledger,options:.atomic)
    }
    func submit(_ id:String, send:() async throws -> Bool) async throws -> Bool {
        let fd = await acquire()
        defer { if let fd { close(fd) } }
        let entries = recent(at:Date().timeIntervalSince1970)
        guard entries[id] == nil else { return false }
        guard try await send() else { return false }
        if fd != nil { save(id,previous:entries,at:Date().timeIntervalSince1970) }
        return true
    }
}
