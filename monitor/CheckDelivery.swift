import Foundation

@main struct CheckDelivery {
    static func main() async throws {
        let location = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at:location) }
        let gate = DeliveryGate(folder:location)
        let key = "event." + UUID().uuidString.lowercased()
        do {
            _ = try await gate.submit(key) { throw CocoaError(.fileWriteUnknown) }
            preconditionFailure("Submission failure lost")
        } catch CocoaError.fileWriteUnknown {}
        let sent = try await withThrowingTaskGroup(of:Bool.self) { tasks in
            for _ in 0..<8 {
                tasks.addTask {
                    try await gate.submit(key) {
                        // Exceed the old half-second lock timeout.
                        try await Task.sleep(nanoseconds:750_000_000)
                        return true
                    }
                }
            }
            var count = 0
            for try await didSend in tasks where didSend { count += 1 }
            return count
        }
        precondition(sent == 1)
        print("PASS 8 slow concurrent requests, submissions:",sent)
        let distinct = try await DeliveryGate(folder:location).submit("event." + UUID().uuidString) { true }
        let again = try await DeliveryGate(folder:location).submit(key) { true }
        precondition(distinct && !again)
        print("PASS concurrent notification submissions, retry after failure, distinct ID")
    }
}
