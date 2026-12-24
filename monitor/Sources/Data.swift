import Foundation


struct Envelope<T: Decodable>: Decodable {
    let version: Int
    let kind: String
    let data: T
}

struct Coverage: Decodable {
    let runtime: String
    let collectors: [String:String]
    let network_scope: String?
    let claude_bash: [String:String]?
    enum CodingKeys: CodingKey { case runtime, collectors, network_scope, claude_bash }
    init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        runtime = try c.decode(String.self, forKey: .runtime)
        collectors = try c.decode([String:String].self, forKey: .collectors)
        network_scope = try c.decodeIfPresent(String.self, forKey: .network_scope)
        struct Hook: Decodable { let registration: String }
        claude_bash = try c.decodeIfPresent(Hook.self, forKey: .claude_bash).map { ["registration": $0.registration] }
    }
}
struct Health: Decodable {
    struct Runtime: Decodable {
        let pid, dropped, storage_failures, pending, interval: Int?
        let updated_epoch, process_started: Double?
        struct Sample:Decodable { let waiting:Int?; let success_epoch:Double? }
        let checks:[String:Sample]?
    }
    let protection: [String:String]?
    let coverage: Coverage
    let runtime: Runtime?
}
struct Gap: Decodable {
    let source, reason: String
    let since, until: Double
}
struct Candidate: Decodable {
    let event_id, stage: String
    let reasons: [String]
}
struct Session: Decodable {
    let agent, session: String
    let call_count, paired_results:Int?
    let review: [Candidate]
    let evidence: [String]
}
struct Review: Decodable {
    struct Counts: Decodable {
        let events, recorded_sessions, candidates, invalid_rows, duplicates, untraceable: Int
    }
    struct Span: Decodable { let since, until: Double }
    let summary: Counts
    let window: Span
    let sessions: [Session]
    let unassigned: [Candidate]
    let routine: [Candidate]?
    let gaps: [Gap]
}
struct Evidence:Decodable {
    let sensitive, executable, allowed, nonstandard_port:Bool?
    var activity:String? = nil
    var outcome:String? = nil
    var cautions:[String]? = nil
    var codex_link:String? = nil
    var linked_id:String? = nil
    var linked_at:Double? = nil
    var linked_risk:Bool? = nil
    var request_topic:String? = nil
    var arrival:String? = nil
    var stats_change:Bool? = nil
    var routine_reason:String? = nil
    var flags:String { [sensitive == true, executable == true, allowed == false, nonstandard_port == true].map { $0 ? "1":"0" }.joined() }
}

struct Report: Decodable {
    struct Row: Decodable {
        let at: Double
        let source, event_type, severity, token, event_id: String
        let actor_name, display, target_kind, attribution, target_area: String?
        let detail: Evidence?
        let target_known, replacement: Bool?
        let edit:CodexEdit?
        let explanation:ChangeNote?
    }
    let events: [Row]
}

func titleFor(_ key: String) -> String {
    ["limited":"범위 제한", "unsupported_record":"미지원 기록", "unsupported":"미지원", "missing":"경로 없음",
     "clock_change":"시각 변경", "source_changed":"수집기 변경", "invalid_history":"상태 기록 손상",
     "all_disabled":"전체 감시 꺼짐", "cursor":"Cursor", "net_tracker":"네트워크", "fs_watcher":"파일", "agent_log":"에이전트", "daemon":"감시 서비스",
     "claude_code":"Claude Code", "codex_subagent":"Codex 하위 에이전트", "codex_cli":"Codex CLI", "codex_desktop":"Codex Desktop", "audit":"감사 기록",
     "no_history":"수집 이력 없음", "permission_denied":"권한 거부", "restart":"서비스 재시작",
     "before_boot":"Mac 재시동 전 기록 공백", "boot_to_monitor":"Mac 시동 후 감시 시작 전", "starting":"첫 수집 확인 중",
     "missing_heartbeat":"상태 보고 누락", "includes_sleep":"절전 포함", "stopped":"중지됨", "waiting":"대기 중", "active":"정상", "partial":"부분 감시",
     "current":"실행 중", "disabled":"꺼짐", "unknown":"미확인", "expired":"확인 만료", "stale":"이전 기록",
     "unavailable":"사용 불가", "error":"오류", "invalid_rows":"손상된 기록", "dropped":"이벤트 유실",
     "storage_failures":"저장 실패", "file_modify":"파일 수정", "file_delete":"파일 삭제",
     "file_replace":"파일 교체", "file_move":"파일 이동", "file_create":"파일 생성", "bulk_change":"대량 파일 변경", "net_connect":"네트워크 연결",
     "agent_tool_use":"도구 사용 요청", "agent_command":"명령 요청", "agent_request":"도구 요청",
     "codex_action":"Codex 작업", "agent_result":"도구 응답", "unattributed_change":"변경 주체 미확인", "outside_write_requested":"프로젝트 밖 쓰기 요청",
     "boundary_unverified":"프로젝트 경계 미확인", "warning":"경고", "critical":"긴급", "info":"정보",
     "observed":"관측됨", "requested":"요청됨", "result_observed":"응답 확인"][key] ?? key
}

struct Event: Identifiable {
    let id, source, type, level, actor, token, session: String
    let time: Date
    let candidate: Candidate?
    let reveal: String?
    let detail:Evidence?
    var targetKind = "other"
    var attribution = "unknown"
    var targetArea:String? = nil
    var edit:CodexEdit? = nil
    var explanation:ChangeNote? = nil
    var movedHere:Bool { source == "fs_watcher" && type == "file_move" && detail?.arrival != nil }
    var deletionSignal:Bool {
        source == "fs_watcher" && type == "file_delete" && !["trace_unlink","trace_rename_out"].contains(attribution)
    }
    var name: String {
        if movedHere { return "파일 이동됨 · 도착 경로" }
        if deletionSignal { return "파일 삭제 신호" }
        if source == "fs_watcher" && type == "file_delete" && attribution == "trace_rename_out" { return "파일 이동" }
        return titleFor(type)
    }
    var rank: Int { level == "critical" ? 0 : level == "warning" ? 1 : 2 }
    // A save can emit a create and a modify for the same target. Never
    // combine different severity, actor, evidence or destructive actions.
    var group: [String] {
        let action = source == "fs_watcher" && ["file_create","file_modify"].contains(type) ? "write" : type
        var keys = [source, action, level, actor, token, session, targetKind, attribution, targetArea ?? "", detail?.flags ?? "0000", candidate?.stage ?? ""] + (candidate?.reasons ?? [])
        keys.append(detail?.arrival ?? "")
        keys.append(detail?.stats_change == true ? "stats" : "")
        keys.append(detail?.routine_reason ?? "")
        keys.append(triage.rawValue)
        if isDesktopAction { keys += [detail?.activity ?? "",detail?.outcome ?? ""] + (detail?.cautions ?? []) }
        if edit != nil { keys.append(id) }
        return keys
    }
    var label: String { if isDesktopAction { return "Codex · " + actionHint }; return (areaName.map { $0 + " 폴더" } ?? titleFor(source)) + " · " + actorLabel }
    var reference:String { "#" + token.prefix(6) }
    func matches(_ input:String) -> Bool {
        let query = input.trimmingCharacters(in:.whitespacesAndNewlines)
        if query.isEmpty { return true }
        if query.first == "#" {
            return query.count > 1 && reference.uppercased().hasPrefix(query.uppercased())
        }
        let fields = [id,source,name,headline,type,label,reference,session,titleFor(level)]
        let searchable = fields + [explanation?.title ?? "", explanation?.what ?? ""]
        return (searchable + [edit?.location ?? "",edit?.previous ?? ""])
            .contains { $0.localizedCaseInsensitiveContains(query) }
    }
}

struct Batch: Identifiable {
    let first: Event
    let items: [Event]
    var id: String { first.id }
    var headline:String {
        if first.source == "fs_watcher", items.contains(where:{ $0.type != first.type }) {
            return first.role + " 생성·수정"
        }
        return first.headline
    }
    // Show an interval only for a consistent series in this visible group.
    var cadence:String? {
        guard first.source == "fs_watcher", items.count >= 4, let last = items.last else { return nil }
        let mean = first.time.timeIntervalSince(last.time) / Double(items.count - 1)
        guard mean >= 2, mean < 3600, zip(items,items.dropFirst()).allSatisfy({
            abs($0.time.timeIntervalSince($1.time) - mean) <= mean * 0.15
        }) else { return nil }
        return "약 \(Int(mean.rounded()))초 간격"
    }
    var activitySummary:String {
        let area = first.areaName.map { $0 + " 폴더 · " } ?? ""
        return area + headline + " \(items.count)회" + (cadence.map { " · " + $0 } ?? "")
    }
    static func make(_ events: [Event]) -> [Batch] {
        Dictionary(grouping: events, by: \.group).values.compactMap { list in
            list.first.map { Batch(first: $0, items: list) }
        }.sorted {
            if $0.first.rank != $1.first.rank { return $0.first.rank < $1.first.rank }
            return $0.first.time > $1.first.time
        }
    }
}

struct Snapshot {
    let health: Health
    let review: Review
    let events: [Event]
    let batches: [Batch]
    let hours: Int
    let mismatch: Bool
    var end: Date { Date(timeIntervalSince1970: review.window.until) }
    var start: Date { Date(timeIntervalSince1970: review.window.since) }
    var collectors: [String:String] { health.coverage.collectors }
    var waitingPaths:Int {
        guard health.coverage.runtime == "current", collectors["fs_watcher"] != "disabled" else { return 0 }
        return health.runtime?.checks?["fs_watcher"]?.waiting ?? 0
    }
    var status: String {
        if health.coverage.runtime != "current" { return titleFor(health.coverage.runtime) }
        if mismatch { return "기록 불일치" }
        if !collectors.isEmpty && collectors.values.allSatisfy({ $0 == "disabled" }) { return "감시 꺼짐" }
        if collectors.values.contains("permission_denied") { return "권한 거부" }
        if collectors["fs_watcher"] == "unavailable" { return "파일 감시 중단" }
        if collectors["fs_watcher"] == "waiting" && collectors.values.allSatisfy({ ["active","waiting","disabled"].contains($0) }) { return "파일 감시 대기 중" }
        if ["fs_watcher","agent_log","net_tracker"].contains(where:{ collectors[$0] == nil }) || !collectors.values.contains("active") { return "감시 확인 필요" }
        if collectors.values.contains(where: { !["active","disabled"].contains($0) }) { return "부분 감시" }
        if let protection = health.protection, protection["desktop_records"] != "active" { return "부분 감시" }
        return "감시 중"
    }
    init(health: Health, review: Review, report: Report, hours: Int) throws {
        self.health = health
        self.review = review
        self.hours = hours
        let span = review.window
        guard abs(span.until - span.since - Double(hours * 3600)) < 1 else { throw ReadError.invalid }
        var candidates = [String:Candidate](), sessions = [String:String]()
        for c in review.routine ?? [] { candidates[c.event_id] = c }
        for c in review.unassigned { candidates[c.event_id] = c }
        for s in review.sessions {
            for c in s.review { candidates[c.event_id] = c }
            for id in s.evidence { sessions[id] = s.session }
        }
        var seen = Set<String>(), result = [Event]()
        var invalid = false
        for row in report.events {
            let id = row.event_id
            guard !id.isEmpty, seen.insert(id).inserted, row.token.utf8.count == 64,
                  row.at >= span.since, row.at <= span.until else {
                invalid = true
                continue
            }
            let t = Date(timeIntervalSince1970:row.at)
            let token = row.token
            let reveal = row.source == "net_tracker" || (row.source == "fs_watcher" && row.target_known != false) ? row.display : nil
            let replacement = row.source == "fs_watcher" && row.event_type == "file_delete" && row.replacement == true
            result.append(Event(id:id, source:row.source, type:replacement ? "file_replace" : row.event_type, level:row.severity,
                                actor:String((row.actor_name ?? "unknown").prefix(48)),token:token,
                                session:sessions[id] ?? "",time:t,candidate:candidates[id],reveal:reveal,detail:row.detail,
                                targetKind:row.target_kind ?? "other",attribution:row.attribution ?? "unknown",targetArea:row.target_area,edit:row.edit,explanation:row.explanation))
        }
        events = result.sorted { $0.time > $1.time }
        let flagged = events.filter { $0.candidate != nil }
        batches = Batch.make(flagged)
        let counts = review.summary
        mismatch = invalid || candidates.count != flagged.count || !Set(sessions.keys).isSubset(of:seen) || counts.events != events.count || counts.candidates + (review.routine?.count ?? 0) != flagged.count ||
            counts.invalid_rows + counts.untraceable + counts.duplicates > 0
    }
}

enum ReadError: LocalizedError {
    case missing, invalid, timeout, failed, large
    var errorDescription: String? {
        switch self {
        case .missing: return "Sentinel CLI를 찾지 못했습니다. pipx 설치 경로를 확인하세요."
        case .invalid: return "통합 조회 응답을 확인할 수 없습니다. 모니터와 Sentinel 버전을 확인하세요."
        case .timeout: return "조회 시간이 초과됐습니다. 더 짧은 기간을 선택하세요."
        case .failed: return "기록을 읽지 못했습니다. 터미널에서 sentinel doctor로 확인하세요."
        case .large: return "조회량이 많습니다. 기간을 줄여 주세요."
        }
    }
}

struct SnapshotPayload:Decodable {
    struct Page:Decodable {
        let offset:Int
        let events:[Report.Row]
    }
    let health:Health
    let review:Review
    let pages:[Page]
    let total,page_size:Int

    func assemble(hours:Int) throws -> Snapshot {
        guard (0...20000).contains(total), (1...2000).contains(page_size),
              review.summary.events == total + review.summary.untraceable else { throw ReadError.invalid }
        var rows = [Report.Row]()
        rows.reserveCapacity(total)
        for page in pages {
            guard page.offset == rows.count, !page.events.isEmpty,
                  page.events.count == min(page_size,total - rows.count) else { throw ReadError.invalid }
            rows.append(contentsOf:page.events)
        }
        guard rows.count == total else { throw ReadError.invalid }
        return try Snapshot(health:health,review:review,report:Report(events:rows),hours:hours)
    }
}

enum Reader {
    static func decode<T: Decodable>(_ bytes: Data, kind: String) throws -> T {
        guard let body = try? JSONDecoder().decode(Envelope<T>.self, from: bytes),
              body.version == 1, body.kind == kind else { throw ReadError.invalid }
        return body.data
    }

    private static func query(_ args:[String],fixtureHome:URL? = nil) throws -> Data {
        let home = FileManager.default.homeDirectoryForCurrentUser
        var paths = [home.appendingPathComponent(".local/bin/sentinel").path, "/opt/homebrew/bin/sentinel", "/usr/local/bin/sentinel"]
        #if MONITOR_TEST
        if let cli = ProcessInfo.processInfo.environment["MONITOR_FIXTURE_CLI"] { paths = [cli] }
        #endif
        guard let path = paths.first(where: FileManager.default.isExecutableFile(atPath:)) else { throw ReadError.missing }
        let python = URL(fileURLWithPath:path).resolvingSymlinksInPath().deletingLastPathComponent().appendingPathComponent("python").path
        #if MONITOR_TEST
        let archive = ProcessInfo.processInfo.environment["MONITOR_FIXTURE_ARCHIVE"] ?? URL(fileURLWithPath:"build/monitor/snapshot.pyz").path
        #else
        guard let archive = Bundle.main.path(forResource:"snapshot",ofType:"pyz") else { throw ReadError.missing }
        #endif
        let bytes:Data
        if FileManager.default.isExecutableFile(atPath:python) {
            bytes = try run(python,["-I","-B",archive] + args + ["--local-files"],fixtureHome:fixtureHome)
        } else {
            bytes = try run(path,["snapshot"] + args)
        }
        return bytes
    }

    static func comparison(_ id:String) throws -> FileComparison {
        try decode(query(["--compare-event",id,"--json"]),kind:"codex_diff")
    }

    static func load(hours: Int,fixtureHome:URL? = nil) throws -> Snapshot {
        let bytes = try query(["--since","\(hours)h","--json"],fixtureHome:fixtureHome)
        let payload:SnapshotPayload = try decode(bytes,kind:"monitor_snapshot")
        return try payload.assemble(hours:hours)
    }

    static func run(_ binary: String, _ args: [String],fixtureHome:URL? = nil) throws -> Data {
        let task = Process(), pipe = Pipe()
        task.executableURL = URL(fileURLWithPath: binary)
        task.arguments = args
        task.currentDirectoryURL = URL(fileURLWithPath: "/")
        task.environment = ["HOME":NSHomeDirectory(),"PATH":"/usr/bin:/bin:/usr/sbin:/sbin","PYTHONNOUSERSITE":"1"]
        #if MONITOR_TEST
        if let fixtureHome { task.environment?["HOME"] = fixtureHome.path }
        #endif
        task.standardOutput = pipe
        task.standardError = FileHandle.nullDevice
        task.standardInput = FileHandle.nullDevice
        try task.run()
        let deadline = DispatchTime.now() + 15
        let stop = DispatchWorkItem { if task.isRunning { task.terminate() } }
        DispatchQueue.global().asyncAfter(deadline:deadline, execute:stop)
        defer {
            stop.cancel()
            if task.isRunning { task.terminate() }
            pipe.fileHandleForReading.closeFile()
        }
        var data = Data()
        while let part = try pipe.fileHandleForReading.read(upToCount: 65536), !part.isEmpty {
            guard data.count + part.count <= 16 * 1024 * 1024 else { throw ReadError.large }
            data.append(part)
        }
        task.waitUntilExit()
        if DispatchTime.now() >= deadline { throw ReadError.timeout }
        if task.terminationStatus == 3 { throw ReadError.large }
        guard task.terminationStatus == 0 else { throw ReadError.failed }
        return data
    }
}
