import Foundation

enum ReviewTab { case important, routine, done }

extension Event {
    var areaName:String? {
        guard source == "fs_watcher", let targetArea else { return nil }
        return ["herdr":"Herdr","codex":"Codex","cursor":"Cursor","claude":"Claude"][targetArea]
    }
    var timelineLabel:String {
        guard source == "fs_watcher" else { return label + "  " + reference }
        return [areaName.map { $0 + " 폴더" }, fileFormat, actorLabel, reference]
            .compactMap { $0 }.joined(separator:" · ")
    }
    var actorLabel:String {
        guard !actor.isEmpty, actor != "unknown" else {
            if source == "fs_watcher" { return "변경한 앱 미확인" }
            return "주체 미확인"
        }
        if attribution == "session" { return titleFor(actor) + " 세션" }
        switch attribution {
        case "trace_rename_into": return (movedHere ? "이동한 앱 " : "교체한 앱 ") + actor
        case "trace_unlink": return actor + " · 삭제 추적"
        case "trace_rename_out": return actor + " · 이동 추적"
        case "trace_truncate": return actor + " · 쓰기 추적"
        case "trace_write": return actor + " · 디스크 쓰기 관측"
        case "writable_fd": return actor + " · 쓰기 핸들 추정"
        default: return titleFor(actor) + " 추정"
        }
    }

    var role:String {
        if isStatsReview { return "사용 통계" }
        switch targetKind {
        case "credential": return "인증 정보"
        case "security_config": return "보안 설정"
        case "agent_rules": return "AI 작업 지침"
        case "tool_config": return "MCP 도구 설정"
        case "project_config": return "프로젝트 설정"
        case "telemetry": return "사용 통계"
        case "cache": return "캐시"
        case "build": return detail?.executable == true ? "빌드 실행 파일" : "빌드 산출물"
        case "source": return "소스 코드"
        case "document": return "문서"
        case "executable": return "실행 파일"
        case "config": return "설정 파일"
        case "bulk": return "대량 변경"
        default: return detail?.sensitive == true ? "민감 경로 파일" : "일반 파일"
        }
    }
    var fileFormat:String? {
        guard source == "fs_watcher", let reveal else { return nil }
        let ext = (reveal as NSString).pathExtension.lowercased()
        let formats = ["json","jsonl","yaml","yml","toml","plist","py","js","ts","swift","sh","md","txt","pdf","csv","pem","key","zip","dylib"]
        return formats.contains(ext) ? ext.uppercased() : nil
    }
    var headline:String {
        if !important && detail?.routine_reason == "archive_create" { return "앱 보관본에 실행 파일 생성" }
        if !important && detail?.routine_reason == "local_port" { return "이 Mac 내부 연결" }
        if isDesktopAction { return actionName + (edit.map { " · " + $0.file } ?? "") }
        if candidate?.reasons.contains("outside_write_requested") == true { return "프로젝트 밖 쓰기 요청" }
        if type == "bulk_change" { return "대량 변경 감지" }
        if source == "fs_watcher" { return role + " " + name.replacingOccurrences(of:"파일 ",with:"") }
        if source == "net_tracker" && detail?.allowed == false { return "허용 목록 밖 연결" }
        return name
    }

    // The order is deliberate. A path classification can never demote an urgent
    // event or a boundary exception. Unknown kinds default to manual review.
    var important:Bool {
        if rank == 0 || detail?.stats_change == true || detail?.linked_risk == true || detail?.allowed == false { return true }
        if candidate?.reasons.contains(where:{ !["unattributed_change","warning"].contains($0) }) == true { return true }
        if detail?.sensitive != true {
            if source == "net_tracker" && type == "net_connect" && detail?.allowed == true &&
                detail?.routine_reason == "local_port" { return false }
            if source == "fs_watcher" && type == "file_create" && targetKind == "executable" &&
                attribution == "unknown" && detail?.routine_reason == "archive_create" { return false }
        }
        if source != "fs_watcher" { return true }
        if rank == 2 && detail?.routine_reason == "related_edit" && detail?.codex_link == "edit"
            && detail?.sensitive != true && detail?.executable != true && ["source","document"].contains(targetKind)
            && ["file_create","file_modify"].contains(type) { return false }
        if type == "bulk_change" { return rank < 2 }
        if ["credential","security_config","agent_rules","tool_config","project_config","executable"].contains(targetKind) { return true }
        if detail?.executable == true && targetKind != "build" { return true }
        if targetKind == "telemetry" { return false }
        if ["cache","build"].contains(targetKind) && detail?.sensitive != true { return false }
        return true
    }
    var priority:Int {
        if rank == 0 { return 0 }
        if triage == .caution { return 1 }
        if isDesktopAction && (explanation?.review == true || !attention.isEmpty) { return 1 }
        if candidate?.reasons.contains("outside_write_requested") == true ||
            ["credential","security_config","agent_rules","tool_config"].contains(targetKind) { return 1 }
        if ["file_delete","file_replace"].contains(type) || detail?.allowed == false { return 2 }
        return 3 + rank
    }
    var hint:String {
        if isDesktopAction { return actionHint }
        if candidate?.stage == "requested" { return "요청 기록 · 실행 미확인" }
        if candidate?.stage == "result_observed" { return "응답 기록 · 성공 미확인" }
        if source == "net_tracker" { return "연결 관측 · 전송 내용 미확인" }
        if type == "bulk_change" { return "작업 횟수 기준 · 파일 수 미확인" }
        if movedHere {
            switch detail?.arrival {
            case "present": return "이동 직후 파일 확인 · " + actorLabel
            case "absent": return "이동 직후 경로에 없음 · " + actorLabel
            default: return "이동 후 상태 미확인 · " + actorLabel
            }
        }
        if attribution.hasPrefix("trace_") { return actorLabel }
        if type == "file_replace" { return "교체 후 파일 확인 · " + actorLabel }
        if deletionSignal { return "삭제 신호 · 현재 상태 미확인" }
        if source == "fs_watcher", let format = fileFormat { return format + " · " + actorLabel }
        return actorLabel
    }
}

struct FileSummary {
    let paths, times, unknown, bulk, busiest:Int
    init(_ events:[Event]) {
        var counts = [String:Int]()
        var missing = 0, actions = 0, waves = 0
        for e in events where e.source == "fs_watcher" {
            if e.type == "bulk_change" { waves += 1; continue }
            actions += 1
            if e.reveal == nil { missing += 1 }
            else { counts[e.token,default:0] += 1 }
        }
        paths = counts.count
        times = actions
        unknown = missing
        bulk = waves
        busiest = counts.values.max() ?? 0
    }
    var breakdown:String {
        guard unknown == 0, paths > 1, busiest > 1 else { return text }
        return text + "   ·   한 경로 \(busiest)회, 나머지 \(paths - 1)개 경로 \(times - busiest)회"
    }
    var text:String {
        var pieces = [String]()
        if times > 0 {
            pieces.append("\(paths)개 경로 · \(times)회")
            if unknown > 0 { pieces.append("경로 미확인 \(unknown)회 포함") }
        }
        if bulk > 0 { pieces.append("대량 변경 감지 \(bulk)회") }
        return pieces.joined(separator:"  /  ")
    }
}
