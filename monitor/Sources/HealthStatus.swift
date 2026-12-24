import Foundation

extension Snapshot {
    // Match the daemon heartbeat deadline even when the dashboard window is closed.
    var deadline: Date {
        let limit = end.addingTimeInterval(120)
        guard health.coverage.runtime == "current" else { return limit }
        guard let r = health.runtime, let t = r.updated_epoch, let period = r.interval,
              (1...3600).contains(period), t <= end.timeIntervalSince1970 else { return end }
        return min(limit,Date(timeIntervalSince1970:t + Double(period * 3)))
    }
    func freshness(at now:Date) -> String? {
        if now < end || now >= end.addingTimeInterval(120) { return "이전 기록" }
        if now >= deadline { return "확인 만료" }
        return nil
    }
}

extension Monitor {
    var staleReason:String? {
        if error != nil { return "조회 실패" }
        return data?.freshness(at:Date())
    }
    var current:Bool {
        staleReason == nil && data?.health.coverage.runtime == "current"
    }
    func state(_ key:String) -> String {
        guard current else { return "unknown" }
        return data?.collectors[key] ?? "unknown"
    }
    var collectionLabel:String { status == "감시 중" ? "수집 중" : status }
    var menuStatus:String { "Sentinel · " + collectionLabel }
}

func remedy(_ source:String, _ reason:String) -> String {
    switch reason {
    case "permission_denied":
        return source == "fs_watcher" ? "감시 경로에서 거부된 항목과 해당 폴더의 읽기 권한을 확인하세요." :
            "해당 수집기가 접근할 수 있는 사용자와 읽기 권한을 확인한 뒤 새로 고치세요."
    case "waiting": return "선택 경로가 생기면 자동으로 등록됩니다. 감시 경로에서 대기 목록을 확인하세요."
    case "missing", "partial", "unavailable", "limited":
        if source == "fs_watcher" { return "감시 경로에서 누락된 경로와 제외 사유를 확인하세요." }
        if source == "net_tracker" { return "현재 사용자와 감시 대상 프로세스를 확인하세요. 짧은 연결은 놓칠 수 있습니다." }
        return "에이전트의 로그 기록 설정과 로그 파일의 읽기 권한을 확인하세요."
    case "stopped": return "터미널에서 sentinel doctor로 중지 원인을 확인하고 감시 서비스를 다시 시작하세요."
    case "expired" where ["codex_desktop","codex_cli","claude_code","cursor"].contains(source):
        return "수집 상태 확인이 늦어졌습니다. 기록 유실 여부는 알 수 없습니다. 마지막 성공 시각과 해당 시간의 AI 작업을 확인하세요."
    case "expired", "stale", "missing_heartbeat": return "새로 고침 후 마지막 상태 보고가 갱신되지 않으면 sentinel doctor로 서비스를 확인하세요."
    case "no_history": return "첫 상태 보고 전이거나 보관 기간을 벗어난 구간입니다. 최근 기간으로 좁혀 확인하세요."
    case "restart": return "재시작 이후 마지막 성공 시각이 갱신됐는지 확인하세요."
    case "before_boot": return "마지막 보고 이후 Mac이 다시 켜질 때까지 기록이 없습니다. 이 기록만으로 종료 시각이나 원인을 알 수 없습니다."
    case "boot_to_monitor": return "Sentinel은 사용자 로그인 후 시작됩니다. Mac 시동부터 첫 상태 보고까지의 활동은 확인할 수 없습니다."
    case "includes_sleep": return "상태 보고가 없는 구간에 Mac이 잠든 시간이 포함됩니다. 깨어 있던 시간의 수집 여부도 확인할 수 없습니다."
    case "starting": return "AI 작업 기록을 처음 확인하는 중입니다. 첫 확인이 끝나기 전의 수집 여부는 알 수 없습니다."
    case "disabled", "all_disabled", "source_changed": return "감시 설정에서 필요한 수집기가 켜져 있는지 확인하세요."
    case "invalid_rows", "invalid_history", "unsupported_record", "unsupported":
        return "원본 기록을 보존하고 CLI와 기록 형식의 호환성을 확인하세요."
    case "clock_change": return "Mac의 날짜와 시간대를 확인한 뒤 앞뒤 구간의 기록을 함께 살펴보세요."
    case "storage_failures": return "디스크 여유 공간과 기록 폴더의 쓰기 권한을 확인하세요."
    case "dropped": return "이벤트 유실 수치가 계속 늘어나는지 확인하고 다른 로그와 대조하세요."
    default: return "새로 고침 후에도 확인되지 않으면 터미널에서 sentinel doctor를 실행하세요."
    }
}
