import SwiftUI

enum Triage:String {
    case caution = "주의 필요", check = "확인 필요", routine = "일반 활동"

    var color:Color {
        switch self {
        case .caution: return .red
        case .check: return amber
        case .routine: return teal
        }
    }
}

extension Event {
    var isStatsReview:Bool {
        source == "fs_watcher" && targetArea == "herdr" && detail?.stats_change == true &&
        attribution == "unknown" && actor == "unknown" && level == "warning" &&
        ["file_replace","file_delete"].contains(type) && ["config","telemetry"].contains(targetKind) &&
        detail?.executable != true && detail?.allowed != false && detail?.linked_risk != true &&
        candidate?.reasons.allSatisfy { ["warning","unattributed_change","protected_change"].contains($0) } == true
    }
    var triage:Triage {
        if rank == 0 || detail?.allowed == false || detail?.linked_risk == true ||
            candidate?.reasons.contains("outside_write_requested") == true ||
            ["check","preserve"].contains(explanation?.scope?.state ?? "") ||
            ["credential","security_config","agent_rules","tool_config"].contains(targetKind) ||
            (detail?.cautions ?? []).contains(where:{ ["outside","credential","permission","publish"].contains($0) }) {
            return .caution
        }
        if !important { return .routine }
        if isStatsReview { return .check }
        if detail?.sensitive == true { return .caution }
        if detail?.request_topic == "review" && ["write","script","replace"].contains(detail?.codex_link ?? "") {
            return .caution
        }
        return .check
    }

    var linkLabel:String? {
        switch detail?.codex_link {
        case "write_mode", "script_mode": return "쓰기·실행 권한 명령"
        case "edit": return "편집 완료 기록"
        case "write": return "파일 쓰기 명령"
        case "script": return "스크립트 쓰기 명령"
        case "replace": return "교체 명령"
        case "launch": return "열기만 확인"
        case "temporary": return "임시 파일 추정"
        case "ambiguous": return "여러 작업 일치"
        default: return nil
        }
    }
}

extension Batch {
    var permissionCommand:Bool {
        items.contains { ["write_mode","script_mode"].contains($0.detail?.codex_link ?? "") }
    }
    var triage:Triage { permissionCommand ? .caution : first.triage }
    var taskTitle:String {
        guard first.source == "fs_watcher", first.detail?.executable == true else { return headline }
        if permissionCommand { return "실행 권한 설정 명령" }
        if first.detail?.codex_link == "temporary" { return "편집 중 임시 파일 추정" }
        if let name = first.reveal?.lowercased() {
            if name.contains("verify") || name.contains("check") { return "검증 스크립트 변경" }
            if name.contains("build") { return "빌드 스크립트 변경" }
            if name.contains("release") { return "배포 스크립트 변경" }
        }
        return headline
    }
    var correlation:String? {
        let links = items.compactMap(\.linkLabel)
        guard !links.isEmpty else { return nil }
        let counts = Dictionary(grouping:links,by:{ $0 })
        var parts = counts.keys.sorted().map { "\($0) \(counts[$0]?.count ?? 0)건" }
        if links.count < items.count { parts.append("미연결 \(items.count-links.count)건") }
        return "Codex · " + parts.joined(separator:" · ")
    }
}

struct CorrelationInfo:View {
    let batch:Batch
    let data:Snapshot?
    var body:some View {
        if let text = batch.correlation {
            VStack(alignment:.leading,spacing:6) {
                Text(text).fontWeight(.semibold)
                let topics = Set(batch.items.compactMap {
                    ["review":"변경 제한 표현","test":"검증","release":"빌드·배포","transition":"업그레이드·롤백","develop":"개발"][$0.detail?.request_topic ?? ""]
                })
                if !topics.isEmpty { Text("같은 작업의 요청 단서 · " + topics.sorted().joined(separator:" · ")) }
                if batch.permissionCommand {
                    Text("파일을 쓰고 실행을 허용하는 명령이 같은 작업에 있습니다. 기존 권한이 바뀌었는지는 확인할 수 없습니다. 직접 실행하기 전에 원래 요청에 필요한 파일인지 확인하세요.").foregroundStyle(amber)
                } else if let id = batch.first.detail?.linked_id, let match = data?.events.first(where:{ $0.id == id }),
                   let explanation = match.explanation {
                    ChangeExplanation(note:explanation)
                } else if batch.first.detail?.codex_link == "temporary" {
                    Text("원본 편집 명령과 같은 폴더·시각의 임시 이름입니다. 파일 내용은 확인되지 않았습니다.")
                } else {
                    Text("경로와 시각을 대조했습니다. 명령 기록만으로 실제 변경 주체나 최종 내용은 확정할 수 없습니다.")
                }
            }.font(.callout).foregroundStyle(muted)
        }
    }
}
