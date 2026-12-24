import SwiftUI

extension Event {
    var symbol:String { Page.allCases.first { $0.source == source }?.icon ?? "doc" }
}

struct Protection {
    let evidence:[String:String]
    func records(_ tool:String) -> String {
        let state = evidence[tool + "_records"] ?? "unknown"
        switch state {
        case "active": return "기록 수집 중"
        case "not_configured": return "기록 미설정"
        case "no_session": return "세션 없음"
        default: return "기록 " + titleFor(state)
        }
    }
    var registration:String {
        switch evidence["claude_registration"] {
        case "registered": return "등록 확인"
        case "absent": return "미등록"
        case "disabled": return "꺼짐"
        case "invalid": return "설정 오류"
        default: return "등록 미확인"
        }
    }
    var probe:String {
        switch evidence["claude_probe"] {
        case "passed": return "통과"
        case "failed": return "실패"
        default: return "미확인"
        }
    }
    var invocation:String {
        evidence["claude_invocation"] == "historical" ? "과거 호출 기록만 있음" : "실제 호출 미확인"
    }
    var boundary:String {
        switch evidence["project_boundary"] {
        case "configured": return "기준 폴더 지정"
        case "not_configured": return "기준 폴더 미지정"
        default: return "설정 미확인"
        }
    }
}

struct DesktopActivity {
    let state:String
    let last:Date?
    let requests, paired, sessions:Int
    let observed:Bool
    init(_ d:Snapshot, current:Bool) {
        let groups = d.review.sessions.filter { ["codex_desktop","codex_subagent","codex_cli"].contains($0.agent) }
        sessions = Set(groups.map(\.session)).count
        requests = groups.reduce(0) { $0 + ($1.call_count ?? 0) }
        paired = groups.reduce(0) { $0 + ($1.paired_results ?? 0) }
        let latest = d.events.first { $0.source == "agent_log" && $0.isCodex && $0.type == "agent_request" }?.time
        last = latest
        let status = current && !d.mismatch ? d.health.protection?["desktop_records"] ?? "unknown" : "unknown"
        observed = status == "active" && requests > 0 && (latest?.timeIntervalSince1970 ?? 0) >= (d.health.runtime?.process_started ?? .infinity)
        switch status {
        case "active": state = observed ? "도구 요청 기록 중" : "연결됨 · 새 요청 대기"
        case "not_configured", "disabled": state = "기록 수집 꺼짐"
        case "no_session": state = "세션을 찾지 못했습니다"
        case "starting": state = "첫 작업 기록 확인 중"
        default: state = "수집 확인 필요 · " + titleFor(status)
        }
    }
}

extension Dashboard {
    func protection(_ d:Snapshot, expanded:Bool) -> some View {
        let p = Protection(evidence:m.staleReason == nil ? d.health.protection ?? [:] : [:])
        return VStack(alignment:.leading,spacing:11) {
            HStack {
                Label("보호 범위",systemImage:"shield.lefthalf.filled").font(.title3.bold())
                Spacer()
                if !expanded {
                    Button { m.page = .health } label:{
                        Text("수집 공백 및 제한 \(d.review.gaps.count)건   ›   감시 상태")
                            .foregroundStyle(d.review.gaps.isEmpty ? teal : amber)
                    }.buttonStyle(.plain)
                }
            }
            protectionLine("Codex 로컬 세션",p.records("desktop"),"Desktop · 하위 에이전트 · 대화형 CLI 기록 대상")
            protectionLine("Claude Code",p.records("claude"),"Bash 사전 검사 " + p.registration + "  ·  " + p.invocation)
            protectionLine("Codex exec 전용 로그",p.records("codex"),"명령 실행 전 차단 미지원")
            protectionLine("프로젝트 경계",p.boundary,p.evidence["project_boundary"] == "configured" ?
                           "일부 Claude 쓰기 요청만 검토 가능" : p.evidence["project_boundary"] == "not_configured" ? "폴더 밖 쓰기 판정 불가" : "폴더 밖 쓰기 판정 범위 미확인")
            if expanded {
                Divider()
                Text("Claude Code  ·  사용자 설정에서 Bash 훅 \(p.registration)  /  24시간 내 이 버전의 자체 검사 \(p.probe)")
                Text("현재 작업에서 실행 전 차단이 동작했는지는 확인할 수 없습니다. 프로젝트 폴더에서 sentinel doctor로 등록과 호출 기록을 확인하세요.")
                Text("Codex 세션은 로컬 로그 수집 설정을 확인하세요. 경계 검토는 review_roots를 지정한 뒤 일부 Claude Write/Edit 요청에만 적용됩니다.").foregroundStyle(muted)
            }
        }.fixedSize(horizontal:false,vertical:true).panel(16)
    }

    func protectionLine(_ tool:String,_ state:String,_ meaning:String) -> some View {
        HStack(spacing:12) {
            Text(tool).fontWeight(.semibold).frame(width:108,alignment:.leading)
            Text(state).frame(width:133,alignment:.leading)
            Text(meaning).foregroundStyle(muted)
        }
    }

    func overview(_ d:Snapshot) -> some View {
        let q = m.queue
        let caution = q.cautions.count
        let urgent = q.important.filter { $0.first.rank == 0 }.count
        let limited = m.status != "감시 중" || !d.review.gaps.isEmpty || d.waitingPaths > 0
        let codex = d.health.protection?["desktop_records"] ?? "unknown"
        return VStack(alignment:.leading,spacing:16) {
            VStack(alignment:.leading,spacing:12) {
                HStack {
                    Label(m.status,systemImage:"shield").font(.title2.bold()).foregroundStyle(m.status == "감시 중" ? teal : amber)
                    Spacer()
                    Button("감시 상태  ›") { m.page = .health }
                }
                HStack(spacing:20) {
                    ForEach([Page.files,.net,.agents],id:\.self) { page in
                        let state = page == .agents ? codex : m.state(page.source ?? "")
                        Label((page == .agents ? "Codex" : page.rawValue) + "  " + (m.current ? titleFor(state) : "미확인"),systemImage:page.icon)
                    }
                }.foregroundStyle(muted)
                if limited {
                    Button("수집 공백·제한 \(d.review.gaps.count)건 · 대기 경로 \(d.waitingPaths)개  ›") { m.page = .health }.foregroundStyle(amber)
                }
            }.buttonStyle(.plain).panel(16)
            VStack(alignment:.leading,spacing:12) {
                HStack {
                    Text("주의 필요 \(caution)").font(.title3.bold()).foregroundStyle(caution > 0 ? Color.red : muted)
                    if urgent > 0 { Text("긴급 \(urgent)").foregroundStyle(.red).bold() }
                    Spacer()
                    Button(q.important.count > caution ? "확인 필요 \(q.important.count - caution)묶음 · 전체 검토  ›" : "전체 검토  ›") { m.openReview(.important) }.buttonStyle(.plain).foregroundStyle(teal)
                }
                if caution == 0 && !q.important.isEmpty {
                    Text("추가 확인이 필요한 기록은 활동에서 볼 수 있습니다.").foregroundStyle(muted)
                } else if q.important.isEmpty {
                    Text(limited ? "수집한 기록에 남은 검토 항목이 없습니다. 감시 범위를 확인하세요." : "수집한 기록에 남은 중요 변경이 없습니다.").foregroundStyle(muted)
                }
                ForEach(q.cautions.prefix(3)) { b in
                    let e = b.first
                    Button { m.inspect(e) } label:{
                        HStack(spacing:12) {
                            Image(systemName:e.symbol).frame(width:22)
                            Text(e.rank == 0 ? "긴급" : b.triage.rawValue).foregroundStyle(b.triage.color).bold()
                            Text(e.explanation?.title ?? b.taskTitle).fontWeight(.semibold)
                            Text(b.correlation ?? e.edit?.file ?? e.hint).foregroundStyle(muted).truncationMode(.middle)
                            Spacer()
                            if b.items.count > 1 { Text("\(b.items.count)회") }
                            Text(clock(e.time)).monospacedDigit().foregroundStyle(muted)
                            Image(systemName:"chevron.right").foregroundStyle(muted)
                        }.lineLimit(1).frame(height:32).contentShape(Rectangle())
                    }.buttonStyle(.plain)
                }
            }.panel(16)
            changedFiles(d.events.filter { $0.isDesktopAction })
        }
    }
}
