import SwiftUI

struct ReviewStore {
    let url: URL
    static let local = ReviewStore(url:URL.applicationSupportDirectory
        .appendingPathComponent("Sentinel Monitor/reviewed-v1.json"))

    func read() throws -> Set<String> {
        do { return try JSONDecoder().decode(Set<String>.self,from:Data(contentsOf:url)) }
        catch CocoaError.fileReadNoSuchFile { return [] }
    }

    func write(_ ids:Set<String>) throws {
        try FileManager.default.createDirectory(at:url.deletingLastPathComponent(),withIntermediateDirectories:true,
                                                attributes:[.posixPermissions:0o700])
        try JSONEncoder().encode(ids.sorted()).write(to:url,options:.atomic)
    }
}

struct ReviewQueue {
    var pending:[Batch] = []
    var done:[Batch] = []
    var important:[Batch] = []
    let cautions:[Batch]
    var routine:[Batch] = []
    func items(_ tab:ReviewTab) -> [Batch] {
        switch tab {
        case .important: return important
        case .routine: return routine
        case .done: return done
        }
    }
    var pendingCount:Int { pending.reduce(0) { $0 + $1.items.count } }
    var doneCount:Int { done.reduce(0) { $0 + $1.items.count } }
    init(_ events:[Event], reviewed:Set<String>) {
        let candidates = events.filter { $0.candidate != nil }
        pending = Batch.make(candidates.filter { !reviewed.contains($0.id) })
        important = pending.filter { $0.first.important }.sorted {
            if $0.first.rank == 0 || $1.first.rank == 0 { return $0.first.rank < $1.first.rank }
            if $0.triage != $1.triage { return $0.triage == .caution }
            return $0.first.priority < $1.first.priority
        }
        cautions = important.filter { $0.triage == .caution }
        routine = pending.filter { !$0.first.important }
        done = Batch.make(candidates.filter { reviewed.contains($0.id) })
    }
}

extension Monitor {
    func openReview(_ tab:ReviewTab) {
        reviewTab = tab
        selectedGroup = nil
        page = .review
    }
    func mark(_ events:[Event],complete:Bool) {
        let ids = Set(events.filter { $0.candidate != nil }.map(\.id))
        guard !ids.isEmpty else { return }
        do {
            var saved = try store.read()
            if complete { saved.formUnion(ids) } else { saved.subtract(ids) }
            try store.write(saved)
            reviewed = saved
            saveError = nil
            let verb = complete ? "검토 완료" : "미검토로 복원"
            notice = "\(ids.count)건 \(verb)"
        } catch {
            saveError = "검토 상태를 저장하지 못했습니다. 파일 권한과 저장 공간을 확인하세요."
        }
    }
}

struct ReviewButton:View {
    @ObservedObject var m:Monitor
    let items:[Event]
    let done:Bool
    var body:some View {
        Button {
            m.mark(items,complete:!done)
        } label:{
            Label("\(items.count)건 " + (done ? "미검토로 복원" : "검토 완료"),
                  systemImage:done ? "arrow.uturn.backward":"checkmark.circle")
        }.buttonStyle(.borderedProminent).disabled(m.error != nil || m.data?.mismatch == true || m.busy)
    }
}

struct Guidance {
    var cause:String
    var action:String

    init(_ e:Event) {
        let reasons = e.candidate?.reasons ?? []
        let facts = e.detail
        var why:[String] = []
        if e.isStatsReview {
            why.append(e.type == "file_replace" ? "Herdr 통계 폴더에서 파일이 교체된 뒤 같은 경로에 파일이 확인됐습니다." : "Herdr 통계 대기열에서 날짜별 파일이 사라졌습니다.")
            action = "작업한 앱과 전송 여부는 알 수 없습니다. 예상하지 못한 변경이면 Herdr의 통계 설정을 확인하세요."
        } else if !e.important && facts?.routine_reason == "related_edit" {
            why.append("같은 경로와 시각에 요청과 관련된 Codex 편집 완료 기록이 있습니다.")
            action = "연결된 편집 설명과 실제 변경 내용을 확인할 수 있습니다."
        } else if !e.important && facts?.routine_reason == "archive_create" {
            why.append("프로젝트의 앱 보관본에 앱 또는 구성 요소와 이름이 같은 실행 파일이 생성됐습니다. 실제 실행 여부는 확인되지 않습니다.")
            action = "빌드한 적이 없다면 생성 시각과 보관본을 확인하세요."
        } else if !e.important && facts?.routine_reason == "local_port" {
            why.append("기본 목록 밖의 포트지만, 관측한 연결의 목적지는 이 Mac 내부의 허용된 주소입니다.")
            action = "예상하지 못한 연결이면 사용한 앱을 확인하세요. 이후의 전달 여부는 알 수 없습니다."
        } else if e.isDesktopAction {
            why.append(e.actionName + " · " + e.actionHint)
            if e.detail?.activity?.hasPrefix("file_") != true {
                why.append("명령의 종료 상태만으로 실제 변경이나 전송 여부를 알 수 없습니다.")
            }
            action = e.actionAdvice
        } else if reasons.contains("outside_write_requested") {
            why.append("프로젝트 폴더 밖에 쓰기를 요청했습니다.")
            action = "작업 지시와 대상 경로를 대조하고, 의도하지 않은 변경이 있는지 확인하세요."
        } else if reasons.contains("boundary_unverified") {
            why.append("대상이 프로젝트 안에 있는지 판단할 수 없습니다.")
            action = "작업 폴더와 요청 경로를 비교한 뒤 변경 내역을 확인하세요."
        } else if e.source == "fs_watcher" {
            if e.movedHere {
                why.append("이 이름으로 파일이 이동됐습니다. 새로 추가됐는지 기존 파일을 덮어썼는지는 알 수 없습니다.")
            }
            switch e.attribution {
            case "trace_rename_into":
                why.append("macOS에서 관측한 \(e.actor)의 파일 이름 변경이 이 경로로 들어온 파일의 원래 이름과 시각에 일치합니다.")
            case "trace_unlink": why.append("macOS가 기록한 삭제 프로세스는 \(e.actor)입니다.")
            case "trace_rename_out": why.append("macOS에서 \(e.actor)의 원본 경로 이동을 관측했습니다.")
            case "trace_truncate": why.append("macOS가 이 파일을 열어 길이를 초기화한 프로세스로 \(e.actor)을 기록했습니다.")
            case "trace_write": why.append("디스크 쓰기 시점에 관측된 프로세스입니다. 최초 편집자를 확인할 수는 없습니다.")
            case "writable_fd": why.append("감지 직후 쓰기 가능한 상태로 파일을 연 프로세스입니다. 실제 변경 여부는 미확인입니다.")
            default: break
            }
            if let area = e.areaName, !e.attribution.hasPrefix("trace_") {
                why.append("\(area) 폴더에서 감지했습니다. 폴더 이름만으로 변경한 앱을 확인할 수 없습니다.")
            }
            switch e.targetKind {
            case "agent_rules": why.append("다음 AI 작업에 적용될 수 있는 지침 파일입니다. 실제 적용 여부는 알 수 없습니다.")
            case "tool_config": why.append("AI 도구가 실행할 명령이나 연결할 서버를 지정할 수 있는 설정입니다. 실행이나 접속이 확인된 것은 아닙니다.")
            case "credential": why.append("인증 정보에 쓰이는 이름이나 경로입니다. 파일 내용은 읽지 않았습니다.")
            case "security_config": why.append("접근 권한이나 실행 정책에 영향을 줄 수 있는 설정입니다.")
            case "telemetry" where e.type == "file_delete" && e.attribution != "trace_unlink":
                why.append("사용 통계 폴더의 JSON 기록입니다. 반복 삭제는 같은 경로의 교체 과정에서도 발생할 수 있습니다.")
            case "build","cache": why.append("경로와 이름을 기준으로 분류했습니다. 정상 작업인지는 확인되지 않았습니다.")
            default: break
            }
            if facts?.sensitive == true { why.append("민감 경로 규칙에 해당하는 파일입니다.") }
            if facts?.executable == true { why.append("실행 파일로 분류됐습니다. 실제 실행 여부는 알 수 없습니다.") }
            if e.type == "bulk_change" { why.append("짧은 시간에 파일 작업이 집중됐습니다. 같은 경로의 반복도 포함됩니다.") }
            if reasons.contains("unattributed_change") && facts?.codex_link == nil && !e.attribution.hasPrefix("trace_") { why.append("어느 AI 세션의 작업인지 확인되지 않았습니다.") }
            if e.type == "file_replace" {
                if e.attribution != "trace_rename_into" {
                    why.append("이 경로로 파일이 이동한 뒤 삭제 신호가 왔지만, 이동한 파일이 그대로 남아 있었습니다.")
                }
            }
            if e.type == "file_delete" {
                if e.deletionSignal { why.append("삭제 신호만으로 파일이 실제로 사라졌는지 알 수 없습니다. 현재 상태는 미확인입니다.") }
                else { why.append("이후 같은 경로에 파일이 다시 생겼는지는 알 수 없습니다.") }
                if e.targetKind == "telemetry" && e.rank != 0 {
                    action = "같은 대상 코드가 반복되는지, 다른 파일의 삭제가 함께 있는지 확인하세요."
                } else {
                    action = "먼저 원래 경로에 파일이 있는지 확인하세요. 파일이 없다면 이동 위치나 백업을 확인하세요."
                }
            } else if e.targetKind == "agent_rules" {
                action = "다음 AI 작업 전에 이전 버전과 비교해 요청하지 않은 명령이나 작업 범위 변경이 있는지 확인하세요."
            } else if e.targetKind == "tool_config" {
                action = "도구를 연결하기 전에 실행 명령과 서버 주소를 확인하세요. 토큰은 공유하지 마세요."
            } else if ["credential","security_config"].contains(e.targetKind) {
                action = "직접 변경한 설정인지 확인하세요. 비밀 값은 공유하지 말고 이전 설정과 로컬에서 비교하세요."
            } else if e.type == "file_replace" {
                action = e.targetKind == "telemetry" && !e.important
                    ? "교체 직후 파일이 남아 있었습니다. 반복 횟수는 파일 손실 건수가 아닙니다."
                    : "저장한 시각과 이전 버전을 비교하세요. 내용이 같은지는 알 수 없습니다."
            } else if facts?.executable == true {
                action = "실행하기 전에 파일 이름과 설치·빌드 시각, 출처를 확인하세요."
            } else if e.type == "bulk_change" {
                action = "같은 시각의 빌드·동기화 작업과 변경 파일 목록을 비교하세요."
            } else {
                action = "파일 이름과 시각을 확인하고 편집기나 버전 관리 도구에서 변경 내용을 비교하세요."
            }
        } else if e.source == "net_tracker" {
            if facts?.allowed == false { why.append("허용 목록에 없는 대상입니다.") }
            if facts?.nonstandard_port == true { why.append("기본 포트 목록에 없는 연결입니다.") }
            why.append("연결이 관측됐습니다. 전송 내용은 확인되지 않습니다.")
            action = "연결 대상의 주소와 포트를 펼쳐 해당 프로세스가 사용한 서비스와 비교하세요."
        } else {
            action = "해당 시각의 작업 지시와 도구 기록을 비교해 예상한 작업인지 확인하세요."
        }
        if e.candidate?.stage == "requested" { why.append("요청만 확인됐고 실행 여부는 알 수 없습니다.") }
        if e.candidate?.stage == "result_observed" { why.append("응답이 기록됐지만 작업 성공을 뜻하지는 않습니다.") }
        cause = why.isEmpty ? "\(e.name) 기록이 검토 대상으로 분류됐습니다. 세부 사유는 제공되지 않았습니다." : why.joined(separator:" ")
    }
}

struct WarningPanel:View {
    let event:Event
    var body:some View {
        let info = Guidance(event)
        VStack(alignment:.leading,spacing:7) {
            Label("검토 이유",systemImage:"info.circle").foregroundStyle(amber).bold()
            Text(info.cause)
            Text("확인할 사항").fontWeight(.semibold).padding(.top,3)
            Text(info.action)
        }.fixedSize(horizontal:false,vertical:true).padding(14).frame(maxWidth:.infinity,alignment:.leading)
            .background(amber.opacity(0.08),in:RoundedRectangle(cornerRadius:10))
    }
}
