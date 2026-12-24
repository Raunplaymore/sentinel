import SwiftUI

struct WatchReport:Decodable {
    struct Row:Decodable {
        let label,state:String
        let registered:Bool?
        let status:String?
        var waiting:Bool { status == "waiting" && state == "missing" }
        var issue:Bool { !waiting && (registered != true || state != "readable") }
        var registration:String {
            switch status {
            case "active": return "등록"
            case "waiting": return "대기 중"
            case "denied": return "권한 부족"
            case "unavailable": return "감시 중단"
            case "missing": return "필수 경로 없음"
            case "unsupported": return "지원 안 됨"
            case nil: return registered.map { $0 ? "등록" : "건너뜀" } ?? "미확인"
            default: return "등록 실패"
            }
        }
        var title:String {
            switch state {
            case "missing": return "경로 없음"
            case "broken": return "연결 끊김"
            case "denied": return "접근 제한"
            case "readable": return "접근 가능"
            default: return "미확인"
            }
        }
        var advice:String {
            if waiting { return "선택 경로입니다. 생성되면 다음 데몬 점검에서 자동 등록합니다. 등록 전 변경은 놓칠 수 있습니다." }
            if status == "unsupported" { return "새 심볼릭 링크나 일반 파일·폴더가 아닌 경로는 자동 등록하지 않습니다." }
            if status == "unavailable" { return "감시 서비스와 수집기 상태를 확인하세요." }
            if status != nil && state == "missing" { return "경로가 없습니다. 설정과 실제 위치를 확인하세요. 복구되면 다음 점검에서 자동 등록합니다." }
            if status != nil && state == "readable" {
                return registered == true ? "최근 데몬 점검에서 등록을 확인했습니다." : "다음 점검에서 등록을 다시 시도합니다. 계속 실패하면 권한과 데몬 로그를 확인하세요."
            }
            switch state {
            case "missing": return "사용하지 않는 경로라면 비워 두세요. 나중에 생기면 데몬을 재시작한 뒤 등록 여부를 확인하세요."
            case "broken": return "심볼릭 링크의 대상이 실제로 존재하는지 확인하세요."
            case "denied": return "Finder의 정보 가져오기에서 읽기 권한과 macOS 개인정보 보호 설정을 확인하세요."
            case "readable" where registered == false: return "시작할 때 건너뛴 경로입니다. 데몬을 재시작한 뒤 등록 여부를 확인하세요."
            case "readable" where registered == true: return "시작 로그에 등록됐고 현재 접근 가능합니다. 개별 이벤트 수집을 보장하지는 않습니다."
            default: return "로그와 설정이 일치하는지, 경로가 홈 폴더 안에 있는지 확인하세요."
            }
        }
    }
    let rows:[Row]
    let enabled:Bool
    static func read(_ health:Health) throws -> Self {
        let bin = URL.homeDirectory.appendingPathComponent(".local/bin/sentinel").resolvingSymlinksInPath().deletingLastPathComponent()
        #if MONITOR_TEST
        let script = URL(fileURLWithPath:"monitor/watch_paths.py").path
        #else
        guard let script = Bundle.main.path(forResource:"watch_paths",ofType:"py") else { throw ReadError.missing }
        #endif
        let args = ["-I","-B",script,String(health.runtime?.pid ?? 0),String(health.runtime?.process_started ?? 0),health.coverage.runtime]
        let data = try Reader.run(bin.appendingPathComponent("python").path,args)
        return try JSONDecoder().decode(Self.self,from:data)
    }
}

struct WatchPanel:View {
    let health:Health
    let stamp:Date
    var load: @Sendable (Health) throws -> WatchReport = { try WatchReport.read($0) }
    @State private var report:WatchReport?
    @State private var filter = 0
    @State private var failed = false
    @State private var checked:Date?
    @State private var expanded:Int?
    @State private var refresh = 0
    var body:some View {
        VStack(alignment:.leading,spacing:14) {
            HStack {
                Label("파일 · " + titleFor(health.coverage.collectors["fs_watcher"] ?? "unknown"),systemImage:"folder").font(.headline)
                Spacer()
                if let checked { Text(clock(checked,"HH:mm:ss")+" 확인").foregroundStyle(muted) }
                Button("경로 다시 확인") { refresh += 1 }
            }
            if failed {
                Text("경로 진단을 불러올 수 없습니다. 기본 pipx 설치와 LaunchAgent의 설정 파일을 확인하세요.").foregroundStyle(amber)
            } else if let r = report {
                let live = r.rows.contains{$0.status != nil}
                let waiting = r.rows.filter{$0.waiting}.count
                let issues = r.rows.filter(\.issue).count
                let count = r.rows.filter{$0.registered == true}.count
                let known = r.rows.contains{$0.registered != nil}
                HStack {
                    Text("설정 \(r.rows.count)개   ·   " + (known ? (live ? "등록 \(count)개" : "시작 시 등록 \(count)개") : "등록 정보 미확인")).font(.title3.bold())
                    Spacer()
                    Picker("필터",selection:$filter) {
                        Text("확인 필요 \(issues)").tag(1)
                        if live { Text("대기 \(waiting)").tag(2) }
                        Text("전체 \(r.rows.count)").tag(0)
                    }.pickerStyle(.segmented).labelsHidden().frame(width:live ? 305:220)
                }
                if !r.enabled || !known {
                    Text(r.enabled ? "현재 데몬과 일치하는 시작 로그를 확인하지 못했습니다." : "설정 파일에서 파일 감시가 꺼져 있습니다.").foregroundStyle(amber)
                } else if live && waiting > 0 {
                    Text("선택 경로는 생성 후 다음 점검에서 자동 등록됩니다. 등록 전의 이벤트는 수집되지 않을 수 있습니다.").foregroundStyle(muted)
                } else if r.rows.contains(where:{$0.state == "missing"}) {
                    Text("없는 경로는 감시할 수 없습니다. 경고를 없애려고 빈 파일이나 폴더를 만들 필요는 없습니다.").foregroundStyle(muted)
                }
                HStack {
                    Text("설정 경로")
                    Spacer()
                    Text(live ? "최근 점검" : "시작 로그").frame(width:105)
                    Text("현재 상태").frame(width:110)
                    Color.clear.frame(width:16,height:1)
                }.font(.caption.bold()).foregroundStyle(muted)
                ScrollView {
                    VStack(alignment:.leading,spacing:0) {
                        if filter == 2 && waiting == 0 { Text("대기 중인 경로가 없습니다.").padding() }
                        if filter == 1 && issues == 0 { Text("확인이 필요한 경로가 없습니다.").padding() }
                        ForEach(r.rows.indices,id:\.self) { i in
                            let row = r.rows[i]
                            if filter == 0 || (filter == 1 && row.issue) || (filter == 2 && row.waiting) {
                                Divider()
                                Button { expanded = expanded == i ? nil : i } label:{
                                    HStack {
                                        Text(row.label).font(.body.monospaced()).lineLimit(1).truncationMode(.middle).help(row.label)
                                        Spacer()
                                        Text(row.registration).foregroundStyle(muted).frame(width:105)
                                        Text(row.title).foregroundStyle(row.waiting ? muted : (row.state == "readable" ? teal : amber)).frame(width:110)
                                        Image(systemName:expanded == i ? "chevron.down":"chevron.right").frame(width:16)
                                    }.frame(height:43).contentShape(Rectangle())
                                }.buttonStyle(.plain)
                                if expanded == i {
                                    Text(row.label).textSelection(.enabled).font(.callout.monospaced())
                                    Text(row.advice).foregroundStyle(muted).fixedSize(horizontal:false,vertical:true).padding(.vertical,9)
                                }
                            }
                        }
                    }
                }
                Divider()
                HStack {
                    Text("경로를 눌러 해결 방법을 확인하세요. 다시 확인은 감시 설정을 바꾸지 않습니다.").font(.callout).foregroundStyle(muted)
                    Spacer()
                    Button("Finder에서 설정 보기") {
                        NSWorkspace.shared.activateFileViewerSelecting([URL.homeDirectory.appendingPathComponent(".config/sentinel/config.yaml")])
                    }
                }
            } else { ProgressView("경로 확인 중") }
            Spacer(minLength:0)
        }.panel().task(id:"\(stamp.timeIntervalSince1970)-\(refresh)") {
            let result = await Task.detached { [health,load] in try? load(health) }.value
            guard !Task.isCancelled else { return }
            if report?.rows.map(\.label) != result?.rows.map(\.label) { expanded = nil }
            report = result
            failed = result == nil
            checked = Date()
        }
    }
}
