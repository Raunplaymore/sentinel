import SwiftUI

struct CodexEdit:Decodable {
    let project, path:String
    let previous:String?
    let added, removed:Int?
    let hunks:[Int]?
    let operand:Bool?
    let turn:String?
    let brief:ChangeNote?

    var file:String { (path as NSString).lastPathComponent }
    var location:String { project + "  /  " + path }
    var changes:String {
        if let added, let removed { return "+\(added)  −\(removed)줄" }
        return operand == true ? "명령 대상" : "줄 수 미확인"
    }
}

struct EditInfo:View {
    let edit:CodexEdit
    let event:Event
    @State private var comparing = false
    var body:some View {
        VStack(alignment:.leading,spacing:7) {
            if let note = event.explanation {
                ChangeExplanation(note:note)
                Divider().padding(.vertical,4)
            }
            Label(edit.project,systemImage:"folder").font(.headline)
            if let old = edit.previous {
                Text("이전 경로   " + old).foregroundStyle(muted)
            }
            Text(edit.path).font(.body.monospaced()).textSelection(.enabled)
            HStack {
                Text(edit.changes).fontWeight(.semibold)
                Spacer()
                if edit.operand != true && event.detail?.outcome == "completed" {
                    Button { comparing = true } label:{
                        Label("변경 전후 비교",systemImage:"rectangle.split.2x1")
                    }.buttonStyle(.bordered).tint(teal)
                        .sheet(isPresented:$comparing) { ComparisonSheet(event:event,edit:edit) }
                }
            }
            if event.explanation == nil, let starts = edit.hunks, !starts.isEmpty {
                Text("변경 구간 시작 줄   " + starts.map(String.init).joined(separator:", ")).foregroundStyle(muted)
            }
            Text(edit.operand == true ? "명령에 지정된 경로입니다. 실제 변경 여부는 확인되지 않았습니다." :
                 "Codex 편집 기록 기준입니다. 프로젝트는 세션 시작 폴더로 표시합니다.")
                .font(.caption).foregroundStyle(muted)
        }.frame(maxWidth:.infinity,alignment:.leading).padding(12)
            .background(teal.opacity(0.06),in:RoundedRectangle(cornerRadius:9))
            .fixedSize(horizontal:false,vertical:true)
    }
}

extension Dashboard {
    func changedFiles(_ tasks:[Event]) -> some View {
        let files = tasks.filter { $0.edit != nil || $0.detail?.activity?.hasPrefix("file_") == true }
        let work = files.filter { $0.edit?.brief != nil }
        return HStack {
            if !work.isEmpty {
                Button("작업별 요약 \(work.count)건  ›") { workList = true }
                    .font(.headline).buttonStyle(.plain).foregroundStyle(teal)
                    .sheet(isPresented:$workList) { WorkList(m:m,files:files) }
            } else {
                Text(files.isEmpty ? "이 기간에 식별된 Codex 파일 작업이 없습니다." : "파일별 기록에서 확인하세요.").foregroundStyle(muted)
            }
            Spacer()
            Button(files.isEmpty ? "Codex 활동 보기  ›" : "파일 작업 전체 \(files.count)건  ›") {
                desktopOnly = true
                actionsOnly = !files.isEmpty
                filesOnly = !files.isEmpty
                grouped = false
                query = ""
                severity = "all"
                m.page = .agents
            }.buttonStyle(.plain).foregroundStyle(teal)
        }.panel(15)
    }
}

struct WorkList:View {
    @ObservedObject var m:Monitor
    let files:[Event]
    @Environment(\.dismiss) var dismiss
    @State private var selected:Batch?
    var body:some View {
        let members = Dictionary(grouping:files,by:{ $0.edit?.turn ?? "" })
        VStack(alignment:.leading,spacing:12) {
            HStack {
                Text("Codex 작업별 요약").font(.title2.bold())
                Spacer()
                Button("닫기") { dismiss() }.keyboardShortcut(.cancelAction)
            }
            Text("선택 기간에 확인된 편집을 요청별로 묶었습니다. 하위 에이전트는 별도로 표시합니다. 실행·배포 여부는 알 수 없습니다.").foregroundStyle(muted)
            ScrollView {
                LazyVStack(alignment:.leading,spacing:18) {
                    ForEach(files.filter { $0.edit?.brief != nil }) { e in
                        if let edit = e.edit, let note = edit.brief, let turn = edit.turn {
                            VStack(alignment:.leading,spacing:10) {
                                HStack {
                                    Label(edit.project,systemImage:"folder").font(.headline)
                                    Text(titleFor(e.actor))
                                    Spacer()
                                    Text(clock(e.time,"MM.dd HH:mm"))
                                }
                                ChangeExplanation(note:note)
                                DisclosureGroup("파일 \(note.files ?? 1)개 · 편집 \(note.edits ?? 1)건 보기") {
                                    ForEach(members[turn] ?? []) { item in
                                        Button { selected = Batch(first:item,items:[item]) } label:{
                                            HStack {
                                                Text(item.edit?.path ?? "").lineLimit(1).truncationMode(.middle)
                                                Spacer()
                                                Text(item.explanation?.title ?? item.actionName)
                                                    .foregroundStyle(item.explanation?.review == true ? amber : teal)
                                                Image(systemName:"chevron.right")
                                            }.padding(.vertical,4).contentShape(Rectangle())
                                        }.buttonStyle(.plain)
                                    }
                                }
                            }.panel(16)
                        }
                    }
                }
            }
        }.padding(24).frame(width:650,height:570)
            .sheet(item:$selected) { Detail(m:m,batch:$0).id($0.id) }
    }
}
