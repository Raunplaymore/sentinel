import SwiftUI

struct Inbox:View {
    @ObservedObject var m:Monitor
    let d:Snapshot
    @State private var search = ""
    @State private var level = "all"
    @State private var recent = false
    var body: some View {
        let q = m.queue
        let lists = q.items(m.reviewTab).filter { b in
            (level == "all" || b.first.level == level) &&
            (search.isEmpty || b.items.contains { $0.matches(search) })
        }
        let rows = recent ? lists.sorted { $0.first.time > $1.first.time } : lists
        let current = rows.first { $0.first.group == m.selectedGroup } ?? rows.first
        return HStack(spacing:0) {
            VStack(spacing:14) {
                Picker("검토 상태",selection:$m.reviewTab) {
                    Text("검토 \(q.important.count)").tag(ReviewTab.important)
                    Text("일반 활동 \(q.routine.count)").tag(ReviewTab.routine)
                    Text("완료 \(q.done.count)").tag(ReviewTab.done)
                }.pickerStyle(.segmented).labelsHidden()
                .onChange(of:m.reviewTab) { search = ""; level = "all"; m.selectedGroup = nil }
                RecordSearch(text:$search)
                HStack {
                    Picker("등급",selection:$level) {
                        Text("전체 등급").tag("all")
                        ForEach(["critical","warning","info"],id:\.self) { Text(titleFor($0)).tag($0) }
                    }.labelsHidden().frame(width:104)
                    Spacer()
                    Button(recent ? "최신순 ↓" : "우선순 ↓") { recent.toggle() }.buttonStyle(.plain).foregroundStyle(teal)
                    Text("\(rows.count)묶음").foregroundStyle(muted)
                }
                ScrollViewReader { proxy in
                    ScrollView {
                        LazyVStack(spacing:4) {
                            ForEach(rows) { b in
                                let e = b.first
                                let active = b.id == current?.id
                                Button { m.inspect(e) } label:{
                                    VStack(spacing:9) {
                                        HStack {
                                            Image(systemName:e.symbol)
                                            Text(e.rank == 0 ? "긴급" : b.triage.rawValue).font(.caption.bold()).foregroundStyle(b.triage.color)
                                            Text(e.explanation?.title ?? b.taskTitle).font(.system(size:14,weight:.semibold)).lineLimit(1)
                                            Spacer()
                                            Text(clock(e.time)).font(.caption.monospacedDigit())
                                        }.foregroundStyle(active ? teal : ink)
                                        HStack {
                                            Text(b.correlation ?? e.edit?.location ?? e.areaName.map { $0 + " 폴더 · " + e.actorLabel } ?? e.actorLabel).lineLimit(2)
                                            Text(e.reference).font(.caption.monospaced()).fixedSize()
                                            Spacer()
                                            Text("\(b.items.count)회").bold()
                                        }.foregroundStyle(muted).font(.callout)
                                    }.padding(13).background(active ? teal.opacity(0.1) : Color.clear,in:RoundedRectangle(cornerRadius:10)).contentShape(Rectangle())
                                }.buttonStyle(.plain).accessibilityAddTraits(active ? .isSelected : []).id(b.id)
                            }
                        }
                    }.onChange(of:current?.id,initial:true) { if let id = current?.id { proxy.scrollTo(id) } }
                }
            }.padding(14).frame(width:350)
            Divider()
            if let b = current {
                Inspector(b:b,m:m,done:m.showDone).id(b.first.group + [String(m.showDone)])
            } else {
                ContentUnavailableView("검토 대상 없음",systemImage:"tray",description:Text("조회 기간과 검색 조건, 감시 상태를 확인하세요."))
            }
        }.background(.white,in:RoundedRectangle(cornerRadius:15))
            .overlay(RoundedRectangle(cornerRadius:15).strokeBorder(ink.opacity(0.09)))
    }
}

struct Inspector:View {
    let b:Batch
    @ObservedObject var m:Monitor
    let done:Bool
    @State private var reveal = false
    @State private var copied:String?
    var body: some View {
        let e = b.first
        ScrollView {
            VStack(alignment:.leading,spacing:18) {
                HStack {
                    Text(e.label + "   /   " + e.reference).foregroundStyle(muted)
                    Spacer()
                    Text(e.rank == 0 ? "긴급 · 주의 필요" : b.triage.rawValue).foregroundStyle(b.triage.color).bold()
                }
                HStack {
                    Text(b.taskTitle).font(.title.bold())
                    Text("\(b.items.count)건").font(.headline).foregroundStyle(teal).padding(6).background(teal.opacity(0.08),in:RoundedRectangle(cornerRadius:6))
                }
                CorrelationInfo(batch:b,data:m.data)
                if let edit = e.edit { EditInfo(edit:edit,event:e) }
                if let cadence = b.cadence { Text(cadence).foregroundStyle(muted) }
                Text(clock(b.items.last?.time ?? e.time,"MM.dd HH:mm:ss") + " – " + clock(e.time,"MM.dd HH:mm:ss")).monospacedDigit().foregroundStyle(muted)
                HStack {
                    ReviewButton(m:m,items:b.items,done:done)
                    Text("현재 기간의 이 묶음만 적용").font(.caption).foregroundStyle(muted)
                }
                if e.type == "file_replace" {
                    Text("원본 신호  ·  파일 삭제    /    관측 결과  ·  파일 교체").foregroundStyle(muted)
                } else if e.explanation == nil && e.hint != e.actorLabel { Text(e.hint).foregroundStyle(muted) }
                if e.explanation == nil && !b.permissionCommand { WarningPanel(event:e) }
                if let value = e.reveal {
                    Button { reveal.toggle() } label:{
                        Label(reveal ? "대상 가리기" : e.source == "fs_watcher" ? "파일 이름 보기" : "연결 대상 보기",systemImage:reveal ? "eye.slash":"eye")
                    }.buttonStyle(.plain).foregroundStyle(teal)
                    if reveal { Text(value).textSelection(.enabled) }
                }
                if !e.session.isEmpty { Text("연결된 세션   " + String(e.session.prefix(16))) }
                if let stage = e.candidate?.stage { Text("단계   " + titleFor(stage)) }
                Divider()
                HStack {
                    Text("개별 기록").font(.headline)
                    Spacer()
                    Text("시각을 누르면 타임라인으로 이동").font(.caption).foregroundStyle(muted)
                }
                LazyVStack(spacing:13) {
                    ForEach(b.items) { item in
                        HStack {
                            Button { m.mark([item],complete:!done) } label:{
                                Image(systemName:done ? "arrow.uturn.backward.circle":"checkmark.circle")
                            }.buttonStyle(.plain).help(done ? "이 기록만 미검토로 복원" : "이 기록만 검토 완료")
                              .accessibilityLabel(done ? "이 기록만 미검토로 복원" : "이 기록만 검토 완료")
                              .disabled(m.busy || m.error != nil || m.data?.mismatch == true)
                            Button(clock(item.time,"HH:mm:ss")) { m.locate(item) }.foregroundStyle(teal).buttonStyle(.plain)
                            Text(item.name)
                            if let label = item.linkLabel {
                                Text(label).font(.caption).help(item.detail?.linked_at.map { "Codex " + clock(Date(timeIntervalSince1970:$0),"HH:mm:ss") } ?? label)
                            }
                            Text(item.id).lineLimit(1).truncationMode(.middle).textSelection(.enabled).help(item.id)
                            Spacer()
                            Button {
                                NSPasteboard.general.clearContents()
                                if NSPasteboard.general.setString(item.id,forType:.string) { copied = item.id }
                            } label:{ Image(systemName:copied == item.id ? "checkmark.circle.fill" : "doc.on.doc") }.buttonStyle(.plain).accessibilityLabel(copied == item.id ? "ID 복사됨" : "이벤트 ID 복사").help("이벤트 ID 복사")
                        }.font(.callout.monospaced()).foregroundStyle(muted)
                    }
                }
            }.padding(22).frame(maxWidth:.infinity,alignment:.leading)
        }.frame(maxWidth:.infinity)
    }
}
