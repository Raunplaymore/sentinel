import SwiftUI

struct RecordSearch: View {
    @Binding var text:String
    var body:some View {
        HStack(spacing:6) {
            Image(systemName:"magnifyingglass").foregroundStyle(muted)
            TextField("대상 종류, #코드, 이벤트 ID",text:$text)
                .textFieldStyle(.plain).onExitCommand { text = "" }
            if !text.isEmpty {
                Button { text = "" } label:{ Image(systemName:"xmark.circle.fill") }
                    .buttonStyle(.plain).foregroundStyle(muted).accessibilityLabel("검색 지우기")
                    .help("검색 지우기 (Esc)")
            }
        }.padding(7).background(Color(nsColor:.textBackgroundColor),in:RoundedRectangle(cornerRadius:7))
         .overlay(RoundedRectangle(cornerRadius:7).strokeBorder(ink.opacity(0.18)).allowsHitTesting(false))
    }
}

extension View {
    func panel(_ inset:CGFloat = 18) -> some View {
        padding(inset).frame(maxWidth:.infinity,alignment:.leading)
            .background(.white,in:RoundedRectangle(cornerRadius:14))
            .overlay(RoundedRectangle(cornerRadius:14).strokeBorder(ink.opacity(0.09)))
    }
}
extension Dashboard {
    func scope(_ d:Snapshot) -> String {
        d.health.coverage.network_scope == "current_user" ? "네트워크는 현재 사용자의 연결만 감시합니다. 짧은 연결은 놓칠 수 있습니다." : "네트워크 범위 · " + (d.health.coverage.network_scope ?? "미확인")
    }
    func sources(_ d:Snapshot) -> some View {
        ForEach(d.collectors.keys.sorted(),id:\.self) { key in
            let value = m.state(key)
            HStack {
                Circle().fill(value == "active" ? teal : value == "disabled" ? muted : amber).frame(width:7,height:7)
                Text(titleFor(key))
                Spacer()
                let stamp = d.health.runtime?.checks?[key]?.success_epoch
                Text("마지막 성공  " + (stamp.map { clock(Date(timeIntervalSince1970:$0),"MM.dd HH:mm:ss") } ?? "미확인"))
                    .font(.callout.monospacedDigit()).foregroundStyle(muted)
                Spacer()
                Text(titleFor(value)).foregroundStyle(value == "active" ? teal : amber)
            }
            if m.current && value != "active" && value != "disabled" {
                Text(remedy(key,value)).font(.callout).foregroundStyle(muted).fixedSize(horizontal:false,vertical:true)
            }
        }
    }
    func health(_ d:Snapshot) -> some View {
        VStack(alignment:.leading,spacing:16) {
            protection(d,expanded:true)
            VStack(alignment:.leading,spacing:12) {
                Text("수집 서비스 · " + m.collectionLabel).font(.title3.bold())
                if let r = d.health.runtime {
                    if let t = r.updated_epoch { Text("마지막 상태 보고  \(clock(Date(timeIntervalSince1970:t),"MM.dd HH:mm:ss"))   ·   PID \(r.pid.map(String.init) ?? "미확인")") }
                    Text("대기 \(r.pending.map(String.init) ?? "–")   ·   유실 \(r.dropped.map(String.init) ?? "–")   ·   저장 실패 \(r.storage_failures.map(String.init) ?? "–")")
                }
                Divider()
                if !m.current {
                    Text(remedy("daemon",m.staleReason == nil ? d.health.coverage.runtime : "stale")).foregroundStyle(amber)
                }
                sources(d)
                if m.current { Text(scope(d)).foregroundStyle(muted) }
                Button("감시 경로와 제외 사유 확인  →") { m.page = .paths }.buttonStyle(.plain).foregroundStyle(teal)
            }.panel()
            VStack(alignment:.leading,spacing:12) {
                Text("수집 공백 및 제한 · \(d.review.gaps.count)건").font(.title3.bold())
                Text(d.review.gaps.isEmpty ? "선택 기간에 보고된 공백이 없습니다." : "과거 구간의 제한입니다. 현재 상태는 위의 마지막 성공 시각과 함께 확인하세요.").foregroundStyle(muted)
                ForEach(d.review.gaps.indices,id:\.self) { i in
                    let g = d.review.gaps[i]
                    Divider()
                    HStack {
                        Text(titleFor(g.source)).frame(width:110,alignment:.leading)
                        Text(titleFor(g.reason)).foregroundStyle(amber)
                        Spacer()
                        Text(clock(Date(timeIntervalSince1970:g.since),"MM.dd HH:mm:ss") + " – " + clock(Date(timeIntervalSince1970:g.until),"MM.dd HH:mm:ss")).monospacedDigit()
                    }
                    Text(remedy(g.source,g.reason)).font(.callout).foregroundStyle(muted).fixedSize(horizontal:false,vertical:true)
                }
            }.panel()
            NotificationControls(m:m,event:d.events.first)
        }
    }
    var empty: some View {
        Text("표시할 기록이 없습니다. 기간과 필터, 감시 상태를 확인하세요.").foregroundStyle(muted).padding(.vertical,20)
    }
    func records(_ d:Snapshot) -> some View {
        let items = d.events.filter { e in
            (m.page.source == nil || e.source == m.page.source) &&
            (m.page != .agents || !actionsOnly || e.isDesktopAction) &&
            (m.page != .agents || !filesOnly || e.edit != nil || e.detail?.activity?.hasPrefix("file_") == true) &&
            (m.page != .agents || !desktopOnly || e.isCodex) &&
            (m.page != .files || !m.deletionsOnly || e.type == "file_delete") &&
            (severity == "all" || severity == e.level) && e.matches(query)
        }
        let rows = grouped ? Batch.make(items).sorted { a,b in
            if a.first.important != b.first.important { return a.first.important }
            return a.first.priority < b.first.priority
        } : items.map { Batch(first:$0,items:[$0]) }
        return VStack(alignment:.leading,spacing:12) {
            if m.page == .net { Text(scope(d) + " 전송 내용은 확인할 수 없습니다.") }
            if m.page == .files {
                let summary = FileSummary(items)
                HStack {
                    if !summary.text.isEmpty { Text(m.deletionsOnly ? summary.breakdown : summary.text).font(.headline) }
                    Spacer()
                    Toggle("삭제만 보기",isOn:$m.deletionsOnly)
                }
            }
            if m.page == .agents {
                HStack {
                    Toggle("Codex만 보기",isOn:$desktopOnly)
                        .onChange(of:desktopOnly) { if !desktopOnly { actionsOnly = false; filesOnly = false } }
                    if desktopOnly {
                        Toggle("작업 결과만 보기",isOn:$actionsOnly)
                            .onChange(of:actionsOnly) { if !actionsOnly { filesOnly = false } }
                        if actionsOnly { Toggle("파일만",isOn:$filesOnly) }
                    }
                    Spacer()
                }
            }
            if m.page == .agents { Text("표시된 세션 \(Set(items.map(\.session).filter { !$0.isEmpty }).count)개 · 도구 요청만으로 실행 여부를 판단할 수 없습니다.") }
            if let source = m.page.source { Text("현재 감시 상태 · " + titleFor(m.state(source))).foregroundStyle(muted) }
            HStack {
                RecordSearch(text:$query)
                Picker("등급",selection:$severity) {
                    Text("전체").tag("all")
                    ForEach(["critical","warning","info"],id:\.self) { Text(titleFor($0)).tag($0) }
                }.frame(width:135)
                Toggle("반복 묶기",isOn:$grouped)
                Text(grouped ? "\(rows.count)묶음 · \(items.count)건" : "\(items.count)건").foregroundStyle(muted)
            }
            LazyVStack(spacing:8) {
                if rows.isEmpty { empty }
                ForEach(rows) { b in Divider(); row(b) }
            }
        }.panel()
    }
    func row(_ b:Batch) -> some View {
        let e = b.first
        let color = e.rank == 0 ? Color.red : e.rank == 1 ? amber : teal
        return Button { m.selection = b } label:{
            HStack(spacing:11) {
                Image(systemName:Page.allCases.first(where:{$0.source == e.source})?.icon ?? "doc")
                    .foregroundStyle(color).frame(width:32,height:32).background(color.opacity(0.09),in:RoundedRectangle(cornerRadius:9))
                VStack(alignment:.leading,spacing:3) {
                    HStack {
                        Text(e.explanation?.title ?? b.headline).fontWeight(.semibold)
                        Text(titleFor(e.level)).font(.caption).foregroundStyle(color)
                    }
                    if let edit = e.edit {
                        Text(edit.location + "  ·  " + edit.changes + "  ·  " + e.actionResult)
                            .font(.caption).foregroundStyle(muted).truncationMode(.middle)
                    } else {
                        Text(e.label + "  ·  #" + String(e.token.prefix(6))).font(.caption).foregroundStyle(muted)
                    }
                }.lineLimit(1)
                Spacer()
                if b.items.count > 1 { Text("\(b.items.count)건").fontWeight(.medium) }
                Text(clock(e.time,"HH:mm:ss")).font(.callout.monospacedDigit()).foregroundStyle(muted)
                Image(systemName:"chevron.right").font(.caption).foregroundStyle(muted)
            }.frame(height:43).contentShape(Rectangle())
        }.buttonStyle(.plain)
    }
}

struct Detail: View {
    @ObservedObject var m:Monitor
    let batch:Batch
    @Environment(\.dismiss) var dismiss
    @State var reveal = false

    private var detailLabel: String {
        let event = batch.first
        var parts = [event.label, titleFor(event.level), event.reference]
        if let format = event.fileFormat { parts.append(format) }
        return parts.joined(separator: " · ")
    }

    var body: some View {
        let e = batch.first
        VStack(alignment:.leading,spacing:15) {
            HStack {
                Text(e.headline + " · \(batch.items.count)건").font(.title2.bold())
                Spacer()
                Button("닫기") { dismiss() }.keyboardShortcut(.cancelAction)
            }
            if e.explanation == nil {
                Text(detailLabel)
            } else {
                Text(titleFor(e.actor) + "  ·  " + clock(e.time,"MM.dd HH:mm:ss")).foregroundStyle(muted)
            }
            if let edit = e.edit { EditInfo(edit:edit,event:e) }
            else if e.isDesktopAction {
                Text("Codex가 보고한 작업 결과입니다. 명령 종료 상태만으로 실제 파일 변경이나 전송 여부를 알 수 없습니다.").foregroundStyle(muted)
            } else if e.isCodex && e.source == "agent_log" {
                Text("Codex의 로컬 도구 기록입니다. 응답은 실행 성공을 보장하지 않습니다. 명령과 출력 본문은 저장하지 않습니다.").foregroundStyle(muted)
            }
            if let c = e.candidate {
                if e.explanation == nil { WarningPanel(event:e) }
                if batch.items.count == 1 {
                    ReviewButton(m:m,items:[e],done:m.reviewed.contains(e.id))
                } else {
                    Button("검토함에서 개별 기록 확인") { dismiss(); m.inspect(e) }
                }
                if let error = m.saveError { Text(error).foregroundStyle(amber) }
                if e.explanation == nil { Text("단계   " + titleFor(c.stage)) }
            }
            if e.explanation != nil {
                DisclosureGroup("기록 정보") {
                    Text(e.id).font(.caption.monospaced()).textSelection(.enabled)
                }
            } else {
            Text(e.session.isEmpty ? "연결된 세션 없음" : "세션   " + String(e.session.prefix(16)))
            if let target = e.reveal {
                Toggle(e.source == "fs_watcher" ? "파일 이름 보기" : "연결 대상 보기",isOn:$reveal)
                if reveal { Text(target).lineLimit(3).textSelection(.enabled) }
            }
            Divider()
            Text("관측 시각 및 이벤트 ID").font(.headline)
            ScrollView {
                LazyVStack(alignment:.leading,spacing:9) {
                    ForEach(batch.items) { item in
                        Text(clock(item.time,"MM.dd HH:mm:ss") + "   " + item.name + "   " + item.id).font(.callout.monospaced()).textSelection(.enabled)
                    }
                }.frame(maxWidth:.infinity,alignment:.leading)
            }.frame(height:105)
            }
        }.padding(26).frame(width:570)
    }
}
