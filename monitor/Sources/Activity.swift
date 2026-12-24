import SwiftUI

struct TimeSlice {
    let start,end:Date
    let events:[Event]
    static let bins = 60
    init(_ d:Snapshot, hours:Int, offset:Int) {
        let count = max(1,min(hours,d.hours))
        let skip = min(d.hours-count,max(0,offset))
        let upper = d.end.addingTimeInterval(-Double(skip*3600))
        let lower = skip+count == d.hours ? d.start : upper.addingTimeInterval(-Double(count*3600))
        start = lower
        end = upper
        events = d.events.filter { $0.time >= lower && ($0.time < upper || (skip == 0 && $0.time == upper)) }
    }
    func index(_ date:Date)->Int {
        max(0,min(Self.bins-1,Int(date.timeIntervalSince(start)/end.timeIntervalSince(start)*Double(Self.bins))))
    }
    func buckets(_ source:String)->[Int:[Event]] {
        Dictionary(grouping:events.filter{$0.source == source}) { index($0.time) }
    }
    func retaining(_ event:Event?) -> String? {
        guard let event else { return nil }
        return events.contains { $0.id == event.id } ? event.id : nil
    }
    static func offset(_ d:Snapshot,_ event:Event)->Int {
        min(d.hours-1,max(0,Int(ceil(d.end.timeIntervalSince(event.time)/3600))-1))
    }
}

struct Activity:View {
    @ObservedObject var m:Monitor
    let d:Snapshot
    @Binding var selection:Batch?
    @State private var full = false
    @State private var offset = 0
    @State private var selectedID:String?
    @State private var pinned = false
    let colors:[Color] = [.orange,.mint,Color(red:0.72,green:0.63,blue:1)]
    var body:some View {
        let window = TimeSlice(d,hours:full ? d.hours : 1,offset:offset)
        let chosen = window.events.first{$0.id == selectedID} ?? (pinned ? nil : window.events.first)
        let sources = ["fs_watcher","net_tracker","agent_log"] + Set(window.events.map(\.source)).subtracting(["fs_watcher","net_tracker","agent_log"]).sorted()
        return ScrollViewReader { proxy in
          ScrollView {
            if let e = chosen {
                HStack {
                    VStack(alignment:.leading,spacing:7) {
                        Text(clock(e.time,"HH:mm:ss") + "   " + e.headline).font(.title3.bold())
                        Text(e.timelineLabel).foregroundStyle(muted)
                    }
                    Spacer()
                    Button("기록 상세") { selection = Batch(first:e,items:[e]) }.accessibilityLabel("기록 상세")
                    if e.candidate != nil {
                        Button("검토 묶음 열기") { m.inspect(e) }.buttonStyle(.borderedProminent).accessibilityLabel("검토 묶음 열기")
                    }
                }.panel(13).id("selected")
            } else {
                Text(pinned ? "선택한 기록이 이 구간에 없습니다. 다른 막대를 선택하세요." : "구간 내 기록이 없습니다. 수집 공백도 확인하세요.").panel()
            }
            VStack(alignment:.leading,spacing:17) {
                HStack {
                    Text("시간대별 활동").font(.title3.bold())
                    Spacer()
                    Text("전체 \(d.events.count)건").foregroundStyle(.white.opacity(0.75))
                    Button("공백 및 제한 \(d.review.gaps.count)건  ›") { m.page = .health }.buttonStyle(.plain).foregroundStyle(.mint)
                }
                HStack(spacing:4) {
                    ForEach((0..<d.hours).reversed(),id:\.self) { n in
                        let active = !full && n == offset
                        let part = TimeSlice(d,hours:1,offset:n)
                        let missing = d.review.gaps.contains { $0.reason == "no_history" && $0.since <= part.start.timeIntervalSince1970+1 && $0.until >= part.end.timeIntervalSince1970 }
                        Button {
                            selectedID = part.retaining(chosen)
                            pinned = selectedID != nil
                            offset = n
                            full = false
                        } label:{
                            Text(missing ? "–" : "\(part.events.count)").font(.caption.monospacedDigit())
                                .foregroundStyle(active ? Color.black : Color.white)
                                .frame(maxWidth:.infinity).frame(height:32)
                                .background(active ? Color.mint : .white.opacity(missing ? 0.055 : 0.14),in:RoundedRectangle(cornerRadius:5))
                        }.buttonStyle(.plain).accessibilityLabel("\(clock(part.start)) – \(clock(part.end)) · \(missing ? "수집 이력 없음" : "\(part.events.count)건")")
                        .help(clock(part.start)+" – "+clock(part.end))
                    }
                }
                HStack {
                    Text(clock(d.start))
                    Spacer()
                    Text("시간별 건수  ·  – 수집 이력 없음  ·  구간을 눌러 확대")
                    Spacer()
                    Text(clock(d.end))
                }.font(.caption).foregroundStyle(.white.opacity(0.74))
                HStack {
                    Text(clock(window.start,"MM.dd HH:mm") + " – " + clock(window.end,"MM.dd HH:mm")).monospacedDigit().bold()
                    Text("·  \(window.events.count)건").foregroundStyle(.mint)
                    Spacer()
                    if d.hours > 1 {
                        Button(full ? (chosen == nil ? "최근 1시간 보기" : "선택 시각 확대") : "전체 구간 보기") {
                            offset = full ? chosen.map { TimeSlice.offset(d,$0) } ?? 0 : 0
                            selectedID = chosen?.id
                            pinned = chosen != nil
                            full.toggle()
                        }
                            .buttonStyle(.plain).foregroundStyle(.mint)
                    }
                }
                ForEach(sources.indices,id:\.self) { i in
                    Track(source:sources[i],color:colors[i%3],window:window,gaps:d.review.gaps,chosen:chosen) { event in
                        pinned = true
                        selectedID = event.id
                    }
                }
                HStack(spacing:0) {
                    ForEach(0..<5,id:\.self) { tick in
                        if tick > 0 { Spacer() }
                        Text(clock(window.start.addingTimeInterval(window.end.timeIntervalSince(window.start)*Double(tick)/4))).monospacedDigit()
                    }
                }.padding(.leading,86).padding(.trailing,50).font(.caption).foregroundStyle(.white.opacity(0.8))
                HStack {
                    Text("막대 높이  ·  항목별 상대 건수").foregroundStyle(.white.opacity(0.7))
                    Spacer()
                    Text("▧  수집 공백").foregroundStyle(.white.opacity(0.8))
                    Text("━  부분 감시").foregroundStyle(.orange)
                }.font(.caption)
            }.id("chart").padding(22).foregroundStyle(.white).background(Color(red:0.07,green:0.10,blue:0.15),in:RoundedRectangle(cornerRadius:16))
            TimelineRows(events:window.events,chosen:chosen) { e in
                selectedID = e.id
                pinned = true
                proxy.scrollTo("selected",anchor:.top)
            }
          }
        }.onChange(of:d.end) {
            if pinned, !full, let e = d.events.first(where:{$0.id == selectedID}) {
                offset = TimeSlice.offset(d,e)
            }
        }.onChange(of:m.focus?.id,initial:true) {
            if let e = m.focus {
                offset = TimeSlice.offset(d,e)
                selectedID = e.id
                pinned = true
                m.focus = nil
            }
        }
    }
}

private struct TimelineRows:View {
    let events:[Event]
    let chosen:Event?
    let pick:(Event)->Void
    @State private var grouped = true

    var body:some View {
        // Snapshot events are newest first. Batch.make normally ranks risk first.
        let rows = grouped ? Batch.make(events).sorted { $0.first.time > $1.first.time }
                           : events.map { Batch(first:$0,items:[$0]) }
        return LazyVStack(spacing:6) {
            HStack {
                Text("구간 기록").font(.headline)
                Text(grouped ? "\(rows.count)묶음 · \(events.count)건" : "\(events.count)건").foregroundStyle(muted)
                Spacer()
                Toggle("반복 묶기",isOn:$grouped)
            }.padding(.horizontal,10).padding(.top,10)
            ForEach(rows) { b in
                // A chart selection or deep link can point into the middle
                // of a batch. Keep the original event for the detail sheet.
                let selected = b.items.first { $0.id == chosen?.id }
                let e = selected ?? b.first
                Button { pick(e) } label:{
                    HStack(spacing:10) {
                        Text(clock(e.time,"HH:mm:ss")).monospacedDigit()
                        Image(systemName:e.symbol)
                        Text(b.headline).fontWeight(.medium)
                        if b.items.count > 1 {
                            Text("\(b.items.count)건").font(.callout.monospacedDigit()).foregroundStyle(teal)
                        }
                        Spacer()
                        Text(e.timelineLabel).foregroundStyle(muted)
                    }.padding(10).background(selected != nil ? teal.opacity(0.1) : .clear,in:RoundedRectangle(cornerRadius:8)).contentShape(Rectangle())
                }.buttonStyle(.plain)
                    .accessibilityIdentifier(e.id)
                    .accessibilityLabel("\(clock(e.time,"HH:mm:ss")) \(b.headline) \(b.items.count)건 \(e.timelineLabel)")
                    .accessibilityAddTraits(selected != nil ? .isSelected : [])
                    .help(clock(e.time,"MM.dd HH:mm:ss") + "   " + e.id)
            }
        }
    }
}

struct Track:View {
    let source:String
    let color:Color
    let window:TimeSlice
    let gaps:[Gap]
    let chosen:Event?
    let pick:(Event)->Void
    var body:some View {
        let buckets = window.buckets(source)
        let peak = max(1,buckets.values.map(\.count).max() ?? 0)
        let lower = window.start.timeIntervalSince1970
        let span = window.end.timeIntervalSince(window.start)
        let limits = gaps.filter { ($0.source == source || $0.source == "daemon") && $0.until > lower && $0.since < lower+span }
        return HStack {
            Text(titleFor(source)).foregroundStyle(color).frame(width:94,alignment:.leading)
            GeometryReader { geo in
                ZStack(alignment:.leading) {
                    Rectangle().fill(.white.opacity(0.045))
                    ForEach(limits.indices,id:\.self) { i in
                        let g = limits[i]
                        let left = max(0,(g.since-lower)/span)*geo.size.width
                        let right = min(1,(g.until-lower)/span)*geo.size.width
                        let partial = g.reason == "partial"
                        Rectangle().fill(partial ? Color.orange.opacity(0.8) : .white.opacity(0.17))
                            .frame(width:max(1,right-left),height:partial ? 2 : 46).offset(x:left,y:partial ? 22:0)
                            .help(titleFor(g.reason))
                    }
                    HStack(alignment:.bottom,spacing:2) {
                        ForEach(0..<TimeSlice.bins,id:\.self) { n in
                            let items = buckets[n] ?? []
                            let active = items.contains{$0.id == chosen?.id}
                            let date = window.start.addingTimeInterval(span*Double(n)/Double(TimeSlice.bins))
                            Button { if let event = items.first(where:{$0.id == chosen?.id}) ?? items.first { pick(event) } } label:{
                                VStack(spacing:0) {
                                    Spacer(minLength:0)
                                    RoundedRectangle(cornerRadius:2).fill(active ? Color.white : color)
                                        .frame(height:items.isEmpty ? 0 : 4+38*CGFloat(items.count)/CGFloat(peak))
                                }.frame(maxWidth:.infinity).contentShape(Rectangle())
                            }.buttonStyle(.plain).disabled(items.isEmpty)
                                .accessibilityHidden(items.isEmpty)
                                .accessibilityLabel("\(titleFor(source)) \(clock(date)) · 관측 \(items.count)건")
                                .help("\(clock(date)) · 관측 \(items.count)건")
                        }
                    }
                }
            }.frame(height:46)
            Text("\(buckets.values.reduce(0){$0+$1.count})건").monospacedDigit().frame(width:58,alignment:.trailing)
        }
    }
}
