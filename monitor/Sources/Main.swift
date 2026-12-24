import SwiftUI

let teal = Color(red:0.01,green:0.44,blue:0.41)
let amber = Color(red:0.77,green:0.40,blue:0.04)
let ink = Color(red:0.11,green:0.16,blue:0.21)
let muted = Color(red:0.36,green:0.41,blue:0.46)
func clock(_ d: Date, _ format:String = "HH:mm") -> String {
    let f = DateFormatter()
    f.locale = Locale(identifier:"en_US_POSIX")
    f.dateFormat = format
    return f.string(from:d)
}
enum Page: String, CaseIterable {
    case home = "한눈에 보기", review = "검토 대상", timeline = "타임라인", log = "활동 기록", files = "파일", net = "네트워크", agents = "AI 작업", health = "감시 상태", paths = "감시 경로"
    var icon: String {
        switch self {
        case .home: return "square.grid.2x2"
        case .review: return "tray"
        case .timeline: return "chart.bar.xaxis"
        case .log: return "clock.arrow.circlepath"
        case .files: return "folder"
        case .net: return "network"
        case .agents: return "terminal"
        case .paths: return "folder.badge.gearshape"
        case .health: return "waveform.path.ecg"
        }
    }
    var section:Page {
        switch self {
        case .home: return .home
        case .health,.paths: return .health
        default: return .review
        }
    }
    var sectionName:String { self == .home ? "홈" : self == .health ? "설정" : "활동" }
    var tabs:[Page] {
        switch section {
        case .health: return [.health,.paths]
        case .review: return [.review,.agents,.files,.net,.log,.timeline]
        default: return []
        }
    }
    var source: String? { [Page.files:"fs_watcher",.net:"net_tracker",.agents:"agent_log"][self] }
}
@MainActor final class Monitor: ObservableObject {
    let store:ReviewStore
    private(set) var queue = ReviewQueue([],reviewed:[])
    @Published var reviewed = Set<String>() {
        didSet { queue = ReviewQueue(data?.events ?? [],reviewed:reviewed) }
    }
    @Published var reviewTab = ReviewTab.important
    var showDone:Bool { reviewTab == .done }
    @Published var saveError:String?
    @Published var notice:String?
    init(store:ReviewStore = .local) {
        self.store = store
        do { reviewed = try store.read() }
        catch { saveError = "저장된 검토 상태를 읽지 못해 모든 후보를 미검토로 표시합니다." }
    }
    // SwiftUI can rebuild the scene for any published change. Keep the
    // next refresh independent of that lifecycle and of the expiry timer.
    private var expiry:Timer?
    private var refreshTimer:Timer?
    private var visible = false
    private(set) var refreshPending = false
    private var wakeUntil:Date?
    func setVisible(_ value:Bool) {
        visible = value
        if !value {
            refreshTimer?.invalidate()
            refreshTimer = nil
            refreshPending = false
            wakeUntil = nil
        }
    }
    func didWake() {
        guard visible else { return }
        wakeUntil = Date().addingTimeInterval(90)
        if busy { refreshPending = true } else { refresh() }
    }
    func nextRefresh(at now:Date) -> TimeInterval? {
        guard visible else { return nil }
        if let until = wakeUntil, now < until,
           error != nil || data?.health.coverage.runtime != "current" ||
           data?.collectors.values.contains("expired") == true { return 8 }
        guard error == nil, let d = data, d.health.coverage.runtime == "current" else { return 60 }
        // Leave time for reading a large snapshot before its heartbeat expires.
        return min(60,max(8,d.deadline.timeIntervalSince(now) - 10))
    }
    private func scheduleRefresh() {
        guard let delay = nextRefresh(at:Date()) else { return }
        let timer = Timer(fire:Date().addingTimeInterval(delay),interval:0,repeats:false) { [weak self] _ in
            Task { @MainActor in
                guard let self, self.visible else { return }
                self.refresh()
            }
        }
        refreshTimer = timer
        RunLoop.main.add(timer,forMode:.common)
    }
    @Published var data: Snapshot? {
        didSet {
            queue = ReviewQueue(data?.events ?? [],reviewed:reviewed)
            expiry?.invalidate()
            guard let data, data.deadline > Date() else { return }
            let timer = Timer(fire:data.deadline,interval:0,repeats:false) { [weak self] _ in
                Task { @MainActor in self?.objectWillChange.send() }
            }
            expiry = timer
            RunLoop.main.add(timer,forMode:.common)
        }
    }
    @Published var error: String?
    @Published var busy = false
    @Published var hours = 12
    @Published var page = Page.home
    @Published var selection:Batch?
    var notificationID:String?
    func requestNotificationRefresh() {
        if busy { refreshPending = true } else { refresh(hours) }
    }
    @Published var selectedGroup: [String]?
    @Published var deletionsOnly = false
    @Published var focus: Event?
    func inspect(_ e:Event) {
        reviewTab = reviewed.contains(e.id) ? .done : e.important ? .important : .routine
        selectedGroup = e.group
        page = .review
    }
    func locate(_ e:Event) {
        focus = e
        page = .timeline
    }
    var status: String {
        if let staleReason { return staleReason }
        guard let data else { return "확인 중" }
        return data.status
    }
    func refresh(_ period: Int? = nil) {
        guard !busy else { return }
        refreshTimer?.invalidate()
        refreshTimer = nil
        let h = period ?? hours
        let requestedID = notificationID
        busy = true
        Task {
            defer {
                busy = false
                if refreshPending {
                    refreshPending = false
                    refresh()
                } else { scheduleRefresh() }
            }
            do {
                var next = try await Task.detached(priority:.userInitiated) { try Reader.load(hours:h) }.value
                if let id = requestedID, id == notificationID, h < 24, !next.events.contains(where:{$0.id == id}) {
                    next = try await Task.detached(priority:.userInitiated) { try Reader.load(hours:24) }.value
                }
                data = next
                hours = next.hours
                error = nil
                resolveNotification(next,requestedID:requestedID)
            } catch { self.error = "\(h)시간 조회 실패 · " + ((error as? ReadError) ?? .failed).localizedDescription }
        }
    }
}
#if !MONITOR_TEST
struct MonitorApp: App {
    @NSApplicationDelegateAdaptor(AlertDelegate.self) var alerts
    @StateObject var model = Monitor()
    @Environment(\.openWindow) var open
    var body: some Scene {
        Window("Sentinel Monitor", id:"monitor") {
            Dashboard(m:model).preferredColorScheme(.light)
                .onAppear {
                    model.setVisible(true)
                    alerts.route = { id in
                        open(id:"monitor")
                        NSApp.activate(ignoringOtherApps:true)
                        model.openNotification(id)
                    }
                    if let id = alerts.pending {
                        alerts.pending = nil
                        alerts.route?(id)
                    } else { model.refresh() }
                }
                .onDisappear { model.setVisible(false) }
                .onReceive(NSWorkspace.shared.notificationCenter.publisher(for:NSWorkspace.didWakeNotification)) { _ in model.didWake() }
                .onReceive(NotificationCenter.default.publisher(for:NSApplication.didBecomeActiveNotification)) { _ in
                    if model.staleReason != nil { model.refresh() }
                }
        }.windowStyle(.hiddenTitleBar).defaultSize(width:1140,height:768)
        .commands {
            CommandGroup(after:.windowList) {
                Button("모니터 열기") { open(id:"monitor"); model.refresh() }
                    .keyboardShortcut("0",modifiers:.command)
            }
        }
        MenuBarExtra("Sentinel Monitor",systemImage:"shield.lefthalf.filled") {
            Text(model.menuStatus)
            if let version = Bundle.main.object(forInfoDictionaryKey:"SentinelVersion") as? String {
                Text("Sentinel Monitor " + version)
            }
            if let d = model.data { Text("최근 \(d.hours)시간 · 주의 필요 \(model.queue.cautions.count)묶음 · \(clock(d.end)) 기준") }
            Button("모니터 열기") {
                open(id:"monitor")
                NSApp.activate(ignoringOtherApps:true)
                model.refresh()
            }
            Button("새로고침") { model.refresh() }.disabled(model.busy)
            Divider()
            Button("모니터 종료") { NSApp.terminate(nil) }
        }
    }
}

#endif
struct Dashboard: View {
    @ObservedObject var m: Monitor
    @State var workList = false
    @State var desktopOnly = false
    @State var actionsOnly = false
    @State var filesOnly = false
    @State var grouped = true
    @State var query = ""
    @State var severity = "all"
    var body: some View {
        HStack(spacing:0) {
            VStack(alignment:.leading,spacing:5) {
                HStack {
                    Image(systemName:"shield.lefthalf.filled").font(.system(size:20,weight:.medium)).foregroundStyle(.white)
                        .frame(width:34,height:34).background(teal,in:RoundedRectangle(cornerRadius:10))
                    Text("Sentinel").font(.system(size:21,weight:.bold))
                }.padding(.leading,10).padding(.bottom,23)
                ForEach([Page.home,.review,.health],id:\.self) { p in
                    Button { if p == .review { m.openReview(.important) } else { m.page = p } } label:{
                        HStack(spacing:10) {
                            Image(systemName:p.icon).frame(width:19)
                            Text(p.sectionName)
                            Spacer()
                            if p == .review, m.data != nil, !m.queue.cautions.isEmpty {
                                Text("\(m.queue.cautions.count)").font(.caption.bold()).padding(.horizontal,7).padding(.vertical,2)
                                    .background(Color.black.opacity(0.055),in:Capsule()).help("주의가 필요한 미검토 묶음 수")
                            }
                        }.font(.system(size:14,weight:m.page.section == p ? .semibold : .regular))
                            .padding(.horizontal,11).frame(height:37)
                            .foregroundStyle(m.page.section == p ? teal : ink)
                            .background(m.page.section == p ? teal.opacity(0.11) : .clear,in:RoundedRectangle(cornerRadius:8))
                            .contentShape(Rectangle())
                    }.buttonStyle(.plain)
                }
                Spacer()
                Button { m.page = .health } label: {
                    HStack {
                        Circle().fill(m.status == "감시 중" ? teal : amber).frame(width:8,height:8)
                        Text(m.collectionLabel).fontWeight(.semibold)
                        Spacer()
                        Image(systemName:"chevron.right").font(.caption)
                    }.padding(12).background(.white.opacity(0.8),in:RoundedRectangle(cornerRadius:10))
                }.buttonStyle(.plain)
                Divider()
                Label("이 Mac에서만 처리",systemImage:"lock").font(.caption).foregroundStyle(muted).padding(10)
            }.padding(.horizontal,14).padding(.top,30).padding(.bottom,14).frame(width:194)
                .background(Color(red:0.924,green:0.945,blue:0.938).ignoresSafeArea())
            Divider()
            VStack(spacing:18) {
                HStack {
                    VStack(alignment:.leading,spacing:5) {
                        Text(m.page.section.sectionName).font(.system(size:25,weight:.bold))
                        if let d = m.data {
                            if m.page == .paths { Text("현재 설정과 데몬 등록 기록 비교").foregroundStyle(muted).font(.caption) }
                            else { Text("\(clock(d.start,"MM.dd HH:mm")) – \(clock(d.end,"MM.dd HH:mm:ss"))   ·   \(m.staleReason == nil ? "통합 조회 · 자동 갱신" : "이전 결과")").foregroundStyle(muted).font(.caption) }
                        }
                    }
                    Spacer()
                    if m.page != .paths {
                    Picker("기간",selection:Binding(get:{m.hours},set:{m.refresh($0)})) {
                        ForEach([1,6,12,24],id:\.self) { Text("\($0)시간").tag($0) }
                    }.labelsHidden().pickerStyle(.segmented).frame(width:258).disabled(m.busy)
                    }
                    Button { m.refresh() } label:{
                        if m.busy { ProgressView().controlSize(.small) } else { Image(systemName:"arrow.clockwise") }
                    }.frame(width:32).disabled(m.busy).keyboardShortcut("r").help("새로고침")
                }
                if !m.page.tabs.isEmpty {
                    Picker("보기",selection:Binding(get:{m.page},set:{ dest in
                        if dest == .review { m.openReview(.important) }
                        else {
                            desktopOnly = false; actionsOnly = false; filesOnly = false
                            query = ""; severity = "all"; m.focus = nil
                            m.page = dest
                        }
                    })) {
                        ForEach(m.page.tabs,id:\.self) { Text($0.rawValue).tag($0) }
                    }.pickerStyle(.segmented).labelsHidden()
                }
                if let problem = m.saveError { Text(problem).foregroundStyle(amber) }
                if let message = m.notice {
                    HStack {
                        Label(message,systemImage:"checkmark.circle.fill").foregroundStyle(teal)
                        Spacer()
                        Button("닫기") { m.notice = nil }.buttonStyle(.plain)
                    }
                }
                if let error = m.error { Text(error).foregroundStyle(amber) }
                if let d = m.data {
                    if d.mismatch { Text("기록 수 또는 식별자가 일치하지 않습니다. 일부 항목이 빠질 수 있습니다.").foregroundStyle(amber) }
                    if m.page == .paths {
                        if m.staleReason == nil { WatchPanel(health:d.health,stamp:d.end) }
                        else { Text("감시 경로의 현재 등록 상태를 확인하려면 새로 고치세요.").panel() }
                    }
                    else if m.page == .review {
                        Inbox(m:m,d:d)
                    } else if m.page == .timeline {
                        Activity(m:m,d:d,selection:$m.selection).id(d.hours)
                    } else {
                      ScrollView {
                        if m.page == .home { overview(d) }
                        else if m.page == .health { health(d) }
                        else { records(d) }
                    }.id(m.page)
                    }
                } else {
                    Spacer()
                    if m.busy { ProgressView("이 Mac의 기록을 읽고 있습니다") }
                    else { Button("다시 시도") { m.refresh() } }
                    Spacer()
                }
            }.padding(.horizontal,26).padding(.top,18).padding(.bottom,12).frame(maxWidth:.infinity,maxHeight:.infinity)
                .background(Color(white:0.975).ignoresSafeArea())
        }.frame(minWidth:990,minHeight:640).foregroundStyle(ink).tint(teal)
            .onChange(of:m.page) { query = ""; severity = "all"; if m.page != .files { m.deletionsOnly = false } }
            .sheet(item:$m.selection) { Detail(m:m,batch:$0).id($0.id) }
    }
}
