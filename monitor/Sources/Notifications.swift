import SwiftUI
import UserNotifications

enum MonitorAlert {
    static let key = "sentinel.event.v1"
    static func eventID(_ value:Any?) -> String? {
        guard let raw = value as? String, let id = UUID(uuidString:raw),
              id.uuidString.lowercased() == raw else { return nil }
        return raw
    }

    static func post(_ id:String, test:Bool, background:Bool = false) async throws -> Bool {
        guard eventID(id) != nil else { throw ReadError.invalid }
        let center = UNUserNotificationCenter.current()
        let settings = await center.notificationSettings()
        guard settings.authorizationStatus == .authorized || settings.authorizationStatus == .provisional else {
            throw NotificationFailure.denied
        }
        let content = UNMutableNotificationContent()
        content.title = test ? "Sentinel · 연결 테스트" : "Sentinel · 긴급 경고"
        content.body = test ? "이 알림을 클릭해 이벤트 상세 화면을 확인하세요." : "확인이 필요한 이벤트가 있습니다. 클릭하여 상세 기록을 여세요."
        content.userInfo = [key:id]
        if !test { content.sound = .default }
        let identifier = (test ? "test." : "event.") + id
        // Deliver after the short-lived sender exits so macOS handles presentation.
        let trigger = background ? UNTimeIntervalNotificationTrigger(timeInterval:1,repeats:false) : nil
        return try await DeliveryGate.local.submit(identifier) {
            let pending = await center.pendingNotificationRequests()
            if pending.contains(where:{ $0.identifier == identifier }) { return false }
            let delivered = await center.deliveredNotifications()
            if delivered.contains(where:{ $0.request.identifier == identifier && (!test || Date().timeIntervalSince($0.date) < 15) }) {
                return false
            }
            try await center.add(UNNotificationRequest(identifier:identifier,content:content,trigger:trigger))
            return true
        }
    }
    enum NotificationFailure:Error { case denied }
}

extension Monitor {
    func openNotification(_ id:String) {
        guard let valid = MonitorAlert.eventID(id) else { return }
        selection = nil
        notice = nil
        notificationID = valid
        requestNotificationRefresh()
    }

    func resolveNotification(_ snapshot:Snapshot, requestedID:String?) {
        // A scan already in flight when the user clicked can predate the event.
        guard let id = notificationID, id == requestedID else { return }
        if let event = snapshot.events.first(where:{$0.id == id}) {
            notificationID = nil
            page = .log
            selection = Batch(first:event,items:[event])
        } else if snapshot.hours == 24 {
            notificationID = nil
            notice = "최근 24시간 기록에서 알림의 이벤트를 찾지 못했습니다."
        }
    }
}

#if !MONITOR_TEST
final class AlertDelegate:NSObject, NSApplicationDelegate, UNUserNotificationCenterDelegate {
    @MainActor var route:((String)->Void)?
    @MainActor var pending:String?

    func applicationWillFinishLaunching(_ notification:Notification) {
        UNUserNotificationCenter.current().delegate = self
    }
    func userNotificationCenter(_ center:UNUserNotificationCenter,willPresent notification:UNNotification,
                                withCompletionHandler complete:@escaping (UNNotificationPresentationOptions)->Void) {
        complete([.banner,.list,.sound])
    }
    func userNotificationCenter(_ center:UNUserNotificationCenter,didReceive response:UNNotificationResponse,
                                withCompletionHandler complete:@escaping ()->Void) {
        guard response.actionIdentifier == UNNotificationDefaultActionIdentifier,
              let id = MonitorAlert.eventID(response.notification.request.content.userInfo[MonitorAlert.key])
        else { complete(); return }
        DispatchQueue.main.async {
            if let route = self.route { route(id) } else { self.pending = id }
            complete()
        }
    }
}

@main struct Entry {
    @MainActor static func main() {
        let args = CommandLine.arguments
        if args == [args[0],"--verify-install"] {
            do {
                let result = try Reader.load(hours:1)
                guard !result.mismatch, let version = Bundle.main.object(forInfoDictionaryKey:"SentinelVersion") as? String else { exit(1) }
                print("Sentinel Monitor",version,"snapshot v1",result.events.count,"events")
                exit(0)
            } catch {
                FileHandle.standardError.write(Data("Monitor installation check failed\n".utf8))
                exit(1)
            }
        }
        if args.count == 3 && ["--check-test", "--check-event"].contains(args[1]), let id = MonitorAlert.eventID(args[2]) {
            Task {
                let center = UNUserNotificationCenter.current()
                let settings = await center.notificationSettings()
                let delivered = await center.deliveredNotifications()
                let pending = await center.pendingNotificationRequests()
                let identifier = (args[1] == "--check-test" ? "test." : "event.") + id
                if let receipt = delivered.first(where:{$0.request.identifier == identifier}) {
                    print("deliveredAt",receipt.date.timeIntervalSince1970)
                }
                print("authorized",settings.authorizationStatus == .authorized,
                      "alerts",settings.alertSetting == .enabled,
                      "center",settings.notificationCenterSetting == .enabled,
                      "delivered",delivered.contains{$0.request.identifier == identifier},
                      "pending",pending.contains{$0.identifier == identifier},
                      "deliveredCount",delivered.filter{$0.request.identifier == identifier}.count,
                      "pendingCount",pending.filter{$0.identifier == identifier}.count)
                exit(0)
            }
            dispatchMain()
        }
        if args.count == 3 && ["--post-event","--test-event"].contains(args[1]) {
            guard let id = MonitorAlert.eventID(args[2]) else { exit(2) }
            Task {
                do {
                    let test = args[1] == "--test-event"
                    let added = try await MonitorAlert.post(id,test:test,background:true)
                    if test { print(added ? "scheduled" : "duplicate") }
                    exit(0)
                }
                catch { exit(3) }
            }
            dispatchMain()
        }
        MonitorApp.main()
    }
}
#endif

struct NotificationControls:View {
    @ObservedObject var m:Monitor
    let event:Event?
    @State private var info = ""
    @State private var sending = false
    var body:some View {
        VStack(alignment:.leading,spacing:8) {
            HStack {
                Label("macOS 알림",systemImage:"bell").font(.headline)
                Spacer()
                Button("알림 허용 요청") {
                    Task {
                        do {
                            let granted = try await UNUserNotificationCenter.current().requestAuthorization(options:[.alert,.sound])
                            info = granted ? "알림이 허용됐습니다." : "시스템 설정의 알림에서 Sentinel Monitor를 허용하세요."
                        } catch { info = "알림 권한 확인 실패 · \(error.localizedDescription)" }
                    }
                }
                Button("무음 테스트 알림") {
                    guard let e = event else { return }
                    sending = true
                    Task {
                        defer { sending = false }
                        do {
                            let added = try await MonitorAlert.post(e.id,test:true)
                            info = added ? "전송 요청 완료 · \(clock(e.time,"HH:mm:ss")) · \(e.id)" : "방금 같은 알림을 보냈습니다. 15초 후 다시 시도하세요."
                        } catch { info = "알림을 제출하지 못했습니다. 알림 권한을 확인하세요." }
                    }
                }.disabled(event == nil || sending)
            }
            Text("최근 이벤트로 클릭 이동을 시험합니다. 자동 연결은 연동을 지원하는 데몬의 긴급 경고에 적용됩니다.")
                .font(.callout).foregroundStyle(muted)
            if !info.isEmpty { Text(info).font(.callout).textSelection(.enabled) }
        }.panel()
    }
}
