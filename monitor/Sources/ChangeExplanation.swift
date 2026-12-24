import SwiftUI

struct ScopeCheck:Decodable {
    let state, request, reason:String
    let basis:String?
    var warning:Bool { state == "check" }
    var heading:String {
        switch state {
        case "check": return "요청 범위 확인 필요"
        case "related": return "요청과 관련된 변경"
        case "preserve": return "보존 조건 확인 필요"
        default: return "요청 범위 판단 보류"
        }
    }
}

struct ChangeNote:Decodable {
    let scope:ScopeCheck?
    let title, what, why, check:String
    let review:Bool
    let files, edits:Int?
}

struct ChangeExplanation:View {
    let note:ChangeNote
    var body:some View {
        VStack(alignment:.leading,spacing:13) {
            Label(note.title,systemImage:note.review ? "exclamationmark.triangle.fill" : "doc.text")
                .font(.title3.bold()).foregroundStyle(note.review ? amber : teal)
            if let scope = note.scope {
                VStack(alignment:.leading,spacing:5) {
                    Label(scope.heading,systemImage:scope.warning ? "exclamationmark.triangle" : "text.magnifyingglass")
                        .font(.headline).foregroundStyle(scope.warning || scope.state == "preserve" ? amber : muted)
                    if !scope.request.isEmpty { Text("파악한 요청 · " + scope.request).fontWeight(.medium) }
                    if let basis = scope.basis {
                        Label(basis,systemImage:"bubble.left.and.bubble.right").font(.callout)
                    }
                    Text(scope.reason).lineSpacing(2)
                }.padding(10).frame(maxWidth:.infinity,alignment:.leading)
                    .background(.white.opacity(0.8),in:RoundedRectangle(cornerRadius:8))
            }
            Text(note.what).lineSpacing(3)
            VStack(alignment:.leading,spacing:5) {
                Text(note.review ? "왜 주의해야 하나요?" : "어떤 영향이 있나요?").fontWeight(.semibold)
                Text(note.why).lineSpacing(3)
            }
            VStack(alignment:.leading,spacing:5) {
                Label("이렇게 확인하세요",systemImage:"checkmark.circle").foregroundStyle(teal).fontWeight(.semibold)
                Text(note.check).lineSpacing(3)
            }.padding(12).frame(maxWidth:.infinity,alignment:.leading)
                .background(.white.opacity(0.8),in:RoundedRectangle(cornerRadius:8))
        }.fixedSize(horizontal:false,vertical:true)
    }
}
