import SwiftUI

struct FileComparison: Decodable {
    struct Cell: Decodable {
        let number:Int
        let text:String
        let masked:Bool?
    }
    struct Row: Decodable {
        let before, after:Cell?
        let changed:Bool
        let hunk:Bool?
    }
    let state:String
    let rows:[Row]?

    var explanation:String {
        switch state {
        case "protected": return "인증 정보나 바이너리가 포함될 수 있어 내용을 표시하지 않습니다."
        case "large": return "변경 기록이 비교 한도를 넘었습니다. Codex에서 원본을 확인하세요."
        case "empty": return "빈 파일입니다. 비교할 줄이 없습니다."
        case "moved": return "이동 기록에 내용 변경이 없습니다."
        case "error": return "기록을 읽지 못했습니다. 잠시 뒤 다시 열어 주세요."
        default: return "이 작업에 일치하는 변경 원문을 찾지 못했습니다. 현재 파일로 과거 내용을 추정하지 않습니다."
        }
    }
}

struct ComparisonSheet: View {
    let event:Event
    let edit:CodexEdit
    @Environment(\.dismiss) private var dismiss
    @State private var result:FileComparison?
    @State private var changesOnly = false
    private let minus = Color(red:0.67,green:0.16,blue:0.15)
    private let plus = Color(red:0.01,green:0.38,blue:0.23)

    var body:some View {
        VStack(alignment:.leading,spacing:15) {
            HStack {
                Text("변경 전후 비교").font(.title2.bold())
                Text(event.actionName).foregroundStyle(muted)
                Spacer()
                if result?.state == "ready" {
                    Toggle("변경 줄만",isOn:$changesOnly).toggleStyle(.checkbox)
                }
                Button("닫기") { dismiss() }.keyboardShortcut(.cancelAction)
            }
            HStack {
                Text(edit.project).fontWeight(.semibold)
                Text(edit.changes).monospacedDigit()
                Spacer()
                Text(clock(event.time,"yyyy.MM.dd HH:mm:ss")).foregroundStyle(muted)
            }
            if let result {
                if let rows = result.rows, result.state == "ready" {
                    VStack(spacing:0) {
                        HStack(spacing:1) {
                            heading("변경 전",event.detail?.activity == "file_add" ? "새 파일" : edit.previous ?? edit.path,minus)
                            heading("변경 후",event.detail?.activity == "file_delete" ? "파일 삭제됨" : edit.path,plus)
                        }
                        Divider()
                        ScrollView {
                            LazyVStack(spacing:0) {
                                ForEach(rows.indices,id:\.self) { i in
                                    let row = rows[i]
                                    if row.hunk == true {
                                        if i > 0 { Divider().padding(.vertical,8) }
                                    } else if !changesOnly || row.changed {
                                        HStack(alignment:.top,spacing:1) {
                                            cell(row.before,changed:row.changed,old:true)
                                            cell(row.after,changed:row.changed,old:false)
                                        }
                                    }
                                }
                            }.padding(.vertical,8)
                        }.frame(maxHeight:.infinity)
                    }.background(.white,in:RoundedRectangle(cornerRadius:10))
                        .overlay(RoundedRectangle(cornerRadius:10).strokeBorder(ink.opacity(0.12)))
                    Text("Codex가 기록한 변경 구간입니다. 일부 민감한 줄은 가려집니다. 화면을 공유하기 전에 내용을 확인하세요.")
                        .foregroundStyle(muted).font(.callout)
                } else {
                    Text(result.explanation).frame(maxWidth:.infinity,maxHeight:.infinity)
                }
            } else {
                ProgressView("변경 기록을 읽고 있습니다").frame(maxWidth:.infinity,maxHeight:.infinity)
            }
        }.padding(22).frame(width:870,height:505).background(Color(white:0.97))
            .foregroundStyle(ink).preferredColorScheme(.light)
            .task(id:event.id) {
                let id = event.id
                let loaded = await Task.detached { try? Reader.comparison(id) }.value
                if !Task.isCancelled { result = loaded ?? FileComparison(state:"error",rows:nil) }
            }
    }

    private func heading(_ label:String,_ path:String,_ color:Color) -> some View {
        VStack(alignment:.leading,spacing:5) {
            Text(label).bold().foregroundStyle(color)
            Text(verbatim:path).font(.system(size:12,design:.monospaced)).lineLimit(2).truncationMode(.middle).help(path)
        }.padding(12).frame(maxWidth:.infinity,alignment:.leading)
    }

    private func cell(_ part:FileComparison.Cell?,changed:Bool,old:Bool) -> some View {
        let accent = old ? minus : plus
        let marked = changed && part != nil
        return HStack(alignment:.top,spacing:6) {
            Text(part.map { String($0.number) } ?? "").frame(width:42,alignment:.trailing).foregroundStyle(muted)
            Text(marked ? (old ? "−" : "+") : " ").bold().foregroundStyle(accent)
            Text(verbatim:part?.text.isEmpty == false ? part!.text : " ")
                .foregroundStyle(part?.masked == true ? amber : marked ? accent : ink)
                .textSelection(.enabled).fixedSize(horizontal:false,vertical:true)
        }.font(.system(size:13,design:.monospaced)).padding(.vertical,5).padding(.trailing,6)
            .frame(maxWidth:.infinity,alignment:.leading)
            .background(marked ? accent.opacity(0.10) : part == nil ? ink.opacity(0.035) : .clear)
    }
}
