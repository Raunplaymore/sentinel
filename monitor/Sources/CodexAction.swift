import Foundation

extension Event {
    var isCodex:Bool { ["codex_desktop","codex_subagent","codex_cli"].contains(actor) }
    var isDesktopAction:Bool { source == "agent_log" && isCodex && type == "codex_action" }

    var actionName:String {
        let labels = ["inspect":"파일·정보 조회 명령", "git_read":"Git 상태·변경 조회", "test":"테스트 실행",
                      "build":"빌드 명령", "script":"스크립트·복합 명령", "command":"기타 명령",
                      "network":"네트워크 도구 실행", "publish":"Git 원격 전송 명령", "install":"패키지 설치 명령",
                      "delete":"삭제 명령", "write":"파일 쓰기 명령", "permission":"권한 변경 명령",
                      "git_change":"Git 작업 상태 변경 명령", "file_add":"파일 추가", "file_update":"파일 수정",
                      "file_move":"파일 이동", "file_delete":"파일 삭제", "mcp":"MCP 도구 호출"]
        return labels[detail?.activity ?? ""] ?? "Codex 작업"
    }

    var actionResult:String {
        switch detail?.outcome {
        case "completed":
            if detail?.activity?.hasPrefix("file_") == true || detail?.activity == "mcp" { return "완료 보고" }
            return "정상 종료"
        case "failed": return "실패 보고"
        default: return "결과 미확인"
        }
    }

    var attention:[String] {
        let reasons = ["credential":"인증 정보 관련 경로", "agent_rules":"AI 작업 지침",
                       "tool_config":"MCP 설정", "outside":"시작 폴더 밖 경로", "delete":"삭제",
                       "permission":"권한 변경", "publish":"원격 전송", "install":"패키지 설치",
                       "network":"외부 연결 가능성", "git_change":"작업 내용 변경 가능성", "elevated":"관리자 권한 요청"]
        return (detail?.cautions ?? []).compactMap { reasons[$0] }
    }

    var actionHint:String {
        ([actionResult] + attention).joined(separator:" · ")
    }

    var actionAdvice:String {
        let flags = detail?.cautions ?? []
        if flags.contains("credential") { return "인증 파일이 필요한 작업이었는지 확인하세요. 비밀 값은 공유하지 마세요. 이 기록으로 외부 전송 여부는 알 수 없습니다." }
        if flags.contains("outside") { return "세션 시작 폴더 밖의 경로입니다. Codex에서 변경 경로와 요청한 범위를 대조하세요." }
        if flags.contains("agent_rules") { return "다음 요청 전에 지침 변경 내용을 비교해 낯선 명령이나 권한 요청이 추가됐는지 확인하세요." }
        if flags.contains("tool_config") { return "다음 연결 전에 MCP 서버 주소와 실행할 명령을 확인하세요." }
        if flags.contains("delete") { return "삭제하려던 대상과 일치하는지 변경 목록을 확인하세요. 필요하면 버전 관리나 백업에서 복구하세요." }
        if flags.contains("publish") || flags.contains("network") { return "요청한 목적지와 전송 대상을 확인하세요. 실제 전송한 내용은 알 수 없습니다." }
        if flags.contains("install") { return "패키지 이름과 출처, 의존성 파일의 변경을 확인하세요." }
        if flags.contains("git_change") { return "저장하지 않은 작업이 남아 있는지 Git 변경 목록과 대조하세요." }
        return "Codex에서 해당 시각의 작업과 권한 범위를 확인하세요."
    }
}
