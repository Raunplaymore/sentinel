"""Local, evidence-bounded explanations. Never include arbitrary source text."""
from __future__ import annotations

import os
import re

from sentinel_mac.commands.codex_diff import comparison
from sentinel_mac.commands.codex_features import feature
from sentinel_mac.commands.codex_plan import TOPICS

_OPTIONS = {
    "requirelogin": ("로그인 필수", "이 설정이 서비스에 적용되면 로그인하지 않은 사람도 비공개 화면을 볼 수 있습니다.", "로그아웃한 뒤 비공개 페이지를 열어 접근이 막히는지 확인하세요.", False),
    "requireauth": ("로그인 필수", "로그인하지 않은 사람이 비공개 기능을 사용할 수 있습니다.", "로그아웃한 상태에서 비공개 기능이 차단되는지 확인하세요.", False),
    "allowguest": ("비회원 접근", "계정이 없는 사람에게도 기능이 열릴 수 있습니다.", "로그아웃한 뒤 비회원에게 허용할 화면만 열리는지 확인하세요.", True),
    "public": ("공개 여부", "다른 사람이 자료를 볼 수 있는 범위가 달라질 수 있습니다.", "다른 계정으로 열어 공개하려던 자료만 보이는지 확인하세요.", True),
    "debug": ("개발용 오류 표시", "오류 화면에 내부 정보가 나타날 수 있습니다.", "배포 환경에서는 자세한 오류 표시를 끄고 다시 확인하세요.", True),
    "analyticsenabled": ("사용 통계 수집", "이 설정을 사용하는 앱은 이용 기록을 수집할 수 있습니다.", "수집하는 항목과 사용자 동의 절차를 확인하세요.", True),
}
_TOGGLE = re.compile(r"""\s*["']?([a-zA-Z_-]{1,48})["']?\s*[:=]\s*(true|false)\s*[,;]?\s*""", re.I)


def _note(title: str, what: str, why: str, check: str, review: bool = False) -> dict:
    return dict(title=title, what=what, why=why, check=check, review=review)


def _options(lines: list[str]) -> dict[str, list[bool]]:
    found: dict[str, list[bool]] = {}
    for line in lines:
        match = _TOGGLE.fullmatch(line)
        if match:
            key = match[1].lower().replace("_", "").replace("-", "")
            if key in _OPTIONS:
                found.setdefault(key, []).append(match[2].lower() == "true")
    return found


def _settings(before: list[str], after: list[str]) -> dict | None:
    old, new = _options(before), _options(after)
    if new.get("requirelogin") == [False] and new.get("allowguest") == [True]:
        return _note("로그인 없이 접근할 수 있는 설정", "로그인을 필수로 요구하지 않고 비회원 접근을 허용하도록 설정했습니다.",
                     "서비스가 이 설정을 사용하면 계정이 없는 사람에게도 비공개 화면이 보일 수 있습니다.",
                     "로그아웃한 뒤 비공개 페이지를 열어 보세요. 내용이 보인다면 공개하기 전에 로그인 제한을 복원하세요.", True)
    notes = []
    for key, values in new.items():
        if len(values) != 1 or old.get(key) == values:
            continue
        label, why, check, caution = _OPTIONS[key]
        on = values[0]
        state = "켜짐" if on else "꺼짐"
        prior = "꺼짐" if on else "켜짐"
        what = (f"‘{label}’ 설정이 {prior}에서 {state}으로 바뀌었습니다." if len(old.get(key, [])) == 1
                else f"새로 기록된 ‘{label}’ 값은 {state}입니다.")
        if on != caution:
            why = "이 값을 실제 서비스가 사용하고 있는지는 파일만으로 확인할 수 없습니다."
            check = "테스트 환경에서 이 옵션이 의도대로 적용되는지 확인하세요."
        notes.append(_note(f"{label} 설정 {state}", what, why, check, on == caution))
    if not notes:
        return None
    notes.sort(key=lambda n: not n["review"])
    main = notes[0]
    if len(notes) > 1:
        main["what"] += " " + " ".join(n["what"] for n in notes[1:3])
    return main


def _shade(value: str) -> str:
    if not re.fullmatch("#(?:[0-9a-fA-F]{3}|[0-9a-fA-F]{6})", value):
        return ""
    color = value[1:]
    if len(color) == 3:
        color = "".join(c * 2 for c in color)
    red, green, blue = (int(color[i:i + 2], 16) for i in (0, 2, 4))
    high, low = max(red, green, blue), min(red, green, blue)
    if high - low <= 12:
        return "검은색" if high < 30 else "흰색" if low > 230 else "짙은 회색" if high < 110 else "회색"
    if red == low and abs(green - blue) < (high - low) * 0.25:
        return "청록색"
    if sorted((red, green, blue))[1] - low < (high - low) * 0.4:
        return "빨간색" if high == red else "초록색" if high == green else "파란색"
    return ""


def _style(before: list[str], after: list[str]) -> dict | None:
    def props(lines: list[str]) -> dict[str, str]:
        result = {}
        for line in lines:
            m = re.fullmatch(r"\s*(color|background-color|font-size|padding|margin|border-radius|display|opacity|visibility)\s*:\s*([^;{}]+);?\s*", line)
            if m:
                result[m[1]] = m[2].strip()
        return result

    old, new = props(before), props(after)
    if any(new.get(k) == v for k, v in (("display", "none"), ("opacity", "0"), ("visibility", "hidden"))):
        return _note("화면 요소 숨김", "화면 일부를 보이지 않게 하는 스타일이 추가됐습니다.",
                     "중요한 안내나 버튼이 사라져도 기능 자체는 남아 있을 수 있습니다.",
                     "바뀐 화면을 열어 필요한 안내와 조작 버튼이 보이는지 확인하세요.", True)
    labels = {"color": "글자색", "background-color": "배경색", "font-size": "글자 크기",
              "padding": "안쪽 여백", "margin": "바깥 여백", "border-radius": "모서리 둥글기"}
    changed = [label for key, label in labels.items() if old.get(key) != new.get(key)]
    if not changed:
        return None
    what = ", ".join(changed) + " 설정이 달라졌습니다."
    if "color" in new and "color" in old:
        a, b = _shade(old["color"]), _shade(new["color"])
        if a and b and a != b:
            what = f"글자색이 {a}에서 {b} 계열로 바뀌었습니다."
    radius = new.get("border-radius", "")
    if re.fullmatch(r"[1-9]\d{0,2}px", radius) and "border-radius" not in old:
        what += " 모서리를 둥글게 하는 설정도 추가했습니다."
    if "padding" in new and "padding" in old:
        a, b = old["padding"], new["padding"]
        if re.fullmatch(r"\d{1,3}px", a) and re.fullmatch(r"\d{1,3}px \d{1,3}px", b):
            x, y = [int(v[:-2]) for v in b.split()]
            what += f" 안쪽 여백은 사방 {int(a[:-2])}픽셀에서 위아래 {x}픽셀, 좌우 {y}픽셀로 바뀌었습니다."
    return _note("화면 디자인 변경", what, "색이나 간격이 바뀌면 작은 화면에서 글자가 잘리거나 읽기 어려워질 수 있습니다.",
                 "작은 화면과 큰 화면에서 글자가 잘 보이고 버튼이 겹치지 않는지 확인하세요.")


def explain(path: str, change: dict, flags: list[str], *, signals: list[str] | None = None) -> dict:
    """Explain a completed file change. Treat code as evidence of edits, never execution."""
    name = os.path.basename(path).lower()
    ext = os.path.splitext(name)[1]
    kind = change.get("type")
    verb = {"add": "추가", "delete": "삭제", "update": "수정"}.get(str(kind), "변경")
    moved = bool(change.get("move_path"))
    if moved:
        verb = "이동"
    if "credential" in flags:
        example = name in (".env.example", ".env.sample", ".env.template")
        subject = "환경 설정 예시" if example else "인증 정보 관련"
        return _note(f"{subject} 파일 {verb}", f"Codex가 {subject} 파일을 {verb}했습니다. 내용은 숨겼습니다.",
                     "예시 파일에 실제 비밀번호가 들어 있으면 공유할 때 노출될 수 있습니다." if example else
                     "연결에 필요한 값이 달라지면 로그인이 끊길 수 있습니다. 이 기록으로 유출 여부는 알 수 없습니다.",
                     "예시 값만 들어 있는지 확인하세요. 실제 키를 채팅에 붙여 넣지 마세요." if example else
                     "요청한 변경인지 확인하고 연결을 시험하세요. 실제 키는 공유하지 마세요.", True)
    if "agent_rules" in flags:
        return _note("AI 작업 지침 " + verb, f"Codex가 AI의 작업 방식을 안내하는 파일을 {verb}했습니다.",
                     "다음 작업에서 AI가 따르는 명령이나 접근 범위가 달라질 수 있습니다.",
                     "다음 요청 전에 허용하지 않은 파일 접근이나 외부 전송 지시가 생겼는지 확인하세요.", True)
    if "tool_config" in flags:
        return _note("AI 연결 도구 설정 " + verb, f"AI가 외부 도구에 연결할 때 쓰는 설정 파일을 {verb}했습니다.",
                     "연결 대상이나 실행하는 프로그램이 바뀔 수 있습니다. 실제 접속 여부는 알 수 없습니다.",
                     "도구를 다시 연결하기 전에 서버 주소와 실행할 프로그램이 아는 것인지 확인하세요.", True)
    if kind == "delete":
        role = "화면 디자인" if ext in (".css", ".scss") else "프로젝트"
        return _note(role + " 파일 삭제", f"Codex가 {role} 파일을 삭제했습니다.",
                     "이 파일을 사용하던 화면이 깨지거나 기능이 작동하지 않을 수 있습니다.",
                     "삭제를 요청했는지 확인하고 관련 화면을 열어 보세요. 실수라면 이전 버전에서 복원하세요.", True)
    diff = comparison(change)
    sides = [[r[k]["text"] for r in diff.get("rows", []) if r["changed"] and r.get(k) and not r[k].get("masked")]
             for k in ("before", "after")]
    before, after = sides
    if signals is not None and after:
        if ext in (".md", ".rst", ".adoc"):
            signals.append("plan_docs")
        elif ext in (".swift", ".py", ".css", ".js", ".ts", ".tsx", ".jsx"):
            changed = "\n".join(x for x in after if not x.lstrip().startswith(("//", "#")))
            signals.extend("plan_" + k for k, (_, _, pat) in TOPICS.items() if re.search(pat, changed, re.I))
    note = None
    if ext in (".json", ".yaml", ".yml", ".toml", ".ini", ".conf", ".cfg"):
        note = _settings(before, after)
    if not note and ext in (".css", ".scss"):
        note = _style(before, after)
    if not note and name in ("package.json", "requirements.txt", "pyproject.toml", "package-lock.json", "yarn.lock", "go.mod"):
        note = _note("프로젝트 구성 파일 " + verb, "외부 패키지나 실행 방법을 정할 수 있는 파일이 바뀌었습니다.",
                     "설치되는 프로그램이나 시작할 때 실행하는 작업이 바뀔 수 있습니다.",
                     "새로 추가된 프로그램의 이름과 출처를 설치 전에 확인하세요.", True)
    if not note and ext in (".js", ".ts", ".tsx", ".jsx", ".py", ".sql", ".swift", ".rb", ".go"):
        if any(re.match(r"\s*(?:DELETE\s+FROM|DROP\s+TABLE|TRUNCATE\s+TABLE)\b", s, re.I) for s in after):
            note = _note("데이터 삭제 구문 추가", "저장된 데이터나 표를 삭제할 수 있는 구문이 추가됐습니다.",
                         "실행되면 기록이 사라질 수 있습니다. 실제 삭제 여부는 확인되지 않았습니다.",
                         "실행 전에 대상과 백업을 확인하고 별도의 시험 데이터로 먼저 검증하세요.", True)
        elif any(re.match(r"\s*(?:(?:return|await)\s+)*(?:fetch|requests\.(?:get|post)|axios\.(?:get|post))\s*\(", s) for s in after):
            note = _note("통신 요청 코드 변경", "서버에 요청을 보내는 코드가 추가되거나 수정됐습니다.",
                         "보내는 정보나 받을 곳이 달라질 수 있습니다. 실제 전송 여부는 알 수 없습니다.",
                         "연결할 주소가 맞는지, 개인 정보가 함께 전송되는지 배포 전에 확인하세요.", True)
    if not note:
        details = feature(ext, before, after)
        if details:
            note = _note(*details)
    if moved:
        if note:
            note["what"] = "파일 위치나 이름도 바뀌었습니다. " + note["what"]
        else:
            note = _note("파일 위치 또는 이름 변경", "기존 파일이 다른 경로로 이동했습니다.",
                         "이전 위치를 사용하는 화면이나 기능이 파일을 찾지 못할 수 있습니다.",
                         "기존 경로를 사용하는 곳도 함께 바뀌었는지 확인하세요.")
    if not note:
        note = _note("파일 " + verb, f"Codex가 파일을 {verb}했습니다. 어떤 기능이 달라지는지는 확인하기 어렵습니다.",
                     "편집 기록만으로 앱에서 보이는 결과나 실제 실행 여부를 판단할 수 없습니다.",
                     "요청한 기능을 직접 실행해 보세요. 예상과 다르면 이 파일의 역할을 Codex에 물어보세요.")
    return note
