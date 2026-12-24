"""Compare verified local request evidence with completed edits. Return fixed phrases only."""
from __future__ import annotations

import json
import re
from typing import BinaryIO

from sentinel_mac.collectors.codex import _parse
from sentinel_mac.commands.codex_plan import previous_plan

_LIMIT = 256 * 1024
_UNKNOWN = "요청과 편집의 관계를 판단할 근거가 부족합니다. 파일별 변경을 확인하세요."


def _message(item: dict) -> str:
    parts = item.get("content")
    if not isinstance(parts, list):
        return ""
    text = " ".join(x["text"] for x in parts if isinstance(x, dict) and x.get("type") == "text"
                    and isinstance(x.get("text"), str))
    text = text.rsplit("# My request:", 1)[-1].strip()
    if text.startswith("<send_user_message_question_reply>"):
        answers = json.loads(text.partition(">")[2].partition("</send_user_message_question_reply>")[0])
        if not isinstance(answers, list):
            return ""
        text = " ".join(a["answer"] for a in answers if isinstance(a, dict) and isinstance(a.get("answer"), str))
    if len(text) > 8192 or text.startswith(("<", "# Files mentioned by the user")):
        return ""
    return re.sub(r"```.*?```", " ", text, flags=re.S).lower()


class Requests:
    """Per-session, in-memory lookup. Bound the fallback for pre-upgrade events."""

    def __init__(self, stream: BinaryIO, header: dict, end: int, budget: int) -> None:
        self.stream = stream
        self.thread = header.get("id")
        self.end = end
        self.budget = budget
        self.plans: dict[int, tuple[str, set[str]]] = {}
        self.first: int | None = None
        self.tail: list[int] | None = None
        self.cache: dict[int, tuple[str, str]] = {}

    def read(self, payload: dict, pos: int, refs: object) -> str:
        self.first = None
        turn = payload.get("turn_id")
        if not isinstance(turn, str) or not turn or payload.get("thread_id") != self.thread:
            return ""
        indexed = refs is not None
        if refs is None:
            if self.tail is None:
                self.tail = []
                start = max(0, self.end - min(16 * 1024 * 1024, self.budget))
                self.budget -= self.end - start
                self.stream.seek(start)
                data = self.stream.read(self.end - start)
                self.tail = [start + m.start() for m in re.finditer(
                    rb'(?m)^\{[^\n]{0,400}"UserMessage"', data) if m.start() or not start][-512:]
            refs = [i for i in self.tail if i < pos]
        if not isinstance(refs, list) or (indexed and len(refs) > 16):
            return ""
        texts: list[str] = []
        for i in refs:
            if type(i) is not int or not 0 <= i < pos:
                return ""
            if i not in self.cache:
                if self.budget <= 0:
                    return ""
                self.stream.seek(i)
                line = self.stream.readline(min(_LIMIT, self.budget))
                self.budget -= len(line)
                self.cache[i] = ("", "")
                if line.endswith(b"\n") and i + len(line) <= pos:
                    try:
                        kind, record, _ = _parse(line)
                        item = record.get("item")
                        if (kind == "event_msg" and record.get("type") == "item_completed"
                                and record.get("thread_id") == self.thread and isinstance(item, dict)
                                and item.get("type") == "UserMessage"):
                            self.cache[i] = (record.get("turn_id", ""), _message(item))
                    except (ValueError, RecursionError):
                        pass
            key, text = self.cache[i]
            if key == turn and text:
                if not texts:
                    self.first = i
                texts.append(text)
            elif indexed:
                return ""
        return "\n".join(texts) if len(texts) <= 16 else ""


    def plan(self, turn: str) -> tuple[str, set[str]]:
        if self.first is None or not isinstance(self.thread, str):
            return "", set()
        if self.first not in self.plans:
            size = min(128 * 1024, self.budget, self.first)
            self.budget -= size
            self.plans[self.first] = previous_plan(self.stream, self.first, turn, size, self.thread, _message)
        return self.plans[self.first]


def assess(text: str, path: str, note: dict, flags: list[str], child: bool) -> dict:
    def result(state: str, request: str, reason: str) -> dict:
        return dict(state=state, request=request, reason=reason)

    unknown = result("unknown", "", _UNKNOWN)
    if child:
        return result("unknown", "", "하위 에이전트에게 전달된 지시와 사용자의 원래 요청이 같은지 확인할 수 없습니다.")
    if not text:
        return unknown
    title = note["title"]
    ui = re.search(r"디자인|화면|버튼|색상|간격|여백|아이콘|배치|글자|갭|글씨|폰트|스와이프|화살표|"
                   r"로고|애니메이션|페이징|가운데|상단|하단|좌우|클릭|터치|스크롤|"
                   r"(?<![a-z])(?:ui|css|style|spacing|layout|color|font|swipe)(?![a-z])", text)
    docs = path.lower().endswith((".md", ".rst", ".adoc"))
    if re.search(r"(?:코드|파일|아무것도|어떤 것도)(?:은|는|을|를)?\s*(?:수정|변경)하지\s*말고|"
                 r"^(?:수정|변경)하지\s*말고|do not (?:edit|modify) (?:any )?files|read[ -]only review", text):
        return result("check", "변경 없이 확인", "수정하지 말라는 표현이 있지만 이 파일의 편집이 완료됐습니다. 이후 허용한 변경인지 확인하세요.")
    if re.search(r"(?:문서|리드미|readme)만\s*(?:수정|편집|바꿔|변경)|\b(?:docs|documentation) only\b", text) and not docs:
        return result("check", "문서만 수정", "문서 이외의 파일도 편집했습니다. 실행 코드나 설정 변경까지 의도했는지 확인하세요.")
    only = re.search(r"(?<![\w./-])([\w.-]+\.(?:css|swift|ts|tsx|js|py|json|html|md|yaml|yml))[` ]*만\s*(?:수정|편집|바꿔|변경)", text)
    if only and path.rsplit("/", 1)[-1].lower() != only[1]:
        return result("check", "지정한 파일만 편집", "지정된 파일과 이름이 다른 파일까지 편집했습니다. 함께 수정할 필요가 있었는지 확인하세요.")
    if "삭제" in title and re.search(r"삭제하지\s*(?:마|말)|지우지\s*(?:마|말)|do not delete", text):
        return result("check", "삭제 금지", "삭제 금지 조건이 있지만 삭제 관련 변경이 있습니다. 대상과 실행 조건을 대조하세요.")
    if "삭제" in title and re.search(r"원본|원래|기존|original", text) and re.search(r"남겨|유지|보존|keep|preserve", text):
        return result("preserve", "기존 자료 보존", "삭제 관련 코드가 있습니다. 취소하거나 저장에 실패해도 기존 자료가 남는지 확인하세요.")
    if "삭제 동작" in title and re.search(r"(?:삭제|delete)\s*버튼.{0,50}(?:간격|색상|위치|갭|여백|배치|크기)", text):
        return result("check", "삭제 버튼의 모양이나 배치", "화면 표시와 함께 삭제 처리 코드도 바뀌었습니다. 삭제 대상이나 확인 절차까지 바뀌었는지 살펴보세요.")
    if "삭제" in title and re.search(r"삭제|지워|지우|(?<![a-z])delete(?![a-z])", text):
        return result("related", "삭제 기능", "요청에 삭제가 언급됐습니다. 대상과 실제 처리 범위는 따로 확인하세요.")
    if "권한 요청" in title and re.search(r"좌표|위치|카메라|이미지 다운|사진 저장|photo|camera|location", text):
        return result("related", "위치 또는 사진 관련 기능", "관련 권한 안내가 편집됐습니다. 실제 권한 사용 여부는 알 수 없습니다.")
    if ui and note["review"] and not docs:
        if re.search("로그인|비회원|공개 여부", title) and not re.search(
            "로그인|인증|비회원|공개|login|auth|guest", re.sub(r"(?:로그인|login)\s*(?:버튼|화면|button|page)", "", text)
        ):
            return result("check", "화면 디자인이나 조작", "화면 변경 요청에서 접근 허용 범위를 바꾸라는 근거를 찾지 못했습니다. 로그인 없이 열리는 화면을 확인하세요.")
        if "삭제" in title and not re.search("교체|재촬영|retake|replace|remove", text):
            return result("check", "화면 디자인이나 조작", "화면 변경과 함께 삭제 관련 편집도 발견했습니다. 삭제가 필요한 작업이었는지 확인하세요.")
        if "통신 요청" in title and not re.search("서버|통신|전송|api|연결|업로드|다운로드", text):
            return result("check", "화면 디자인이나 조작", "서버 통신 변경도 발견했습니다. 보낼 정보와 목적지가 요청에 필요한지 확인하세요.")
        if "credential" in flags or "agent_rules" in flags or "outside" in flags:
            return result("check", "화면 디자인이나 조작", "민감한 설정 또는 시작 폴더 밖의 경로가 포함됐습니다. 요청에 필요한 파일인지 확인하세요.")
    if ui and re.search("화면|터치|배치|문구|글자|쓸기|확인 창", title) and not note["review"]:
        return result("related", "화면 디자인이나 조작", "화면 관련 편집을 확인했습니다. 세부 동작까지 요청대로인지 직접 확인하세요.")
    if docs and re.search("문서|readme|가이드|docs", text):
        return result("related", "문서 편집", "요청과 관련된 문서가 편집됐습니다.")
    return unknown
