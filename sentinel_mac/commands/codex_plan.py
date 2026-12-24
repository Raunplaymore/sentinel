"""Bounded, local evidence from an adjacent plan. Never retain conversation text."""
from __future__ import annotations

import re
from collections.abc import Callable
from typing import BinaryIO

from sentinel_mac.collectors.codex import _parse

# A topic needs two independent signals: proposal wording and a changed line.
TOPICS = {
    "filter": ("목록 필터", r"필터|filter", r"filter"),
    "settings": ("설정 화면", r"설정 화면|settings", r"settingsview|showsettings"),
    "style": ("화면 모양과 배치", r"버튼|디자인|간격|여백|색상|레이아웃", r"padding|\.frame\(|color:|background-color"),
    "docs": ("문서 편집", r"문서|readme|가이드", r"(?!)"),
}
_ACCEPT = re.compile(
    r"(?:(?:좋아|좋다|오케이|네|응)[ .,!]*)?(?:(?:추천한?\s*대로|추천대로|그렇게|이렇게|그대로)\s*)?"
    r"(?:진행|적용|개발|구현|추가|넣어|해|가자)(?:해|해줘|해라|하자|보자|해볼까|볼까|봐라|줘|봐유|라)?[ .!]*"
)
_PICK = re.compile(r"^(?:(?:좋아|좋다|오케이|네)[ .,!]*)?([1-9]|[a-d])\s*(?:번|안)(?:으로|만|을|를)?\s*"
                   r"(?:(?:가자|진행|적용|개발|구현|해줘|해라|선택)(?:해줘|해라|해|하자)?[.! ]*|[.! ]*)$")
_OPTION = re.compile(r"(?im)^[ \t]*(?:[-#*]+[ \t]*)?([1-9]|[a-d])(?:[.)](?!\d)|번|안)[ \t]*[:.·-]?[ \t]*(.+?)$")


def previous_plan(stream: BinaryIO, end: int, turn: str, size: int,
                  thread: str, user_text: Callable[[dict], str]) -> tuple[str, set[str]]:
    """Require exactly the current start followed backwards by a clean prior completion."""
    start = max(0, end - size)
    stream.seek(start)
    lines = stream.read(end - start).split(b"\n")
    if start:
        lines = lines[1:]
    started = False
    proposal = ""
    previous = ""
    limits: set[str] = set()
    for line in reversed(lines):
        if not line:
            continue
        try:
            typ, p, _ = _parse(line)
        except (ValueError, RecursionError):
            break
        if typ == "session_meta":
            break
        if typ != "event_msg":
            continue
        kind = p.get("type")
        if p.get("thread_id", thread) != thread:
            return "", set()
        if kind in ("thread_settings_applied", "token_count"):
            continue
        if proposal:
            if p.get("turn_id") != previous or kind in ("task_started", "turn_aborted", "task_complete"):
                break
            item = p.get("item")
            if (kind == "item_completed" and p.get("thread_id") == thread
                    and isinstance(item, dict) and item.get("type") == "UserMessage"):
                try:
                    request = user_text(item)
                except (ValueError, RecursionError):
                    return "", set()
                if re.search(r"문서만|readme만|docs only", request):
                    limits.add("docs")
                if re.search(r"삭제하지 *[마말]|지우지 *[마말]|do not delete", request):
                    limits.add("keep")
            continue
        if not started and kind == "task_started" and p.get("turn_id") == turn:
            started = True
            continue
        if started and kind == "task_complete" and p.get("turn_id") and p["turn_id"] != turn and not p.get("error"):
            msg = p.get("last_agent_message")
            if isinstance(msg, str) and len(msg) <= 16000:
                proposal = msg
                previous = p["turn_id"]
                continue
        return "", set()
    return proposal, limits


def _clean(message: str) -> str:
    cleaned = re.sub(r"\x60\x60\x60.*?\x60\x60\x60", "", message, flags=re.S).replace("**", "")
    return "\n".join(x for x in cleaned.splitlines() if not x.lstrip().startswith((">", "![", "[")))


def selection(text: str, message: str) -> tuple[str, str] | None:
    """Select only an explicitly chosen item, or a single proposed next action."""
    first = text.split("\n", 1)[0].strip()
    if re.search(r"하지\s*마|하지\s*말|취소|보류|중단|말고|아니|거절|대신|빼고|제외|cancel|stop", text):
        return None
    cleaned = _clean(message)
    options = _OPTION.findall(cleaned)
    choice = _PICK.match(first)
    if choice:
        picks = [value for key, value in options if key.lower() == choice[1]]
        if len(picks) != 1:
            return None
        key = choice[1].upper()
        return picks[0], "직전 제안에서 선택한 " + key + ("번" if key.isdigit() else "안")
    if first.startswith(("추천한 대로 ", "추천대로 ")) and re.search("개선|진행|구현|개발|적용", first):
        planned = [x for x in cleaned.splitlines() if x.startswith(("다음 단계", "다음 작업", "추천하는 작업"))]
        if len(planned) == 1:
            return planned[0], "직전 답변의 다음 단계와 이번 요청을 대조했습니다."
    if len(options) > 1 or re.search(r"(?:여러|[두세네] 가지) 시안|(?:[ab12]안|[12]번).{0,40}(?:[bc23]안|[23]번)", cleaned, re.I):
        return None
    if not (_ACCEPT.fullmatch(first) or first in ("응", "네", "좋아", "좋다")):
        return None
    if first in ("응", "네", "좋아", "좋다") and not cleaned.rstrip().endswith(("할까요?", "방향일까요?", "넣을까요?")):
        return None
    intro = cleaned.strip()[:550]
    if first in ("응", "네", "좋아", "좋다"):
        intro = cleaned.strip().split("\n")[-1][:550]
    if not re.search(r"추천|제안|계획|겠습니다|좋겠|좋습니다|좋아 보|가죠|시안|할까요|방향일까요", intro):
        return None
    return intro, "직전 제안에 이어 진행을 요청했습니다."


def plan_scope(text: str, context: tuple[str, set[str]], signals: list[str], note: dict, scope: dict) -> dict:
    message, limits = context
    if scope["state"] in ("check", "preserve") or not message:
        return scope
    picked = selection(text, message)
    if not picked:
        return scope
    plan, basis = picked
    if re.search(r"하지 않|제외|금지|취소|하지 말|하지 마", plan):
        return scope
    topics = [k for k, (_, pattern, _) in TOPICS.items() if re.search(pattern, plan, re.I)]
    matched = [k for k in topics if "plan_" + k in signals]
    if "docs" in limits and "plan_docs" not in signals and not re.search(r"코드도|문서 외에도", text):
        return dict(state="check", request="문서만 수정", basis="앞선 사용자 요청에 문서로 한정한 조건이 있습니다.",
                    reason="이전 요청의 제한과 다른 파일 편집이 있습니다. 범위를 넓히기로 했는지 확인하세요.")
    if "keep" in limits and "삭제" in note["title"]:
        return dict(state="check", request="삭제 금지", basis="앞선 사용자 요청에 삭제 금지 조건이 있습니다.",
                    reason="삭제와 관련된 편집을 확인했습니다. 대상과 원본 보존 여부를 확인하세요.")
    if not topics:
        return scope
    if _PICK.match(text):
        for _, alternative in _OPTION.findall(_clean(message)):
            other = [k for k, (_, pattern, _) in TOPICS.items()
                     if k not in topics and "plan_" + k in signals and re.search(pattern, alternative, re.I)]
            if other:
                return dict(state="check", request=TOPICS[topics[0]][0], basis=basis,
                            reason="선택하지 않은 항목과 관련된 변경도 있습니다. " + TOPICS[other[0]][0] + "까지 요청했는지 확인하세요.")
    if note["review"]:
        # A short reply must never turn a sensitive operation into an approval.
        if scope["state"] != "unknown":
            return scope
        return dict(state="check", request=TOPICS[topics[0]][0], basis=basis,
                    reason="이전 제안과 이어지는 요청이지만 이 주의 항목까지 허용했는지는 확인되지 않습니다.")
    if not matched:
        return scope
    return dict(state="related", request=" · ".join(TOPICS[k][0] for k in matched[:2]), basis=basis,
                reason="선택한 작업 주제와 편집 내용이 연결됩니다. 다른 변경까지 허용했다는 뜻은 아닙니다.")
