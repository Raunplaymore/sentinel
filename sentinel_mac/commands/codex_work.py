"""Build one local synopsis per verified Codex turn within the selected window."""
from __future__ import annotations

from collections import defaultdict


def summarize(pending: list[tuple[dict, dict]]) -> None:
    groups: dict[str, list[dict]] = defaultdict(list)
    for row, _ in pending:
        key = row.pop("_turn", None)
        if key and row.get("explanation"):
            row["edit"]["turn"] = key
            groups[key].append(row)
    for items in groups.values():
        items.sort(key=lambda r: r["at"], reverse=True)
        notes = [r["explanation"] for r in items]
        names = {r["token"] for r in items}
        risks = [n for n in notes if n["review"]]
        known = [n for n in notes if n["title"] not in ("파일 수정", "파일 추가", "파일 변경")]
        ranked = sorted(known, key=lambda n: (not n["review"], n["title"].startswith("문서")))
        topics = list(dict.fromkeys(n["title"] for n in ranked))
        title = topics[0] if topics else "기능을 식별하지 못한 편집"
        if len(topics) > 1:
            title += " 외 " + str(len(topics) - 1) + "가지"
        for row in items:
            row.pop("_signals", None)
        focus = ranked[0] if ranked else notes[0]
        why, check = focus["why"], focus["check"]
        what = focus["what"] if ranked else "어떤 기능이 달라졌는지 편집 기록만으로는 확인하기 어렵습니다."
        if len(topics) > 1:
            other = [t for t in topics[1:] if not t.startswith("문서")]
            if other:
                what = what.rstrip(".") + ". 함께 바뀐 부분 · " + ", ".join(other[:3]) + "."
            if any(t.startswith("문서") for t in topics[1:]):
                what = what.rstrip(".") + ". 관련 안내 문서도 함께 편집했습니다."
        if known and len(known) < len(items):
            what = what.rstrip(".") + f". 파일별로 영향이 불분명한 편집도 {len(items) - len(known)}건 있습니다."
        if risks:
            why = f"주의할 편집 {len(risks)}건이 있습니다. " + why
        scoped: list[dict] = [n["scope"] for n in notes if "scope" in n]
        scope = None
        if scoped:
            order = ("check", "preserve", "related", "unknown")
            scope = min(scoped, key=lambda x: (order.index(x["state"]), not x.get("basis"))).copy()
            unknown = sum(s["state"] == "unknown" for s in scoped)
            if scope["state"] != "unknown" and unknown:
                scope["reason"] += f" 편집 {unknown}건은 요청과의 관계를 판단하지 못했습니다."
            if scope["state"] in ("check", "preserve") and not title.startswith("범위 확인"):
                title = "범위 확인 · " + title
        items[0]["edit"]["brief"] = dict(title=title, what=what, why=why, check=check, scope=scope,
                                          review=bool(risks), files=len(names), edits=len(items))
