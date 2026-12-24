"""Describe observable edits using fixed vocabulary, never session strings."""
from __future__ import annotations

import re
from collections import Counter

# Only describe constructs that changed, not surrounding context or moved lines.
_UI = (
    (r"\.(?:disabled|allowsHitTesting)\(", "터치 허용 조건", "버튼이 필요할 때만 눌리는지 확인하세요."),
    (r"\b(?:DragGesture|TapGesture)\(|\.(?:onTapGesture|swipeActions|highPriorityGesture)\(", "터치와 쓸기 동작", "버튼을 누를 때와 화면을 넘길 때 동작이 섞이지 않는지 확인하세요."),
    (r"\b(?:alert|confirmationDialog)\(", "확인 창", "확인과 취소를 각각 눌러 결과를 비교하세요."),
    (r"\.(?:sheet|fullScreenCover|presentationDetents|presentationBackground)\(|\bNavigationLink\(", "새 화면을 여는 방식", "화면을 열었다 닫아도 입력한 내용이 유지되는지 확인하세요."),
    (r"\.(?:accessibilityHidden|accessibilityLabel|accessibilityHint|accessibilityValue)\(", "화면 읽기 안내", "VoiceOver로 항목을 차례로 읽어 보세요."),
    (r"\b(?:Text|Label|Button)\(\"|systemName:|systemImage:", "문구나 아이콘", "버튼의 표시와 실제 동작이 일치하는지 확인하세요."),
    (r"\.(?:font|lineLimit|foregroundStyle|tint|multilineTextAlignment)\(", "글자나 색상 표시", "글자를 크게 설정해도 내용이 읽히는지 확인하세요."),
    (r"\.(?:frame|padding|offset|position)\(|\b(?:VStack|HStack|LazyVGrid)\(", "크기와 배치", "작은 화면에서 내용이 잘리거나 겹치지 않는지 확인하세요."),
    (r"\.(?:transition|animation|opacity)\(|\bwithAnimation\(", "화면 전환이나 투명도", "빠르게 화면을 전환해도 내용이 사라지지 않는지 확인하세요."),
)


_EFFECT = {
    "화면 읽기 안내": "음성 안내에 항목이 빠지면 화면을 보지 않고 사용하기 어려워집니다.",
    "터치 허용 조건": "필요한 순간에 버튼이 눌리지 않거나 처리 중에 두 번 눌릴 수 있습니다.",
    "터치와 쓸기 동작": "화면을 넘기려다 버튼을 잘못 누를 수 있습니다.",
    "확인 창": "확인과 취소를 혼동하면 원치 않는 작업을 실행할 수 있습니다.",
    "새 화면을 여는 방식": "이전 화면으로 돌아가거나 입력을 이어 가는 방식에 영향을 줄 수 있습니다.",
    "문구나 아이콘": "표시와 실제 동작이 다르면 다른 기능을 실행할 수 있습니다.",
    "글자나 색상 표시": "글자가 잘리거나 배경에 묻힐 수 있습니다.",
    "크기와 배치": "작은 화면에서 버튼이 겹치거나 화면 밖으로 밀릴 수 있습니다.",
    "화면 전환이나 투명도": "화면이 바뀔 때 일부 내용이 가려지거나 깜빡일 수 있습니다.",
}


def feature(ext: str, before: list[str], after: list[str]) -> tuple[str, str, str, str, bool] | None:
    old, new = (Counter(x.strip() for x in side if x.strip()) for side in (before, after))
    a, b = "\n".join(old - new), "\n".join(new - old)
    if not (a or b):
        return None
    both = a + "\n" + b
    if ext in (".yaml", ".yml") and all(x.lstrip().startswith("#") for x in both.splitlines() if x.strip()):
        return ("문서 변경 · 설정 안내", "설정 파일에서 사용 방법을 설명하는 주석을 편집했습니다.",
                "안내 문구만으로 설정이 실제로 켜졌는지 알 수 없습니다.",
                "설명을 따라 설정한 뒤 감시 상태를 확인하세요.", False)
    if ext == ".md":
        topics = (
            ("개발 계획|개발일|정식 출시|제품 방향", "개발과 출시 계획"),
            ("개인정보|개인 정보|좌표|위치 정보", "개인정보와 위치"),
            ("검증 결과|테스트 통과|시뮬레이터", "시험 결과"),
            ("카메라|촬영|사진", "사진과 촬영"),
            ("structured data|검색 결과", "검색 결과 표시"),
            ("감시|보안|경고", "감시와 경고"),
        )
        subjects = [topic for pattern, topic in topics if re.search(pattern, both)]
        if subjects:
            return ("문서 변경 · " + subjects[0], "다음 주제를 다룬 문서를 편집했습니다. " + ", ".join(subjects[:3]),
                    "문서가 바뀐 것만으로 앱이 설명대로 작동하는지는 알 수 없습니다.",
                    "사용자에게 안내하기 전에 새 설명과 실제 앱 동작을 대조하세요.", False)
    if ext == ".plist":
        keys = {"LocationWhenInUse": "앱 사용 중 위치 확인", "Camera": "카메라 사용",
                "PhotoLibraryAdd": "사진 보관함에 저장", "PhotoLibrary": "사진 보관함 접근", "Microphone": "마이크 사용"}
        labels = [v for k, v in keys.items() if f"<key>NS{k}UsageDescription</key>" in both]
        if labels:
            return ("권한 요청 안내 변경", "다음 권한을 요청할 때 보여 주는 설명 항목이 바뀌었습니다. " + ", ".join(labels),
                    "사용자가 허용 여부를 결정할 때 보는 안내입니다. 권한을 사용했다는 뜻은 아닙니다.",
                    "권한을 요청하는 화면에서 설명이 실제 사용 목적과 맞는지 확인하세요.", True)
    if ext != ".swift":
        return None
    a, b = (re.sub(r"(?m)^//.*$", "", s) for s in (a, b))
    both = a + "\n" + b
    if re.search(r"\b(?:fileManager|FileManager\.default)\.removeItem\(at:", b):
        return ("파일 삭제 코드 변경", "저장된 파일을 지우는 코드가 편집됐습니다.",
                "실행 조건에 따라 원본을 잃을 수 있습니다. 실제로 파일이 지워졌는지는 알 수 없습니다.",
                "백업을 확보한 뒤 복사본으로만 시험하고, 유지해야 할 원본이 남는지 확인하세요.", True)
    if re.search(r"\b(?:delete\w*|removeItem)\(", b) and "role: .destructive" in b:
        return ("항목 삭제 동작 변경", "삭제 버튼과 처리 코드를 함께 편집했습니다.",
                "잘못 누르면 저장한 기록을 잃을 수 있습니다. 실제 삭제가 확인된 것은 아닙니다.",
                "시험용 기록으로 취소했을 때 그대로 남고 확인했을 때 선택한 항목만 사라지는지 확인하세요.", True)
    if any("DragGesture(" in x for x in (a, b)):
        left, right = (re.findall(r"DragGesture\(minimumDistance:\s*(\d{1,3})\)", s) for s in (a, b))
        if len(left) == len(right) == 1 and left != right:
            return ("쓸기 인식 거리 변경", f"손가락을 움직여야 쓸기로 인식하는 최소 거리가 {left[0]}에서 {right[0]}포인트로 바뀌었습니다.",
                    "가볍게 누를 때와 밀어서 화면을 넘길 때의 반응이 달라질 수 있습니다.",
                    "살짝 누르기와 길게 밀기를 각각 해 보세요.", False)
    hits = [(label, check) for pattern, label, check in _UI if re.search(pattern, both)]
    if hits:
        summary = ", ".join(label for label, _ in hits[:3])
        what = f"다음 부분을 편집했습니다. {summary}"
        if hits[0][0] == "터치 허용 조건" and ".allowsHitTesting(false)" in b:
            what = "화면 일부가 터치에 반응하지 않도록 하는 설정을 편집했습니다."
        # Limit numeric comparisons to one old and one new line.
        if len(before) == len(after) == 1:
            pad = [re.fullmatch(r"\.padding\(\.(top|bottom|horizontal|vertical), (\d{1,3})\)", x) for x in (a, b)]
            if pad[0] and pad[1] and pad[0][1] == pad[1][1]:
                edge = {"top": "위쪽", "bottom": "아래쪽", "horizontal": "좌우", "vertical": "위아래"}[pad[0][1]]
                what = f"{edge} 여백이 {pad[0][2]}에서 {pad[1][2]}포인트로 바뀌었습니다."
            size = [re.fullmatch(r"\.frame\(width: (\d{1,3}), height: (\d{1,3})\)", x) for x in (a, b)]
            if size[0] and size[1]:
                what = f"화면 요소의 가로와 세로 크기가 {size[0][1]}×{size[0][2]}에서 {size[1][1]}×{size[1][2]}포인트로 바뀌었습니다."
        return (hits[0][0] + " 변경", what,
                _EFFECT[hits[0][0]],
                " ".join(check for _, check in hits[:2]), False)
    return None
