"""개인정보 탐지 규칙.

설계 원칙
- 탐지 결과(Finding)에는 원문 값을 절대 담지 않는다. 종류·위치·건수만 보고한다.
- 마스킹은 부분 마스킹(앞/뒤 일부만 남김)으로, 업무상 대조는 가능하되
  원문 복원은 불가능하게 한다.
- 오탐을 줄이기 위해 형식 검증(주민등록번호 체크섬·생년월일 유효성,
  카드번호 Luhn, 전화 지역번호 목록 등)을 거친 것만 탐지로 인정한다.
- 네트워크 호출이 전혀 없다. 모든 처리는 로컬 메모리 안에서 끝난다.
"""
from __future__ import annotations

import re
from dataclasses import dataclass


@dataclass
class Finding:
    kind: str          # 종류 코드 (예: "rrn")
    label: str         # 사람이 읽는 종류 이름
    location: str      # 위치 (시트/셀, 페이지, 문단, 줄 등) — 값 없음
    count: int = 1


@dataclass
class _Match:
    kind: str
    start: int
    end: int
    masked: str
    priority: int      # 낮을수록 우선 (겹침 해소용)


LABELS = {
    "rrn": "주민등록번호",
    "driver_license": "운전면허번호",
    "card": "카드번호",
    "mobile": "휴대전화번호",
    "landline": "일반전화번호",
    "email": "이메일",
    "account": "계좌번호(추정)",
    "vehicle": "차량번호",
    "passport": "여권번호(추정)",
}

# ---------------------------------------------------------------- 검증 함수

def _valid_rrn(digits: str) -> bool:
    """주민등록번호 13자리: 생년월일 유효성 + 체크섬."""
    if len(digits) != 13 or not digits.isdigit():
        return False
    yy, mm, dd = int(digits[0:2]), int(digits[2:4]), int(digits[4:6])
    century_digit = digits[6]
    if century_digit not in "12345678":
        return False
    if not (1 <= mm <= 12 and 1 <= dd <= 31):
        return False
    # 월별 일수 (윤년은 세기 구분이 애매해 2월은 29일까지 허용)
    month_days = [31, 29, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31]
    if dd > month_days[mm - 1]:
        return False
    weights = [2, 3, 4, 5, 6, 7, 8, 9, 2, 3, 4, 5]
    total = sum(int(d) * w for d, w in zip(digits[:12], weights))
    check = (11 - (total % 11)) % 10
    # 외국인등록번호(5~8)는 체크섬에 2를 더하는 변형이 쓰인다
    if century_digit in "5678":
        check = (check + 2) % 10
    return check == int(digits[12])


def _luhn_ok(digits: str) -> bool:
    total = 0
    for i, ch in enumerate(reversed(digits)):
        d = int(ch)
        if i % 2 == 1:
            d *= 2
            if d > 9:
                d -= 9
        total += d
    return total % 10 == 0


_AREA_CODES = {
    "02", "031", "032", "033", "041", "042", "043", "044",
    "051", "052", "053", "054", "055", "061", "062", "063", "064",
    "070", "080", "050", "030",
}

# ---------------------------------------------------------------- 패턴

_PATTERNS: list[tuple[str, int, re.Pattern]] = [
    # 주민등록번호: 6자리-7자리 또는 13자리 연속
    ("rrn", 0, re.compile(r"(?<!\d)(\d{6})[- ]?([1-8]\d{6})(?!\d)")),
    # 운전면허번호: 2-2-6-2
    ("driver_license", 1, re.compile(r"(?<!\d)(\d{2})-(\d{2})-(\d{6})-(\d{2})(?!\d)")),
    # 카드번호: 4-4-4-4 또는 16자리 연속 (Luhn 검증)
    ("card", 2, re.compile(r"(?<!\d)(\d{4})[- ](\d{4})[- ](\d{4})[- ](\d{4})(?!\d)")),
    ("card", 2, re.compile(r"(?<!\d)(\d{16})(?!\d)")),
    # 휴대전화
    ("mobile", 3, re.compile(r"(?<!\d)(01[016789])[- .]?(\d{3,4})[- .]?(\d{4})(?!\d)")),
    # 일반전화 (지역번호 검증)
    ("landline", 4, re.compile(r"(?<!\d)(0\d{1,2})[- .](\d{3,4})[- .](\d{4})(?!\d)")),
    # 이메일
    ("email", 5, re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")),
    # 차량번호: 12가3456 / 123가4567 (가~힣 중 차량용 글자만)
    ("vehicle", 6, re.compile(
        r"(?<!\d)(\d{2,3})([가나다라마거너더러머버서어저고노도로모보소오조"
        r"구누두루무부수우주아바사자배허하호])(\d{4})(?!\d)")),
    # 여권번호: 영문 1자 + 숫자 8자리 (M/S/R/D/O 등 발급 구분)
    ("passport", 7, re.compile(r"(?<![A-Za-z0-9])([MSRDOmsrdo])(\d{8})(?!\d)")),
    # 계좌번호 추정: 하이픈으로 나뉜 숫자 그룹 3~4개, 총 10~16자리
    # (전화·주민번호·카드로 이미 잡힌 구간은 겹침 해소로 제외)
    ("account", 8, re.compile(r"(?<!\d)(\d{2,6}(?:-\d{2,6}){2,3})(?!\d)")),
]


def _mask(kind: str, text: str) -> str:
    digits = re.sub(r"\D", "", text)
    if kind == "rrn":
        return f"{digits[:6]}-{digits[6]}******"
    if kind == "driver_license":
        return f"{digits[:2]}-**-******-**"
    if kind == "card":
        return f"{digits[:4]}-****-****-{digits[-4:]}"
    if kind in ("mobile", "landline"):
        # 앞 번호와 끝 4자리만 남긴다
        m = re.match(r"(0\d{1,2})[- .]?\d{3,4}[- .]?(\d{4})", text)
        if m:
            return f"{m.group(1)}-****-{m.group(2)}"
        return "****"
    if kind == "email":
        local, _, domain = text.partition("@")
        keep = local[:2] if len(local) > 2 else local[:1]
        return f"{keep}***@{domain}"
    if kind == "vehicle":
        m = re.match(r"(\d{2,3})([가-힣])(\d{4})", text)
        if m:
            return f"{m.group(1)}{m.group(2)}**{m.group(3)[2:]}"
        return "****"
    if kind == "passport":
        return f"{text[0]}*******{text[-1]}"
    if kind == "account":
        return f"****-****-{digits[-2:]}" if len(digits) >= 2 else "****"
    return "****"


def _validate(kind: str, text: str) -> bool:
    digits = re.sub(r"\D", "", text)
    if kind == "rrn":
        return _valid_rrn(digits)
    if kind == "card":
        return len(digits) == 16 and _luhn_ok(digits) and digits[0] in "3456"
    if kind == "mobile":
        return digits[:3] in {"010", "011", "016", "017", "018", "019"} \
            and len(digits) in (10, 11)
    if kind == "landline":
        m = re.match(r"(0\d{1,2})[- .]", text)
        return bool(m) and m.group(1) in _AREA_CODES
    if kind == "account":
        # 총 자릿수 10~16, 날짜(YYYY-MM-DD) 형태 제외
        if not (10 <= len(digits) <= 16):
            return False
        if re.fullmatch(r"(19|20)\d{2}-\d{1,2}-\d{1,2}", text):
            return False
        # 모든 그룹이 같은 숫자 반복이면 제외 (예: 000-000-0000)
        if len(set(digits)) == 1:
            return False
        return True
    if kind == "driver_license":
        # 지역코드 11~28 범위만 인정해 오탐 감소
        return 11 <= int(digits[:2]) <= 28
    return True


def find_matches(text: str) -> list[_Match]:
    """텍스트에서 개인정보 구간을 찾아 겹침을 해소해 반환 (원문 포함, 내부용)."""
    candidates: list[_Match] = []
    for kind, priority, pattern in _PATTERNS:
        for m in pattern.finditer(text):
            raw = m.group(0)
            if not _validate(kind, raw):
                continue
            candidates.append(_Match(kind, m.start(), m.end(),
                                     _mask(kind, raw), priority))
    # 우선순위 높은 것 → 긴 구간 순으로 채택, 겹치는 후보 제외
    candidates.sort(key=lambda c: (c.priority, -(c.end - c.start), c.start))
    accepted: list[_Match] = []
    for cand in candidates:
        if any(cand.start < a.end and a.start < cand.end for a in accepted):
            continue
        accepted.append(cand)
    accepted.sort(key=lambda c: c.start)
    return accepted


def scan_text(text: str, location: str) -> list[Finding]:
    """위치 단위 탐지 결과 (값 없음)."""
    counts: dict[str, int] = {}
    for match in find_matches(text):
        counts[match.kind] = counts.get(match.kind, 0) + 1
    return [Finding(kind, LABELS[kind], location, n)
            for kind, n in sorted(counts.items())]


def mask_text(text: str) -> tuple[str, list[_Match]]:
    """마스킹된 텍스트와 적용된 구간 목록을 반환."""
    matches = find_matches(text)
    if not matches:
        return text, matches
    out = []
    pos = 0
    for match in matches:
        out.append(text[pos:match.start])
        out.append(match.masked)
        pos = match.end
    out.append(text[pos:])
    return "".join(out), matches


def mask_filename(name: str) -> str:
    """보고서에 파일명을 쓸 때 파일명 속 개인정보도 가린다."""
    masked, _ = mask_text(name)
    return masked
