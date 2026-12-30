"""탐지·마스킹·원본 불변·보고서 원문 미노출 검증.

샘플 개인정보는 전부 가짜다. 주민등록번호는 체크섬만 맞춘 합성값이며
코드에 리터럴로 적지 않고 실행 시점에 생성한다.
실행: python tests/test_all.py
"""
import hashlib
import os
import sys
import tempfile
import zipfile
from pathlib import Path

# 윈도우 러너 콘솔(cp1252 등)에서 한글 출력이 깨져 죽지 않게 UTF-8 고정
for _stream in (sys.stdout, sys.stderr):
    if hasattr(_stream, "reconfigure"):
        _stream.reconfigure(encoding="utf-8", errors="replace")

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from pii_gate.detectors import find_matches, mask_text, scan_text
from pii_gate.processors import process_file, write_report

FAILURES = []


def check(name, cond):
    print(("PASS " if cond else "FAIL ") + name)
    if not cond:
        FAILURES.append(name)


def make_rrn():
    first12 = "900101" + "123456"
    weights = [2, 3, 4, 5, 6, 7, 8, 9, 2, 3, 4, 5]
    total = sum(int(d) * w for d, w in zip(first12, weights))
    return first12 + str((11 - total % 11) % 10)


RRN = make_rrn()
RRN_HYPHEN = f"{RRN[:6]}-{RRN[6:]}"
BAD_RRN = RRN[:6] + "-" + RRN[6:12] + str((int(RRN[12]) + 1) % 10)
MOBILE = "010-1234-5678"
LANDLINE = "042-123-4567"
EMAIL = "hong.gildong@example.com"
CARD = "4111-1111-1111-1111"
VEHICLE = "12가3456"
PASSPORT = "M12345678"
ACCOUNT = "110-234-567890"
LICENSE = "11-12-345678-90"
ALL_FAKE = [RRN, RRN_HYPHEN, MOBILE, LANDLINE, EMAIL, CARD,
            VEHICLE, PASSPORT, ACCOUNT, LICENSE]
SAMPLE_TEXT = (
    f"주민번호 {RRN_HYPHEN}, 휴대폰 {MOBILE}, 전화 {LANDLINE}, "
    f"메일 {EMAIL}, 카드 {CARD}, 차량 {VEHICLE}, 여권 {PASSPORT}, "
    f"계좌 {ACCOUNT}, 면허 {LICENSE}"
)

kinds = {m.kind for m in find_matches(SAMPLE_TEXT)}
check("9종 탐지", kinds == {"rrn", "mobile", "landline", "email", "card",
                            "vehicle", "passport", "account",
                            "driver_license"})

masked, _ = mask_text(SAMPLE_TEXT)
check("마스킹 후 원문 없음", all(v not in masked for v in ALL_FAKE))
check("마스킹 후 재탐지 0건(계좌 추정 제외 가능)",
      {m.kind for m in find_matches(masked)} <= {"account"})

check("체크섬 틀린 주민번호 미탐지",
      not [m for m in find_matches(BAD_RRN) if m.kind == "rrn"])
check("날짜는 계좌로 미탐지", not find_matches("2026-12-30"))
check("일반 숫자는 미탐지", not find_matches("예산 123456789원, 3건"))
check("없는 지역번호 미탐지",
      not [m for m in find_matches("099-123-4567") if m.kind == "landline"])

findings = scan_text(SAMPLE_TEXT, "테스트 위치")
check("Finding에 원문 없음",
      all(v not in repr(findings) for v in ALL_FAKE))


def digest(p):
    return hashlib.sha256(p.read_bytes()).hexdigest()


with tempfile.TemporaryDirectory() as tmp:
    tmp = Path(tmp)
    out = tmp / "out"

    txt = tmp / "민원.txt"
    txt.write_text(SAMPLE_TEXT + "\n둘째 줄 " + MOBILE, encoding="utf-8")
    before = digest(txt)
    r = process_file(txt, out)
    check("TXT 탐지", r.status == "ok" and r.total == 10)
    check("TXT 원본 불변", digest(txt) == before)
    check("TXT 마스킹본 원문 없음",
          all(v not in r.masked_path.read_text(encoding="utf-8")
              for v in ALL_FAKE))

    csvp = tmp / "명단.csv"
    csvp.write_bytes(f"이름,연락처\n홍길동,{MOBILE}\n".encode("cp949"))
    r = process_file(csvp, out)
    check("CSV(CP949) 탐지·위치", r.status == "ok" and r.total == 1
          and "2행 2열" in r.findings[0].location)

    from openpyxl import Workbook, load_workbook
    xlsx = tmp / "대장.xlsx"
    wb = Workbook()
    ws = wb.active
    ws.title = "민원대장"
    ws["A1"] = "주민번호"
    ws["B1"] = RRN_HYPHEN
    ws["B2"] = MOBILE
    wb.save(xlsx)
    before = digest(xlsx)
    r = process_file(xlsx, out)
    check("XLSX 탐지", r.status == "ok" and r.total == 2)
    check("XLSX 원본 불변", digest(xlsx) == before)
    wb2 = load_workbook(r.masked_path)
    check("XLSX 마스킹본 값",
          RRN_HYPHEN not in str(wb2.active["B1"].value)
          and MOBILE not in str(wb2.active["B2"].value))

    from docx import Document
    docx = tmp / "답변서.docx"
    doc = Document()
    p = doc.add_paragraph()
    p.add_run("연락처는 010-1234-")
    p.add_run("5678 입니다")
    doc.add_paragraph(f"주민번호 {RRN_HYPHEN}")
    table = doc.add_table(rows=1, cols=1)
    table.rows[0].cells[0].text = f"차량 {VEHICLE}"
    doc.save(str(docx))
    before = digest(docx)
    r = process_file(docx, out)
    check("DOCX 탐지(쪼개진 런 포함)", r.status == "ok" and r.total == 3)
    check("DOCX 원본 불변", digest(docx) == before)
    doc2 = Document(str(r.masked_path))
    joined = "\n".join(p.text for p in doc2.paragraphs)
    check("DOCX 마스킹본 원문 없음",
          MOBILE not in joined and RRN_HYPHEN not in joined)

    hwpx = tmp / "공문.hwpx"
    section = (
        '<?xml version="1.0" encoding="UTF-8"?>'
        '<hs:sec xmlns:hs="http://www.hancom.co.kr/hwpml/2011/section" '
        'xmlns:hp="http://www.hancom.co.kr/hwpml/2011/paragraph">'
        f'<hp:p><hp:run><hp:t>휴대폰 {MOBILE}</hp:t></hp:run></hp:p>'
        '</hs:sec>')
    with zipfile.ZipFile(hwpx, "w") as z:
        z.writestr("mimetype", "application/hwp+zip",
                   compress_type=zipfile.ZIP_STORED)
        z.writestr("Contents/section0.xml", section)
    before = digest(hwpx)
    r = process_file(hwpx, out)
    check("HWPX 탐지", r.status == "ok" and r.total == 1)
    check("HWPX 원본 불변", digest(hwpx) == before)
    with zipfile.ZipFile(r.masked_path) as z:
        body = z.read("Contents/section0.xml").decode("utf-8")
    check("HWPX 마스킹본 원문 없음", MOBILE not in body)

    import pymupdf
    pdf = tmp / "첨부.pdf"
    doc = pymupdf.open()
    page = doc.new_page()
    page.insert_text((72, 72), f"mobile {MOBILE} email {EMAIL}")
    doc.set_metadata({"title": f"담당 {MOBILE}"})
    doc.save(pdf)
    doc.close()
    before = digest(pdf)
    r = process_file(pdf, out)
    check("PDF 탐지", r.status == "ok" and r.total == 2)
    check("PDF 원본 불변", digest(pdf) == before)
    doc2 = pymupdf.open(r.masked_path)
    text2 = doc2[0].get_text()
    check("PDF 마스킹본 원문 제거(redaction)",
          MOBILE not in text2 and EMAIL not in text2)
    check("PDF 메타데이터 비움", MOBILE not in str(doc2.metadata))
    doc2.close()

    hwp = tmp / "구형.hwp"
    hwp.write_bytes(b"\xd0\xcf\x11\xe0 fake")
    r = process_file(hwp, out)
    check("HWP 미지원 안내", r.status == "unsupported" and "HWPX" in r.error)

    broken = tmp / "깨진.xlsx"
    broken.write_bytes(b"not a zip")
    r = process_file(broken, out)
    check("깨진 파일 실패 보고", r.status == "failed" and bool(r.error))

    results = [process_file(txt, out), process_file(hwp, out)]
    report = tmp / "보고서.txt"
    write_report(results, report)
    body = report.read_text(encoding="utf-8")
    check("보고서에 원문 없음", all(v not in body for v in ALL_FAKE))

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
try:
    from PyQt6.QtWidgets import QApplication
    import main as app_main

    qt = QApplication([])
    win = app_main.build_main_window()
    win.show()
    qt.processEvents()
    check("GUI 실제 메인 창 생성", win.isVisible())
    with tempfile.TemporaryDirectory() as tmp:
        sample = Path(tmp) / "샘플.txt"
        sample.write_text(f"연락처 {MOBILE}", encoding="utf-8")
        win.out_dir = Path(tmp) / "out"
        win._add([sample])
        win.run(mask=True)
        qt.processEvents()
        cells = [win.table.item(r, c).text()
                 for r in range(win.table.rowCount())
                 for c in range(win.table.columnCount())]
        check("GUI 점검 결과 표시·원문 없음",
              any("휴대전화" in c for c in cells)
              and all(MOBILE not in c for c in cells))
        check("GUI 마스킹본 생성",
              list((Path(tmp) / "out").glob("*마스킹본*")) != [])
        shot = Path(tmp) / "gui.png"
        win.grab().save(str(shot))
        check("GUI 스크린샷", shot.exists() and shot.stat().st_size > 0)
    win.close()
except Exception as exc:
    check(f"GUI 스모크 ({exc})", False)

print()
if FAILURES:
    print(f"실패 {len(FAILURES)}건: {FAILURES}")
    sys.exit(1)
print("전체 통과")
