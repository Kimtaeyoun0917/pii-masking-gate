"""형식별 파일 처리: 탐지(scan)와 마스킹본 생성(mask).

원본은 어떤 경우에도 수정하지 않는다. 마스킹본은 별도 경로에 새로 쓴다.
파싱에 실패한 파일은 조용히 건너뛰지 않고 실패로 보고한다.
"""
from __future__ import annotations

import csv
import io
import re
import shutil
import zipfile
from dataclasses import dataclass, field
from pathlib import Path
from xml.etree import ElementTree as ET

from .detectors import Finding, mask_filename, mask_text, scan_text

SUPPORTED = {".xlsx", ".csv", ".pdf", ".docx", ".hwpx", ".txt"}
UNSUPPORTED_GUIDE = {
    ".hwp": "구형 HWP 바이너리는 지원하지 않습니다. "
            "한글에서 HWPX 또는 PDF로 저장한 뒤 다시 검사하세요.",
    ".xls": "구형 XLS는 지원하지 않습니다. XLSX 또는 CSV로 저장한 뒤 다시 검사하세요.",
    ".pptx": "PPTX는 아직 지원하지 않습니다. PDF로 내보낸 뒤 검사하세요.",
}


@dataclass
class FileResult:
    path: Path
    status: str                      # ok / unsupported / failed
    findings: list[Finding] = field(default_factory=list)
    masked_path: Path | None = None
    error: str = ""

    @property
    def total(self) -> int:
        return sum(f.count for f in self.findings)

    @property
    def display_name(self) -> str:
        return mask_filename(self.path.name)


def _merge(findings: list[Finding]) -> list[Finding]:
    merged: dict[tuple[str, str], Finding] = {}
    for f in findings:
        key = (f.kind, f.location)
        if key in merged:
            merged[key].count += f.count
        else:
            merged[key] = Finding(f.kind, f.label, f.location, f.count)
    return sorted(merged.values(), key=lambda f: (f.location, f.kind))


# ------------------------------------------------------------------ TXT/CSV

def _read_text(path: Path) -> str:
    raw = path.read_bytes()
    for enc in ("utf-8-sig", "cp949", "euc-kr"):
        try:
            return raw.decode(enc)
        except UnicodeDecodeError:
            continue
    raise ValueError("텍스트 인코딩을 읽을 수 없습니다 (UTF-8/CP949 아님)")


def _process_text(path: Path, out: Path | None) -> list[Finding]:
    text = _read_text(path)
    findings: list[Finding] = []
    masked_lines = []
    for i, line in enumerate(text.splitlines(), start=1):
        findings += scan_text(line, f"{i}번째 줄")
        masked_lines.append(mask_text(line)[0])
    if out is not None:
        newline = "\r\n" if "\r\n" in text else "\n"
        out.write_text(newline.join(masked_lines) +
                       (newline if text.endswith(("\n", "\r")) else ""),
                       encoding="utf-8")
    return _merge(findings)


def _process_csv(path: Path, out: Path | None) -> list[Finding]:
    text = _read_text(path)
    sample = text[:8192]
    try:
        dialect = csv.Sniffer().sniff(sample, delimiters=",\t;|")
    except csv.Error:
        dialect = csv.excel
    rows = list(csv.reader(io.StringIO(text), dialect))
    findings: list[Finding] = []
    masked_rows = []
    for r, row in enumerate(rows, start=1):
        masked_row = []
        for c, cell in enumerate(row, start=1):
            findings += scan_text(cell, f"{r}행 {c}열")
            masked_row.append(mask_text(cell)[0])
        masked_rows.append(masked_row)
    if out is not None:
        with out.open("w", newline="", encoding="utf-8-sig") as fh:
            csv.writer(fh, dialect).writerows(masked_rows)
    return _merge(findings)


# ------------------------------------------------------------------ XLSX

def _process_xlsx(path: Path, out: Path | None) -> list[Finding]:
    from openpyxl import load_workbook

    wb = load_workbook(path)  # 원본은 읽기만 하고, 저장은 별도 경로로
    findings: list[Finding] = []
    for ws in wb.worksheets:
        for row in ws.iter_rows():
            for cell in row:
                if isinstance(cell.value, str) and cell.value:
                    loc = f"시트 '{mask_filename(ws.title)}' {cell.coordinate}"
                    findings += scan_text(cell.value, loc)
                    if out is not None:
                        cell.value = mask_text(cell.value)[0]
        # 시트 이름 자체에 개인정보가 있으면 마스킹본에서 바꾼다
        masked_title, title_matches = mask_text(ws.title)
        if title_matches:
            findings += scan_text(ws.title, "시트 이름")
            if out is not None:
                ws.title = masked_title[:31]
    if out is not None:
        wb.save(out)
    wb.close()
    return _merge(findings)


# ------------------------------------------------------------------ DOCX

def _process_docx(path: Path, out: Path | None) -> list[Finding]:
    from docx import Document

    doc = Document(str(path))
    findings: list[Finding] = []

    def handle_paragraphs(paragraphs, where: str):
        for i, para in enumerate(paragraphs, start=1):
            if not para.text:
                continue
            findings.extend(scan_text(para.text, f"{where} {i}번째 문단"))
            if out is not None:
                masked, matches = mask_text(para.text)
                if matches:
                    # 런(run)으로 쪼개진 개인정보도 잡기 위해 문단 단위로 교체.
                    # 문단 안 부분 서식은 첫 런 서식으로 통일된다(한계로 문서화).
                    if para.runs:
                        para.runs[0].text = masked
                        for run in para.runs[1:]:
                            run.text = ""
                    else:
                        para.text = masked

    handle_paragraphs(doc.paragraphs, "본문")
    for t, table in enumerate(doc.tables, start=1):
        for r, row in enumerate(table.rows, start=1):
            for c, cell in enumerate(row.cells, start=1):
                handle_paragraphs(cell.paragraphs, f"표{t} {r}행 {c}열")
    for s, section in enumerate(doc.sections, start=1):
        handle_paragraphs(section.header.paragraphs, f"머리글")
        handle_paragraphs(section.footer.paragraphs, f"바닥글")
    if out is not None:
        doc.save(str(out))
    return _merge(findings)


# ------------------------------------------------------------------ HWPX

_HWPX_TEXT_TAGS = ("}t",)  # hp:t 요소


def _process_hwpx(path: Path, out: Path | None) -> list[Finding]:
    findings: list[Finding] = []
    with zipfile.ZipFile(path) as zin:
        names = zin.namelist()
        section_names = [n for n in names
                         if re.match(r"Contents/section\d+\.xml$", n)]
        if not section_names:
            raise ValueError("HWPX 본문(Contents/section*.xml)을 찾을 수 없습니다")
        new_parts: dict[str, bytes] = {}
        for name in section_names:
            root = ET.fromstring(zin.read(name))
            para_no = 0
            for elem in root.iter():
                if elem.tag.endswith(_HWPX_TEXT_TAGS) and elem.text:
                    para_no += 1
                    loc = f"{name} 텍스트 {para_no}번째"
                    findings += scan_text(elem.text, loc)
                    if out is not None:
                        elem.text = mask_text(elem.text)[0]
            if out is not None:
                new_parts[name] = ET.tostring(
                    root, encoding="UTF-8", xml_declaration=True)
        if out is not None:
            with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as zout:
                for item in zin.infolist():
                    data = new_parts.get(item.filename)
                    if data is None:
                        data = zin.read(item.filename)
                    # mimetype은 압축 없이 먼저 쓰는 HWPX 규약을 지킨다
                    compress = (zipfile.ZIP_STORED
                                if item.filename == "mimetype"
                                else zipfile.ZIP_DEFLATED)
                    zout.writestr(item.filename, data, compress_type=compress)
    return _merge(findings)


# ------------------------------------------------------------------ PDF

def _process_pdf(path: Path, out: Path | None) -> list[Finding]:
    import pymupdf

    from .detectors import find_matches

    doc = pymupdf.open(path)
    if doc.needs_pass:
        doc.close()
        raise ValueError("암호가 걸린 PDF는 검사할 수 없습니다")
    findings: list[Finding] = []
    for page_no, page in enumerate(doc, start=1):
        text = page.get_text()
        findings += scan_text(text, f"{page_no}페이지")
        if out is not None:
            # 원문 구간을 실제로 지우는 redaction 적용 (덮개가 아님)
            for match in find_matches(text):
                raw = text[match.start:match.end]
                for rect in page.search_for(raw):
                    page.add_redact_annot(rect, text=match.masked,
                                          fontsize=8, fill=(1, 1, 1))
            page.apply_redactions()
    if out is not None:
        # 메타데이터(제목·작성자 등)에 남은 개인정보도 비운다
        doc.set_metadata({k: "" for k in doc.metadata})
        doc.save(out, garbage=4, deflate=True)
    doc.close()
    return _merge(findings)


_PROCESSORS = {
    ".txt": _process_text,
    ".csv": _process_csv,
    ".xlsx": _process_xlsx,
    ".docx": _process_docx,
    ".hwpx": _process_hwpx,
    ".pdf": _process_pdf,
}


def collect_files(paths: list[Path]) -> list[Path]:
    """파일/폴더 목록을 파일 목록으로 펼친다 (폴더는 하위까지)."""
    files: list[Path] = []
    for p in paths:
        if p.is_dir():
            files += sorted(f for f in p.rglob("*") if f.is_file())
        elif p.is_file():
            files.append(p)
    return files


def process_file(path: Path, out_dir: Path | None) -> FileResult:
    """out_dir가 None이면 탐지만, 있으면 마스킹본까지 만든다."""
    ext = path.suffix.lower()
    if ext in UNSUPPORTED_GUIDE:
        return FileResult(path, "unsupported", error=UNSUPPORTED_GUIDE[ext])
    processor = _PROCESSORS.get(ext)
    if processor is None:
        return FileResult(path, "unsupported",
                          error=f"{ext or '(확장자 없음)'} 형식은 지원하지 않습니다")
    out: Path | None = None
    if out_dir is not None:
        out_dir.mkdir(parents=True, exist_ok=True)
        stem = mask_filename(path.stem)
        out = out_dir / f"{stem}_마스킹본{ext}"
        n = 2
        while out.exists() or out.resolve() == path.resolve():
            out = out_dir / f"{stem}_마스킹본{n}{ext}"
            n += 1
    try:
        findings = processor(path, out)
    except Exception as exc:  # 실패를 숨기지 않고 보고
        if out is not None and out.exists():
            out.unlink()
        return FileResult(path, "failed", error=f"{type(exc).__name__}: {exc}")
    return FileResult(path, "ok", findings=findings, masked_path=out)


def write_report(results: list[FileResult], report_path: Path) -> None:
    """원문 값을 담지 않는 점검 보고서(텍스트)를 쓴다."""
    lines = ["개인정보 사전점검 보고서",
             "※ 이 보고서에는 개인정보 원문 값이 들어 있지 않습니다.",
             ""]
    for r in results:
        lines.append(f"[{r.display_name}]")
        if r.status == "ok":
            if r.total == 0:
                lines.append("  탐지 없음")
            for f in r.findings:
                lines.append(f"  - {f.label} {f.count}건 · 위치: {f.location}")
            if r.masked_path is not None:
                lines.append(f"  마스킹본: {r.masked_path.name}")
        elif r.status == "unsupported":
            lines.append(f"  미지원: {r.error}")
        else:
            lines.append(f"  처리 실패: {r.error}")
        lines.append("")
    report_path.write_text("\n".join(lines), encoding="utf-8")
