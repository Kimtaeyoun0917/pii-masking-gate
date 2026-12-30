"""개인정보 사전점검·마스킹 게이트

완전 오프라인으로 동작합니다. 네트워크 호출이 없고, 원본 파일은
수정하지 않으며, 탐지 결과에는 개인정보 원문 값을 표시하지 않습니다.

사용법
  GUI:  python main.py
  CLI:  python main.py --cli scan <파일/폴더...>
        python main.py --cli mask <파일/폴더...> [-o 출력폴더]
"""
from __future__ import annotations

import sys
from pathlib import Path

from pii_gate.processors import collect_files, process_file, write_report

APP_NAME = "개인정보 마스킹 게이트"


# ---------------------------------------------------------------------- CLI

def run_cli(argv: list[str]) -> int:
    # 윈도우 콘솔 코드페이지와 무관하게 한글 출력이 깨지지 않게 UTF-8 고정
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(encoding="utf-8", errors="replace")
    if len(argv) < 2 or argv[0] not in ("scan", "mask"):
        print(__doc__)
        return 2
    mode, rest = argv[0], argv[1:]
    out_dir = Path("마스킹결과")
    paths: list[Path] = []
    i = 0
    while i < len(rest):
        if rest[i] in ("-o", "--out") and i + 1 < len(rest):
            out_dir = Path(rest[i + 1])
            i += 2
        else:
            paths.append(Path(rest[i]))
            i += 1
    files = collect_files(paths)
    if not files:
        print("검사할 파일이 없습니다.")
        return 2
    results = [process_file(f, out_dir if mode == "mask" else None)
               for f in files]
    for r in results:
        if r.status == "ok":
            print(f"[{r.display_name}] 탐지 {r.total}건")
            for f in r.findings:
                print(f"  - {f.label} {f.count}건 · {f.location}")
            if r.masked_path:
                print(f"  마스킹본: {r.masked_path}")
        elif r.status == "unsupported":
            print(f"[{r.display_name}] 미지원: {r.error}")
        else:
            print(f"[{r.display_name}] 처리 실패: {r.error}")
    if mode == "mask":
        report = out_dir / "점검보고서.txt"
        write_report(results, report)
        print(f"보고서: {report}")
    return 0


# ---------------------------------------------------------------------- GUI

def build_main_window():
    """실제 메인 창을 만들어 반환 (헤드리스 테스트에서도 사용)."""
    from PyQt6.QtWidgets import (
        QApplication, QFileDialog, QHBoxLayout, QLabel, QListWidget,
        QMainWindow, QMessageBox, QPushButton, QTableWidget,
        QTableWidgetItem, QVBoxLayout, QWidget,
    )

    class MainWindow(QMainWindow):
        def __init__(self):
            super().__init__()
            self.setWindowTitle(APP_NAME)
            self.resize(860, 620)
            self.setAcceptDrops(True)
            self.paths: list[Path] = []
            self.out_dir = Path.home() / "마스킹결과"

            central = QWidget()
            layout = QVBoxLayout(central)

            layout.addWidget(QLabel(
                "민원 첨부파일을 공유·답변하기 전에 개인정보가 있는지 "
                "오프라인으로 점검하고 마스킹본을 만듭니다.\n"
                "원본은 수정하지 않고, 결과 화면에는 원문 값을 표시하지 "
                "않습니다. 파일을 끌어다 놓거나 아래 버튼으로 추가하세요."))

            self.file_list = QListWidget()
            layout.addWidget(self.file_list)

            row = QHBoxLayout()
            for label, slot in (("파일 추가", self.add_files),
                                ("폴더 추가", self.add_folder),
                                ("목록 비우기", self.clear_files)):
                btn = QPushButton(label)
                btn.clicked.connect(slot)
                row.addWidget(btn)
            layout.addLayout(row)

            row2 = QHBoxLayout()
            self.out_label = QLabel(f"마스킹본 저장 위치: {self.out_dir}")
            out_btn = QPushButton("저장 위치 변경")
            out_btn.clicked.connect(self.choose_out_dir)
            row2.addWidget(self.out_label, stretch=1)
            row2.addWidget(out_btn)
            layout.addLayout(row2)

            row3 = QHBoxLayout()
            scan_btn = QPushButton("점검만 하기")
            scan_btn.clicked.connect(lambda: self.run(mask=False))
            mask_btn = QPushButton("점검 + 마스킹본 만들기")
            mask_btn.setDefault(True)
            mask_btn.clicked.connect(lambda: self.run(mask=True))
            row3.addWidget(scan_btn)
            row3.addWidget(mask_btn)
            layout.addLayout(row3)

            self.table = QTableWidget(0, 4)
            self.table.setHorizontalHeaderLabels(
                ["파일", "종류", "건수", "위치"])
            self.table.horizontalHeader().setStretchLastSection(True)
            layout.addWidget(self.table)

            self.status = QLabel("준비됨")
            layout.addWidget(self.status)
            self.setCentralWidget(central)

        # -- 파일 목록 ------------------------------------------------
        def _add(self, paths: list[Path]):
            for p in paths:
                if p not in self.paths:
                    self.paths.append(p)
                    self.file_list.addItem(str(p))

        def add_files(self):
            names, _ = QFileDialog.getOpenFileNames(
                self, "검사할 파일 선택", "",
                "지원 파일 (*.xlsx *.csv *.pdf *.docx *.hwpx *.txt);;"
                "모든 파일 (*)")
            self._add([Path(n) for n in names])

        def add_folder(self):
            name = QFileDialog.getExistingDirectory(self, "검사할 폴더 선택")
            if name:
                self._add([Path(name)])

        def clear_files(self):
            self.paths.clear()
            self.file_list.clear()
            self.table.setRowCount(0)
            self.status.setText("준비됨")

        def choose_out_dir(self):
            name = QFileDialog.getExistingDirectory(
                self, "마스킹본 저장 위치", str(self.out_dir))
            if name:
                self.out_dir = Path(name)
                self.out_label.setText(f"마스킹본 저장 위치: {self.out_dir}")

        def dragEnterEvent(self, event):
            if event.mimeData().hasUrls():
                event.acceptProposedAction()

        def dropEvent(self, event):
            self._add([Path(u.toLocalFile())
                       for u in event.mimeData().urls()])

        # -- 실행 ------------------------------------------------------
        def run(self, mask: bool):
            files = collect_files(self.paths)
            if not files:
                QMessageBox.information(self, APP_NAME,
                                        "먼저 파일이나 폴더를 추가하세요.")
                return
            results = [process_file(f, self.out_dir if mask else None)
                       for f in files]
            self.table.setRowCount(0)
            total = 0
            for r in results:
                if r.status == "ok":
                    total += r.total
                    if r.total == 0:
                        self._row(r.display_name, "탐지 없음", "", "")
                    for f in r.findings:
                        self._row(r.display_name, f.label,
                                  str(f.count), f.location)
                elif r.status == "unsupported":
                    self._row(r.display_name, "미지원", "", r.error)
                else:
                    self._row(r.display_name, "처리 실패", "", r.error)
            msg = f"파일 {len(results)}개 점검 완료 · 탐지 총 {total}건"
            if mask:
                report = self.out_dir / "점검보고서.txt"
                write_report(results, report)
                msg += f" · 마스킹본과 보고서를 {self.out_dir}에 저장했습니다"
            self.status.setText(msg)

        def _row(self, *cells: str):
            row = self.table.rowCount()
            self.table.insertRow(row)
            for col, value in enumerate(cells):
                self.table.setItem(row, col, QTableWidgetItem(value))

    return MainWindow()


def run_gui() -> int:
    from PyQt6.QtWidgets import QApplication

    app = QApplication(sys.argv)
    window = build_main_window()
    window.show()
    return app.exec()


def main() -> int:
    if len(sys.argv) > 1 and sys.argv[1] == "--cli":
        return run_cli(sys.argv[2:])
    return run_gui()


if __name__ == "__main__":
    raise SystemExit(main())
