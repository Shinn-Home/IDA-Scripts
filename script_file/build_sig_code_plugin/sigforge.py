# -*- coding: utf-8 -*-
"""SigForge — IDA 特征码工作台。

流程：反汇编视图选中若干行 -> 运行插件 -> 弹出独立窗口 ->
人工审核/修改每行特征码 -> 一键复制 C 数组 / AOB / bytes+mask / 清单，
或导出到文件。

安装：把 sigforge.py 与 sigforge_core.py 一起放进 IDA 的 plugins 目录
（也可运行 install.py 自动安装）。
"""

import contextlib
import json
import os
import sys
import time

import idaapi
import ida_kernwin

# 保证从任意目录加载时都能找到同目录下的核心模块。
# 安装时会放在 plugins/sigforge_lib/ 里，避免 IDA 把核心模块当成插件扫描。
_HERE = os.path.dirname(os.path.abspath(__file__))
for _dir in (_HERE, os.path.join(_HERE, "sigforge_lib")):
    if os.path.isdir(_dir) and _dir not in sys.path:
        sys.path.insert(0, _dir)

import sigforge_core as core

try:
    from PyQt5 import QtCore, QtGui, QtWidgets
except Exception:  # pragma: no cover - 仅在无 Qt 环境下
    QtCore = QtGui = QtWidgets = None


CAPTION = "SigForge · 特征码工作台"
ACTION_ID = "sigforge:extract"
ACTION_LABEL = "提取 / 校准特征码 (SigForge)"
MAX_ROWS = 20000

CONFIG_DIR = os.path.join(
    os.environ.get("APPDATA") or os.path.expanduser("~"), "SigForge"
)
CONFIG_PATH = os.path.join(CONFIG_DIR, "config.json")

DEFAULT_CONFIG = {
    "wildcard": "91",
    "name": "table",
    "per_row": 16,
    "include_comment": True,
    "mode": "code",
    "string_nul": False,
}

_form = None


# ---------------------------------------------------------------------------
# 剪贴板
#
# Windows 下直接用 Win32 API：Qt 的 QClipboard 在 IDA 里连续写入时容易丢
# 所有权（ownsClipboard 变 False、内容为空），Win32 同步写入稳定可靠。
# ---------------------------------------------------------------------------

_CF_UNICODETEXT = 13
_GMEM_MOVEABLE = 0x0002


def _win32_open_clipboard(user32, retries=20, delay=0.01):
    for _ in range(retries):
        if user32.OpenClipboard(None):
            return True
        time.sleep(delay)
    return False


def _clipboard_write_win32(text):
    import ctypes
    from ctypes import wintypes

    user32 = ctypes.windll.user32
    kernel32 = ctypes.windll.kernel32
    kernel32.GlobalAlloc.restype = ctypes.c_void_p
    kernel32.GlobalAlloc.argtypes = [wintypes.UINT, ctypes.c_size_t]
    kernel32.GlobalLock.restype = ctypes.c_void_p
    kernel32.GlobalLock.argtypes = [ctypes.c_void_p]
    kernel32.GlobalUnlock.argtypes = [ctypes.c_void_p]
    kernel32.GlobalFree.argtypes = [ctypes.c_void_p]
    user32.SetClipboardData.restype = ctypes.c_void_p
    user32.SetClipboardData.argtypes = [wintypes.UINT, ctypes.c_void_p]

    data = text.encode("utf-16-le")
    if not _win32_open_clipboard(user32):
        raise RuntimeError("OpenClipboard 失败")
    handle = None
    try:
        user32.EmptyClipboard()
        handle = kernel32.GlobalAlloc(_GMEM_MOVEABLE, len(data) + 2)
        if not handle:
            raise RuntimeError("GlobalAlloc 失败")
        ptr = kernel32.GlobalLock(handle)
        if not ptr:
            raise RuntimeError("GlobalLock 失败")
        try:
            ctypes.memmove(ptr, data, len(data))
        finally:
            kernel32.GlobalUnlock(handle)
        if not user32.SetClipboardData(_CF_UNICODETEXT, handle):
            raise RuntimeError("SetClipboardData 失败")
        handle = None  # 所有权已交给系统
    finally:
        if handle:
            kernel32.GlobalFree(handle)
        user32.CloseClipboard()


def _clipboard_read_win32():
    import ctypes
    from ctypes import wintypes

    user32 = ctypes.windll.user32
    kernel32 = ctypes.windll.kernel32
    kernel32.GlobalLock.restype = ctypes.c_void_p
    kernel32.GlobalLock.argtypes = [ctypes.c_void_p]
    kernel32.GlobalUnlock.argtypes = [ctypes.c_void_p]
    user32.GetClipboardData.restype = ctypes.c_void_p
    user32.GetClipboardData.argtypes = [wintypes.UINT]

    if not _win32_open_clipboard(user32):
        raise RuntimeError("OpenClipboard 失败")
    try:
        handle = user32.GetClipboardData(_CF_UNICODETEXT)
        if not handle:
            return ""
        ptr = kernel32.GlobalLock(handle)
        if not ptr:
            return ""
        try:
            return ctypes.wstring_at(ptr)
        finally:
            kernel32.GlobalUnlock(handle)
    finally:
        user32.CloseClipboard()


def clipboard_write(text):
    """把文本写入系统剪贴板，返回是否成功。"""
    if os.name == "nt":
        try:
            _clipboard_write_win32(text)
            return True
        except Exception as e:
            ida_kernwin.msg("[SigForge] Win32 写剪贴板失败(%s)，回退 Qt\n" % e)
    if QtWidgets is None:
        return False
    try:
        QtWidgets.QApplication.clipboard().setText(text)
        return True
    except Exception as e:
        ida_kernwin.msg("[SigForge] 写剪贴板失败: %s\n" % e)
        return False


def clipboard_read():
    """读取系统剪贴板文本。"""
    if os.name == "nt":
        try:
            return _clipboard_read_win32()
        except Exception:
            pass
    if QtWidgets is None:
        return ""
    try:
        return QtWidgets.QApplication.clipboard().text() or ""
    except Exception:
        return ""


# ---------------------------------------------------------------------------
# 配置
# ---------------------------------------------------------------------------

def load_config():
    cfg = dict(DEFAULT_CONFIG)
    try:
        with open(CONFIG_PATH, "r", encoding="utf-8") as f:
            data = json.load(f)
        if isinstance(data, dict):
            for key in cfg:
                if key in data:
                    cfg[key] = data[key]
    except Exception:
        pass
    return cfg


def save_config(cfg):
    try:
        os.makedirs(CONFIG_DIR, exist_ok=True)
        tmp = CONFIG_PATH + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(cfg, f, ensure_ascii=False, indent=2)
        os.replace(tmp, CONFIG_PATH)
    except Exception as e:
        ida_kernwin.msg("[SigForge] 保存配置失败: %s\n" % e)


# ---------------------------------------------------------------------------
# 表格辅助：让只读列也能选中 / 复制文本
# ---------------------------------------------------------------------------

class _CopyOnlyDelegate(QtWidgets.QStyledItemDelegate):
    """双击单元格后用只读 QLineEdit 打开文本。

    QTableWidget 的普通单元格只能整格选中，无法用光标拖选其中一部分字节。
    用只读 QLineEdit 作为编辑器，既保持数据只读，又能拖选局部文本、
    Ctrl+A / Ctrl+C，编辑结果不会写回模型。
    """

    def __init__(self, mono, parent=None):
        QtWidgets.QStyledItemDelegate.__init__(self, parent)
        self._mono = mono

    def createEditor(self, parent, option, index):
        editor = QtWidgets.QLineEdit(parent)
        editor.setReadOnly(True)
        editor.setFrame(False)
        editor.setFont(self._mono)
        return editor

    def setEditorData(self, editor, index):
        editor.setText(index.data(QtCore.Qt.DisplayRole) or "")
        editor.selectAll()

    def setModelData(self, editor, model, index):
        # 只读浏览，不写回任何内容
        pass


class _SigTable(QtWidgets.QTableWidget):
    """支持 Ctrl+C 复制当前单元格文本的表格。"""

    def __init__(self, rows, cols, parent=None):
        QtWidgets.QTableWidget.__init__(self, rows, cols, parent)
        self.copy_current_cell = None

    def keyPressEvent(self, event):
        if event.matches(QtGui.QKeySequence.Copy):
            handler = self.copy_current_cell
            if handler is not None and handler():
                event.accept()
                return
        QtWidgets.QTableWidget.keyPressEvent(self, event)


# ---------------------------------------------------------------------------
# 窗口
# ---------------------------------------------------------------------------

class SigForgeForm(ida_kernwin.PluginForm):
    COL_ON = 0
    COL_NO = 1
    COL_EA = 2
    COL_RAW = 3
    COL_SIG = 4
    COL_DISASM = 5

    def __init__(self):
        ida_kernwin.PluginForm.__init__(self)
        self.rows = []
        self.range = None
        self._pending = None
        self._depth = 0
        self._cfg = load_config()
        self._mono = None
        self._brushes = None
        self.ctx = None
        self.table = None
        self._needs_resize = True

    # -- 更新屏蔽 ---------------------------------------------------------

    @contextlib.contextmanager
    def _block(self):
        self._depth += 1
        try:
            yield
        finally:
            self._depth -= 1

    @property
    def _updating(self):
        return self._depth > 0

    def is_alive(self):
        try:
            return self.table is not None and self.ctx is not None
        except RuntimeError:
            return False

    # -- PluginForm 回调 ---------------------------------------------------

    def OnCreate(self, form):
        self.ctx = self.FormToPyQtWidget(form)
        self._mono = QtGui.QFont("Consolas", 9)
        if not QtGui.QFontInfo(self._mono).fixedPitch():
            self._mono = QtGui.QFontDatabase.systemFont(
                QtGui.QFontDatabase.FixedFont)
            self._mono.setPointSize(9)
        self._default_bg = QtGui.QBrush()
        self._brushes = {
            "modified": QtGui.QBrush(QtGui.QColor(255, 243, 176)),
            "bad": QtGui.QBrush(QtGui.QColor(255, 190, 190)),
            "fg_black": QtGui.QBrush(QtGui.QColor(0, 0, 0)),
        }
        self._build_ui()
        self.ctx.resize(1180, 720)
        if self._pending is not None:
            start_ea, end_ea = self._pending
            self._pending = None
            self.load_selection(start_ea, end_ea)

    def OnClose(self, form):
        self._save_config()
        global _form
        _form = None
        self.table = None
        self.ctx = None

    # -- UI 构建 -----------------------------------------------------------

    def _build_ui(self):
        w = self.ctx
        layout = QtWidgets.QVBoxLayout(w)
        layout.setContentsMargins(8, 8, 8, 8)
        layout.setSpacing(6)

        # 第一行：选区信息 + 重新提取
        top = QtWidgets.QHBoxLayout()
        self.info = QtWidgets.QLabel(
            "尚未提取。请在反汇编视图选中若干行，然后点『重新提取』。"
            "（字符串模式可选中字符串行或引用字符串的指令）"
        )
        self.info.setTextInteractionFlags(QtCore.Qt.TextSelectableByMouse)
        top.addWidget(self.info, 1)
        top.addWidget(QtWidgets.QLabel("模式:"))
        self.cb_mode = QtWidgets.QComboBox()
        self.cb_mode.addItem("指令模式", "code")
        self.cb_mode.addItem("字符串模式", "string")
        try:
            idx = self.cb_mode.findData(str(self._cfg.get("mode", "code")))
            if idx >= 0:
                self.cb_mode.setCurrentIndex(idx)
        except Exception:
            pass
        self.cb_mode.setToolTip(
            "指令模式：提取选中指令的机器码并自动通配操作数\n"
            "字符串模式：提取选中字符串（或选中指令所引用的字符串）的字节"
        )
        self.cb_mode.currentIndexChanged.connect(self.on_mode_changed)
        top.addWidget(self.cb_mode)
        btn_sel = QtWidgets.QPushButton("重新提取 (当前选中)")
        btn_sel.setToolTip("读取 IDA 反汇编/十六进制视图当前的标记选区")
        btn_sel.clicked.connect(self.on_reload_selection)
        top.addWidget(btn_sel)
        layout.addLayout(top)

        # 第二行：导出参数
        opts = QtWidgets.QHBoxLayout()
        opts.addWidget(QtWidgets.QLabel("通配字节:"))
        self.ed_wildcard = QtWidgets.QLineEdit(str(self._cfg["wildcard"]))
        self.ed_wildcard.setFixedWidth(58)
        self.ed_wildcard.setToolTip(
            "导出 C 数组时 ?? 占位用的字节值（十六进制），默认 91"
        )
        opts.addWidget(self.ed_wildcard)

        opts.addSpacing(14)
        opts.addWidget(QtWidgets.QLabel("数组名:"))
        self.ed_name = QtWidgets.QLineEdit(str(self._cfg["name"]))
        self.ed_name.setFixedWidth(130)
        self.ed_name.setToolTip("C 数组的变量名，默认 table")
        opts.addWidget(self.ed_name)

        opts.addSpacing(14)
        opts.addWidget(QtWidgets.QLabel("每行字节:"))
        self.sp_per_row = QtWidgets.QSpinBox()
        self.sp_per_row.setRange(1, 64)
        try:
            self.sp_per_row.setValue(int(self._cfg["per_row"]))
        except Exception:
            self.sp_per_row.setValue(16)
        self.sp_per_row.setFixedWidth(62)
        opts.addWidget(self.sp_per_row)

        opts.addSpacing(14)
        self.cb_comment = QtWidgets.QCheckBox("C 注释含地址/汇编")
        self.cb_comment.setChecked(bool(self._cfg["include_comment"]))
        opts.addWidget(self.cb_comment)

        opts.addSpacing(14)
        self.cb_nul = QtWidgets.QCheckBox("字符串含结尾 00")
        self.cb_nul.setChecked(bool(self._cfg.get("string_nul", False)))
        self.cb_nul.setToolTip(
            "仅字符串模式生效：勾选后把字符串结尾的 NUL（UTF-16 为 00 00）"
            "也计入特征码"
        )
        opts.addWidget(self.cb_nul)

        opts.addStretch(1)
        self.btn_restore = QtWidgets.QPushButton("还原全部修改")
        self.btn_restore.clicked.connect(self.on_restore_all)
        opts.addWidget(self.btn_restore)
        self.btn_all_on = QtWidgets.QPushButton("全部启用")
        self.btn_all_on.clicked.connect(self.on_enable_all)
        opts.addWidget(self.btn_all_on)
        layout.addLayout(opts)

        # 主区：表格 + 预览
        self.table = _SigTable(0, 6)
        self.table.setHorizontalHeaderLabels(
            ["启用", "#", "地址", "原始机器码", "特征码（双击编辑）", "汇编"]
        )
        self.table.copy_current_cell = self._copy_current_cell
        self._copy_delegate = _CopyOnlyDelegate(self._mono, self.table)
        self.table.setItemDelegateForColumn(self.COL_RAW, self._copy_delegate)
        self.table.setItemDelegateForColumn(self.COL_DISASM, self._copy_delegate)
        self.table.verticalHeader().setVisible(False)
        self.table.setShowGrid(True)
        self.table.setWordWrap(False)
        self.table.setAlternatingRowColors(False)
        self.table.setSelectionBehavior(QtWidgets.QAbstractItemView.SelectRows)
        self.table.setSelectionMode(QtWidgets.QAbstractItemView.ExtendedSelection)
        self.table.setEditTriggers(
            QtWidgets.QAbstractItemView.DoubleClicked
            | QtWidgets.QAbstractItemView.EditKeyPressed
        )
        self.table.setContextMenuPolicy(QtCore.Qt.CustomContextMenu)
        self.table.customContextMenuRequested.connect(self.on_table_menu)
        self.table.itemChanged.connect(self.on_item_changed)
        hdr = self.table.horizontalHeader()
        hdr.setStretchLastSection(True)
        self.table.setColumnWidth(self.COL_ON, 44)
        self.table.setColumnWidth(self.COL_NO, 44)
        self.table.setColumnWidth(self.COL_EA, 118)
        self.table.setColumnWidth(self.COL_RAW, 200)
        self.table.setColumnWidth(self.COL_SIG, 290)
        _hdr_tip = "双击打开只读编辑器，可用光标拖选局部文本后 Ctrl+C 复制"
        for _col in (self.COL_RAW, self.COL_DISASM):
            _item = self.table.horizontalHeaderItem(_col)
            if _item is not None:
                _item.setToolTip(_hdr_tip)

        self.preview = QtWidgets.QPlainTextEdit()
        self.preview.setReadOnly(True)
        self.preview.setFont(self._mono)
        self.preview.setLineWrapMode(QtWidgets.QPlainTextEdit.NoWrap)
        self.preview.setPlaceholderText(
            "这里实时显示将要导出的 C 数组……"
        )

        split = QtWidgets.QSplitter(QtCore.Qt.Vertical)
        split.addWidget(self.table)
        split.addWidget(self.preview)
        split.setStretchFactor(0, 3)
        split.setStretchFactor(1, 2)
        layout.addWidget(split, 1)

        # 导出按钮
        exp = QtWidgets.QHBoxLayout()
        self.btn_copy_c = QtWidgets.QPushButton("复制 C 数组")
        self.btn_copy_c.setToolTip("按 2.sig_to_c.py 的格式复制到剪切板")
        self.btn_copy_c.clicked.connect(self.on_copy_c)
        exp.addWidget(self.btn_copy_c)
        self.btn_copy_aob = QtWidgets.QPushButton("复制 AOB")
        self.btn_copy_aob.clicked.connect(self.on_copy_aob)
        exp.addWidget(self.btn_copy_aob)
        self.btn_copy_bm = QtWidgets.QPushButton("复制 bytes+mask")
        self.btn_copy_bm.clicked.connect(self.on_copy_bytes_mask)
        exp.addWidget(self.btn_copy_bm)
        self.btn_copy_list = QtWidgets.QPushButton("复制汇编清单")
        self.btn_copy_list.clicked.connect(self.on_copy_listing)
        exp.addWidget(self.btn_copy_list)
        self.btn_save = QtWidgets.QPushButton("导出到文件…")
        self.btn_save.clicked.connect(self.on_save_file)
        exp.addWidget(self.btn_save)

        exp.addStretch(1)
        self.stats = QtWidgets.QLabel("")
        exp.addWidget(self.stats)
        layout.addLayout(exp)

        self.status = QtWidgets.QLabel("")
        self.status.setTextInteractionFlags(QtCore.Qt.TextSelectableByMouse)
        layout.addWidget(self.status)

        self.ed_wildcard.editingFinished.connect(self.on_options_changed)
        self.ed_wildcard.returnPressed.connect(self.on_options_changed)
        self.ed_name.editingFinished.connect(self.on_options_changed)
        self.ed_name.returnPressed.connect(self.on_options_changed)
        self.sp_per_row.valueChanged.connect(self.on_options_changed)
        self.cb_comment.stateChanged.connect(self.on_options_changed)
        self._update_mode_widgets()

    # -- 数据装载 ----------------------------------------------------------

    def set_pending(self, start_ea, end_ea):
        self._pending = (start_ea, end_ea)

    def confirm_discard(self):
        """存在未导出的手动修改时询问是否丢弃。"""
        if not any(r.modified for r in self.rows):
            return True
        ret = QtWidgets.QMessageBox.question(
            self.ctx, "SigForge",
            "当前存在未导出的手动修改，重新提取会全部丢弃。继续？",
            QtWidgets.QMessageBox.Yes | QtWidgets.QMessageBox.No,
            QtWidgets.QMessageBox.No,
        )
        return ret == QtWidgets.QMessageBox.Yes

    def on_reload_selection(self):
        if not self.confirm_discard():
            return
        ok, start_ea, end_ea = _read_selection()
        if not ok or start_ea >= end_ea:
            self.set_status("没有检测到选区：请先在反汇编视图中选中多行。")
            return
        self.load_selection(start_ea, end_ea)

    def load_selection(self, start_ea, end_ea):
        string_mode = self._string_mode()
        try:
            if string_mode:
                rows = core.extract_string_rows(
                    start_ea, end_ea,
                    include_terminator=self.cb_nul.isChecked(),
                    max_rows=MAX_ROWS,
                )
            else:
                rows = core.extract_rows(start_ea, end_ea, max_rows=MAX_ROWS)
        except core.SigError as e:
            self.set_status("提取失败：%s" % e)
            QtWidgets.QMessageBox.warning(self.ctx, "SigForge", str(e))
            return
        except Exception as e:
            ida_kernwin.msg("[SigForge] 提取失败: %s\n" % e)
            self.set_status("提取失败：%s" % e)
            return

        if not rows:
            self.set_status(
                "选区中没有找到字符串。" if string_mode
                else "选区中没有可解析的指令。"
            )
            return

        self.rows = rows
        self.range = (start_ea, end_ea)
        if string_mode:
            self.info.setText(
                "范围 0x%X - 0x%X · %d 条字符串 · %d 字节"
                % (start_ea, end_ea, len(rows), sum(r.length for r in rows))
            )
        else:
            self.info.setText(
                "范围 0x%X - 0x%X · %d 条指令 · %d 字节"
                % (start_ea, end_ea, len(rows), sum(r.length for r in rows))
            )
        self._populate()
        self._refresh()
        if string_mode:
            status = "已提取字符串特征，可直接编辑『特征码』列。"
            if len(rows) > 1:
                status += "多行会拼成同一条特征码，导出前请只启用需要的那一行。"
            self.set_status(status)
        else:
            self.set_status(
                "已提取，可直接编辑『特征码』列；右键有整行通配/还原等快捷操作。"
            )

    def _populate(self):
        t = self.table
        with self._block():
            t.setRowCount(0)
            t.setRowCount(len(self.rows))
            for i, r in enumerate(self.rows):
                chk = QtWidgets.QTableWidgetItem("")
                chk.setFlags(
                    QtCore.Qt.ItemIsUserCheckable
                    | QtCore.Qt.ItemIsEnabled
                    | QtCore.Qt.ItemIsSelectable
                )
                chk.setCheckState(
                    QtCore.Qt.Checked if r.enabled else QtCore.Qt.Unchecked
                )
                chk.setTextAlignment(QtCore.Qt.AlignCenter)
                t.setItem(i, self.COL_ON, chk)

                idx_item = QtWidgets.QTableWidgetItem(str(i + 1))
                idx_item.setFlags(
                    QtCore.Qt.ItemIsEnabled | QtCore.Qt.ItemIsSelectable
                )
                idx_item.setTextAlignment(QtCore.Qt.AlignCenter)
                t.setItem(i, self.COL_NO, idx_item)

                ea_item = QtWidgets.QTableWidgetItem("0x%X" % r.ea)
                ea_item.setFlags(
                    QtCore.Qt.ItemIsEnabled | QtCore.Qt.ItemIsSelectable
                )
                ea_item.setFont(self._mono)
                t.setItem(i, self.COL_EA, ea_item)

                raw_item = QtWidgets.QTableWidgetItem(r.raw_text)
                raw_item.setFlags(
                    QtCore.Qt.ItemIsEnabled
                    | QtCore.Qt.ItemIsSelectable
                    | QtCore.Qt.ItemIsEditable
                )
                raw_item.setFont(self._mono)
                raw_item.setToolTip(
                    "双击打开只读编辑器，可拖选局部字节后 Ctrl+C 复制"
                )
                t.setItem(i, self.COL_RAW, raw_item)

                sig_item = QtWidgets.QTableWidgetItem(core.render_tokens(r.tokens))
                sig_item.setFlags(
                    QtCore.Qt.ItemIsEnabled
                    | QtCore.Qt.ItemIsSelectable
                    | QtCore.Qt.ItemIsEditable
                )
                sig_item.setFont(self._mono)
                sig_item.setToolTip(
                    "双击修改。支持 ?? / ? / -- / ** 表示通配，"
                    "也支持 \\x48 转义写法或 0x48"
                )
                t.setItem(i, self.COL_SIG, sig_item)

                dis_item = QtWidgets.QTableWidgetItem(r.disasm)
                dis_item.setFlags(
                    QtCore.Qt.ItemIsEnabled
                    | QtCore.Qt.ItemIsSelectable
                    | QtCore.Qt.ItemIsEditable
                )
                dis_item.setFont(self._mono)
                dis_item.setToolTip(
                    "双击打开只读编辑器，可拖选局部文本后 Ctrl+C 复制"
                )
                t.setItem(i, self.COL_DISASM, dis_item)
        for i in range(len(self.rows)):
            self._style_row(i)

    # -- 编辑处理 ----------------------------------------------------------

    def _style_row(self, idx):
        if idx < 0 or idx >= len(self.rows):
            return
        try:
            item = self.table.item(idx, self.COL_SIG)
        except RuntimeError:
            return
        if item is None:
            return
        r = self.rows[idx]
        prob = r.problem()
        with self._block():
            if prob:
                item.setBackground(self._brushes["bad"])
                item.setForeground(self._brushes["fg_black"])
            elif r.modified:
                item.setBackground(self._brushes["modified"])
                item.setForeground(self._brushes["fg_black"])
            else:
                item.setBackground(self._default_bg)
                item.setForeground(self._default_bg)

    def on_item_changed(self, item):
        if self._updating or item is None:
            return
        idx = item.row()
        if idx < 0 or idx >= len(self.rows):
            return
        r = self.rows[idx]
        col = item.column()

        if col == self.COL_ON:
            r.enabled = item.checkState() == QtCore.Qt.Checked
            self._refresh()
            return
        if col != self.COL_SIG:
            return

        tokens, err = core.parse_sig_text(item.text())
        with self._block():
            if err:
                r.parse_error = err
                item.setToolTip("解析失败：%s" % err)
            else:
                r.parse_error = None
                r.tokens = tokens
                item.setToolTip(
                    "双击修改。支持 ?? / ? / -- / ** 表示通配，"
                    "也支持 \\x48 转义写法或 0x48"
                )
        self._style_row(idx)
        self._refresh()

    def _set_row_tokens(self, idx, tokens, keep_text=False):
        r = self.rows[idx]
        r.tokens = list(tokens)
        r.parse_error = None if tokens else "特征码为空"
        with self._block():
            item = self.table.item(idx, self.COL_SIG)
            if item is not None:
                item.setText(core.render_tokens(r.tokens))
        self._style_row(idx)
        self._refresh()

    def _set_row_enabled(self, idx, enabled):
        self.rows[idx].enabled = bool(enabled)
        with self._block():
            item = self.table.item(idx, self.COL_ON)
            if item is not None:
                item.setCheckState(
                    QtCore.Qt.Checked if enabled else QtCore.Qt.Unchecked
                )
        self._refresh()

    def on_restore_all(self):
        with self._block():
            for i, r in enumerate(self.rows):
                r.tokens = list(r.auto_tokens)
                r.parse_error = None
                item = self.table.item(i, self.COL_SIG)
                if item is not None:
                    item.setText(core.render_tokens(r.tokens))
        for i in range(len(self.rows)):
            self._style_row(i)
        self._refresh()
        self.set_status("已还原所有手动修改。")

    def on_enable_all(self):
        with self._block():
            for i, r in enumerate(self.rows):
                r.enabled = True
                item = self.table.item(i, self.COL_ON)
                if item is not None:
                    item.setCheckState(QtCore.Qt.Checked)
        self._refresh()
        self.set_status("已启用所有行。")

    def on_options_changed(self, *args):
        self._refresh()

    # -- 提取模式 ----------------------------------------------------------

    def _mode(self):
        try:
            data = self.cb_mode.currentData()
            return data if data in ("code", "string") else "code"
        except Exception:
            return "code"

    def _string_mode(self):
        return self._mode() == "string"

    def _update_mode_widgets(self):
        try:
            self.cb_nul.setEnabled(self._string_mode())
        except Exception:
            pass

    def on_mode_changed(self, *args):
        self._update_mode_widgets()
        if self.table is None:
            return
        if self._string_mode():
            self.set_status(
                "已切换为字符串模式：在反汇编/Hex 视图选中字符串，"
                "或选中引用字符串的指令，然后点『重新提取』。"
            )
        else:
            self.set_status(
                "已切换为指令模式：在反汇编视图选中若干行后点『重新提取』。"
            )

    # -- 右键菜单 ----------------------------------------------------------

    def on_table_menu(self, pos):
        item = self.table.itemAt(pos)
        if item is None:
            return
        idx = item.row()
        if idx < 0 or idx >= len(self.rows):
            return
        r = self.rows[idx]

        menu = QtWidgets.QMenu(self.table)
        a_wild = menu.addAction("本行全部通配 (??)")
        a_restore = menu.addAction("还原本行自动特征码")
        a_raw = menu.addAction("本行保留全部原始字节")
        a_copy = menu.addAction("复制本行特征码")
        a_copy_raw = menu.addAction("复制本行原始机器码")
        a_copy_dis = menu.addAction("复制本行汇编")
        a_paste = menu.addAction("从剪贴板粘贴特征码")
        menu.addSeparator()
        a_toggle = menu.addAction("取消启用本行" if r.enabled else "启用本行")
        chosen = menu.exec_(self.table.viewport().mapToGlobal(pos))
        if chosen is None:
            return

        if chosen is a_wild:
            self._set_row_tokens(idx, [None] * r.length)
        elif chosen is a_restore:
            self._set_row_tokens(idx, list(r.auto_tokens))
        elif chosen is a_raw:
            if len(r.raw) == r.length:
                self._set_row_tokens(idx, list(r.raw))
            else:
                self.set_status("本行原始字节长度与指令长度不一致，无法还原。")
        elif chosen is a_copy:
            text = core.render_tokens(r.tokens)
            if clipboard_write(text):
                self.set_status("已复制第 %d 行特征码。" % (idx + 1))
            else:
                self.set_status("复制到剪切板失败。")
        elif chosen is a_copy_raw:
            if clipboard_write(r.raw_text):
                self.set_status("已复制第 %d 行原始机器码。" % (idx + 1))
            else:
                self.set_status("复制到剪切板失败。")
        elif chosen is a_copy_dis:
            if clipboard_write(r.disasm):
                self.set_status("已复制第 %d 行汇编。" % (idx + 1))
            else:
                self.set_status("复制到剪切板失败。")
        elif chosen is a_paste:
            text = clipboard_read()
            tokens, err = core.parse_sig_text(text)
            if err is not None:
                self.set_status("剪贴板内容无法解析：%s" % err)
            else:
                self._set_row_tokens(idx, tokens)
                if len(tokens) != r.length:
                    self.set_status(
                        "已粘贴，但长度 %d ≠ 指令长度 %d，该行标红，导出会被拦截。"
                        % (len(tokens), r.length)
                    )
                else:
                    self.set_status("已粘贴到第 %d 行。" % (idx + 1))
        elif chosen is a_toggle:
            self._set_row_enabled(idx, not r.enabled)

    # -- 预览 / 统计 -------------------------------------------------------

    def _wildcard_value(self):
        text = (self.ed_wildcard.text() or "").strip()
        if not text:
            return None
        try:
            value = int(text, 16)
        except ValueError:
            return None
        if not 0 <= value <= 0xFF:
            return None
        return value

    def _array_name(self):
        name = (self.ed_name.text() or "").strip()
        return name or "table"

    def _refresh(self):
        if self.table is None:
            return
        try:
            total, all_rows, nbytes, wild = core.stats(self.rows)
            self.stats.setText(
                "启用 %d/%d 条 · %d 字节 · 通配 %d 处"
                % (total, all_rows, nbytes, wild)
            )
            if not self.rows:
                self.preview.setPlainText("")
                return

            wildcard = self._wildcard_value()
            if wildcard is None:
                self.preview.setPlainText(
                    "/* 通配字节无效：请输入 00-FF 之间的十六进制值 */"
                )
                return

            bad = core.invalid_rows(self.rows)
            if bad:
                first = bad[0]
                self.preview.setPlainText(
                    "/* 有 %d 行特征码无效，暂不能导出。\n"
                    "   第 %d 行 (0x%X)：%s\n"
                    "   无效行会标红，修好后此预览会自动恢复。*/"
                    % (len(bad), self.rows.index(first) + 1, first.ea,
                       first.problem())
                )
                return

            text = core.build_c_array(
                self.rows,
                wildcard=wildcard,
                name=self._array_name(),
                per_row=self.sp_per_row.value(),
                include_comment=self.cb_comment.isChecked(),
            )
            self.preview.setPlainText(text)
        except core.SigError as e:
            self.preview.setPlainText("/* %s */" % e)
        except Exception as e:
            self.preview.setPlainText("/* 预览失败：%s */" % e)

    def set_status(self, text):
        if self.table is None:
            ida_kernwin.msg("[SigForge] %s\n" % text)
            return
        self.status.setText(text)

    # -- 导出 --------------------------------------------------------------

    def _copy_current_cell(self):
        """Ctrl+C：复制当前单元格文本（原始机器码 / 特征码 / 汇编列）。"""
        item = self.table.currentItem()
        if item is None:
            return False
        col = item.column()
        names = {
            self.COL_RAW: "原始机器码",
            self.COL_SIG: "特征码",
            self.COL_DISASM: "汇编",
        }
        if col not in names:
            return False
        text = item.text()
        if not text:
            return False
        if clipboard_write(text):
            self.set_status("已复制第 %d 行%s。" % (item.row() + 1, names[col]))
        else:
            self.set_status("复制到剪切板失败。")
        return True

    def _copy(self, text, what):
        if not clipboard_write(text):
            self.set_status("%s 复制到剪切板失败。" % what)
            return
        self.set_status("%s 已复制到剪切板（%d 字符）。" % (what, len(text)))

    def _export(self, builder, what):
        if not self.rows:
            self.set_status("没有数据，无法导出。")
            return False
        try:
            text = builder(self.rows)
        except core.SigError as e:
            self.set_status("无法导出：%s" % e)
            return False
        self._copy(text, what)
        return True

    def on_copy_c(self):
        wildcard = self._wildcard_value()
        if wildcard is None:
            self.set_status("通配字节无效：请输入 00-FF 之间的十六进制值。")
            return
        self._export(
            lambda rows: core.build_c_array(
                rows,
                wildcard=wildcard,
                name=self._array_name(),
                per_row=self.sp_per_row.value(),
                include_comment=self.cb_comment.isChecked(),
            ),
            "C 数组",
        )

    def on_copy_aob(self):
        self._export(core.build_aob, "AOB 特征码")

    def on_copy_bytes_mask(self):
        self._export(core.build_bytes_mask, "bytes+mask")

    def on_copy_listing(self):
        self._export(lambda rows: core.build_listing(rows, True), "汇编清单")

    def on_save_file(self):
        wildcard = self._wildcard_value()
        if wildcard is None:
            self.set_status("通配字节无效：请输入 00-FF 之间的十六进制值。")
            return
        try:
            text = core.build_c_array(
                self.rows,
                wildcard=wildcard,
                name=self._array_name(),
                per_row=self.sp_per_row.value(),
                include_comment=self.cb_comment.isChecked(),
            )
        except core.SigError as e:
            self.set_status("无法导出：%s" % e)
            return

        base_dir = _default_output_dir()
        start_ea = self.rows[0].ea if self.rows else 0
        default_path = os.path.join(
            base_dir, "0x%X_%s.h" % (start_ea, self._array_name())
        )
        path, _flt = QtWidgets.QFileDialog.getSaveFileName(
            self.ctx, "导出特征码", default_path,
            "C 头文件 (*.h);;文本文件 (*.txt);;所有文件 (*)",
        )
        if not path:
            return
        try:
            with open(path, "w", encoding="utf-8") as f:
                f.write(text + "\n")
        except Exception as e:
            self.set_status("写入失败：%s" % e)
            return
        self.set_status("已导出到 %s" % path)

    def _save_config(self):
        try:
            save_config({
                "wildcard": (self.ed_wildcard.text() or "").strip() or "91",
                "name": self._array_name(),
                "per_row": int(self.sp_per_row.value()),
                "include_comment": bool(self.cb_comment.isChecked()),
                "mode": self._mode(),
                "string_nul": bool(self.cb_nul.isChecked()),
            })
        except Exception:
            pass


# ---------------------------------------------------------------------------
# 工具函数
# ---------------------------------------------------------------------------

def _read_selection():
    try:
        result = ida_kernwin.read_range_selection(None)
        ok, start_ea, end_ea = result
        return bool(ok), start_ea, end_ea
    except Exception as e:
        ida_kernwin.msg("[SigForge] 读取选区失败: %s\n" % e)
        return False, 0, 0


def _default_output_dir():
    try:
        import ida_nalt
        inp = ida_nalt.get_input_file_path()
        if inp:
            return os.path.dirname(inp)
    except Exception:
        pass
    return os.path.expanduser("~")


def _show_form(form, caption):
    flags = (
        ida_kernwin.PluginForm.WOPN_DP_FLOATING
        | ida_kernwin.PluginForm.WOPN_CENTERED
        | ida_kernwin.PluginForm.WOPN_PERSIST
    )
    shown = False
    # PluginForm 把链接句柄存在 __clink__（双尾下划线不做名字改写）。
    # 直接走 plgform_show 才能让 WOPN_DP_FLOATING 生效；PluginForm.Show()
    # 会强制 OR 上 WOPN_DP_TAB，窗口就变成标签页了。
    clink = getattr(form, "__clink__", None)
    if clink is not None:
        try:
            shown = bool(ida_kernwin.plgform_show(clink, form, caption, flags))
        except Exception:
            shown = False
    if not shown:
        try:
            shown = bool(form.Show(caption, flags))
        except Exception:
            return False

    # 首次创建时给浮窗一个合适的初始尺寸并居中；之后重复呼出保持用户尺寸
    if shown and getattr(form, "_needs_resize", False):
        form._needs_resize = False
        try:
            top = form.ctx.window()
            width, height = 1180, 720
            top.resize(width, height)
            screen = QtWidgets.QApplication.primaryScreen()
            if screen is not None:
                geo = screen.availableGeometry()
                top.move(
                    geo.center().x() - width // 2,
                    geo.center().y() - height // 2,
                )
        except Exception:
            pass
    return shown


def show_window():
    global _form
    ok, start_ea, end_ea = _read_selection()
    valid = bool(ok) and start_ea < end_ea

    if _form is not None and not _form.is_alive():
        _form = None

    if _form is None:
        form = SigForgeForm()
        if valid:
            form.set_pending(start_ea, end_ea)
        if not _show_form(form, CAPTION):
            ida_kernwin.msg("[SigForge] 无法创建窗口\n")
            return
        _form = form
        if not valid:
            form.set_status(
                "没有检测到选区：在反汇编视图选中多行后点『重新提取』。"
            )
        return

    _show_form(_form, CAPTION)
    if valid and _form.range != (start_ea, end_ea):
        if _form.confirm_discard():
            _form.load_selection(start_ea, end_ea)
    elif not valid and not _form.rows:
        _form.set_status(
            "没有检测到选区：在反汇编视图选中多行后点『重新提取』。"
        )


# ---------------------------------------------------------------------------
# IDA 集成：右键菜单动作 + 插件入口
# ---------------------------------------------------------------------------

class _ExtractAction(ida_kernwin.action_handler_t):
    def activate(self, ctx):
        show_window()
        return 1

    def update(self, ctx):
        return ida_kernwin.AST_ENABLE_ALWAYS


class _PopupHooks(ida_kernwin.UI_Hooks):
    def populating_widget_popup(self, widget, popup_handle, ctx=None):
        try:
            if ida_kernwin.get_widget_type(widget) == ida_kernwin.BWN_DISASM:
                ida_kernwin.attach_action_to_popup(widget, popup_handle, ACTION_ID)
        except Exception:
            pass


class SigForgePlugin(idaapi.plugin_t):
    flags = idaapi.PLUGIN_KEEP
    comment = "特征码提取 / 人工校准 / 一键导出"
    help = (
        "在反汇编视图选中多行后运行：打开 SigForge 窗口，"
        "审核并修改每行特征码，再一键复制或导出 C 数组。"
        "支持指令模式与字符串模式（提取字符串字面量字节）。"
    )
    wanted_name = "SigForge"
    wanted_hotkey = "Ctrl-Alt-S"

    def __init__(self):
        self._hooks = None

    def init(self):
        try:
            desc = ida_kernwin.action_desc_t(
                ACTION_ID, ACTION_LABEL, _ExtractAction(),
                None, "从选中的反汇编行提取特征码并打开校准窗口", -1,
            )
            ida_kernwin.register_action(desc)
        except Exception as e:
            ida_kernwin.msg("[SigForge] 注册右键动作失败: %s\n" % e)
        try:
            self._hooks = _PopupHooks()
            self._hooks.hook()
        except Exception as e:
            ida_kernwin.msg("[SigForge] 挂载右键菜单失败: %s\n" % e)
        return idaapi.PLUGIN_KEEP

    def run(self, arg):
        if QtWidgets is None:
            ida_kernwin.msg("[SigForge] 未找到 PyQt5，无法显示窗口\n")
            return
        show_window()

    def term(self):
        try:
            ida_kernwin.unregister_action(ACTION_ID)
        except Exception:
            pass
        if self._hooks is not None:
            try:
                self._hooks.unhook()
            except Exception:
                pass
            self._hooks = None


def PLUGIN_ENTRY():
    return SigForgePlugin()


# ---------------------------------------------------------------------------
# 原生 DLL 外壳入口
#
# SigForge64.dll（native/plugin.cpp）把本文件与 sigforge_core.py 内嵌进 DLL，
# 加载时借助 IDA 自带 Python 执行它们，然后调用下面三个函数。
# 这样界面/逻辑仍是一套 Python 代码，但对外只有一个 DLL 文件。
# ---------------------------------------------------------------------------

_native_plugin = None


def native_init():
    """DLL 在 IDA 界面就绪后调用：注册右键动作 + 弹窗钩子。"""
    global _native_plugin
    if _native_plugin is not None:
        return True
    plugin = SigForgePlugin()
    try:
        plugin.init()
    except Exception as e:  # pragma: no cover - 仅初始化异常时
        ida_kernwin.msg("[SigForge] native_init 失败: %s\n" % e)
        return False
    _native_plugin = plugin
    return True


def native_run():
    """DLL 的插件菜单项 / 快捷键调用。"""
    if QtWidgets is None:
        ida_kernwin.msg("[SigForge] 未找到 PyQt5，无法显示窗口\n")
        return False
    show_window()
    return True


def native_term():
    """DLL 卸载时清理动作与钩子。"""
    global _native_plugin
    if _native_plugin is not None:
        try:
            _native_plugin.term()
        except Exception:
            pass
        _native_plugin = None
    return True
