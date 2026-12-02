# -*- coding: utf-8 -*-
"""SigForge 核心逻辑：特征码提取 / 编辑文本解析 / 导出格式化。

本模块对 Qt 零依赖；对 IDA 的 ida_ua / ida_bytes / ida_lines 只在
extract_rows() 内部延迟导入，因此解析与格式化部分可以脱离 IDA 单独测试。

提取规则与 1.sig_code_ex.py 完全一致：
  对有 offb / offo 偏移的操作数（imm / mem / far / near / displ / phrase），
  从该偏移开始直到指令结束的字节全部标记为通配。
"""

import re

WILDCARD_TEXT = "??"

#: 导出时提示/停止的类型
class SigError(Exception):
    """导出的前置条件不满足（无启用行、特征码无效等）。"""


class Row(object):
    """一条指令对应的特征码行。

    tokens 中 None 表示通配，整数表示具体字节值。
    """

    __slots__ = (
        "ea", "length", "raw", "auto_tokens", "tokens", "disasm",
        "enabled", "parse_error", "note",
    )

    def __init__(self, ea, length, raw, tokens, disasm, enabled=True, note=None):
        self.ea = ea
        self.length = int(length)
        self.raw = bytes(raw or b"")
        self.auto_tokens = list(tokens)
        self.tokens = list(tokens)
        self.disasm = disasm or ""
        self.enabled = bool(enabled)
        self.parse_error = None
        self.note = note

    @property
    def modified(self):
        return self.tokens != self.auto_tokens

    @property
    def raw_text(self):
        return " ".join("%02X" % b for b in self.raw)

    def problem(self):
        """返回该行的错误描述，或 None 表示可用。"""
        if self.parse_error:
            return "解析失败：%s" % self.parse_error
        if len(self.tokens) != self.length:
            return "长度不符：期望 %d 字节，当前 %d 字节" % (
                self.length, len(self.tokens)
            )
        return None


# ---------------------------------------------------------------------------
# 提取
# ---------------------------------------------------------------------------

_MASK_OP_TYPES = None


def _mask_op_types():
    global _MASK_OP_TYPES
    if _MASK_OP_TYPES is None:
        import ida_ua
        _MASK_OP_TYPES = (
            ida_ua.o_imm,     # 立即数
            ida_ua.o_mem,     # 直接内存引用
            ida_ua.o_far,     # 远地址
            ida_ua.o_near,    # 近地址 / 跳转目标
            ida_ua.o_displ,   # 位移
            ida_ua.o_phrase,  # 寄存器间接寻址（可能含 SIB/位移）
        )
    return _MASK_OP_TYPES


def extract_rows(start_ea, end_ea, max_rows=0):
    """从 [start_ea, end_ea) 逐条解码指令并生成特征码行。

    返回 Row 列表。max_rows > 0 时超过上限抛 SigError。
    """
    import ida_bytes
    import ida_lines
    import ida_ua

    mask_types = _mask_op_types()
    rows = []
    ea = start_ea
    while ea < end_ea:
        if max_rows and len(rows) >= max_rows:
            raise SigError(
                "选区包含超过 %d 条指令，请缩小选区后再试。" % max_rows
            )

        insn = ida_ua.insn_t()
        ilen = ida_ua.decode_insn(insn, ea)
        if ilen <= 0:
            # 解码失败：保留 1 字节占位，避免地址范围出现空洞
            raw = ida_bytes.get_bytes(ea, 1) or b""
            rows.append(Row(ea, 1, raw, [None], "<无法解码>", note="decode_failed"))
            ea += 1
            continue

        raw = ida_bytes.get_bytes(ea, ilen)
        if not raw:
            tokens = [None] * ilen
            rows.append(Row(ea, ilen, b"", tokens, "<无法读取字节>", note="read_failed"))
            ea += ilen
            continue
        raw = bytes(raw)

        mask = ["x"] * ilen
        for op in insn.ops:
            if op.type == ida_ua.o_void:
                break
            if op.type not in mask_types:
                continue
            offb = op.offb
            offo = op.offo
            if 0 < offb < ilen:
                for i in range(offb, ilen):
                    mask[i] = "?"
            if 0 < offo < ilen:
                for i in range(offo, ilen):
                    mask[i] = "?"

        tokens = []
        for i in range(ilen):
            if mask[i] == "?" or i >= len(raw):
                tokens.append(None)
            else:
                tokens.append(raw[i])

        try:
            text = ida_lines.generate_disasm_line(ea, 0) or ""
            disasm = ida_lines.tag_remove(text).expandtabs(8)
        except Exception:
            disasm = ""

        rows.append(Row(ea, ilen, raw, tokens, disasm))
        ea += ilen

    return rows


# ---------------------------------------------------------------------------
# 字符串特征提取
#
# 字符串模式把“字符串字面量”本身当作特征码：
#   * 选区落在字符串数据行 / Hex 字节上 -> 直接取该字符串的字节
#   * 选区落在指令上 -> 找出指令操作数里引用的字符串字面量
# 只取编码后的原始字节（ASCII/UTF-8 或 UTF-16），不做大小写或别的变形，
# 用户仍可在表格里手工加 ??。
# ---------------------------------------------------------------------------

MAX_STRING_SCAN = 4096


def _decode_string_text(content, encoding):
    """把字符串原始字节解成可显示文本（失败时替换不可打印字符）。"""
    try:
        if encoding == "UTF-16LE":
            text = content.decode("utf-16-le", "replace")
        elif encoding == "UTF-16BE":
            text = content.decode("utf-16-be", "replace")
        else:
            text = content.decode("utf-8", "replace")
    except Exception:
        text = repr(content)
    return text


def string_label(content, encoding, limit=0):
    """字符串模式的展示文本：只保留字符串内容。

    不带地址、不带编码名、不加双引号；换行/制表/嵌入的 NUL 用转义写法
    保持单行，避免破坏 C 注释的行结构。
    """
    text = _decode_string_text(content, encoding)
    escaped = (
        text.replace("\r", "\\r")
        .replace("\n", "\\n")
        .replace("\t", "\\t")
        .replace("\x00", "\\x00")
    )
    if limit and len(escaped) > limit:
        escaped = escaped[:limit] + "…"
    return escaped


def _detect_encoding_bytes(data):
    """仅凭字节特征判断编码，返回 (encoding, bytes_per_unit)。

    优先识别零字节间隔的 UTF-16；中文等非零间隔的 UTF-16 由 IDA
    数据项长度在 extract_string_rows() 里校正。
    """
    if not data:
        return "ASCII", 1
    if len(data) >= 4:
        if data[1] == 0 and data[3] == 0 and data[0] != 0 and data[2] != 0:
            return "UTF-16LE", 2
        if data[0] == 0 and data[2] == 0 and data[1] != 0 and data[3] != 0:
            return "UTF-16BE", 2
    return "ASCII", 1


def scan_cstring_bytes(data, include_terminator=False, encoding=None):
    """把一段原始字节按 C 字符串切成特征字节。

    返回 (raw, content, tokens, encoding) 或 None（空字符串）。
    raw 为实际参与特征码的字节（content 加上可选的结尾 0），
    content 为不含结尾的字符串内容，encoding 为 ASCII/UTF-16LE/UTF-16BE。
    """
    if not data:
        return None
    data = bytes(data)
    if encoding is None:
        encoding, bpu = _detect_encoding_bytes(data)
    else:
        bpu = 2 if encoding.startswith("UTF-16") else 1
    if bpu == 1:
        idx = data.find(b"\x00")
    else:
        idx = -1
        for i in range(0, len(data) - 1, 2):
            if data[i] == 0 and data[i + 1] == 0:
                idx = i
                break
    if idx == 0:
        return None
    if idx < 0:
        content = data
        term = b""
    else:
        content = data[:idx]
        term = b"\x00" * bpu
    if not content:
        return None
    tokens = list(content)
    if include_terminator and term:
        tokens.extend(list(term))
    raw = bytes(content) + (term if include_terminator else b"")
    return raw, bytes(content), tokens, encoding


def extract_string_rows(start_ea, end_ea, include_terminator=False,
                        max_rows=0, max_scan=MAX_STRING_SCAN):
    """从选区提取字符串特征。

    先收集选中范围内的字符串数据项；若选区是代码，再收集指令操作数
    引用的字符串字面量；都没有时把选中字节当作裸字符串。

    返回 Row 列表；max_rows > 0 时超过上限抛 SigError。
    """
    import ida_bytes
    import ida_idaapi
    import ida_nalt
    import ida_ua

    if start_ea >= end_ea:
        return []

    def flags_at(ea):
        return ida_bytes.get_full_flags(ea)

    def is_lit(ea):
        if ea == ida_idaapi.BADADDR or ea <= 0:
            return False
        try:
            return bool(ida_bytes.is_strlit(flags_at(ea)))
        except Exception:
            return False

    targets = []
    seen = set()

    def add(ea):
        if ea in seen or not is_lit(ea):
            return
        seen.add(ea)
        targets.append(ea)

    # 1) 选中范围内的字符串数据项（逐项走，支持一次选中多行字符串）
    ea = ida_bytes.get_item_head(start_ea)
    if ea == ida_idaapi.BADADDR:
        ea = start_ea
    while ea < end_ea:
        add(ea)
        nxt = ida_bytes.get_item_end(ea)
        if nxt <= ea:
            nxt = ea + 1
        ea = nxt

    # 2) 代码选区：指令操作数引用的字符串（lea/mov/push offset ...）
    if ida_bytes.is_code(flags_at(start_ea)):
        ea = start_ea
        while ea < end_ea:
            insn = ida_ua.insn_t()
            ilen = ida_ua.decode_insn(insn, ea)
            if ilen <= 0:
                ea += 1
                continue
            for op in insn.ops:
                if op.type == ida_ua.o_void:
                    break
                if op.type in (
                    ida_ua.o_mem,
                    ida_ua.o_displ,
                    ida_ua.o_far,
                    ida_ua.o_near,
                ):
                    add(op.addr)
                elif op.type == ida_ua.o_imm:
                    add(op.value)
            ea += ilen

    rows = []

    def encoding_for(ea, data, is_strlit_item):
        """strlit 数据项用 IDA 的字符串长度判断 8/16 位编码。"""
        if is_strlit_item and data:
            try:
                size = ida_bytes.get_item_size(ea)
            except Exception:
                size = 0
            if size >= 2:
                try:
                    l8 = ida_bytes.get_max_strlit_length(
                        ea, ida_nalt.STRTYPE_C
                    )
                except Exception:
                    l8 = 0
                if l8 == size:
                    return "ASCII"
                if size % 2 == 0:
                    try:
                        l16 = ida_bytes.get_max_strlit_length(
                            ea, ida_nalt.STRTYPE_C_16
                        )
                    except Exception:
                        l16 = 0
                    if l16 == size:
                        enc, _bpu = _detect_encoding_bytes(data)
                        if not enc.startswith("UTF-16"):
                            enc = "UTF-16LE"
                        return enc
        enc, _bpu = _detect_encoding_bytes(data)
        return enc

    def append_row(ea, data, is_strlit_item):
        if max_rows and len(rows) >= max_rows:
            raise SigError(
                "选区包含超过 %d 条字符串，请缩小选区后再试。" % max_rows
            )
        item_size = 0
        if is_strlit_item:
            try:
                item_size = ida_bytes.get_item_size(ea)
            except Exception:
                item_size = 0
        if item_size:
            data = data[: min(len(data), max_scan, item_size)]
        encoding = encoding_for(ea, data, is_strlit_item)
        scanned = scan_cstring_bytes(
            data, include_terminator, encoding=encoding
        )
        if scanned is None:
            return
        raw, content, tokens, encoding = scanned
        rows.append(Row(
            ea, len(tokens), raw, tokens,
            string_label(content, encoding),
            note="string",
        ))

    for ea in targets:
        if max_rows and len(rows) >= max_rows:
            raise SigError(
                "选区包含超过 %d 条字符串，请缩小选区后再试。" % max_rows
            )
        end = ea + max_scan
        if is_lit(ea):
            try:
                item_end = ida_bytes.get_item_end(ea)
            except Exception:
                item_end = 0
            if item_end > ea:
                end = min(end, item_end)
        data = ida_bytes.get_bytes(ea, end - ea)
        if data:
            append_row(ea, bytes(data), is_lit(ea))

    if rows:
        return rows

    # 3) 没有字符串字面量：若选区不是代码，把它当裸字符串
    if not ida_bytes.is_code(flags_at(start_ea)):
        length = min(end_ea - start_ea, max_scan)
        data = ida_bytes.get_bytes(start_ea, length)
        if data:
            append_row(start_ea, bytes(data), False)

    return rows

_WILD_TOKENS = ("??", "?", "--", "**", "*", ".")


def render_tokens(tokens):
    """tokens -> "48 8B ?? 05" 形式的 AOB 文本。"""
    return " ".join(
        WILDCARD_TEXT if t is None else "%02X" % (t & 0xFF) for t in tokens
    )


def parse_sig_text(text):
    """把用户编辑框里的文本解析成 tokens。

    支持：
        "48 8B ?? 05"           空格/逗号/分号分隔
        "48,8B,??"
        "\\x48\\x8B\\x??"       C 转义写法
        "0x48 0x8B 0x??"
    返回 (tokens, error)。
    """
    if text is None:
        return None, "特征码为空"
    s = text.strip()
    if not s:
        return None, "特征码为空"

    if "\\x" in s:
        tokens = []
        esc_count = s.count("\\x")
        for m in re.finditer(r"\\x([0-9A-Fa-f?]{1,2})", s):
            g = m.group(1)
            if g[0] == "?":
                tokens.append(None)
            elif len(g) == 2:
                tokens.append(int(g, 16))
            else:
                return None, "无法解析 %s" % m.group(0)
        if len(tokens) != esc_count:
            return None, "\\x 转义数量不一致"
        if not tokens:
            return None, "没有解析到任何字节"
        return tokens, None

    tokens = []
    for part in re.split(r"[ \t,;|]+", s):
        if not part:
            continue
        if part in _WILD_TOKENS:
            tokens.append(None)
            continue
        body = part[2:] if part.lower().startswith("0x") else part
        if body in _WILD_TOKENS:
            tokens.append(None)
            continue
        if re.fullmatch(r"[0-9A-Fa-f]{1,2}", body):
            tokens.append(int(body, 16))
        else:
            return None, "无法识别的记号: %s" % part
    if not tokens:
        return None, "没有解析到任何字节"
    return tokens, None


# ---------------------------------------------------------------------------
# 集合操作 / 校验
# ---------------------------------------------------------------------------

def enabled_rows(rows):
    return [r for r in rows if r.enabled]


def invalid_rows(rows):
    """返回有错误的行列表（只统计启用的行）。"""
    return [r for r in enabled_rows(rows) if r.problem()]


def stats(rows):
    """返回 (启用行数, 总行数, 启用字节数, 通配字节数)。"""
    enabled = enabled_rows(rows)
    total = len(enabled)
    nbytes = sum(len(r.tokens) for r in enabled)
    wild = sum(1 for r in enabled for t in r.tokens if t is None)
    return total, len(rows), nbytes, wild


def _require_exportable(rows):
    enabled = enabled_rows(rows)
    if not enabled:
        raise SigError("没有启用的行，无法导出。")
    bad = [r for r in enabled if r.problem()]
    if bad:
        first = bad[0]
        raise SigError(
            "有 %d 行特征码无效，首行 0x%X：%s" % (
                len(bad), first.ea, first.problem()
            )
        )
    return enabled


# ---------------------------------------------------------------------------
# 导出格式
# ---------------------------------------------------------------------------

def build_c_array(rows, wildcard=0x91, name="table", per_row=16,
                  include_comment=True):
    """生成 2.sig_to_c.py 完全一致的 C 数组文本。"""
    rows = _require_exportable(rows)
    per_row = max(1, int(per_row))
    name = str(name).strip() or "table"

    values = []
    for r in rows:
        for t in r.tokens:
            values.append(wildcard if t is None else (t & 0xFF))

    out = []
    if include_comment:
        out.append("/*")
        for r in rows:
            # 字符串行只写字符串内容：不带地址、编码名和引号
            if getattr(r, "note", None) == "string":
                text = (r.disasm or "").replace("*/", "* /")
                out.append(text.rstrip())
            else:
                out.append(("%X - %s" % (r.ea, r.disasm)).rstrip())
        out.append("[ " + " ".join("%02X" % v for v in values) + " ]")
        out.append("*/")

    out.append("static unsigned char %s[] = {" % name)
    for i in range(0, len(values), per_row):
        chunk = values[i:i + per_row]
        line = "    " + ", ".join("0x%02X" % v for v in chunk)
        if i + per_row < len(values):
            line += ","
        out.append(line)
    out.append("};")
    return "\n".join(out)


def build_aob(rows):
    """生成 "48 8B ?? 05" 形式的 AOB 特征码。"""
    rows = _require_exportable(rows)
    parts = []
    for r in rows:
        parts.extend(render_tokens(r.tokens).split(" ") if r.tokens else [])
    return " ".join(parts)


def build_bytes_mask(rows):
    """生成 `"\\x48\\x8B\\x00" "xx?"` 形式的 bytes+mask。

    通配位置的字节值取该指令的原始机器码字节（与原脚本语义一致）。
    """
    rows = _require_exportable(rows)
    data = []
    mask = []
    for r in rows:
        for i, t in enumerate(r.tokens):
            byte = r.raw[i] if i < len(r.raw) else 0
            data.append(byte)
            mask.append("?" if t is None else "x")
    return '"%s" "%s"' % (
        "".join("\\x%02X" % b for b in data),
        "".join(mask),
    )


def build_listing(rows, include_signature=True):
    """生成 1.sig_code_ex.py 同款的文本清单（可直接喂给旧的 2.sig_to_c.py）。"""
    rows = _require_exportable(rows)
    if not rows:
        return ""

    raw_texts = [r.raw_text for r in rows]
    bytes_width = max(len(x) for x in raw_texts)

    if not include_signature:
        return "\n".join(
            "{:X} - {:<{w}} - {}".format(r.ea, raw, r.disasm, w=bytes_width)
            for r, raw in zip(rows, raw_texts)
        )

    sigs = [render_tokens(r.tokens) for r in rows]
    sig_width = max(len(s) for s in sigs)
    return "\n".join(
        "{:X} - {:<{w}} - {:<{sw}} - {}".format(
            r.ea, raw, sig, r.disasm, w=bytes_width, sw=sig_width
        )
        for r, raw, sig in zip(rows, raw_texts, sigs)
    )
