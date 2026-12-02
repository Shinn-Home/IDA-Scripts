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
# 编辑文本 <-> tokens
# ---------------------------------------------------------------------------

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
