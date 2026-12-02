# -*- coding: utf-8 -*-
"""SigForge 核心自检（不依赖 IDA，可用任意 Python 3 运行）。

覆盖：
  * 特征码编辑文本的解析（空格 / 逗号 / \\x 转义 / 0x 前缀 / 通配写法）
  * AOB、bytes+mask、汇编清单格式
  * 与旧脚本 2.sig_to_c.py 的输出逐字符一致性
  * 无效行导出拦截
"""

import importlib.util
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
if HERE not in sys.path:
    sys.path.insert(0, HERE)

import sigforge_core as core


def make_row(ea, raw, tokens, disasm):
    return core.Row(ea, len(tokens), raw, tokens, disasm)


def load_legacy_sig_to_c():
    path = os.path.join(HERE, "2.sig_to_c.py")
    spec = importlib.util.spec_from_file_location("legacy_sig_to_c", path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


ROWS = [
    make_row(
        0x140001000,
        b"\x48\x8B\x05\x11\x22\x33\x44",
        [0x48, 0x8B, 0x05, None, None, None, None],
        "mov rax, qword ptr [rip+44332211h]",
    ),
    make_row(
        0x140001007,
        b"\xFF\x15\x22\x33\x44\x55",
        [0xFF, 0x15, None, None, None, None],
        "call qword ptr [rip+55443322h]",
    ),
    make_row(0x14000100D, b"\xC3", [0xC3], "ret"),
]

LEGACY_LISTING = "\n".join([
    "140001000 - 48 8B 05 11 22 33 44 - 48 8B 05 ?? ?? ?? ?? - mov rax, qword ptr [rip+44332211h]",
    "140001007 - FF 15 22 33 44 55    - FF 15 ?? ?? ?? ??    - call qword ptr [rip+55443322h]",
    "14000100D - C3                   - C3                   - ret",
])


def check(label, got, want):
    if got != want:
        print("[FAIL] %s" % label)
        print("  got  = %r" % (got,))
        print("  want = %r" % (want,))
        return False
    print("[ok] %s" % label)
    return True


def main():
    ok = True

    # ---- 解析 ----
    cases = [
        ("48 8B ?? 05", [0x48, 0x8B, None, 0x05]),
        ("48,8B,??,05", [0x48, 0x8B, None, 0x05]),
        ("0x48 0x8b 0x? 5", [0x48, 0x8B, None, 0x05]),
        ("\\x48\\x8B\\x00\\x05", [0x48, 0x8B, 0x00, 0x05]),
        ("\\x48\\x8B\\x??\\x05", [0x48, 0x8B, None, 0x05]),
        ("-- ? ** 48", [None, None, None, 0x48]),
    ]
    for text, want in cases:
        tokens, err = core.parse_sig_text(text)
        ok &= check("parse %r" % text, (tokens, err), (want, None))

    tokens, err = core.parse_sig_text("48 ZZ")
    ok &= check("parse 非法记号", (tokens, err), (None, "无法识别的记号: ZZ"))

    tokens, err = core.parse_sig_text("   ")
    ok &= check("parse 空文本", (tokens, err), (None, "特征码为空"))

    # ---- 渲染 ----
    ok &= check(
        "render_tokens",
        core.render_tokens([0x48, 0x8B, None, 0x05]),
        "48 8B ?? 05",
    )

    # ---- AOB ----
    ok &= check(
        "build_aob",
        core.build_aob(ROWS),
        "48 8B 05 ?? ?? ?? ?? FF 15 ?? ?? ?? ?? C3",
    )

    # ---- bytes+mask ----
    ok &= check(
        "build_bytes_mask",
        core.build_bytes_mask(ROWS),
        '"\\x48\\x8B\\x05\\x11\\x22\\x33\\x44\\xFF\\x15\\x22\\x33\\x44\\x55\\xC3"'
        ' "xxx????xx????x"',
    )

    # ---- 汇编清单（与 1.sig_code_ex.py 版式一致）----
    ok &= check(
        "build_listing",
        core.build_listing(ROWS, True),
        LEGACY_LISTING,
    )

    # ---- C 数组 与旧脚本完全一致 ----
    legacy = load_legacy_sig_to_c()
    legacy_out = legacy.build(legacy.parse(LEGACY_LISTING))
    ok &= check("C 数组 == 2.sig_to_c.py 输出", core.build_c_array(ROWS), legacy_out)

    # ---- 每行字节数 / 数组名 / 注释开关 ----
    ok &= check(
        "C 数组 per_row=5",
        core.build_c_array(ROWS, per_row=5),
        "\n".join([
            "/*",
            "140001000 - mov rax, qword ptr [rip+44332211h]",
            "140001007 - call qword ptr [rip+55443322h]",
            "14000100D - ret",
            "[ 48 8B 05 91 91 91 91 FF 15 91 91 91 91 C3 ]",
            "*/",
            "static unsigned char table[] = {",
            "    0x48, 0x8B, 0x05, 0x91, 0x91,",
            "    0x91, 0x91, 0xFF, 0x15, 0x91,",
            "    0x91, 0x91, 0x91, 0xC3",
            "};",
        ]),
    )
    ok &= check(
        "C 数组 无注释/自定义名/通配字节",
        core.build_c_array(
            ROWS, wildcard=0x00, name="pat", per_row=64, include_comment=False
        ),
        "\n".join([
            "static unsigned char pat[] = {",
            "    0x48, 0x8B, 0x05, 0x00, 0x00, 0x00, 0x00, 0xFF, 0x15, 0x00,"
            " 0x00, 0x00, 0x00, 0xC3",
            "};",
        ]),
    )

    # ---- 禁用行不参与导出 ----
    ROWS[1].enabled = False
    ok &= check(
        "禁用行被跳过",
        core.build_aob(ROWS),
        "48 8B 05 ?? ?? ?? ?? C3",
    )
    ROWS[1].enabled = True

    # ---- 无效行拦截 ----
    bad = core.Row(0x140001010, 2, b"\x90\x90", [0x90], "nop nop")
    try:
        core.build_c_array([bad])
        ok &= check("无效行拦截", "无异常", "SigError")
    except core.SigError:
        ok &= check("无效行拦截", True, True)

    # ---- 未启用任何行 ----
    for r in ROWS:
        r.enabled = False
    try:
        core.build_aob(ROWS)
        ok &= check("无启用行拦截", "无异常", "SigError")
    except core.SigError:
        ok &= check("无启用行拦截", True, True)

    print("\n%s" % ("全部通过" if ok else "存在失败项"))
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
