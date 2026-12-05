# -*- coding: utf-8 -*-
"""把 sigforge_core.py / sigforge.py 内嵌成 C++ 头文件 embedded_py.h。

DLL 编译出来是**单个文件**，运行时不需要磁盘上的任何 .py：
两份脚本以十六进制字节数组的形式编进 DLL 的 .rdata，加载时还原成文本交给
IDA 自带的 IDAPython 执行。

VS 工程编译前会自动调用它（ida_sigcode/gen_embedded.bat）；手工运行也可以：

    python ida_sigcode/mkembed.py --header ida_sigcode/embedded_py.h
"""

import argparse
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
CORE_PY = os.path.join(HERE, "sigforge_core.py")
PLUGIN_PY = os.path.join(HERE, "sigforge.py")

PER_LINE = 16


def read_source(path):
    with open(path, "rb") as f:
        return f.read()


def render_byte_array(data, name, comment):
    lines = [
        "// %s（自动生成，勿手改；由 ida_sigcode/mkembed.py 生成）" % comment,
        "static const unsigned char %s[] = {" % name,
    ]
    for i in range(0, len(data), PER_LINE):
        chunk = data[i:i + PER_LINE]
        lines.append("  " + ",".join("0x%02X" % b for b in chunk) + ",")
    lines.append("};")
    return "\n".join(lines)


def render_header(core, plugin):
    return "\n\n".join([
        "// SigForge 内嵌脚本 —— 自动生成，勿手改。",
        "// 这两份 Python 源码被编进 DLL，插件运行时不需要任何外部 .py 文件。",
        "// 重新生成：ida_sigcode\\gen_embedded.bat（VS 编译时会自动执行）",
        "// 或：python ida_sigcode/mkembed.py --header ida_sigcode/embedded_py.h",
        "",
        render_byte_array(core, "kSigForgeCoreBytes", "sigforge_core.py"),
        render_byte_array(plugin, "kSigForgePyBytes", "sigforge.py"),
        "",
    ])


def write_text(path, text):
    """内容没变就不写，避免 VS 每次编译都因为头文件时间戳变化而全量重编。"""
    parent = os.path.dirname(os.path.abspath(path))
    if parent and not os.path.isdir(parent):
        os.makedirs(parent)
    try:
        with open(path, "r", encoding="utf-8", newline="") as f:
            if f.read() == text:
                print("[=] %s 无变化" % path)
                return
    except Exception:
        pass
    with open(path, "w", encoding="utf-8", newline="\n") as f:
        f.write(text)
    print("[ok] %s" % path)


def main(argv=None):
    ap = argparse.ArgumentParser(description="生成 embedded_py.h（内嵌 Python 源码）")
    ap.add_argument("--header", default=os.path.join(HERE, "embedded_py.h"),
                    help="输出头文件路径（默认 ida_sigcode/embedded_py.h）")
    args = ap.parse_args(argv)

    for path in (CORE_PY, PLUGIN_PY):
        if not os.path.isfile(path):
            print("[!] 缺少源文件: %s" % path)
            return 1

    write_text(args.header, render_header(read_source(CORE_PY),
                                          read_source(PLUGIN_PY)))
    return 0


if __name__ == "__main__":
    sys.exit(main())
