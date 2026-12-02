# -*- coding: utf-8 -*-
"""把 SigForge 装进 IDA 的 plugins 目录（或卸载）。

用法（用 IDA 自带的 python 运行最省事）：
    "D:\\Tools\\IDA Professional 9.1A\\IDA Professional 9.1\\python311\\python.exe" install.py
    ... install.py --ida "D:\\Tools\\IDA Professional 9.1A\\IDA Professional 9.1"
    ... install.py --link      # 硬链接，改源码后免重复安装（同盘符可用）
    ... install.py --remove    # 卸载

可用环境变量 IDA_DIR 指定 IDA 目录，免每次写 --ida。
"""

import argparse
import os
import shutil
import sys

FILES = ("sigforge.py",)
LIB_FILES = ("sigforge_core.py",)
LIB_DIR_NAME = "sigforge_lib"
DEFAULT_IDA = r"D:\Tools\IDA Professional 9.1A\IDA Professional 9.1"
HERE = os.path.dirname(os.path.abspath(__file__))


def find_ida(explicit):
    candidates = []
    if explicit:
        candidates.append(explicit)
    env = os.environ.get("IDA_DIR")
    if env:
        candidates.append(env)
    candidates.append(DEFAULT_IDA)
    for cand in candidates:
        if not cand:
            continue
        path = os.path.abspath(cand)
        if os.path.isfile(os.path.join(path, "ida.exe")) or os.path.isfile(
            os.path.join(path, "ida64.exe")
        ):
            return path
    return None


def do_install(ida_dir, use_link):
    plugins = os.path.join(ida_dir, "plugins")
    if not os.path.isdir(plugins):
        print("[!] 找不到插件目录: %s" % plugins)
        return 1

    lib_dir = os.path.join(plugins, LIB_DIR_NAME)
    if LIB_FILES and not os.path.isdir(lib_dir):
        try:
            os.makedirs(lib_dir)
        except Exception as e:
            print("[!] 无法创建 %s: %s" % (lib_dir, e))
            return 1

    pairs = [(name, os.path.join(plugins, name)) for name in FILES]
    pairs += [(name, os.path.join(lib_dir, name)) for name in LIB_FILES]

    failed = 0
    for name, dst in pairs:
        src = os.path.join(HERE, name)
        if not os.path.isfile(src):
            print("[!] 缺少源文件: %s" % src)
            failed += 1
            continue
        try:
            if os.path.exists(dst):
                os.remove(dst)
            if use_link:
                try:
                    os.link(src, dst)
                    print("[ok] 硬链接 %s -> %s" % (dst, src))
                    continue
                except OSError as e:
                    print("[!] 硬链接失败(%s)，改用复制" % e)
            shutil.copy2(src, dst)
            print("[ok] 已复制到 %s" % dst)
        except Exception as e:
            print("[!] 安装 %s 失败: %s" % (dst, e))
            failed += 1

    # 清理旧版布局留下的 plugins/sigforge_core.py（会被 IDA 误当插件扫描）
    legacy = os.path.join(plugins, "sigforge_core.py")
    if os.path.isfile(legacy):
        try:
            os.remove(legacy)
            print("[ok] 已清理旧版残留 %s" % legacy)
        except Exception as e:
            print("[!] 清理旧版残留失败: %s" % e)

    if failed:
        return 1
    print("\n安装完成。重启 IDA 后可用：")
    print("  * 菜单 Edit > Plugins > SigForge（快捷键 Ctrl-Alt-S）")
    print("  * 反汇编视图右键菜单『提取 / 校准特征码 (SigForge)』")
    return 0


def do_remove(ida_dir):
    plugins = os.path.join(ida_dir, "plugins")
    lib_dir = os.path.join(plugins, LIB_DIR_NAME)
    targets = [os.path.join(plugins, name) for name in FILES]
    targets += [os.path.join(lib_dir, name) for name in LIB_FILES]
    targets.append(os.path.join(plugins, "sigforge_core.py"))
    failed = 0
    for dst in targets:
        if os.path.isfile(dst):
            try:
                os.remove(dst)
                print("[ok] 已删除 %s" % dst)
            except Exception as e:
                print("[!] 删除 %s 失败: %s" % (dst, e))
                failed += 1
        else:
            print("[-] 不存在: %s" % dst)
    if os.path.isdir(lib_dir) and not os.listdir(lib_dir):
        try:
            os.rmdir(lib_dir)
            print("[ok] 已删除空目录 %s" % lib_dir)
        except Exception:
            pass
    if failed:
        return 1
    print("\n卸载完成，重启 IDA 生效。")
    return 0


def main():
    ap = argparse.ArgumentParser(description="SigForge 安装/卸载")
    ap.add_argument("--ida", help="IDA 安装目录")
    ap.add_argument("--link", action="store_true", help="使用硬链接而不是复制")
    ap.add_argument("--remove", action="store_true", help="卸载")
    args = ap.parse_args()

    ida_dir = find_ida(args.ida)
    if not ida_dir:
        print("[!] 未找到 IDA 安装目录，请用 --ida 指定（需包含 ida.exe / ida64.exe）")
        return 1
    print("[i] IDA 目录: %s" % ida_dir)
    if args.remove:
        return do_remove(ida_dir)
    return do_install(ida_dir, args.link)


if __name__ == "__main__":
    sys.exit(main())
