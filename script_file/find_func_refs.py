import idaapi
import ida_funcs
import idautils
import idc
import ida_name
import ida_kernwin

def find_func_ea_by_name(func_name):
    ea = ida_name.get_name_ea(idaapi.BADADDR, func_name)
    if ea == idaapi.BADADDR:
        return idaapi.BADADDR

    func = ida_funcs.get_func(ea)
    if func is None:
        return idaapi.BADADDR

    return func.start_ea

def get_func_name_by_ea(ea):
    func = ida_funcs.get_func(ea)
    if func is None:
        return "<UNKNOWN_FUNC>"
    return idc.get_func_name(func.start_ea)

def find_all_call_sites(target_func_name):
    target_ea = find_func_ea_by_name(target_func_name)
    if target_ea == idaapi.BADADDR:
        print("[!] 未找到目标函数: {}".format(target_func_name))
        return

    print("=" * 80)
    print("[+] 目标函数: {} @ 0x{:X}".format(target_func_name, target_ea))
    print("[+] 开始搜索所有引用...")
    print("=" * 80)

    results = []

    for ref_ea in idautils.CodeRefsTo(target_ea, 0):
        caller_func_name = get_func_name_by_ea(ref_ea)

        results.append((ref_ea, caller_func_name))

    if not results:
        print("[!] 没有找到对函数 {} 的代码引用".format(target_func_name))
        return

    results.sort(key=lambda x: x[0])
    for idx, (call_ea, caller_name) in enumerate(results, 1):
        print("[{:03d}] Call site : 0x{:X} | Caller function : {}".format(
            idx, call_ea, caller_name
        ))
    
    print("=" * 80)
    print("[+] 目标函数: {} @ 0x{:X}".format(target_func_name, target_ea))
    print("[+] 共找到 {} 处调用. \n".format(len(results)))
    print("=" * 80)

def main():
    target_name = "_guard_dispatch_icall"

    find_all_call_sites(target_name)

if __name__ == "__main__":
    main()