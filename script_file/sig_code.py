# -*- coding: utf-8 -*-
import ida_kernwin
import ida_bytes
import ida_ua
import ida_idaapi

def add_wildcards_for_operand(mask, op, insn_size):
    if op.offb > 0 and op.offb < insn_size:
        for i in range(op.offb, insn_size):
            mask[i] = '?'

    if op.offo > 0 and op.offo < insn_size:
        for i in range(op.offo, insn_size):
            mask[i] = '?'


def generate_signature_for_range(start_ea, end_ea):
    pattern_bytes = []
    pattern_mask = []

    ea = start_ea
    while ea < end_ea:
        insn = ida_ua.insn_t()
        insn_len = ida_ua.decode_insn(insn, ea)
        if insn_len <= 0:
            ea += 1
            continue

        insn_data = ida_bytes.get_bytes(ea, insn_len)
        if not insn_data:
            ea += insn_len
            continue

        local_mask = ['x'] * insn_len

        for op in insn.ops:
            if op.type == ida_ua.o_void:
                break

            if op.type in (
                ida_ua.o_imm,    # immediate
                ida_ua.o_mem,    # direct memory reference
                ida_ua.o_far,    # far address
                ida_ua.o_near,   # near address / branch target
                ida_ua.o_displ,  # displacement
                ida_ua.o_phrase, # register indirect / sometimes has SIB/displ
            ):
                add_wildcards_for_operand(local_mask, op, insn_len)

        for i in range(insn_len):
            pattern_bytes.append(insn_data[i])
            pattern_mask.append(local_mask[i])

        ea += insn_len

    byte_str = ''.join('\\x{:02X}'.format(b) for b in pattern_bytes)
    mask_str = ''.join(pattern_mask)
    return byte_str, mask_str


def main():
    ok, start_ea, end_ea = ida_kernwin.read_range_selection(None)
    if not ok:
        print("[-] Please select multiple lines of disassembly first.")
        return

    if start_ea >= end_ea:
        print("[-] Invalid selection range.")
        return

    byte_str, mask_str = generate_signature_for_range(start_ea, end_ea)

    print("=" * 80)
    print("[+] Selection: 0x{:X} - 0x{:X}".format(start_ea, end_ea))
    print("[+] Signature:")
    print('"{}" "{}"'.format(byte_str, mask_str))
    print("=" * 80)


if __name__ == "__main__":
    main()