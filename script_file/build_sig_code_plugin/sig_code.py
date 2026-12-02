import ida_kernwin
import ida_bytes
import ida_ua


def byte_value(value):
    if isinstance(value, int):
        return value
    return ord(value)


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
            pattern_bytes.append(byte_value(insn_data[i]))
            pattern_mask.append(local_mask[i])

        ea += insn_len

    return pattern_bytes, pattern_mask


def format_bytes_mask_signature(pattern_bytes, pattern_mask):
    byte_str = ''.join('\\x{:02X}'.format(b) for b in pattern_bytes)
    mask_str = ''.join(pattern_mask)
    return '"{}" "{}"'.format(byte_str, mask_str)


def format_aob_signature(pattern_bytes, pattern_mask):
    parts = []
    for b, m in zip(pattern_bytes, pattern_mask):
        if m == '?':
            parts.append('??')
        else:
            parts.append('{:02X}'.format(b))
    return ' '.join(parts)


def main():
    ok, start_ea, end_ea = ida_kernwin.read_range_selection(None)
    if not ok:
        print("[-] Please select multiple lines of disassembly first.")
        return

    if start_ea >= end_ea:
        print("[-] Invalid selection range.")
        return

    pattern_bytes, pattern_mask = generate_signature_for_range(start_ea, end_ea)
    bytes_mask_sig = format_bytes_mask_signature(pattern_bytes, pattern_mask)
    aob_sig = format_aob_signature(pattern_bytes, pattern_mask)

    print("=" * 80)
    print("[+] Selection: 0x{:X} - 0x{:X}".format(start_ea, end_ea))
    print("[+] Bytes + mask:")
    print(bytes_mask_sig)
    print("[+] AOB:")
    print(aob_sig)
    print("=" * 80)


if __name__ == "__main__":
    main()
