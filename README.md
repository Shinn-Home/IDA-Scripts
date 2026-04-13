English | [中文](./README.zh-CN.md)

# IDA Scripts

A small collection of IDA Python scripts for everyday reverse engineering tasks, currently written for and used with IDA 8.3.

At the moment, this repository includes two practical scripts:

- `find_func_refs.py`: find all code references to a specified function name and print them
- `sig_code.py`: generate a signature from the currently selected disassembly lines

More IDA helper scripts will be added over time so they can be maintained in one place and pushed to GitHub later as a reusable personal script collection.

## Environment

- IDA Pro 8.3
- IDA built-in Python environment
- No third-party dependencies are required for the current scripts

## Scripts

### 1. `find_func_refs.py`

What it does:

- Lets you specify a target function name inside the script
- Searches for all code references to that function
- Prints each call site and its caller function name in the Output Window

Current behavior:

- You need to edit `target_name` directly in the script
- The default example value is `_guard_dispatch_icall`

How to use:

1. Open the target sample in IDA and let analysis finish.
2. Open [`find_func_refs.py`](./find_func_refs.py).
3. Change `target_name` in `main()`.
4. In IDA, run `File -> Script file...`.
5. Select `find_func_refs.py`.
6. Check the Output Window.

The output includes:

- Target function address
- Each reference address
- The caller function name for each reference
- Total number of references

Example output format:

```text
================================================================================
[+] Target function: _guard_dispatch_icall @ 0x140001000
[001] Call site : 0x140010123 | Caller function : sub_140010000
[002] Call site : 0x140020456 | Caller function : DriverEntry
...
================================================================================
```

### 2. `sig_code.py`

What it does:

- Works on a selected continuous range of instructions in the IDA disassembly view
- Decodes each instruction's machine code
- Automatically wildcards bytes related to immediates, addresses, displacements, and similar variable parts
- Outputs a `byte string + mask` pair that can be used for signature matching

How to use:

1. Select multiple continuous instructions in the IDA disassembly view.
2. Run `File -> Script file...`.
3. Select [`sig_code.py`](./sig_code.py).
4. Check the Output Window.

Output format:

```text
"\x48\x8B\x05\x11\x22\x33\x44" "xxx????"
```

Where:

- `byte string` is the raw byte sequence
- `x` in the mask means the byte must match exactly
- `?` in the mask means the byte is treated as a wildcard

The script prioritizes wildcard handling for these operand types:

- immediate
- direct memory reference
- far / near address
- displacement
- phrase

If no disassembly range is selected first, the script prints:

```text
[-] Please select multiple lines of disassembly first.
```

## Repository Layout

```text
.
|-- script_file
|-- README.md
`-- README.zh-CN.md
```

## Notes

- `find_func_refs.py` currently uses a hardcoded function name. A dialog-based or prompt-based input flow can be added later.
- These scripts are mainly intended for quick day-to-day reverse engineering tasks, so the current design keeps them simple and direct.

## Future Plans

- Add more IDA Python scripts over time
- Organize scripts by purpose
- Improve examples, documentation, and screenshots before publishing to GitHub
