[English](./README.md) | 中文

# IDA Scripts

一个用于管理日常逆向分析场景中 IDA Python 脚本的小型集合仓库，当前基于 IDA 8.3 进行编写和使用。

目前仓库内包含两个常用脚本：

- `find_func_refs.py`：按函数名查找所有代码引用并打印输出
- `sig_code.py`：对当前选中的多行反汇编生成特征码

后续会继续往这个仓库中补充更多日常分析时使用的 IDA 脚本，方便统一维护，也便于后续同步到 GitHub。

## Environment

- IDA Pro 8.3
- IDA 自带 Python 环境
- 当前脚本均无需额外第三方依赖

## Scripts

### 1. `find_func_refs.py`

功能：

- 在脚本中指定目标函数名
- 运行后搜索该函数的所有代码引用
- 在 Output Window 中打印每一处调用地址以及所属函数名

当前实现方式：

- 需要直接修改脚本中的 `target_name`
- 默认示例值为 `_guard_dispatch_icall`

运行步骤：

1. 在 IDA 中打开目标样本并完成分析
2. 打开 [`find_func_refs.py`](./find_func_refs.py)
3. 修改 `main()` 中的 `target_name`
4. 在 IDA 中执行 `File -> Script file...`
5. 选择 `find_func_refs.py`
6. 在 Output Window 查看结果

输出内容包括：

- 目标函数地址
- 每个引用点的地址
- 引用该函数的调用者函数名
- 总引用数量

输出示例格式：

```text
================================================================================
[+] Target function: _guard_dispatch_icall @ 0x140001000
[001] Call site : 0x140010123 | Caller function : sub_140010000
[002] Call site : 0x140020456 | Caller function : DriverEntry
...
================================================================================
```

### 2. `sig_code.py`

功能：

- 在 IDA 反汇编窗口中选中一段连续指令
- 解析每条指令的机器码
- 对立即数、地址、位移等易变化部分自动加通配符
- 输出适合后续做特征匹配的 `byte string + mask`

运行步骤：

1. 在 IDA 反汇编窗口中选中多行连续指令
2. 执行 `File -> Script file...`
3. 选择 [`sig_code.py`](./sig_code.py)
4. 在 Output Window 查看生成结果

输出格式：

```text
"\x48\x8B\x05\x11\x22\x33\x44" "xxx????"
```

其中：

- `byte string` 为字节序列
- `mask` 中的 `x` 表示该字节需要精确匹配
- `mask` 中的 `?` 表示该字节为通配符

脚本会优先对以下类型的操作数进行通配处理：

- immediate
- direct memory reference
- far / near address
- displacement
- phrase

如果没有先选中反汇编范围，脚本会提示：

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

- 目前 `find_func_refs.py` 通过修改源码中的变量来指定函数名，后续可以考虑改成弹窗输入或命令行式输入
- 目前脚本主要面向日常逆向分析中的快速辅助操作，优先保持简单直接

## Future Plans

- 持续补充更多 IDA Python 脚本
- 按用途分类整理脚本
- 在推送到 GitHub 前逐步补齐示例、说明和截图
