# SigForge — IDA 特征码工作台

把原来的两步工作流（`1.sig_code_ex.py` 提取 → 手工改 AOB → `2.sig_to_c.py` 转 C 数组）
合并成一个 IDA 插件窗口：**选中反汇编行 → 提取 → 人工审核/修改 → 一键复制或导出**。

插件以 **单个 `SigForge64.dll`** 的形式发布：丢进 IDA 的 `plugins` 目录就能被自动
识别；以后升级就是替换这一个 DLL，不需要命令行、不需要安装脚本、不需要额外的 .py 文件。

支持两种提取模式：

- **指令模式**：提取选中指令的机器码，自动通配立即数/位移/跳转目标（原有功能）。
- **字符串模式**：提取字符串字面量本身的字节（ASCII/UTF-8 或 UTF-16），
  选区既可以是字符串数据行，也可以是引用字符串的指令（如 `lea rcx, aHello`）。

原来两个脚本保持原样未改动，仍可继续单独使用。

---

## 一、安装：复制一个 DLL 就行

**编译产物只有一个文件：`ida_sigcode\dist\SigForge64.dll`。** 不需要配套的 .py、
不需要配置文件、不需要注册任何东西。

1. 用 VS 编译一次（见下一节），或直接使用仓库里已编译好的
   `ida_sigcode\dist\SigForge64.dll`；
2. 把 **`SigForge64.dll`** 复制到：

   ```
   <IDA 安装目录>\plugins\
   ```

   本机就是 `E:\IDA\IDA Professional_9.1\plugins\`；
3. **重启 IDA**（IDA 只在启动时扫描 `plugins` 目录）。

装完在 `Edit > Plugins > SigForge`（快捷键 `Ctrl-Alt-S`）以及反汇编视图右键菜单里都能找到。

**升级 = 用新的 `SigForge64.dll` 覆盖旧的，再重启 IDA。** 没有其他文件要同步。

> 为什么一个 DLL 就够了：DLL 按 IDA 9.x 的约定导出 `plugin_t PLUGIN`（插件入口），
> 两份 Python 源码在编译时被编进 DLL 的 `.rdata`；插件加载时它把这两段源码注册成
> 模块，交给 IDA 自带的 IDAPython 执行，界面依旧是 PyQt5。
> 也就是说：外壳是原生 DLL，逻辑和窗口还是原来那套 Python 代码，
> 但**运行时完全不读磁盘上的 .py**。

### 卸载

删掉 `plugins\SigForge64.dll`，重启 IDA 即可。

（早期版本用 `install.py` 复制 DLL / 清理旧 .py，现在插件只剩一个 DLL，
安装就是一次文件复制，脚本已移除。）

### 升级与版本：内嵌会不会以后升不动？

不会。内嵌的只是**编译时的快照**，升级路径和普通原生插件一样，并且多给了一条
“免编译热替换”的路子。三种情况分开看：

| 场景 | 做法 | 是否需要重新编译 |
| --- | --- | --- |
| 改特征码提取逻辑/界面 | 改 `ida_sigcode\sigforge.py` / `ida_sigcode\sigforge_core.py` → VS 重新生成 → 覆盖 DLL → 重启 IDA | 需要 |
| 只想临时验证一版脚本 | 建 `plugins\SigForge\` 放这两个 .py（或用环境变量 `SIGFORGE_SCRIPT_DIR` 指目录），插件会优先加载磁盘版本 | 不需要 |
| IDA 大版本升级（9.2/10…） | 换对应版本的 SDK，重新编译 DLL（`plugin_t` ABI 由 IDA 版本决定，任何原生插件都一样） | 需要 |

几个要点：

- **怎么确认装的是哪一版**：每次启动 IDA，输出窗口会打印
  `[SigForge] SigForge 1.1.0 (built Dec  5 2026 13:09:23) 已加载`，
  并注明脚本来源是 `DLL 内嵌` 还是 `外部覆盖目录`；`SigForge64.dll!sigforge_build_tag()`
  也返回同一串版本信息。改版本号就在 `ida_sigcode\plugin.cpp` 的 `SIGFORGE_VERSION`。
- **覆盖 DLL 前要先退出 IDA**：DLL 被 IDA 加载后会一直被占用，运行中覆盖会报
  “文件正在使用”。
- **热替换目录是可选的**：没有 `plugins\SigForge\` 时就只用 DLL，行为和“单文件插件”
  完全一致；有它时日志会明确写出“使用外部脚本”，不会悄悄改变来源。
- **Python 侧兼容性**：DLL 是动态找 `python3*.dll`（PyGILState / PyRun_String 这些
  稳定 ABI），所以 IDA 换 Python 3.10–3.13 不需要重编；只有 IDA 自身大版本升级才需要。

> 补充一句术语：脚本不是以 Windows“资源（.rsrc）”形式塞进去的，而是
> `const unsigned char[]` 编译进 `.rdata`；DLL 的依赖表里只有 `ida.dll` 和
> `KERNEL32.dll`，没有任何“运行时去读某个文件”的代码路径。

---

## 二、用 Visual Studio 编译

### 前提

| 需要 | 说明 |
| --- | --- |
| Visual Studio 2022 | 安装“使用 C++ 的桌面开发”工作负载（含 v143 工具集） |
| IDA 9.1 的 SDK | `https://github.com/HexRaysSA/ida-sdk` 的 `v9.1.0-release` 分支，目录里要有 `src\include\ida.hpp` |
| Python 3（可选） | 仅用于编译前自动把 `.py` 内嵌进头文件；没有也能编译（沿用已生成的头文件） |

本机 SDK 放在 `E:\2026_DrvProject\tools\ida-sdk-9.1`，工程已默认指向它。

### 步骤

1. 双击 **`ida_sigcode\SigForge.sln`** 用 VS 打开；
2. 顶部配置选 **Release | x64**；
3. `Ctrl+Shift+B` 生成解决方案；
4. 产物：**`ida_sigcode\dist\SigForge64.dll`**（Debug 配置输出到
   `ida_sigcode\dist\debug\`，不会覆盖它）；中间文件在 `ida_sigcode\build\`。

### SDK 路径怎么改

按以下顺序生效（改一处即可）：

1. 环境变量 `IDASDK`；
2. `ida_sigcode\SigForge.props` 里列出的常见路径（存在就自动选用）；
3. VS 里改：项目属性 → 用户宏 → `IDASDK`。

路径不对时编译会直接报错并提示“找不到 IDASDK”，不会出现莫名其妙的链接错误。

### 改了 .py 之后

窗口和逻辑都在 `ida_sigcode\sigforge.py` / `ida_sigcode\sigforge_core.py` 里，
改完重新生成即可 —— VS 每次编译前会自动执行 `ida_sigcode\gen_embedded.bat`，
把两份脚本重新内嵌成 `ida_sigcode\embedded_py.h`（内容没变化时不会改写文件，
因此不会每次全量重编）。该脚本优先用 `py -3` / `python`，找不到时退回 IDA
自带的 `python311\python.exe`。

也可以手工刷新：

```bat
ida_sigcode\gen_embedded.bat
```

---

## 三、目录结构

```
build_sig_code_plugin/
├─ ida_sigcode/                 ← 整个工程（源码 + VS 工程 + 编译输出）都在这里
│  ├─ SigForge.sln              解决方案（Release|x64、Debug|x64）
│  ├─ SigForge.vcxproj          工程：编译 plugin.cpp
│  ├─ SigForge.vcxproj.filters  源文件分组
│  ├─ SigForge.props            公共属性表：IDASDK 路径、SDK 存在性检查
│  ├─ plugin.cpp                DLL 外壳：导出 PLUGIN，转发 init/run/term 给 Python
│  ├─ sigforge.py               IDA 插件主体（窗口 UI + 插件注册 + 右键动作）
│  ├─ sigforge_core.py          提取与格式化的纯逻辑
│  ├─ embedded_py.h             生成物：上面两个 .py 的字节数组（已提交，编译前自动刷新）
│  ├─ mkembed.py                生成 embedded_py.h
│  ├─ gen_embedded.bat          预生成事件调用的批处理
│  ├─ build/                    VS 中间目录（可随时删）
│  └─ dist/                     ★ 编译输出
│     ├─ SigForge64.dll         ← 复制到 IDA\plugins 就是安装/升级
│     └─ debug/                 只有编译 Debug 配置时才有
├─ README.md
└─ .gitignore
```

工程里只有两个 Python 源文件（`sigforge.py` / `sigforge_core.py`）和两个构建脚本
（`mkembed.py` / `gen_embedded.bat`），没有测试或自检类脚手架。

`sigforge.py` / `sigforge_core.py` 是工程的**子资源**：编译时被 `mkembed.py`
内嵌进 DLL，运行时不落地、也不需要随插件分发；`plugins\` 目录里除
`SigForge64.dll` 之外不需要存在任何 .py。

`ida_sigcode\build\` 是 VS 的中间目录，可以随时删；`ida_sigcode\dist\debug\`
只有编译 Debug 配置时才会产生，Release 产物固定是 `ida_sigcode\dist\SigForge64.dll`。

---

## 四、界面与用法

1. 在反汇编视图里选中若干行（鼠标拖选 / Shift 选，形成标记区间）。
   窗口左上角的「模式」下拉框决定提取方式：
   - **指令模式**（默认）：按指令字节提取。
   - **字符串模式**：选区中的字符串数据行，或选中指令所引用的字符串字面量。
     旁边的「字符串含结尾 00」勾选后，结尾 NUL（UTF-16 为 `00 00`）也计入特征码。
2. 三种入口任选：
   - `Edit > Plugins > SigForge`
   - 快捷键 `Ctrl-Alt-S`
   - 反汇编视图右键 → **提取 / 校准特征码 (SigForge)**
3. 弹出独立的 SigForge 浮窗，表格每行一条指令：

   | 列 | 说明 |
   | --- | --- |
   | 启用 | 取消勾选后该行不参与导出（用来丢弃不稳定的指令） |
   | # | 序号（右键菜单和无效行提示都用它） |
   | 地址 | 指令地址 |
   | 原始机器码 | 指令原本的字节（双击可打开只读编辑器，拖选局部字节后 `Ctrl+C`） |
   | 特征码（双击编辑） | 提取出的 AOB，可手工改 |
   | 汇编 | 反汇编文本（双击同样可打开只读编辑器，拖选局部文本后 `Ctrl+C`） |

4. 双击「特征码」列编辑，`Enter` 或点其他单元格提交；提交后预览和统计实时刷新。
   校准时常需要从「原始机器码 / 汇编」列取几个字节：双击该单元格会打开**只读**
   编辑器，可用光标拖选其中一部分文本后 `Ctrl+C` 复制（不会改动原数据）；
   选中单元格时直接按 `Ctrl+C` 则复制整格文本。
5. 底部预览即最终 C 数组；点右下按钮导出：
   - `复制 C 数组`：与 `2.sig_to_c.py` 输出完全一致的格式
   - `复制 AOB`：`48 8B ?? 05` 形式
   - `复制 bytes+mask`：`"\x48\x8B\x00" "xx?"` 形式（通配位置保留原始字节值）
   - `复制汇编清单`：与 `1.sig_code_ex.py` 同款版式，可直接喂给旧的 `2.sig_to_c.py`
   - `导出到文件…`：默认存到被分析文件所在目录

### 提取模式

**指令模式**：选中范围逐条解码，表格每行一条指令，规则见下文「提取规则」。

**字符串模式**：表格每行一个字符串（地址列是字符串地址，原始机器码是它的字节，
汇编列直接显示字符串内容，不带地址、编码名和引号）。收集顺序：

1. 选中范围内的字符串数据项（一次选中多行字符串会得到多行）；
2. 若选区是代码，再收集指令操作数引用的字符串字面量
   （`lea/mov/push offset`、直接内存引用等，按第一次出现的顺序，自动去重）；
3. 以上都没有且选区不是代码时，把选中的原始字节当作一个 C 字符串。

编码识别：优先用 IDA 的字符串长度信息区分 8 位/16 位；中文等无零字节间隔的
UTF-16 也能按 `00 00` 结尾正确识别，无法判断时按 UTF-16LE 处理。字符串内容
超过 4096 字节时截断，可在表格里继续手工改。

> 字符串模式下若一次提取了多条字符串，导出会把启用行的字节**拼接**成同一条
> 特征码。导出前请只勾选需要的那一行（或用行右键「复制本行特征码」）。

字符串模式的 C 注释只写字符串内容，不带地址、编码名和引号：

```c
/*
hideout.run_hidden
[ 68 69 64 65 6F 75 74 2E 72 75 6E 5F 68 69 64 64 65 6E ]
*/
static unsigned char table[] = {
    0x68, 0x69, 0x64, 0x65, 0x6F, 0x75, 0x74, 0x2E, 0x72, 0x75, 0x6E, 0x5F, 0x68, 0x69, 0x64, 0x64,
    0x65, 0x6E
};
```

### 行右键菜单

- 本行全部通配 (??) / 还原本行自动特征码 / 本行保留全部原始字节
- 复制本行特征码 / 复制本行原始机器码 / 复制本行汇编 / 从剪贴板粘贴特征码
- 启用 / 取消启用本行

### 特征码编辑语法

以下都接受：

```
48 8B ?? 05
48,8B,??,05          （逗号/分号/竖线分隔）
0x48 0x8B 0x?? 0x05
\x48\x8B\x00\x05     （C 转义写法，粘 bytes+mask 那串也能直接贴）
```

通配记号：`??`、`?`、`--`、`**`、`*`、`.`。

### 状态提示

- 手改过的行：特征码单元格**浅黄底**；点「还原全部修改」可清空。
- 无效行：**红底**（解析失败或字节数和指令长度不符）；存在无效行时导出会被拦截，
  提示里给出第几行、哪个地址。
- 底部统计：启用行数 / 总行数 / 字节数 / 通配处数。
- 你改过特征码后又换了选区或点「重新提取」，会先弹窗确认，不会静默丢修改。

## 五、导出样例

```c
/*
140001010 - sub     rsp, 28h
140001014 - mov     eax, 5A4Dh
[ 48 83 EC 91 B8 91 91 91 91 ... ]
*/
static unsigned char table[] = {
    0x48, 0x83, 0xEC, 0x91, 0xB8, ...
};
```

- **通配字节**（默认 `91`）：C 数组里 `??` 的占位值，可改成别的。
- **数组名**（默认 `table`）、**每行字节**（默认 16）、**C 注释含地址/汇编** 都可调。
- 这些设置（含提取模式与「字符串含结尾 00」）在关窗时写入
  `%APPDATA%\SigForge\config.json`，下次沿用。

## 六、提取规则

指令模式与 `1.sig_code_ex.py` 完全一致：对有 `offb`/`offo` 偏移的操作数
（立即数、直接内存引用、远/近地址、位移、寄存器间接寻址），从该偏移开始
到指令结束的字节全部记为通配。更精细的取舍就双击手工改。

字符串模式不产生通配：特征码就是字符串本身的编码字节，可勾选是否包含结尾
NUL。需要放宽的位置（例如可变字符）再双击改成 `??`。

---

## 七、验证装好了没

不需要额外的自检脚本，两个办法：

1. **看日志**：启动 IDA，输出窗口应出现
   ```
   [SigForge] SigForge 1.1.0 (built <编译时间>) 已加载
   [SigForge] SigForge 1.1.0 (...) 已就绪（脚本来源：DLL 内嵌）
   ```
   第二行只在 Python 侧初始化成功时打印；没有第二行说明 IDAPython 有问题。

2. **在 IDA 的 Python 控制台里直接问 DLL 要版本**：
   ```python
   import ctypes, os, ida_kernwin
   dll = os.path.join(os.path.dirname(os.path.dirname(ida_kernwin.__file__)),
                      "plugins", "SigForge64.dll")
   lib = ctypes.WinDLL(dll)
   lib.sigforge_build_tag.restype = ctypes.c_char_p
   print(lib.sigforge_build_tag())      # 能打印出版本串 = DLL 已加载且可调用
   print(lib.sigforge_selftest())       # 1 = 内嵌脚本执行成功、动作已注册
   ```

---

## 八、常见问题

- **DLL 放进去没出现**：IDA 只在启动时扫描 `plugins` 目录，必须重启 IDA；
  另外确认放的是 64 位 DLL（IDA 9.x 只有 64 位版本），且文件名保持 `SigForge64.dll`。
- **菜单项在，但窗口不出来**：需要 IDAPython 可用（IDA 自带，确保没被设置关掉）。
  日志里会有 `[SigForge]` 开头的提示。
- **右键菜单没有这一项**：该动作只挂在反汇编视图（`BWN_DISASM`）上。
- **和旧的 .py 版同时存在**：两者会抢同一个动作 ID（`sigforge:extract`）。
  请手动把 `plugins\sigforge.py` / `plugins\sigforge_core.py` 删掉或改名成 `.bak`。
- **快捷键冲突**：`Ctrl-Alt-S` 由 `ida_sigcode\plugin.cpp` 里的 `wanted_hotkey` 决定
  （DLL 版不再读 `sigforge.py` 里的同名变量），要改就改 `plugin.cpp` 后重新编译；
  也可以到 `Options > Shortcuts` 里另分配。
- **改了插件却像没生效**：先确认 `ida_sigcode\embedded_py.h` 的时间戳跟着变了
  （也就是编译前的预生成事件确实跑了），再重启 IDA —— DLL 是被 IDA 加载进进程的，
  不会热更新。
- **窗口变回标签页**：窗口是走 `plgform_show` + `WOPN_DP_FLOATING` 创建的独立浮窗；
  首次创建自动给 1180×720 并居中，之后按你调整的大小/位置弹出。
- **选区太大**：单次最多 20000 条指令，超出会提示缩小选区。
- **剪贴板**：Windows 下用 Win32 API 写入（IDA 里的 Qt 剪贴板连续写入会丢所有权，
  已实测规避），非 Windows 回退 Qt。
