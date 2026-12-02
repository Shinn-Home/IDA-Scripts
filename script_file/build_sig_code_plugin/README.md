# SigForge — IDA 特征码工作台

把原来的两步工作流（`1.sig_code_ex.py` 提取 → 手工改 AOB → `2.sig_to_c.py` 转 C 数组）
合并成一个 IDA 插件窗口：**选中反汇编行 → 提取 → 人工审核/修改 → 一键复制或导出**。

原来两个脚本保持原样未改动，仍可继续单独使用。

## 文件

| 文件 | 作用 |
| --- | --- |
| `sigforge.py` | IDA 插件主体（窗口 UI + 插件注册 + 右键动作） |
| `sigforge_core.py` | 提取与格式化的纯逻辑（可脱离 IDA 测试） |
| `install.py` | 安装 / 卸载到 IDA 的 plugins 目录 |
| `test_sigforge_core.py` | 核心逻辑自检，含与 `2.sig_to_c.py` 的逐字符一致性验证 |

## 安装

用 IDA 自带的 Python 运行安装脚本（无需系统 Python）：

```bat
"D:\Tools\IDA Professional 9.1A\IDA Professional 9.1\python311\python.exe" install.py
```

安装脚本会把：

- `sigforge.py` 复制到 `…\IDA Professional 9.1\plugins\`
- `sigforge_core.py` 复制到 `…\IDA Professional 9.1\plugins\sigforge_lib\`
  （放子目录是为了避免 IDA 把核心模块当成插件扫描、启动时刷一条
  `undefined function PLUGIN_ENTRY` 的提示）

**装完重启 IDA**。如果 IDA 不在默认路径，用 `--ida "你的 IDA 目录"` 或设环境变量 `IDA_DIR`。

其他用法：

```bat
python.exe install.py --link     :: 硬链接（同在 D 盘时改源码免重复安装）
python.exe install.py --remove   :: 卸载
```

## 使用

1. 在反汇编视图里选中若干行（鼠标拖选 / Shift 选，形成标记区间）。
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
   | 原始机器码 | 指令原本的字节 |
   | 特征码（双击编辑） | 提取出的 AOB，可手工改 |
   | 汇编 | 反汇编文本 |

4. 双击「特征码」列编辑，`Enter` 或点其他单元格提交；提交后预览和统计实时刷新。
5. 底部预览即最终 C 数组；点右下按钮导出：
   - `复制 C 数组`：与 `2.sig_to_c.py` 输出完全一致的格式
   - `复制 AOB`：`48 8B ?? 05` 形式
   - `复制 bytes+mask`：`"\x48\x8B\x00" "xx?"` 形式（通配位置保留原始字节值）
   - `复制汇编清单`：与 `1.sig_code_ex.py` 同款版式，可直接喂给旧的 `2.sig_to_c.py`
   - `导出到文件…`：默认存到被分析文件所在目录

### 行右键菜单

- 本行全部通配 (??) / 还原本行自动特征码 / 本行保留全部原始字节
- 复制本行特征码 / 从剪贴板粘贴特征码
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

## 导出样例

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
- 这些设置在关窗时写入 `%APPDATA%\SigForge\config.json`，下次沿用。

## 提取规则

与 `1.sig_code_ex.py` 完全一致：对有 `offb`/`offo` 偏移的操作数
（立即数、直接内存引用、远/近地址、位移、寄存器间接寻址），从该偏移开始
到指令结束的字节全部记为通配。更精细的取舍就双击手工改。

## 自检

```bat
python311\python.exe -I test_sigforge_core.py
```

覆盖编辑语法解析、AOB / bytes+mask / 清单格式、无效行拦截，以及与
`2.sig_to_c.py` 输出的逐字符一致性。

## 常见问题

- **装完没出现**：IDA 只在启动时扫描 plugins 目录，必须重启 IDA。
- **快捷键冲突**：`sigforge.py` 顶部 `wanted_hotkey = "Ctrl-Alt-S"` 可改，
  或删成空字符串后到 `Options > Shortcuts` 自己分配。
- **改了插件源码**：重新跑一次 `install.py` 再重启 IDA（`--link` 模式可省掉复制）。
- **窗口变回标签页**：窗口是走 `plgform_show` + `WOPN_DP_FLOATING` 创建的独立浮窗；
  首次创建自动给 1180×720 并居中，之后按你调整的大小/位置弹出。
- **选区太大**：单次最多 20000 条指令，超出会提示缩小选区。
- **剪贴板**：Windows 下用 Win32 API 写入（IDA 里的 Qt 剪贴板连续写入会丢所有权，
  已实测规避），非 Windows 回退 Qt。
