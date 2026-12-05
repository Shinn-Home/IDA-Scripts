// SigForge 原生外壳 —— 让插件变成一个可直接丢进 IDA plugins 目录的 DLL。
//
// 这个 DLL 本身不含界面代码，它只做三件事：
//   1. 按 IDA 9.x 的约定导出 plugin_t PLUGIN，让 IDA 启动时自动识别；
//   2. 找到 IDAPython 已经加载的解释器（python3xx.dll），把编进 DLL 的
//      sigforge_core.py / sigforge.py 作为模块执行（默认不落地任何 .py）；
//   3. 把 IDA 的 init/run/term 转发到 Python 端的
//      native_init / native_run / native_term。
//
// 界面仍是 PyQt5（IDA 自带），因此行为与原来的 .py 插件完全一致，
// 但安装/升级只需要替换这一个 SigForge64.dll。
//
// 升级方式：
//   * 正式升级：改 .py → VS 重新编译 → 覆盖 DLL（版本号见 kBuildTag）。
//   * 临时热替换（可选）：把 sigforge_core.py + sigforge.py 放进
//     <DLL 目录>\SigForge\ 或环境变量 SIGFORGE_SCRIPT_DIR 指向的目录，
//     插件会优先加载磁盘版本，不用重新编译。

#include <ida.hpp>
#include <idp.hpp>
#include <loader.hpp>
#include <kernwin.hpp>

#include <windows.h>
#include <tlhelp32.h>
#include <string.h>

#include <string>

// 由 ida_sigcode/mkembed.py 生成：kSigForgeCoreBytes / kSigForgePyBytes，
// 两份脚本以十六进制字节数组内嵌，运行时还原成 UTF-8 源码。
#include "embedded_py.h"

// ---------------------------------------------------------------------------
// 版本信息
// ---------------------------------------------------------------------------

#define SIGFORGE_VERSION "1.1.0"

//: 版本 + 构建时间，日志里会打印，方便确认当前装的是哪一版。
static const char kBuildTag[] =
    "SigForge " SIGFORGE_VERSION " (built " __DATE__ " " __TIME__ ")";

// ---------------------------------------------------------------------------
// Python C API（全部通过 GetProcAddress 动态绑定，不绑定具体 Python 版本）
// ---------------------------------------------------------------------------

namespace py
{
struct _object;
typedef _object obj_t;

static const int file_input = 257; ///< Py_file_input
static const int eval_input = 258; ///< Py_eval_input

struct api_t
{
  bool ok = false;

  int (*is_initialized)() = nullptr;
  int (*gil_ensure)() = nullptr;
  void (*gil_release)(int) = nullptr;
  obj_t *(*module_new)(const char *) = nullptr;
  obj_t *(*module_get_dict)(obj_t *) = nullptr;
  obj_t *(*import_get_module_dict)() = nullptr;
  int (*dict_setitem_string)(obj_t *, const char *, obj_t *) = nullptr;
  obj_t *(*run_string)(const char *, int, obj_t *, obj_t *, obj_t *) = nullptr;
  obj_t *(*err_occurred)() = nullptr;
  void (*err_print)() = nullptr;
};

static api_t api;

//: 在已加载模块里找 "python3xx.dll"：IDAPython 启动后它一定在进程内。
static HMODULE find_python_module()
{
  HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE, GetCurrentProcessId());
  if (snap == INVALID_HANDLE_VALUE)
    return nullptr;

  HMODULE stable_abi = nullptr; // python3.dll（稳定 ABI 转发层）
  HMODULE concrete = nullptr;   // python311.dll / python312.dll ...

  MODULEENTRY32W me;
  me.dwSize = sizeof(me);
  if (Module32FirstW(snap, &me))
  {
    do
    {
      const wchar_t *name = me.szModule;
      const size_t len = wcslen(name);
      if (len < 10) // "python3.dll" 至少 10 个字符
        continue;
      if (_wcsicmp(name + len - 4, L".dll") != 0)
        continue;
      if (_wcsnicmp(name, L"python3", 7) != 0)
        continue;
      if (_wcsicmp(name, L"python3.dll") == 0)
      {
        if (stable_abi == nullptr)
          stable_abi = me.hModule;
      }
      else if (concrete == nullptr)
      {
        concrete = me.hModule;
      }
    } while (Module32NextW(snap, &me));
  }
  CloseHandle(snap);
  return concrete != nullptr ? concrete : stable_abi;
}

template <typename T>
static bool bind(HMODULE mod, const char *name, T *slot)
{
  *slot = reinterpret_cast<T>(reinterpret_cast<void *>(GetProcAddress(mod, name)));
  return *slot != nullptr;
}

static bool load()
{
  if (api.ok)
    return true;

  HMODULE mod = find_python_module();
  if (mod == nullptr)
    return false;

  bool all = true;
  all &= bind(mod, "Py_IsInitialized", &api.is_initialized);
  all &= bind(mod, "PyGILState_Ensure", &api.gil_ensure);
  all &= bind(mod, "PyGILState_Release", &api.gil_release);
  all &= bind(mod, "PyModule_New", &api.module_new);
  all &= bind(mod, "PyModule_GetDict", &api.module_get_dict);
  all &= bind(mod, "PyImport_GetModuleDict", &api.import_get_module_dict);
  all &= bind(mod, "PyDict_SetItemString", &api.dict_setitem_string);
  all &= bind(mod, "PyRun_StringFlags", &api.run_string);
  all &= bind(mod, "PyErr_Occurred", &api.err_occurred);
  all &= bind(mod, "PyErr_Print", &api.err_print);
  if (!all)
  {
    msg("[SigForge] python3*.dll 已加载，但缺少需要的 C API 导出\n");
    return false;
  }
  api.ok = true;
  return true;
}
} // namespace py

// ---------------------------------------------------------------------------
// 内嵌源码 + 可选的外部脚本覆盖
//
// 默认情况：DLL 里编进的副本就是唯一来源，plugins 目录只要这一个 DLL。
// 开发/热更新时：把 sigforge_core.py + sigforge.py 放进 <DLL 所在目录>\SigForge\，
// 或者用环境变量 SIGFORGE_SCRIPT_DIR 指一个目录，就会优先用磁盘上的版本，
// 不用重新编译。这既方便改逻辑，也不影响“默认单文件”的部署方式。
// ---------------------------------------------------------------------------

static std::string embedded_source(const unsigned char *bytes, size_t size)
{
  return std::string(reinterpret_cast<const char *>(bytes), size);
}

static std::string to_utf8(const wchar_t *text, size_t len)
{
  if (text == nullptr || len == 0)
    return std::string();
  int need = WideCharToMultiByte(CP_UTF8, 0, text, static_cast<int>(len),
                                 nullptr, 0, nullptr, nullptr);
  if (need <= 0)
    return std::string();
  std::string out(static_cast<size_t>(need), '\0');
  WideCharToMultiByte(CP_UTF8, 0, text, static_cast<int>(len), &out[0], need,
                      nullptr, nullptr);
  return out;
}

//: 本 DLL 所在目录（不带结尾反斜杠）。
static std::string self_dir()
{
  static std::string dir;
  if (!dir.empty())
    return dir;

  HMODULE self = nullptr;
  if (!GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS
                              | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
                          reinterpret_cast<LPCWSTR>(&self_dir), &self))
    return dir;

  wchar_t path[MAX_PATH] = {0};
  DWORD len = GetModuleFileNameW(self, path, MAX_PATH);
  if (len == 0)
    return dir;

  std::wstring wide(path, len);
  size_t slash = wide.find_last_of(L"\\/");
  if (slash != std::wstring::npos)
    wide.resize(slash);
  dir = to_utf8(wide.c_str(), wide.size());
  return dir;
}

//: 外部脚本目录：环境变量优先，其次 <DLL 目录>\SigForge。
static std::string script_override_dir()
{
  DWORD need = GetEnvironmentVariableW(L"SIGFORGE_SCRIPT_DIR", nullptr, 0);
  if (need > 1)
  {
    std::wstring buf(need, L'\0');
    DWORD got = GetEnvironmentVariableW(L"SIGFORGE_SCRIPT_DIR", &buf[0], need);
    if (got > 0 && got < need)
    {
      buf.resize(got);
      return to_utf8(buf.c_str(), buf.size());
    }
  }

  std::string base = self_dir();
  if (base.empty())
    return std::string();
  return base + "\\SigForge";
}

static bool read_text_file(const std::string &path, std::string &out)
{
  HANDLE file = CreateFileA(path.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr,
                            OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
  if (file == INVALID_HANDLE_VALUE)
    return false;

  LARGE_INTEGER size{};
  bool ok = GetFileSizeEx(file, &size) != 0 && size.QuadPart > 0
            && size.QuadPart < (16 << 20);
  if (ok)
  {
    std::string data(static_cast<size_t>(size.QuadPart), '\0');
    DWORD read = 0;
    ok = ReadFile(file, &data[0], static_cast<DWORD>(data.size()), &read, nullptr)
         != 0;
    if (ok)
    {
      data.resize(read);
      // 去掉 UTF-8 BOM
      if (data.size() >= 3 && static_cast<unsigned char>(data[0]) == 0xEF
          && static_cast<unsigned char>(data[1]) == 0xBB
          && static_cast<unsigned char>(data[2]) == 0xBF)
        data.erase(0, 3);
      out.swap(data);
    }
  }
  CloseHandle(file);
  return ok;
}

//: 生成 "__file__ = '...'" 前奏，路径里的反斜杠/引号会被转义。
static std::string file_prelude(const std::string &path)
{
  std::string escaped;
  for (char ch : path)
  {
    if (ch == '\\' || ch == '\'' || ch == '"')
      escaped += '\\';
    escaped += ch;
  }
  return "__file__ = '" + escaped + "'\n";
}

// ---------------------------------------------------------------------------
// 把脚本装进解释器
// ---------------------------------------------------------------------------

static py::obj_t *g_plugin_dict = nullptr; ///< sigforge 模块的 globals
static bool g_python_ready = false;
static bool g_ui_hooked = false;
static bool g_failed_once = false;
static bool g_from_disk = false; ///< true 表示用的是外部覆盖的脚本

//: 内嵌模式下给 sigforge.py 一个不存在的 __file__，避免把当前工作目录
//: 塞进 sys.path。
static const char kEmbeddedPrelude[] = "__file__ = '<sigforge>/sigforge.py'\n";

static bool report_python_error(const char *what)
{
  if (py::api.err_occurred() == nullptr)
    return false;
  msg("[SigForge] %s 失败，Python 异常如下：\n", what);
  py::api.err_print();
  return true;
}

//: 在给定 globals 里执行一段源码，出错则打印异常。
static bool run_source(py::obj_t *globals, const char *src, int mode,
                       const char *what)
{
  py::obj_t *ret = py::api.run_string(src, mode, globals, globals, nullptr);
  if (ret == nullptr)
  {
    report_python_error(what);
    return false;
  }
  return true;
}

//: 以独立模块的方式执行一段源码，并登记到 sys.modules。
static py::obj_t *exec_as_module(const char *mod_name, const std::string &body,
                                 const char *prelude)
{
  py::obj_t *sys_modules = py::api.import_get_module_dict();
  if (sys_modules == nullptr)
  {
    msg("[SigForge] 取不到 sys.modules\n");
    return nullptr;
  }

  py::obj_t *mod = py::api.module_new(mod_name);
  if (mod == nullptr)
  {
    report_python_error(mod_name);
    return nullptr;
  }
  py::obj_t *globals = py::api.module_get_dict(mod);
  if (globals == nullptr)
  {
    report_python_error(mod_name);
    return nullptr;
  }
  // 先登记：sigforge 里 import sigforge_core 就能直接命中这个模块
  py::api.dict_setitem_string(sys_modules, mod_name, mod);

  if (prelude != nullptr
      && !run_source(globals, prelude, py::file_input, mod_name))
    return nullptr;

  if (!run_source(globals, body.c_str(), py::file_input, mod_name))
    return nullptr;

  return globals;
}

//: 选择脚本来源：外部覆盖目录优先，其次 DLL 内嵌副本。
static void load_sources(std::string &core_src, std::string &plugin_src,
                         std::string &core_prelude, std::string &plugin_prelude)
{
  const std::string dir = script_override_dir();
  const DWORD attrs = dir.empty() ? INVALID_FILE_ATTRIBUTES
                                  : GetFileAttributesA(dir.c_str());
  const bool dir_exists = attrs != INVALID_FILE_ATTRIBUTES
                          && (attrs & FILE_ATTRIBUTE_DIRECTORY) != 0;
  if (dir_exists)
  {
    const std::string core_path = dir + "\\sigforge_core.py";
    const std::string plugin_path = dir + "\\sigforge.py";
    std::string core_file;
    std::string plugin_file;
    if (read_text_file(core_path, core_file)
        && read_text_file(plugin_path, plugin_file))
    {
      core_src.swap(core_file);
      plugin_src.swap(plugin_file);
      core_prelude = file_prelude(core_path);
      plugin_prelude = file_prelude(plugin_path);
      g_from_disk = true;
      msg("[SigForge] 使用外部脚本: %s\n", dir.c_str());
      return;
    }
    msg("[SigForge] %s 里没有成对的 sigforge_core.py + sigforge.py，"
        "改用 DLL 内嵌副本\n", dir.c_str());
  }

  core_src = embedded_source(kSigForgeCoreBytes, sizeof(kSigForgeCoreBytes));
  plugin_src = embedded_source(kSigForgePyBytes, sizeof(kSigForgePyBytes));
  core_prelude = kEmbeddedPrelude;
  plugin_prelude = kEmbeddedPrelude;
  g_from_disk = false;
}

//: 首次调用时把两个脚本装进解释器，并执行 Python 侧的初始化。
static bool python_start()
{
  if (g_python_ready)
    return true;
  if (!py::load())
    return false;
  if (!py::api.is_initialized())
    return false;

  std::string core_src;
  std::string plugin_src;
  std::string core_prelude;
  std::string plugin_prelude;
  load_sources(core_src, plugin_src, core_prelude, plugin_prelude);

  int gil = py::api.gil_ensure();

  bool ok = false;
  if (exec_as_module("sigforge_core", core_src, core_prelude.c_str()) != nullptr)
  {
    py::obj_t *globals = exec_as_module("sigforge", plugin_src,
                                        plugin_prelude.c_str());
    if (globals != nullptr
        && run_source(globals, "native_init()", py::eval_input, "native_init"))
    {
      g_plugin_dict = globals;
      ok = true;
    }
  }

  py::api.gil_release(gil);

  if (ok)
  {
    g_python_ready = true;
    msg("[SigForge] %s 已就绪（脚本来源：%s）\n", kBuildTag,
        g_from_disk ? "外部覆盖目录" : "DLL 内嵌");
  }
  else if (!g_failed_once)
  {
    g_failed_once = true;
    msg("[SigForge] 脚本初始化失败；请确认 IDAPython 可用\n");
  }
  return ok;
}

//: 转发一次调用给 Python。
static bool python_call(const char *expr)
{
  if (!g_python_ready || g_plugin_dict == nullptr)
    return false;
  int gil = py::api.gil_ensure();
  bool ok = run_source(g_plugin_dict, expr, py::eval_input, expr);
  py::api.gil_release(gil);
  return ok;
}

// ---------------------------------------------------------------------------
// IDA 侧：插件描述与生命周期
// ---------------------------------------------------------------------------

//: IDA 走完界面初始化后才注册动作；界面没就绪时先等通知。
static ssize_t idaapi ui_callback(void *, int notification_code, va_list)
{
  if (g_python_ready)
    return 0;
  switch (notification_code)
  {
    case ui_ready_to_run:
    case ui_finish_populating_widget_popup:
    case ui_preprocess_action:
      python_start();
      break;
    default:
      break;
  }
  return 0;
}

static plugmod_t *idaapi sigforge_init()
{
  static bool announced = false;
  if (!announced)
  {
    announced = true;
    msg("[SigForge] %s 已加载\n", kBuildTag);
  }
  if (!g_ui_hooked)
    g_ui_hooked = hook_to_notification_point(HT_UI, ui_callback, nullptr);
  // 插件可能在 IDAPython 之后加载（热重载等情况），能起就直接起。
  python_start();
  return PLUGIN_KEEP;
}

static bool idaapi sigforge_run(size_t)
{
  return python_call("native_run()");
}

static void idaapi sigforge_term()
{
  if (g_ui_hooked)
  {
    unhook_from_notification_point(HT_UI, ui_callback, nullptr);
    g_ui_hooked = false;
  }
  python_call("native_term()");
  g_plugin_dict = nullptr;
  g_python_ready = false;
}

// IDA 9.x 的插件入口是导出名为 "PLUGIN" 的数据符号。
plugin_t PLUGIN = {
  IDP_INTERFACE_VERSION,
  0,               // flags
  sigforge_init,   // init
  sigforge_term,   // term
  sigforge_run,    // run
  "特征码提取 / 人工校准 / 一键导出",
  "在反汇编视图选中多行后运行：打开 SigForge 窗口，"
  "审核并修改每行特征码，再一键复制或导出 C 数组。"
  "支持指令模式与字符串模式（提取字符串字面量字节）。",
  "SigForge",      // wanted_name
  "Ctrl-Alt-S",    // wanted_hotkey
};

// ---------------------------------------------------------------------------
// 自检导出：供构建脚本在 IDA 里验证内嵌 Python 能否跑通
//   ctypes.WinDLL(r"...\plugins\SigForge64.dll").sigforge_selftest()
// ---------------------------------------------------------------------------

extern "C" __declspec(dllexport) int sigforge_selftest()
{
  return python_start() ? 1 : 0;
}

extern "C" __declspec(dllexport) const char *sigforge_build_tag()
{
  return kBuildTag;
}
