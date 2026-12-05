@echo off
rem ---------------------------------------------------------------------------
rem Regenerate embedded_py.h: embeds sigforge_core.py / sigforge.py into the DLL,
rem so the built SigForge64.dll is fully standalone (no .py file needed at runtime).
rem
rem Visual Studio calls this before every build (PreBuildEvent). You can also run
rem it by hand after editing the Python sources.
rem
rem If Python is missing but embedded_py.h already exists, the old header is
rem reused instead of failing the build.
rem ---------------------------------------------------------------------------
setlocal
cd /d "%~dp0"

set "PY="
where py >nul 2>nul && set "PY=py -3"
if not defined PY (
    where python >nul 2>nul && set "PY=python"
)
if not defined PY (
    if exist "E:\IDA\IDA Professional_9.1\python311\python.exe" (
        set "PY=E:\IDA\IDA Professional_9.1\python311\python.exe"
    )
)

if not defined PY goto no_python

%PY% "%~dp0mkembed.py" --header "%~dp0embedded_py.h"
if errorlevel 1 (
    echo [x] failed to generate embedded_py.h
    exit /b 1
)
exit /b 0

:no_python
if exist "%~dp0embedded_py.h" (
    echo [i] Python not found, reusing existing embedded_py.h
    exit /b 0
)
echo [x] Python not found and embedded_py.h is missing.
echo     Install Python 3, or run: python ida_sigcode\mkembed.py --header ida_sigcode\embedded_py.h
exit /b 1
