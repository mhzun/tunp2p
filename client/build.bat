@echo off
setlocal enabledelayedexpansion
rem TunP2P client packaging script (single exe, bundled Go core + web UI).
rem Prerequisite: pip install -r requirements.txt ; pip install pyinstaller
rem Usage:
rem   build.bat            - requires tunp2p-core.exe (built or dropped next to this script)
rem   build.bat --no-core  - client only; put tunp2p-core.exe next to dist\TunP2P.exe later
rem Keep this file ASCII-only: cmd.exe misparses UTF-8 batch files under some code pages.

cd /d "%~dp0"
set "APP_NAME=TunP2P"
set "CORE_EXE=tunp2p-core.exe"
set "NO_CORE=0"
if /i "%~1"=="--no-core" set "NO_CORE=1"

echo [1/5] Checking PyInstaller
python -c "import PyInstaller" 2>nul
if errorlevel 1 (
  echo PyInstaller is not installed. Run: pip install pyinstaller
  exit /b 1
)

echo [2/5] Checking core binary %CORE_EXE%
set "CORE_ARGS="
if exist "%CORE_EXE%" (
  set "CORE_ARGS=--add-binary "%CORE_EXE%;.""
  goto assets_ok
)
if exist "tunp2p-core\%CORE_EXE%" (
  copy /y "tunp2p-core\%CORE_EXE%" ".\%CORE_EXE%" >nul
  echo Copied %CORE_EXE% from tunp2p-core\
  set "CORE_ARGS=--add-binary "%CORE_EXE%;.""
  goto assets_ok
)

if "%NO_CORE%"=="1" goto skip_core

rem Locate a Go toolchain: PATH first, then the project-local tools\go\bin.
set "GO_CMD="
where go >nul 2>nul
if not errorlevel 1 set "GO_CMD=go"
if not defined GO_CMD if exist "tools\go\bin\go.exe" set "GO_CMD=%cd%\tools\go\bin\go.exe"

if not defined GO_CMD goto core_missing
if not exist "tunp2p-core\cmd\tunp2p-core\main.go" (
  echo The core module has no main package yet: tunp2p-core\cmd\tunp2p-core\main.go
  echo Nothing to build, so the client cannot bundle a core.
  goto core_missing
)
echo Building the core with !GO_CMD! ...
pushd tunp2p-core
"!GO_CMD!" build -o "..\%CORE_EXE%" ./cmd/tunp2p-core
set "GO_RC=!errorlevel!"
popd
if not "!GO_RC!"=="0" (
  echo Core build failed. Place a prebuilt %CORE_EXE% next to this script and retry,
  echo or run "build.bat --no-core" to package the client alone.
  exit /b 1
)
set "CORE_ARGS=--add-binary "%CORE_EXE%;.""
goto assets_ok

:skip_core
echo WARNING: packaging without %CORE_EXE% as requested.
echo          Drop %CORE_EXE% in the same folder as dist\%APP_NAME%.exe to enable the core.
goto assets_ok

:core_missing
echo Missing %CORE_EXE% and no buildable core package found.
echo Build the core first:  cd tunp2p-core  then  go build -o ..\%CORE_EXE% ./cmd/tunp2p-core
echo Or drop a prebuilt %CORE_EXE% next to this script.
echo Or run "build.bat --no-core" to package the client alone.
exit /b 1

:assets_ok
echo [3/5] Checking icon and web assets
if not exist "logo.ico" (
  if not exist "make_icon.py" (
    echo Missing logo.ico and make_icon.py
    exit /b 1
  )
  python make_icon.py logo.ico
  if errorlevel 1 exit /b 1
)
if not exist "frontend\dist\index.html" (
  echo Missing frontend\dist\index.html
  exit /b 1
)

echo [4/5] Running PyInstaller
pyinstaller -F -w --uac-admin --clean --noconfirm --name "%APP_NAME%" -i logo.ico !CORE_ARGS! --add-data "frontend\dist;frontend\dist" --exclude-module PyQt6 --exclude-module PyQt5 --exclude-module PySide6 --exclude-module PySide2 launcher.py
if errorlevel 1 (
  echo Packaging failed, see the log above.
  exit /b 1
)

rem A stale same-named core left in dist\ wins over the bundled one (side-by-side
rem hot replace), so refresh it on every pack to avoid shipping an old core.
if exist "%CORE_EXE%" copy /y "%CORE_EXE%" "dist\%CORE_EXE%" >nul

echo [5/5] Assembling release folder
python make_release.py
if errorlevel 1 (
  echo WARNING: release folder not assembled. dist\%APP_NAME%.exe is still usable,
  echo but the side-by-side core copy in release\ is missing or stale.
)

echo.
echo Done: dist\%APP_NAME%.exe  and  release\%APP_NAME%\
if not defined CORE_ARGS echo (packaged without the core binary - see the WARNING above)
echo First launch asks for admin rights (wintun needs it) and extracts next to %CORE_EXE%.
endlocal
