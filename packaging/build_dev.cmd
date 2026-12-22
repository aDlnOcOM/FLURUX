@echo off
setlocal
if /i "%VSCMD_ARG_TGT_ARCH%"=="x64" goto build
for /f "usebackq tokens=*" %%i in (`"%ProgramFiles(x86)%\Microsoft Visual Studio\Installer\vswhere.exe" -latest -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath`) do set "DEV_VS=%%i"
if not defined DEV_VS exit /b 1
call "%DEV_VS%\VC\Auxiliary\Build\vcvars64.bat"
if errorlevel 1 exit /b 1
:build
if defined CL exit /b 2
if defined _CL_ exit /b 2
if /i not "%VSCMD_ARG_TGT_ARCH%"=="x64" exit /b 2
call "%~dp0..\security\Build-Guard.cmd"
if errorlevel 1 exit /b 1
set "DIALOG_TEST="
if "%~3"=="--standalone" goto standalone
if "%~3"=="--test-dialog" set "DIALOG_TEST=--test-dialog"
"%~dp0..\.venv\Scripts\python.exe" -B "%~dp0build_setup.py" "%~dp0..\security\build\FluruxGuard.exe" "%~1" "%~2" %DIALOG_TEST%
exit /b %errorlevel%
:standalone
if "%~5"=="--test-dialog" set "DIALOG_TEST=--test-dialog"
"%~dp0..\.venv\Scripts\python.exe" -B "%~dp0build_setup.py" "%~dp0..\security\build\FluruxGuard.exe" "%~1" "%~2" --standalone "%~4" %DIALOG_TEST%
exit /b %errorlevel%
