@echo off
setlocal
if /i "%VSCMD_ARG_TGT_ARCH%"=="x64" goto build
for /f "usebackq tokens=*" %%i in (`"%ProgramFiles(x86)%\Microsoft Visual Studio\Installer\vswhere.exe" -latest -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath`) do set "M1_VS=%%i"
if not defined M1_VS exit /b 1
call "%M1_VS%\VC\Auxiliary\Build\vcvars64.bat"
if errorlevel 1 exit /b 1
:build
"%~dp0..\..\.venv\Scripts\python.exe" -B "%~dp0package.py"
exit /b %errorlevel%
