@echo off
setlocal
cd /d "%~dp0"

rem 1. The code in this folder, if Python can run it. Settings and rollback records are kept beside it.
rem 2. Otherwise the newest package in dist, by version number and not by the order of the names.
rem "Run_Hub.bat --which" only shows what would be started.

set "WHICH="
if /i "%~1"=="--which" set "WHICH=1"

if not exist "main.py" goto packages
set "CHECK=import importlib.util as u,sys;sys.exit(any(u.find_spec(m) is None for m in ('customtkinter','pystray','PIL','psutil')))"

python -c "%CHECK%" >nul 2>&1
if not "%ERRORLEVEL%"=="0" goto try_py
set "RUN=python"
where pythonw >nul 2>&1
if "%ERRORLEVEL%"=="0" set "RUN=pythonw"
goto source

:try_py
py -3 -c "%CHECK%" >nul 2>&1
if not "%ERRORLEVEL%"=="0" goto packages
set "RUN=py -3"
where pyw >nul 2>&1
if "%ERRORLEVEL%"=="0" set "RUN=pyw -3"

:source
if defined WHICH (
    echo source: %RUN% main.py
    exit /b 0
)
start "" %RUN% "%~dp0main.py" %*
exit /b 0

:packages
set "PACKAGE="
for /f "usebackq delims=" %%N in (`powershell -NoProfile -Command "Get-ChildItem dist -Directory -ErrorAction SilentlyContinue | Where-Object { $_.Name -match '^Ubisoft_Ach_Hub_v\d+\.\d+\.\d+[-_]' -and (Test-Path (Join-Path $_.FullName 'Ubisoft_Ach_Hub.exe')) } | Sort-Object { [version]($_.Name -replace '^Ubisoft_Ach_Hub_v(\d+\.\d+\.\d+).*','$1') }, { $_.Name -notmatch '_v[\d.]+-' }, { $_.Name -match 'Full_AIO' } | Select-Object -Last 1 | ForEach-Object { $_.Name }"`) do set "PACKAGE=dist\%%N\Ubisoft_Ach_Hub.exe"
if not defined PACKAGE if exist "dist\Ubisoft_Ach_Hub.exe" set "PACKAGE=dist\Ubisoft_Ach_Hub.exe"
if not defined PACKAGE goto nothing
if defined WHICH (
    echo package: %PACKAGE%
    exit /b 0
)
start "" "%~dp0%PACKAGE%" %*
exit /b 0

:nothing
echo [ERROR] Python 3.10+ with the needed packages was not found, and dist has no built Hub.
echo         Install Python 3.10+ and run: pip install -r requirements.txt
if not defined WHICH pause
exit /b 1
