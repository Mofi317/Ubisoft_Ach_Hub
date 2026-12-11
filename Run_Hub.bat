@echo off
setlocal
cd /d "%~dp0"

if exist "%~dp0dist\Ubisoft_Ach_Hub_v1.0.0_Full_AIO\Ubisoft_Ach_Hub.exe" (
    start "" "%~dp0dist\Ubisoft_Ach_Hub_v1.0.0_Full_AIO\Ubisoft_Ach_Hub.exe" %*
    goto :eof
)

if exist "%~dp0dist\Ubisoft_Ach_Hub_v1.0.0_Public\Ubisoft_Ach_Hub.exe" (
    start "" "%~dp0dist\Ubisoft_Ach_Hub_v1.0.0_Public\Ubisoft_Ach_Hub.exe" %*
    goto :eof
)

if exist "%~dp0dist\Ubisoft_Ach_Hub.exe" (
    start "" "%~dp0dist\Ubisoft_Ach_Hub.exe" %*
    goto :eof
)

where pythonw >nul 2>&1
if %ERRORLEVEL%==0 (
    start "" pythonw "%~dp0main.py" %*
    goto :eof
)

where python >nul 2>&1
if %ERRORLEVEL%==0 (
    python "%~dp0main.py" %*
    goto :eof
)

where py >nul 2>&1
if %ERRORLEVEL%==0 (
    py -3 "%~dp0main.py" %*
    goto :eof
)

echo [ERROR] Neither dist\Ubisoft_Ach_Hub_v1.0.0.exe nor Python 3 was found.
echo         Install Python 3.10+ and run: pip install -r requirements.txt
pause
exit /b 1
