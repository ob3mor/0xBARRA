@echo off
rem Installs the 0xBARRA file shield service. Right-click this file and choose "Run as administrator".
setlocal
rem fltmc answers only to an elevated administrator. "net session" was used before and wrongly said no
rem on computers where the Server service is stopped.
"%SystemRoot%\System32\fltmc.exe" >nul 2>&1
if errorlevel 1 (
    echo This installer needs administrator rights.
    echo Right-click Install.cmd and choose "Run as administrator".
    pause
    exit /b 1
)
echo.
echo 0xBARRA file shield
echo.
echo This will:
echo   - copy the program to "%ProgramFiles%\0xBARRA"
echo   - register the Windows service 0xBARRASvc, started automatically with Windows
echo   - start in AUDIT mode: it records suspicious files and moves nothing
echo     (settings and quarantine kept from an earlier installation are reused)
echo   - show a tray icon to each signed-in user, and a notification when a file
echo     is quarantined (left off on Windows Server)
echo.
echo It does not change Windows policy. Turn on quarantine later with admin\Set-Settings.ps1.
echo To remove it, run Uninstall.cmd.
echo.
set /p ANSWER=Type YES to install:
if /i not "%ANSWER%"=="YES" (
    echo Nothing was installed.
    pause
    exit /b 1
)
"%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -ExecutionPolicy Bypass -File "%~dp0admin\Install.ps1" -ConfirmChange
if errorlevel 1 (
    echo.
    echo Installation did not finish. The reason is in the message above.
    echo If the service was registered, run Uninstall.cmd, then run this installer again.
    pause
    exit /b 1
)
echo.
echo Installed. Open the dashboard with: "%ProgramFiles%\0xBARRA\cli\0xBARRA.exe" tui
pause
