@echo off
rem Removes the 0xBARRA service. Right-click this file and choose "Run as administrator".
setlocal
"%SystemRoot%\System32\fltmc.exe" >nul 2>&1
if errorlevel 1 (
    echo This needs administrator rights.
    echo Right-click Uninstall.cmd and choose "Run as administrator".
    pause
    exit /b 1
)
if not exist "%ProgramFiles%\0xBARRA\admin\Remove.ps1" (
    echo 0xBARRA is not installed in "%ProgramFiles%\0xBARRA".
    pause
    exit /b 1
)
echo.
echo This unregisters the 0xBARRASvc service and removes the tray icon.
echo Quarantined files and settings stay in "%ProgramFiles%\0xBARRA\state", and installing again reuses them.
echo To delete them as well, run admin\Remove.ps1 -ConfirmChange -RemoveData instead.
echo If you applied Harden.ps1, undo it first with: Harden.ps1 -Action Restore
echo.
set /p ANSWER=Type YES to remove the service:
if /i not "%ANSWER%"=="YES" (
    echo Nothing was changed.
    pause
    exit /b 1
)
"%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -ExecutionPolicy Bypass -File "%ProgramFiles%\0xBARRA\admin\Remove.ps1" -ConfirmChange
if errorlevel 1 (
    echo.
    echo The service was not removed. The reason is in the message above.
    pause
    exit /b 1
)
pause
