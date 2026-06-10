@echo off
rem Publishes the WPF desktop app to .\app and (re)creates the SuperScanner.lnk
rem double-click shortcut. Run this once, and again after changing the code.
cd /d "%~dp0"

echo Building SuperScanner desktop app (Release)...
dotnet publish src\SuperScanner.Wpf\SuperScanner.Wpf.csproj -c Release -o app --nologo
if errorlevel 1 (
    echo.
    echo Build FAILED.
    pause
    exit /b 1
)

echo Creating shortcut...
powershell -NoProfile -Command "$ws = New-Object -ComObject WScript.Shell; $sc = $ws.CreateShortcut('%~dp0SuperScanner.lnk'); $sc.TargetPath = '%~dp0app\SuperScanner.exe'; $sc.WorkingDirectory = '%~dp0'; $sc.IconLocation = '%~dp0app\SuperScanner.exe,0'; $sc.Description = 'SuperScanner file scanner and data-flow tracer'; $sc.Save()"

echo.
echo Done. Double-click  SuperScanner.lnk  to run the app.
pause
