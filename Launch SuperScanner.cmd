@echo off
rem Double-click launcher for SuperScanner (Windows).
rem Runs from the repo folder so it finds superscanner.ai.json (if present).
cd /d "%~dp0"
start "" "%~dp0app\SuperScanner.exe"
