@echo off
chcp 65001 >nul
cd /d "%~dp0"
target\debug\agentguard.exe scan .
echo.
echo exit=%ERRORLEVEL%
pause
