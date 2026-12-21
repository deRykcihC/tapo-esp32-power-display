@echo off
setlocal
title Set Up Tapo Standalone
where py >nul 2>nul
if errorlevel 1 (
    python "%~dp0setup_tapo_standalone.py" %*
) else (
    py -3 "%~dp0setup_tapo_standalone.py" %*
)
pause
