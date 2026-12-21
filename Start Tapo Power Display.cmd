@echo off
setlocal
title Tapo Live Wattage
where py >nul 2>nul
if errorlevel 1 (
    python "%~dp0tapo_power_bridge.py" %*
) else (
    py -3 "%~dp0tapo_power_bridge.py" %*
)
if errorlevel 1 pause
