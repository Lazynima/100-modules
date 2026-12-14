@echo off
title CipherLens Security Studio
cd /d "%~dp0"
where python >nul 2>nul
if %errorlevel% neq 0 (
    echo [ERROR] Python 3 is required to run CipherLens Security Studio.
    echo Download Python 3 from https://www.python.org/downloads/
    pause
    exit /b 1
)
echo Starting CipherLens Security Studio on http://127.0.0.1:8765 ...
python cipherlens.py serve --port 8765
pause
