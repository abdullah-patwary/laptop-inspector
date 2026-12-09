@echo off
title Second-Hand Laptop A-Z Inspector
cd /d "%~dp0"
echo Starting Second-Hand Laptop Inspector (Zero-Dependency Portable Mode)...
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0windows_portable.ps1"
pause
