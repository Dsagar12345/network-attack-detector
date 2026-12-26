@echo off
rem Starts the lab. The first time, it builds everything, which takes a few minutes.
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0start-lab.ps1" %*
