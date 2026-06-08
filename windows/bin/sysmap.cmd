@echo off
REM sysmap — query the pre-built map of THIS machine. Delegates to sysmap.ps1 next to this shim.
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0sysmap.ps1" %*
