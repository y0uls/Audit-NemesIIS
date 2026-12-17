@echo off
rem Lance l audit NemesIIS (menu) en administrateur.
rem Le fichier Test-NemesIIS.ps1 doit etre dans le meme dossier.
net session >nul 2>&1
if %errorlevel% neq 0 (
    powershell.exe -NoProfile -Command "Start-Process -FilePath '%~f0' -Verb RunAs"
    exit /b
)
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0Test-NemesIIS.ps1"
