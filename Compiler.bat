@echo off
setlocal
rem Compile Test-NemesIIS.ps1 en Audit-NemesIIS.exe avec le module PS2EXE.
rem Changer VERSION avant chaque release (meme numero que le tag GitHub).
set "VERSION=1.0.0.0"

rem Se placer dans le dossier du .bat (indispensable si lance en administrateur)
cd /d "%~dp0"

rem Icone facultative : audit.ico a cote du script
set "ICON="
if exist "audit.ico" set "ICON=-iconFile .\audit.ico"

echo Verification du module PS2EXE...
powershell.exe -NoProfile -ExecutionPolicy Bypass -Command "if (-not (Get-Module -ListAvailable ps2exe)) { [Net.ServicePointManager]::SecurityProtocol = 'Tls12'; Write-Host 'Installation de ps2exe pour l utilisateur courant...'; Install-Module ps2exe -Scope CurrentUser -Force -ErrorAction Stop }"
if errorlevel 1 goto :erreur

if exist "Audit-NemesIIS.exe" del /q "Audit-NemesIIS.exe"
echo Compilation de la version %VERSION%...
powershell.exe -NoProfile -ExecutionPolicy Bypass -Command "Invoke-PS2EXE -InputFile .\Test-NemesIIS.ps1 -OutputFile .\Audit-NemesIIS.exe %ICON% -x64 -requireAdmin -title 'Audit NemesIIS' -product 'Audit NemesIIS' -version '%VERSION%'"
if not exist "Audit-NemesIIS.exe" goto :erreur

echo.
echo Audit-NemesIIS.exe cree. Empreinte a copier dans les notes de la release :
powershell.exe -NoProfile -Command "'SHA256 : ' + (Get-FileHash .\Audit-NemesIIS.exe -Algorithm SHA256).Hash"
echo.
pause
exit /b 0

:erreur
echo.
echo ERREUR : la compilation a echoue (voir les messages ci-dessus).
pause
exit /b 1
