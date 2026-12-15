@echo off
setlocal EnableExtensions

set "ROOT=%~dp0"

echo ============================================================
echo   ScriptSentinel - Redemarrage propre (API :8000 / Web :3000)
echo ============================================================

REM 1. Liberer les ports 8000 et 3000 s'ils sont deja occupes (sockets LISTENING uniquement)
for %%P in (8000 3000) do (
    for /f "tokens=2,5" %%a in ('netstat -ano ^| findstr "LISTENING"') do (
        echo(%%a| findstr /r /c:":%%P$" >nul && (
            if not "%%b"=="0" (
                echo [CLEANUP] Arret du processus sur le port %%P ^(PID %%b^)...
                taskkill /F /T /PID %%b >nul 2>&1
            )
        )
    )
)

REM Courte pause pour laisser Windows liberer les ports TCP
ping -n 2 127.0.0.1 >nul

REM 2. Lancer le backend FastAPI sur le port 8000 sans --reload (evite les conflits d'event loop Playwright sous Windows)
echo [START] Demarrage de ScriptSentinel API sur http://127.0.0.1:8000 ...
start "ScriptSentinel API" /D "%ROOT%backend" cmd /k "uv run uvicorn app.main:app --host 127.0.0.1 --port 8000"

REM 3. Lancer le frontend Next.js sur le port 3000
echo [START] Demarrage de ScriptSentinel Web sur http://localhost:3000 ...
start "ScriptSentinel Web" /D "%ROOT%frontend" cmd /k "npm run dev"

REM 4. Attendre que l'API (:8000/health) et le Web (:3000) repondent en HTTP avant d'ouvrir le navigateur
echo [WAIT] Attente de disponibilite HTTP (:8000 et :3000)...
for /l %%i in (1,1,25) do (
    curl.exe -fsS http://127.0.0.1:8000/health >nul 2>&1 && (
        curl.exe -fsS -o nul http://localhost:3000 >nul 2>&1 && goto :open_browser
    )
    ping -n 2 127.0.0.1 >nul
)

:open_browser
echo [OPEN] Ouverture de http://localhost:3000 dans le navigateur...
start "" "http://localhost:3000"

echo [OK] ScriptSentinel API (:8000) et Web (:3000) sont lances.
endlocal
exit /b 0
