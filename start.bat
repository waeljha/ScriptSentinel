@echo off
setlocal EnableExtensions

set "ROOT=%~dp0"
set "UV_FLAGS=--offline --no-sync"

echo ============================================================
echo   ScriptSentinel - Demarrage automatique tout-en-un
echo   API : http://127.0.0.1:8000  ^|  Web : http://localhost:3000
echo ============================================================

REM 0. Verification des prerequis (uv, node, npm)
where uv >nul 2>&1
if errorlevel 1 (
    echo [ERREUR] 'uv' est introuvable. Installez-le depuis https://docs.astral.sh/uv/
    pause
    exit /b 1
)
where npm >nul 2>&1
if errorlevel 1 (
    echo [ERREUR] 'npm' ^(Node.js^) est introuvable. Installez Node.js LTS.
    pause
    exit /b 1
)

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
ping -n 2 127.0.0.1 >nul

REM 2. Bootstrap backend\.env si absent (mode dev local SQLite sans Docker)
if not exist "%ROOT%backend\.env" (
    echo [ENV] Creation automatique de backend\.env ^(SQLite local^)...
    > "%ROOT%backend\.env" (
        echo ENVIRONMENT=development
        echo LOG_LEVEL=INFO
        echo API_HOST=0.0.0.0
        echo API_PORT=8000
        echo FRONTEND_URL=http://localhost:3000
        echo CORS_ORIGINS=["http://localhost:3000","http://127.0.0.1:3000","http://localhost:3001","http://127.0.0.1:3001"]
        echo DATABASE_URL=sqlite+aiosqlite:///./scriptsentinel_dev.db
        echo TASKIQ_ENABLED=false
        echo STORAGE_BACKEND=local
        echo LOCAL_STORAGE_DIR=./.local_storage
        echo S3_PUBLIC_URL=/api/v1/artifacts
    )
)

REM 3. Dependances Backend (.venv + cryptography + uvicorn)
pushd "%ROOT%backend"
set "NEED_SYNC=0"
if not exist ".venv\Scripts\uvicorn.exe" set "NEED_SYNC=1"
if "%NEED_SYNC%"=="0" (
    .venv\Scripts\python.exe -c "import cryptography, uvicorn, alembic, playwright" >nul 2>&1
    if errorlevel 1 set "NEED_SYNC=1"
)
if "%NEED_SYNC%"=="1" (
    echo [SETUP] Synchronisation des dependances Python ^(uv sync^)...
    uv sync
    if errorlevel 1 (
        popd
        echo [ERREUR] Echec de uv sync.
        pause
        exit /b 1
    )
)

REM 4. Verification navigateur Playwright Chromium
set "PW_FOUND=0"
for /d %%D in ("%LOCALAPPDATA%\ms-playwright\chromium-*") do set "PW_FOUND=1"
if "%PW_FOUND%"=="0" (
    echo [SETUP] Installation du navigateur Playwright Chromium...
    uv run %UV_FLAGS% playwright install chromium
    if errorlevel 1 (
        popd
        echo [ERREUR] Echec de l'installation de Playwright Chromium.
        pause
        exit /b 1
    )
)

REM 5. Dossiers locaux + migrations Alembic (head)
if not exist ".local_storage" mkdir ".local_storage" >nul 2>&1
if not exist ".scan_artifacts" mkdir ".scan_artifacts" >nul 2>&1

echo [MIGRATE] Application des migrations Alembic ^(head^)...
uv run %UV_FLAGS% alembic upgrade head
if errorlevel 1 (
    popd
    echo [ERREUR] Echec des migrations Alembic.
    pause
    exit /b 1
)
popd

REM 6. Dependances Frontend (node_modules)
if not exist "%ROOT%frontend\node_modules\next" (
    echo [SETUP] Installation des dependances Frontend ^(npm install^)...
    pushd "%ROOT%frontend"
    call npm install
    if errorlevel 1 (
        popd
        echo [ERREUR] Echec de npm install.
        pause
        exit /b 1
    )
    popd
)

REM 7. Lancer le backend FastAPI sur :8000 (sans --reload pour compatibilite Playwright Windows)
echo [START] Demarrage de ScriptSentinel API sur http://127.0.0.1:8000 ...
start "ScriptSentinel API" /D "%ROOT%backend" cmd /k "uv run --offline --no-sync uvicorn app.main:app --host 127.0.0.1 --port 8000"

REM 8. Lancer le frontend Next.js sur :3000
echo [START] Demarrage de ScriptSentinel Web sur http://localhost:3000 ...
start "ScriptSentinel Web" /D "%ROOT%frontend" cmd /k "npm run dev"

REM 9. Attendre la disponibilite HTTP (:8000/health et :3000) avant d'ouvrir le navigateur
echo [WAIT] Attente de disponibilite HTTP ^(:8000 et :3000^)...
set "READY=0"
for /l %%i in (1,1,45) do (
    curl.exe -fsS http://127.0.0.1:8000/health >nul 2>&1 && (
        curl.exe -fsS -o nul http://localhost:3000 >nul 2>&1 && (
            set "READY=1"
            goto :after_wait
        )
    )
    ping -n 2 127.0.0.1 >nul
)

:after_wait
if "%READY%"=="1" (
    echo [OK] API ^(:8000^) et Web ^(:3000^) sont prets.
) else (
    echo [WARN] Delai d'attente depasse. Verifiez les fenetres "ScriptSentinel API" et "ScriptSentinel Web".
)

echo [OPEN] Ouverture de http://localhost:3000 dans le navigateur...
start "" "http://localhost:3000"

echo [DONE] Tout est lance. Fermez les deux fenetres terminal pour arreter ScriptSentinel.
endlocal
exit /b 0
