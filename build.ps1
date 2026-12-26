# SENTRA Build Script (Phase 7)
# This script bundles the SENTRA Guardian into a standalone Windows executable.

$VENV_PY = ".\.venv\Scripts\python.exe"

Write-Host "[*] Cleaning old builds..." -ForegroundColor Cyan
if (Test-Path "dist") { Remove-Item -Recurse -Force dist }
if (Test-Path "build") { Remove-Item -Recurse -Force build }

Write-Host "[*] Running PyInstaller..." -ForegroundColor Cyan
& $VENV_PY -m PyInstaller --onefile --windowed `
    --name "SentraGuardian" `
    --add-data "core;core" `
    --add-data "ingest;ingest" `
    --add-data "analysis;analysis" `
    --add-data "protection;protection" `
    --add-data "ui;ui" `
    --add-data "api;api" `
    --add-data "extension;extension" `
    --hidden-import "uvicorn.logging" `
    --hidden-import "uvicorn.loops" `
    --hidden-import "uvicorn.loops.auto" `
    --hidden-import "uvicorn.protocols" `
    --hidden-import "uvicorn.protocols.http" `
    --hidden-import "uvicorn.protocols.http.auto" `
    --hidden-import "uvicorn.protocols.websockets" `
    --hidden-import "uvicorn.protocols.websockets.auto" `
    --hidden-import "uvicorn.lifespan" `
    --hidden-import "uvicorn.lifespan.on" `
    --hidden-import "uvicorn.lifespan.off" `
    main.py

Write-Host "[+] Build complete! Check the 'dist' folder for SentraGuardian.exe" -ForegroundColor Green
