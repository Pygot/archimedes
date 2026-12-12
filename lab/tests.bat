@echo off
setlocal
cd /d "%~dp0"
set CC=gcc

%CC% -O1 -o test_engine.exe test_engine.c engine.c
if errorlevel 1 exit /b 1
.\test_engine.exe
if errorlevel 1 exit /b 1

%CC% -O1 -o test_vault.exe test_vault.c vault.c engine.c -lbcrypt -ladvapi32
if errorlevel 1 exit /b 1
.\test_vault.exe
if errorlevel 1 exit /b 1

%CC% -O1 -o test_e2e.exe test_e2e.c vault.c engine.c -lbcrypt -ladvapi32
if errorlevel 1 exit /b 1
.\test_e2e.exe
if errorlevel 1 exit /b 1

echo building binaries for the import audit
call "%~dp0build.bat"
if errorlevel 1 exit /b 1

echo checking that the binaries have no networking imports
python "%~dp0check_imports.py" archlab.exe archlab_cli.exe
if errorlevel 1 exit /b 1

echo all tests passed.
