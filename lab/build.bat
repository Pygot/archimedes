@echo off
setlocal
cd /d "%~dp0"
set SRC=main.c vault.c engine.c modes.c
set LIBS=-lbcrypt -ladvapi32 -lcomctl32 -luser32 -lgdi32 -lpsapi

where clang >nul 2>&1
if %ERRORLEVEL%==0 (set CC=clang) else (set CC=gcc)

echo building archlab.exe with %CC%
%CC% -O2 -municode -mwindows -o archlab.exe %SRC% %LIBS%
if errorlevel 1 exit /b 1

echo building archlab_cli.exe with %CC%
%CC% -O2 -municode -DARCHLAB_CONSOLE -o archlab_cli.exe %SRC% %LIBS%
if errorlevel 1 exit /b 1

echo done.
