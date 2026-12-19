@echo off
rem Unified launcher for quirewise-check (Windows). Requires Python 3.9+.
setlocal
set "ROOT=%~dp0"
if defined PYTHONPATH (
  set "PYTHONPATH=%ROOT%src;%PYTHONPATH%"
) else (
  set "PYTHONPATH=%ROOT%src"
)
if defined PYTHON (
  "%PYTHON%" -m quirewise_check %*
) else (
  python -m quirewise_check %*
)
exit /b %ERRORLEVEL%
