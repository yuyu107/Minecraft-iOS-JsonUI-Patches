@echo off
setlocal
chcp 65001 >nul
pushd "%~dp0"
where py >nul 2>nul
if %errorlevel%==0 (set "PY=py -3") else (set "PY=python")
%PY% "%~dp0JsonUI_Patcher.py" %*
set "RC=%ERRORLEVEL%"
popd
pause
exit /b %RC%
