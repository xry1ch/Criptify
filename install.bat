@echo off
setlocal
cd /d "%~dp0"
set "CRIPTIFY_PYTHON=python"
python -c "import sys; sys.exit(0 if sys.version_info >= (3, 10) else 1)" >nul 2>&1
if errorlevel 1 (
    set "CRIPTIFY_PYTHON=py -3"
    py -3 -c "import sys; sys.exit(0 if sys.version_info >= (3, 10) else 1)"
    if errorlevel 1 (
        echo Criptify requires Python 3.10 or newer, available as python or py -3.
        exit /b 1
    )
)
if not exist ".venv\Scripts\python.exe" (
    %CRIPTIFY_PYTHON% -m venv ".venv"
    if errorlevel 1 exit /b 1
)
".venv\Scripts\python.exe" -m pip --isolated install --disable-pip-version-check --index-url https://pypi.org/simple -r requirements-lock.txt
if errorlevel 1 exit /b 1
echo Criptify is ready. Run launch.bat to open it.
