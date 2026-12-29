@echo off
cd /d "%~dp0"
where py >nul 2>nul && (set PY=py) || (set PY=python)
%PY% -m pip install pyinstaller PySide6 psutil || goto fail
%PY% -m PyInstaller --onefile --noconsole --uac-admin --name GazyavaVPN --icon gazyava.ico --add-data "gazyava.ico;." --add-data "background.jpg;." gazyava.py || goto fail
echo.
echo Done: dist\GazyavaVPN.exe
pause
exit /b 0
:fail
echo.
echo Build failed. Check that Python is installed and added to PATH.
pause
exit /b 1
