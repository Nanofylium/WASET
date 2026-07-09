@echo off
REM Gera WASET.exe usando PyInstaller (rodar no Windows, com Python instalado)

python -m pip install --upgrade pip
pip install -r requirements.txt

pyinstaller --noconfirm --onefile --windowed ^
  --name WASET ^
  --add-data "app;app" ^
  main.py

echo.
echo Build concluido. Executavel em dist\WASET.exe
pause
