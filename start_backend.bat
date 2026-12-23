@echo off
title Cyber Threat Detection - Backend (Flask)
cd /d "%~dp0backend"

echo ============================================
echo  Backend start ho raha hai (Flask, port 5000)
echo ============================================
echo.

rem --- Asal CICIDS2017 model ki hifazat ---
if exist "model\model.pkl" (
    if not exist "model\model_backup_CICIDS2017.pkl" (
        copy /y "model\model.pkl" "model\model_backup_CICIDS2017.pkl" >nul
        echo [OK] Trained model ka backup bana liya: model\model_backup_CICIDS2017.pkl
    )
) else (
    echo [WARNING] model\model.pkl nahi mila!
    echo generate_demo_model.py NA chalayein - wo synthetic model bana dega.
    echo Asal model Cyber_Threat_Detection_Project_v2_Trained_Model.zip
    echo se backend\model\ folder mein wapas copy karein.
    echo.
    pause
)

if exist ".venv\Scripts\activate.bat" (
    echo Virtual environment activate kar raha hun...
    call ".venv\Scripts\activate.bat"
) else (
    echo [WARNING] .venv folder nahi mila.
    echo Pehle SETUP_GUIDE_WINDOWS.md ke steps karein:
    echo     py -m venv .venv
    echo     pip install -r requirements.txt
    echo.
    echo NOTE: generate_demo_model.py wala step SKIP karein,
    echo asal trained model pehle se model\model.pkl mein hai.
    echo.
    echo Abhi system Python se chalane ki koshish karta hun...
    echo.
)

echo Backend chal raha hai: http://localhost:5000
echo Band karne ke liye is window mein Ctrl+C dabayein.
echo Is window ko band na karein jab tak project use kar rahe hain.
echo.

py app.py
if errorlevel 1 (
    echo.
    echo [ERROR] Backend start nahi ho saka.
    echo Upar wali error lines parhein aur SETUP_GUIDE_WINDOWS.md
    echo ke "Common Errors" hisse mein hal dekhein.
    echo.
    pause
)
