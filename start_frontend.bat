@echo off
title Cyber Threat Detection - Frontend (React)
cd /d "%~dp0frontend"

echo ==============================================
echo  Frontend start ho raha hai (React, port 5173)
echo ==============================================
echo.
echo Yaad rakhein: Backend bhi chal raha hona chahiye.
echo Agar backend band hai to pehle start_backend.bat chalayein.
echo.

if not exist "node_modules" (
    echo [INFO] node_modules nahi mila. Pehle libraries install karta hun...
    echo Is mein kuch minute lag sakte hain, intzar karein.
    echo.
    call npm install
    if errorlevel 1 (
        echo.
        echo [ERROR] npm install nahi ho saka.
        echo Check karein: Node.js (LTS) install hai? Internet chal raha hai?
        echo Tafseel SETUP_GUIDE_WINDOWS.md mein hai.
        echo.
        pause
        exit /b 1
    )
    echo.
)

echo Dashboard browser mein kholein: http://localhost:5173
echo Login: admin / admin123
echo Band karne ke liye is window mein Ctrl+C dabayein.
echo Is window ko band na karein jab tak project use kar rahe hain.
echo.

call npm run dev
if errorlevel 1 (
    echo.
    echo [ERROR] Frontend start nahi ho saka.
    echo Upar wali error lines parhein aur SETUP_GUIDE_WINDOWS.md
    echo ke "Common Errors" hisse mein hal dekhein.
    echo.
    pause
)
