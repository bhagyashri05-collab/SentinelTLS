@echo off
cls
color 0A
echo.
echo ============================================================
echo            SENTINELTLS - THREAT DETECTION SYSTEM
echo ============================================================
echo.
echo   Real-Time Encrypted Traffic Analysis
echo   Fast Flask Dashboard - No External Dependencies
echo.
echo ============================================================
echo.

REM Kill any existing processes on ports 8000 and 5000
echo [*] Checking for existing processes...
for /f "tokens=5" %%a in ('netstat -aon ^| find ":8000" ^| find "LISTENING"') do taskkill /F /PID %%a >nul 2>&1
for /f "tokens=5" %%a in ('netstat -aon ^| find ":5000" ^| find "LISTENING"') do taskkill /F /PID %%a >nul 2>&1
timeout /t 2 /nobreak > nul

echo [1/3] Starting Backend API Server...
start "SentinelTLS API" cmd /k "title SentinelTLS API && cd /d %~dp0 && python backend\api.py"
echo     Waiting for API to initialize...
timeout /t 10 /nobreak > nul
echo     [+] API Server started on port 8000
echo.

echo [2/3] Starting Fast Dashboard...
start "SentinelTLS Dashboard" cmd /k "title SentinelTLS Dashboard && cd /d %~dp0 && python frontend\fast_dashboard.py"
echo     Waiting for Dashboard to initialize...
timeout /t 8 /nobreak > nul
echo     [+] Dashboard started on port 5000
echo.

echo [3/3] Opening Dashboard in Browser...
timeout /t 3 /nobreak > nul
start http://localhost:5000
echo     [+] Browser opened
echo.

echo ============================================================
echo                    SYSTEM READY!
echo ============================================================
echo.
echo   Dashboard:     http://localhost:5000
echo   API Backend:   http://localhost:8000
echo   API Docs:      http://localhost:8000/docs
echo.
echo   FEATURES:
echo   [+] Real-time threat detection
echo   [+] ML-based anomaly detection
echo   [+] PCAP file upload and analysis
echo   [+] Prevention engine (block/throttle/isolate)
echo   [+] Fast, responsive interface
echo   [+] Auto-refresh every 10 seconds
echo.
echo   TEST FILES:
echo   - Upload PCAP files from: data\pcaps\
echo   - 7 test scenarios available
echo.
echo ============================================================
echo.
echo   Press any key to exit this launcher...
echo   (Keep the API and Dashboard windows open)
echo.
pause > nul
