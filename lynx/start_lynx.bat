@echo off
REM Start the Lynx lab: behavior detector, case grouper, FastAPI backend.
REM Each service runs in its own window; the frontend is started separately
REM with:  cd lynx\frontend-react && npm run dev
REM Set the Elasticsearch password below (or use start_lynx.sh on Linux/macOS).
setlocal
set ES_URL=http://localhost:9200
set ES_USER=elastic
set ES_PASS=YOUR_ES_PASS_HERE
set LYNX_ROOT=E:\SOCAtelier\lynx

start "behavior_detector" cmd /k "cd /d %LYNX_ROOT%\detect_signal_detector && set ES_PASS=%ES_PASS% && python signal_detector.py"
timeout /t 3 >nul
start "case_grouper" cmd /k "cd /d %LYNX_ROOT%\group_case_grouper && set ES_PASS=%ES_PASS% && python case_grouper.py"
timeout /t 3 >nul
start "lynx_api" cmd /k "cd /d %LYNX_ROOT%\backend_lynx_console && set ES_PASS=%ES_PASS% && python -m uvicorn server:app --host 0.0.0.0 --port 8000"
endlocal
