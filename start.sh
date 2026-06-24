#!/usr/bin/env bash
# Start all FreightGuard AI services
set -e

ROOT="$(cd "$(dirname "$0")" && pwd)"

echo "━━━ FreightGuard AI — starting services ━━━"

# 1. Mock TMS
echo "▶ Mock TMS (port 8001)..."
cd "$ROOT/mock_tms"
python3 -m uvicorn main:app --host 0.0.0.0 --port 8001 --reload &
TMS_PID=$!

# 2. Backend agent API
echo "▶ Backend API (port 8000)..."
cd "$ROOT/backend"
if [ -f ".env" ]; then
  export $(grep -v '^#' .env | xargs)
fi
python3 -m uvicorn main:app --host 0.0.0.0 --port 8000 --reload &
API_PID=$!

# 3. React dashboard
echo "▶ Dashboard (port 5173)..."
cd "$ROOT/dashboard"
npm run dev &
DASH_PID=$!

echo ""
echo "━━━ All services running ━━━"
echo "  Mock TMS:    http://localhost:8001/docs"
echo "  Backend API: http://localhost:8000/docs"
echo "  Dashboard:   http://localhost:5173"
echo ""
echo "  Press Ctrl+C to stop all services"
echo ""

trap "kill $TMS_PID $API_PID $DASH_PID 2>/dev/null" EXIT
wait
