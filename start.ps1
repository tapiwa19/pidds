# PIDDS — One command startup
Write-Host "Starting PIDDS..." -ForegroundColor Green

# Start infrastructure
Write-Host "[1/4] Starting infrastructure (Docker)..." -ForegroundColor Cyan
docker-compose up -d
Start-Sleep -Seconds 5

# Train ML model if not exists
if (-not (Test-Path "ml_engine\models\saved\isolation_forest.joblib")) {
    Write-Host "[2/4] Training ML model (first run)..." -ForegroundColor Cyan
    py -c "from ml_engine.training.trainer import train_and_evaluate; train_and_evaluate(save=True)"
} else {
    Write-Host "[2/4] ML model found — skipping training" -ForegroundColor Green
}

# Start Go API
Write-Host "[3/4] Starting Go API server..." -ForegroundColor Cyan
Start-Process -NoNewWindow -FilePath "api\pidds-api.exe"
Start-Sleep -Seconds 2

# Open dashboard
Write-Host "[4/4] Opening dashboard..." -ForegroundColor Cyan
Start-Process "dashboard\index.html"

Write-Host ""
Write-Host "PIDDS is running." -ForegroundColor Green
Write-Host "  Dashboard:  dashboard/index.html" -ForegroundColor White
Write-Host "  API:        http://localhost:3001" -ForegroundColor White
Write-Host "  Kafka UI:   http://localhost:8080" -ForegroundColor White
Write-Host "  Health:     http://localhost:3001/health" -ForegroundColor White