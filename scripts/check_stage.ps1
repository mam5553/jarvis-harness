param([ValidateSet("0","1A")][string]$Stage="1A")
$ErrorActionPreference='Stop'
Set-Location (Split-Path $PSScriptRoot)
$run = Join-Path $env:TEMP ("jarvis-check-"+[guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Path $run | Out-Null
$env:DOCKER_CONFIG=$run
$env:PYTHONDONTWRITEBYTECODE='1'
$env:PYTEST_DISABLE_PLUGIN_AUTOLOAD='1'
$env:RUFF_NO_CACHE='true'
$env:PYTHONUTF8='1'
$failed = [Collections.Generic.List[string]]::new()
function Invoke-StageCheck([string]$Label,[string]$Command) {
    $log=Join-Path $run "$Label.log"
    & cmd.exe /d /c "$Command > ""$log"" 2>&1"
    $code=$LASTEXITCODE
    if ($code -ne 0) { $failed.Add($Label) }
    Write-Host "$Label exit $code"
    Get-Content -LiteralPath $log -TotalCount 8
}
$python='.stage0-venv\Scripts\python.exe -B'
Write-Host "Gate logs $run"
Invoke-StageCheck before "$python scripts\verify_protected_files.py before ""$run\snapshot.json"""
if ($failed.Count) {exit 1}
try {
    Invoke-StageCheck environment "$python -m scripts.check_environment"
    Invoke-StageCheck audit "$python scripts\audit_workspace.py"
    Invoke-StageCheck index "$python scripts\verify_git_contents.py"
    Invoke-StageCheck whitespace 'git diff --cached --check'
    Invoke-StageCheck lint '.stage0-venv\Scripts\ruff.exe check hub tests scripts evals'
    Invoke-StageCheck format '.stage0-venv\Scripts\ruff.exe format --check hub tests scripts evals'
    Invoke-StageCheck pytest "$python -m pytest -x --tb=short -q --basetemp=""$run\pytest"" tests evals/security"
    Invoke-StageCheck eslint 'npm.cmd run lint'
    Invoke-StageCheck vitest "npm.cmd run test:ui -- --reporter=json --outputFile=""$run\vitest.json"""
    if ($failed -notcontains 'vitest') {
        $ui = Get-Content -LiteralPath "$run\vitest.json" -Raw | ConvertFrom-Json
        if (!$ui.success -or $ui.numTotalTests -lt 1 -or $ui.numPassedTests -ne $ui.numTotalTests) {
            $failed.Add('dashboard coverage')
        }
        Write-Host "Dashboard passed $($ui.numPassedTests) of $($ui.numTotalTests)"
    }
    Invoke-StageCheck compose 'docker-compose --env-file .env.example -f compose.yaml config --quiet'
    Invoke-StageCheck legacy 'dev\.venvs\jarvis_interface\Scripts\python.exe -B scripts\run_legacy_tests.py'
} finally {
    Invoke-StageCheck after "$python scripts\verify_protected_files.py after ""$run\snapshot.json"""
}
if ($failed.Count) { Write-Host "Failed groups $failed"; exit 1 }
Write-Host "Stage $Stage passed"
