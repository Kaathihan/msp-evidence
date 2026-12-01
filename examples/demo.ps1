$ErrorActionPreference = "Stop"

$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$RepoRoot = Split-Path -Parent $ScriptDir

$Cli = Get-Command msp-evidence -ErrorAction SilentlyContinue | Select-Object -ExpandProperty Source
if (-not $Cli) {
    $VenvCli = Join-Path $RepoRoot ".venv\Scripts\msp-evidence.exe"
    if (Test-Path $VenvCli) {
        $Cli = $VenvCli
    } else {
        Write-Error "msp-evidence not found in PATH or $VenvCli"
        exit 1
    }
}

$TmpDir = Join-Path ([System.IO.Path]::GetTempPath()) ("msp-evidence-demo-" + [System.Guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Path $TmpDir | Out-Null

try {
    Write-Host "Running msp-evidence collect into $TmpDir..."
    & $Cli collect --client "Acme Corp" --framework cis-v8-ig1 --out-dir $TmpDir
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

    Write-Host "`nGenerated files:"
    Get-ChildItem $TmpDir | Format-Table Name, Length
    Write-Host "`nPreview of gap-roadmap.md:"
    Get-Content (Join-Path $TmpDir "gap-roadmap.md") -TotalCount 30
}
finally {
    Remove-Item -Recurse -Force $TmpDir -ErrorAction SilentlyContinue
}
