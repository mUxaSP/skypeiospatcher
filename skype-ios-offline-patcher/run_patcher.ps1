# Right-click -> "Run with PowerShell", or:
#   powershell -ExecutionPolicy Bypass -File .\run_patcher.ps1
$Host.UI.RawUI.WindowTitle = "Skype 3.5.454 offline patcher"
$env:PYTHONUTF8 = "1"
$env:PYTHONIOENCODING = "utf-8"

$py = Get-Command py -ErrorAction SilentlyContinue
if (-not $py) { $py = Get-Command python -ErrorAction SilentlyContinue }
if (-not $py) {
    Write-Host ""
    Write-Host "Python 3.8+ not found. Install it from https://www.python.org/downloads/"
    Write-Host "During setup, tick 'Add Python to PATH'."
    Read-Host "Press Enter to close"
    exit 1
}

$script = Join-Path $PSScriptRoot "skype_patch.py"
if ($args.Count -eq 0) {
    & $py.Source $script
} else {
    $in = $args[0]
    $dir = [System.IO.Path]::GetDirectoryName($in)
    $base = [System.IO.Path]::GetFileNameWithoutExtension($in)
    $out = [System.IO.Path]::Combine($dir, "$base-OFFLINE.ipa")
    & $py.Source $script -i $in -o $out
}

Write-Host ""
Read-Host "Done. Press Enter to close"
