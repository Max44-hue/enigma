$ErrorActionPreference = 'Stop'
$projectRoot = Split-Path -Parent $MyInvocation.MyCommand.Path
$python = Join-Path $projectRoot '.venv\Scripts\python.exe'
$release = Join-Path $projectRoot 'release'
$work = Join-Path $projectRoot 'build\client'
$spec = Join-Path $projectRoot 'build\spec'

if (-not (Test-Path -LiteralPath $python -PathType Leaf)) {
    throw 'Create the virtual environment and install requirements.txt first.'
}
foreach ($name in @('tor.exe', 'lyrebird.exe')) {
    if (-not (Test-Path -LiteralPath (Join-Path $projectRoot "Plug\$name") -PathType Leaf)) {
        throw "Missing Plug\$name"
    }
}

& $python -m PyInstaller --noconfirm --clean --onedir --windowed `
    --name EnigmaClient --icon (Join-Path $projectRoot 'assets\enigma.ico') `
    --distpath $release --workpath $work --specpath $spec `
    --collect-all nacl --hidden-import _cffi_backend --exclude-module tkinter `
    (Join-Path $projectRoot 'run_client.py')
if ($LASTEXITCODE -ne 0) { throw 'PyInstaller failed.' }

$appRoot = Join-Path $release 'EnigmaClient'
Copy-Item -LiteralPath (Join-Path $projectRoot 'Plug') -Destination (Join-Path $appRoot 'Plug') -Recurse -Force
$assetDir = Join-Path $appRoot 'assets'
New-Item -ItemType Directory -Path $assetDir -Force | Out-Null
foreach ($name in @('enigma.ico', 'chat_wallpaper.jpg')) {
    Copy-Item -LiteralPath (Join-Path $projectRoot "assets\$name") -Destination $assetDir
}
New-Item -ItemType Directory -Path (Join-Path $appRoot 'data\client\tor') -Force | Out-Null
Write-Host "Built: $appRoot"
