# Starts PortScope with Administrator rights (required by the nmap half-open SYN
# engine) and with the local AI agents (Ollama). Asks for UAC confirmation
# if not already elevated.
# Before starting the server it checks every dependency and reports what is missing:
#   required : Node.js 22+, free port 8787
#   optional : Python + reportlab (PDF), nmap + Npcap (SYN), Ollama + model (AI agents),
#              internet access to NVD (online CVE lookup)
# Usage: right click > Run with PowerShell, or:
#   powershell -ExecutionPolicy Bypass -File start.ps1 [-Model 'name:tag'] [-NoAI] [-Targets '127.0.0.1,192.168.1.20']
# -Targets sets the IP allowlist (PORTSCOPE_TARGETS); it is passed through the UAC relaunch,
# which does not inherit environment variables set in the calling shell.
param(
    [string]$Model = 'qwen3:4b-instruct',
    [switch]$NoAI,
    [string]$Targets
)

$admin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $admin) {
    $relaunch = "-NoExit -ExecutionPolicy Bypass -File `"$PSCommandPath`" -Model `"$Model`""
    if ($NoAI) { $relaunch += ' -NoAI' }
    if ($Targets) { $relaunch += " -Targets `"$Targets`"" }
    Start-Process powershell -Verb RunAs -ArgumentList $relaunch
    exit
}
Set-Location -LiteralPath $PSScriptRoot
if ($Targets) { $env:PORTSCOPE_TARGETS = $Targets }
[Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12

# --- Output helpers --------------------------------------------------------------------
$script:fatal = 0
$script:missing = New-Object System.Collections.Generic.List[string]
function Write-Ok([string]$m)   { Write-Host "  [OK]       $m" -ForegroundColor Green }
function Write-Warn([string]$m) { Write-Host "  [ATENȚIE]  $m" -ForegroundColor Yellow }
function Write-Fail([string]$m) { Write-Host "  [EROARE]   $m" -ForegroundColor Red; $script:fatal++ }
function Write-Fix([string]$m)  { Write-Host "             $m" -ForegroundColor DarkGray }
function Confirm-Step([string]$question) {
    $answer = Read-Host "             $question [D/n]"
    return ($answer -eq '' -or $answer -match '^(d|da|y|yes)$')
}
# Runs a native command and returns its exit code and output, without throwing.
function Invoke-Quiet([string]$exe, [string[]]$arguments) {
    try {
        $out = & $exe @arguments 2>&1 | Out-String
        return @{ Code = $LASTEXITCODE; Out = $out.Trim() }
    } catch {
        return @{ Code = -1; Out = $_.Exception.Message }
    }
}

Write-Host ''
Write-Host 'PortScope · verificarea mediului' -ForegroundColor Cyan
Write-Host ''

# --- 1. Port 8787 ----------------------------------------------------------------------
$busy = Get-NetTCPConnection -LocalPort 8787 -State Listen -ErrorAction SilentlyContinue | Select-Object -First 1
if ($busy) {
    $owner = (Get-Process -Id $busy.OwningProcess -ErrorAction SilentlyContinue).ProcessName
    Write-Fail "Portul 8787 este deja ocupat (PID $($busy.OwningProcess), $owner)."
    Write-Fix  "Oprește serverul vechi: Stop-Process -Id $($busy.OwningProcess)"
} else {
    Write-Ok 'Portul 8787 este liber.'
}

# --- 2. Node.js 22+ (required) ---------------------------------------------------------
$nodeCommand = Get-Command node -ErrorAction SilentlyContinue
$nodeExe = if ($nodeCommand) { $nodeCommand.Source } else { $null }
if (-not $nodeExe) {
    $runtimePackage = Get-AppxPackage -Name OpenAI.CodexPrimaryRuntime -ErrorAction SilentlyContinue | Sort-Object Version -Descending | Select-Object -First 1
    if ($runtimePackage) {
        $bundledNode = Join-Path $runtimePackage.InstallLocation 'dependencies\node\bin\node.exe'
        if (Test-Path -LiteralPath $bundledNode) { $nodeExe = $bundledNode }
    }
}
if (-not $nodeExe) {
    Write-Fail 'Node.js nu este instalat.'
    Write-Fix  'Instalează Node.js 22 LTS sau mai nou: https://nodejs.org (apoi redeschide fereastra).'
} else {
    $nodeVersion = (Invoke-Quiet $nodeExe @('--version')).Out
    $major = if ($nodeVersion -match '^v(\d+)') { [int]$Matches[1] } else { 0 }
    if ($major -lt 22) {
        Write-Fail "Node.js $nodeVersion este prea vechi (necesar: 22 sau mai nou)."
        Write-Fix  'Actualizează Node.js: https://nodejs.org'
    } else {
        Write-Ok "Node.js $nodeVersion"
    }
}

# --- 3. Python + reportlab (PDF reports) -----------------------------------------------
# The "python" command may be the Microsoft Store stub, so we ask the interpreter for its real path.
$pythonExe = $null
foreach ($candidate in @(@('python'), @('py', '-3'))) {
    if (-not (Get-Command $candidate[0] -ErrorAction SilentlyContinue)) { continue }
    $pyArgs = @($candidate | Select-Object -Skip 1) + @('-c', 'import sys; print(sys.executable)')
    $probe = Invoke-Quiet $candidate[0] $pyArgs
    if ($probe.Code -eq 0 -and $probe.Out -and (Test-Path -LiteralPath $probe.Out)) { $pythonExe = $probe.Out; break }
}
if (-not $pythonExe) {
    Write-Warn 'Python 3 nu este instalat: rapoartele PDF nu vor putea fi generate.'
    Write-Fix  'Instalează Python 3 de pe https://www.python.org (bifează „Add python.exe to PATH”), apoi: python -m pip install reportlab'
    $script:missing.Add('raport PDF')
} else {
    $env:PDF_PYTHON = $pythonExe
    $pyVersion = (Invoke-Quiet $pythonExe @('--version')).Out
    $reportlab = Invoke-Quiet $pythonExe @('-c', 'import reportlab; print(reportlab.Version)')
    if ($reportlab.Code -eq 0) {
        Write-Ok "$pyVersion cu reportlab $($reportlab.Out)"
    } else {
        Write-Warn "$pyVersion este instalat, dar lipsește biblioteca reportlab (necesară pentru PDF)."
        if (Confirm-Step 'Instalez acum reportlab cu pip?') {
            & $pythonExe -m pip install reportlab
            if ((Invoke-Quiet $pythonExe @('-c', 'import reportlab')).Code -eq 0) { Write-Ok 'reportlab a fost instalat.' }
            else { Write-Warn 'Instalarea reportlab a eșuat: PDF-ul nu va fi disponibil.'; $script:missing.Add('raport PDF') }
        } else {
            Write-Fix 'Comanda manuală: python -m pip install reportlab'
            $script:missing.Add('raport PDF')
        }
    }
}

# --- 4. nmap + Npcap (half-open SYN engine) --------------------------------------------
$nmapExe = $env:NMAP_PATH
if (-not $nmapExe) {
    foreach ($base in @(${env:ProgramFiles(x86)}, $env:ProgramFiles)) {
        if ($base -and (Test-Path -LiteralPath (Join-Path $base 'Nmap\nmap.exe'))) { $nmapExe = Join-Path $base 'Nmap\nmap.exe'; break }
    }
}
if (-not $nmapExe) { $nmapCommand = Get-Command nmap -ErrorAction SilentlyContinue; if ($nmapCommand) { $nmapExe = $nmapCommand.Source } }
$nmapProbe = if ($nmapExe) { Invoke-Quiet $nmapExe @('--version') } else { $null }
if (-not $nmapProbe -or $nmapProbe.Code -ne 0) {
    Write-Warn 'nmap nu este instalat: metoda half-open SYN va fi dezactivată (TCP connect funcționează).'
    Write-Fix  'Instalează nmap (include Npcap): https://nmap.org/download.html#windows'
    $script:missing.Add('half-open SYN')
} else {
    $nmapVersion = ($nmapProbe.Out -split "`n" | Where-Object { $_ -match 'Nmap version' } | Select-Object -First 1)
    if (-not $nmapVersion) { $nmapVersion = 'nmap' } else { $nmapVersion = $nmapVersion.Trim() }
    $npcap = Get-Service -Name npcap -ErrorAction SilentlyContinue
    if (-not $npcap) {
        Write-Warn "$nmapVersion este instalat, dar lipsește driverul Npcap: scanarea SYN va eșua."
        Write-Fix  'Reinstalează nmap cu opțiunea Npcap bifată sau instalează Npcap: https://npcap.com'
        $script:missing.Add('half-open SYN')
    } else {
        Write-Ok "$nmapVersion + Npcap ($($npcap.Status))"
    }
}

# --- 5. Ollama + model (AI agents) -----------------------------------------------------
$aiReady = $false
if ($NoAI) {
    Write-Warn 'AI dezactivat explicit (-NoAI): scanările rulează determinist, fără agenți.'
    $script:missing.Add('agenți AI')
} else {
    $ollamaCommand = Get-Command ollama -ErrorAction SilentlyContinue
    $ollamaExe = if ($ollamaCommand) { $ollamaCommand.Source } else { Join-Path $env:LOCALAPPDATA 'Programs\Ollama\ollama.exe' }
    if (-not (Test-Path -LiteralPath $ollamaExe)) {
        Write-Warn 'Ollama nu este instalat: aplicația pornește fără agenți AI.'
        Write-Fix  "Instalează Ollama: https://ollama.com/download/windows, apoi: ollama pull $Model"
        $script:missing.Add('agenți AI')
    } else {
        $env:OLLAMA_HOST = '127.0.0.1:11434'
        $env:OLLAMA_NO_CLOUD = '1'
        $tags = $null
        try { $tags = Invoke-RestMethod -Uri 'http://127.0.0.1:11434/api/tags' -TimeoutSec 3 } catch {
            Start-Process -FilePath $ollamaExe -ArgumentList 'serve' -WindowStyle Hidden
            for ($attempt = 0; $attempt -lt 20 -and -not $tags; $attempt++) {
                Start-Sleep -Milliseconds 500
                try { $tags = Invoke-RestMethod -Uri 'http://127.0.0.1:11434/api/tags' -TimeoutSec 2 } catch { }
            }
        }
        if (-not $tags) {
            Write-Warn 'Ollama este instalat, dar serviciul nu a pornit: aplicația pornește fără agenți AI.'
            Write-Fix  'Pornește manual „ollama serve” și rulează din nou scriptul.'
            $script:missing.Add('agenți AI')
        } else {
            $installed = @($tags.models | ForEach-Object { $_.name })
            $hasModel = { param($m) $installed -contains $m -or $installed -contains "$m`:latest" }
            if (-not (& $hasModel $Model)) {
                Write-Warn "Ollama rulează, dar modelul $Model nu este descărcat (fără el, scanările cu AI ar eșua)."
                if (Confirm-Step "Descarc acum $Model (aprox. 2,5 GB)?") {
                    & $ollamaExe pull $Model
                    try { $installed = @((Invoke-RestMethod -Uri 'http://127.0.0.1:11434/api/tags' -TimeoutSec 5).models | ForEach-Object { $_.name }) } catch { }
                }
            }
            if (& $hasModel $Model) {
                $env:AI_PROVIDER = 'ollama'
                $env:OLLAMA_MODEL = $Model
                $aiReady = $true
                Write-Ok "Ollama cu modelul $Model"
                # The report/interpretation model chosen by evaluate-models.mjs is optional:
                # if it is missing, the server falls back to $Model.
                $reportModel = $null
                try { $reportModel = (Get-Content -Raw 'data\report-model.config' | ConvertFrom-Json).model } catch { }
                if ($reportModel -and $reportModel -ne $Model -and -not (& $hasModel $reportModel)) {
                    Write-Warn "Modelul pentru interpretare $reportModel lipsește; se va folosi $Model."
                    Write-Fix  "Opțional, pentru interpretări mai bune: ollama pull $reportModel"
                }
            } else {
                Write-Warn "Modelul $Model nu este disponibil: aplicația pornește fără agenți AI."
                Write-Fix  "Comanda manuală: ollama pull $Model"
                $script:missing.Add('agenți AI')
            }
        }
    }
}
if (-not $aiReady) { $env:AI_PROVIDER = 'none' }

# --- 6. Internet access to NVD (online CVE lookup) -------------------------------------
try {
    $null = Invoke-WebRequest -Uri 'https://services.nvd.nist.gov/rest/json/cves/2.0?resultsPerPage=1' -UseBasicParsing -TimeoutSec 10
    Write-Ok 'Acces la NVD (căutare CVE online).'
} catch {
    $status = $null
    if ($_.Exception.Response) { $status = [int]$_.Exception.Response.StatusCode }
    if ($status -in 403, 429) {
        Write-Ok "NVD accesibil (limită de rată temporară, HTTP $status)."
    } else {
        Write-Warn 'NVD nu răspunde: căutarea CVE va folosi doar cache-ul local (dacă există).'
        Write-Fix  'Verifică conexiunea la internet sau proxy-ul.'
        $script:missing.Add('căutare CVE online')
    }
}

# --- Summary --------------------------------------------------------------------------
Write-Host ''
if ($script:fatal -gt 0) {
    Write-Host "PortScope NU poate porni: $($script:fatal) eroare(i) de mai sus trebuie rezolvate." -ForegroundColor Red
    return
}
if ($script:missing.Count) {
    Write-Host ('PortScope pornește cu funcții limitate. Indisponibil: ' + (($script:missing | Select-Object -Unique) -join ', ') + '.') -ForegroundColor Yellow
} else {
    Write-Host 'Toate verificările au trecut: PortScope pornește cu toate funcțiile.' -ForegroundColor Green
}
$allowList = if ($env:PORTSCOPE_TARGETS) { $env:PORTSCOPE_TARGETS } else { '127.0.0.1,::1 (implicit)' }
Write-Host "Ținte permise: $allowList" -ForegroundColor Cyan
Write-Host 'Deschide http://127.0.0.1:8787 în browser. Oprire server: Ctrl+C.' -ForegroundColor Cyan
Write-Host ''
& $nodeExe server.mjs
