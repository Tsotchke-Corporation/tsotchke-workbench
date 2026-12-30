# Q-Veil Whisper — Native Windows Desktop Shell Launcher
# Picks an ephemeral free loopback TCP port, generates a cryptographically
# random 256-bit QVEIL_WHISPER_TOKEN, launches `qveil-whisper.exe` cleanly
# hidden, loads `http://127.0.0.1:<port>/?token=<token>` in a dedicated
# frameless Edge/Chrome app window (with default-browser fallback), and
# gracefully stops `qveil-whisper.exe` in a finally block on window close.

$ErrorActionPreference = 'Stop'

function Get-FreeLoopbackPort {
    $listener = $null
    try {
        $listener = [System.Net.Sockets.TcpListener]::new([System.Net.IPAddress]::Loopback, 0)
        $listener.Start()
        return ([System.Net.IPEndPoint]$listener.LocalEndpoint).Port
    } finally {
        if ($null -ne $listener) {
            $listener.Stop()
        }
    }
}

function New-WhisperAuthToken {
    $bytes = New-Object byte[] 32
    $rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
    try {
        $rng.GetBytes($bytes)
    } finally {
        $rng.Dispose()
    }
    return ([System.BitConverter]::ToString($bytes) -replace '-', '').ToLowerInvariant()
}

function Test-WhisperReady {
    param(
        [string]$HostName,
        [int]$Port
    )
    $client = $null
    try {
        $client = New-Object System.Net.Sockets.TcpClient
        $async = $client.BeginConnect($HostName, $Port, $null, $null)
        if ($async.AsyncWaitHandle.WaitOne(150, $false)) {
            $client.EndConnect($async)
            return $true
        }
        return $false
    } catch {
        return $false
    } finally {
        if ($null -ne $client) {
            $client.Dispose()
        }
    }
}

function Resolve-WhisperExecutable {
    $localExe = Join-Path $PSScriptRoot 'qveil-whisper.exe'
    if (Test-Path -LiteralPath $localExe) {
        return $localExe
    }
    $cmd = Get-Command 'qveil-whisper.exe' -ErrorAction SilentlyContinue
    if ($null -ne $cmd) {
        return $cmd.Source
    }
    throw "Unable to locate qveil-whisper.exe in '$PSScriptRoot' or PATH."
}

function Resolve-AppBrowser {
    $candidates = @()
    $edgeCmd = Get-Command 'msedge.exe' -ErrorAction SilentlyContinue
    if ($null -ne $edgeCmd) {
        $candidates += $edgeCmd.Source
    }
    if (${env:ProgramFiles(x86)}) {
        $candidates += (Join-Path ${env:ProgramFiles(x86)} 'Microsoft\Edge\Application\msedge.exe')
    }
    if ($env:ProgramFiles) {
        $candidates += (Join-Path $env:ProgramFiles 'Microsoft\Edge\Application\msedge.exe')
    }
    if ($env:LOCALAPPDATA) {
        $candidates += (Join-Path $env:LOCALAPPDATA 'Microsoft\Edge\Application\msedge.exe')
    }
    foreach ($path in $candidates) {
        if ($path -and (Test-Path -LiteralPath $path)) {
            return $path
        }
    }

    $chromeCandidates = @()
    $chromeCmd = Get-Command 'chrome.exe' -ErrorAction SilentlyContinue
    if ($null -ne $chromeCmd) {
        $chromeCandidates += $chromeCmd.Source
    }
    if ($env:ProgramFiles) {
        $chromeCandidates += (Join-Path $env:ProgramFiles 'Google\Chrome\Application\chrome.exe')
    }
    if (${env:ProgramFiles(x86)}) {
        $chromeCandidates += (Join-Path ${env:ProgramFiles(x86)} 'Google\Chrome\Application\chrome.exe')
    }
    if ($env:LOCALAPPDATA) {
        $chromeCandidates += (Join-Path $env:LOCALAPPDATA 'Google\Chrome\Application\chrome.exe')
    }
    foreach ($path in $chromeCandidates) {
        if ($path -and (Test-Path -LiteralPath $path)) {
            return $path
        }
    }

    return $null
}

$ListenHost   = '127.0.0.1'
$StateRoot    = Join-Path $env:LOCALAPPDATA 'Q-Veil Whisper'
if (-not (Test-Path -LiteralPath $StateRoot)) {
    New-Item -ItemType Directory -Path $StateRoot -Force | Out-Null
}
$InstanceFile = Join-Path $StateRoot 'instance.json'

function Get-RunningWhisperInstance {
    param([string]$Path)
    if (-not (Test-Path -LiteralPath $Path)) { return $null }
    try {
        $raw = Get-Content -LiteralPath $Path -Raw -ErrorAction Stop
        $obj = $raw | ConvertFrom-Json -ErrorAction Stop
        if ($null -eq $obj -or [int]$obj.pid -le 0 -or [int]$obj.port -le 0 -or [string]::IsNullOrWhiteSpace($obj.token)) {
            return $null
        }
        $proc = Get-Process -Id ([int]$obj.pid) -ErrorAction SilentlyContinue
        if ($null -eq $proc -or $proc.HasExited) { return $null }
        if ($proc.ProcessName -notlike 'qveil-whisper*') { return $null }
        if (-not (Test-WhisperReady -HostName $ListenHost -Port ([int]$obj.port))) { return $null }
        return $obj
    } catch {
        return $null
    }
}

function Save-RunningWhisperInstance {
    param([string]$Path, [int]$PidValue, [int]$PortValue, [string]$TokenValue)
    $tmp = "$Path.tmp.$PID"
    $payload = @{ pid = $PidValue; port = $PortValue; token = $TokenValue } | ConvertTo-Json -Compress
    [System.IO.File]::WriteAllText($tmp, $payload, [System.Text.UTF8Encoding]::new($false))
    Move-Item -LiteralPath $tmp -Destination $Path -Force
}

function Open-WhisperWindow {
    param([string]$Url, [switch]$WaitForClose)
    $browserExe = Resolve-AppBrowser
    if ($null -ne $browserExe) {
        $profileDir = Join-Path $StateRoot 'WebViewProfile'
        if (-not (Test-Path -LiteralPath $profileDir)) {
            New-Item -ItemType Directory -Path $profileDir -Force | Out-Null
        }
        $browserArgs = @(
            "--app=$Url",
            '--window-size=1120,760',
            "--user-data-dir=$profileDir",
            '--no-first-run',
            '--no-default-browser-check'
        )
        $startedAt = [System.DateTime]::UtcNow
        $appProc = Start-Process -FilePath $browserExe -ArgumentList $browserArgs -PassThru
        if ($WaitForClose -and $null -ne $appProc) {
            $appProc.WaitForExit()
            $elapsedMs = ([System.DateTime]::UtcNow - $startedAt).TotalMilliseconds
            # If Chromium handed off the tab to an already-open profile window and exited
            # immediately, do not tear down the daemon out from under the active window.
            if ($elapsedMs -lt 1500) {
                return $true
            }
        }
        return $false
    }
    Start-Process $Url
    return $true
}

$daemonProc = $null
$keepDaemonRunning = $false
$ownsInstanceFile = $false

$launchMutex = New-Object System.Threading.Mutex($false, 'Local\QVeilWhisperLauncher')
$mutexAcquired = $false

try {
    try {
        $mutexAcquired = $launchMutex.WaitOne(5000)
    } catch [System.Threading.AbandonedMutexException] {
        $mutexAcquired = $true
    }

    # Single-instance handoff: if Q-Veil Whisper is already running, reuse it instead
    # of spawning and immediately killing a second daemon when Chromium delegates the tab.
    $existing = Get-RunningWhisperInstance -Path $InstanceFile
    if ($null -ne $existing) {
        $existingUrl = "http://${ListenHost}:$($existing.port)/?token=$($existing.token)"
        $keepDaemonRunning = $true
        $null = Open-WhisperWindow -Url $existingUrl
        return
    }

    $ListenPort   = Get-FreeLoopbackPort
    $ListenAddr   = "${ListenHost}:${ListenPort}"
    $WhisperToken = New-WhisperAuthToken
    $AppUrl       = "http://${ListenAddr}/?token=${WhisperToken}"

    $whisperExe = Resolve-WhisperExecutable

    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName = $whisperExe
    $psi.Arguments = "-no-open -listen $ListenAddr"
    $psi.UseShellExecute = $false
    $psi.CreateNoWindow = $true
    $psi.WindowStyle = [System.Diagnostics.ProcessWindowStyle]::Hidden
    $psi.EnvironmentVariables['QVEIL_WHISPER_TOKEN'] = $WhisperToken

    $daemonProc = [System.Diagnostics.Process]::Start($psi)
    if ($null -eq $daemonProc) {
        throw "Failed to launch $whisperExe."
    }

    $ready = $false
    for ($i = 0; $i -lt 150; $i++) {
        if (Test-WhisperReady -HostName $ListenHost -Port $ListenPort) {
            $ready = $true
            break
        }
        if ($daemonProc.HasExited) {
            throw "qveil-whisper.exe exited prematurely (exit code $($daemonProc.ExitCode))."
        }
        Start-Sleep -Milliseconds 80
    }

    if (-not $ready) {
        throw "Timed out waiting for Q-Veil Whisper on http://${ListenAddr}/."
    }

    Save-RunningWhisperInstance -Path $InstanceFile -PidValue $daemonProc.Id -PortValue $ListenPort -TokenValue $WhisperToken
    $ownsInstanceFile = $true

    if ($mutexAcquired) {
        $launchMutex.ReleaseMutex()
        $mutexAcquired = $false
    }

    $delegated = Open-WhisperWindow -Url $AppUrl -WaitForClose
    if ($delegated) {
        $keepDaemonRunning = $true
    }
} finally {
    if ($mutexAcquired) {
        try { $launchMutex.ReleaseMutex() } catch {}
    }
    try { $launchMutex.Dispose() } catch {}

    if (-not $keepDaemonRunning -and $null -ne $daemonProc) {
        try {
            if (-not $daemonProc.HasExited) {
                # Headless -H=windowsgui Go binaries have MainWindowHandle == 0; avoid the 1.5s
                # CloseMainWindow() no-op stall and terminate cleanly.
                if ($daemonProc.MainWindowHandle -ne [System.IntPtr]::Zero) {
                    $null = $daemonProc.CloseMainWindow()
                    if (-not $daemonProc.WaitForExit(1500)) {
                        Stop-Process -Id $daemonProc.Id -Force -ErrorAction SilentlyContinue
                    }
                } else {
                    Stop-Process -Id $daemonProc.Id -Force -ErrorAction SilentlyContinue
                }
            }
        } catch {
            # Best-effort cleanup on exit
        } finally {
            $daemonProc.Dispose()
        }
        if ($ownsInstanceFile) {
            Remove-Item -LiteralPath $InstanceFile -Force -ErrorAction SilentlyContinue
        }
    }
}
