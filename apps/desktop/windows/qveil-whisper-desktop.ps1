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
$ListenPort   = Get-FreeLoopbackPort
$ListenAddr   = "${ListenHost}:${ListenPort}"
$WhisperToken = New-WhisperAuthToken
$AppUrl       = "http://${ListenAddr}/?token=${WhisperToken}"

$daemonProc = $null
$keepDaemonRunning = $false

try {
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

    $browserExe = Resolve-AppBrowser
    if ($null -ne $browserExe) {
        $profileDir = Join-Path $env:LOCALAPPDATA 'Q-Veil Whisper\WebViewProfile'
        if (-not (Test-Path -LiteralPath $profileDir)) {
            New-Item -ItemType Directory -Path $profileDir -Force | Out-Null
        }

        $browserArgs = @(
            "--app=$AppUrl",
            '--window-size=1120,760',
            "--user-data-dir=$profileDir",
            '--no-first-run',
            '--no-default-browser-check'
        )
        $appProc = Start-Process -FilePath $browserExe -ArgumentList $browserArgs -PassThru
        if ($null -ne $appProc) {
            $appProc.WaitForExit()
        }
    } else {
        # Fallback to default system browser; keep daemon alive for the browser tab.
        $keepDaemonRunning = $true
        Start-Process $AppUrl
    }
} finally {
    if (-not $keepDaemonRunning -and $null -ne $daemonProc) {
        try {
            if (-not $daemonProc.HasExited) {
                $null = $daemonProc.CloseMainWindow()
                if (-not $daemonProc.WaitForExit(1500)) {
                    Stop-Process -Id $daemonProc.Id -Force -ErrorAction SilentlyContinue
                }
            }
        } catch {
            # Best-effort cleanup on exit
        } finally {
            $daemonProc.Dispose()
        }
    }
}
