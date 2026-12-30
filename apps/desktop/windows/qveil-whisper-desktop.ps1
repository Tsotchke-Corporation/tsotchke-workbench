# Q-Veil Whisper — Native Windows Desktop Shell Launcher
# Starts `qveil-whisper.exe -no-open -listen 127.0.0.1:9098` hidden, waits for
# http://127.0.0.1:9098, opens a dedicated frameless app window via Microsoft
# Edge WebView2 (`msedge.exe --app=...`) with Chrome and default-browser
# fallbacks, and cleanly stops the child daemon when the app window exits.

$ErrorActionPreference = 'Stop'

$ListenHost = '127.0.0.1'
$ListenPort = 9098
$ListenAddr = "${ListenHost}:${ListenPort}"
$AppUrl     = "http://${ListenAddr}"

function Test-WhisperReady {
    param(
        [string]$HostName = $ListenHost,
        [int]$Port = $ListenPort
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

$daemonProc = $null
$keepDaemonRunning = $false

try {
    if (-not (Test-WhisperReady)) {
        $whisperExe = Resolve-WhisperExecutable
        $daemonProc = Start-Process `
            -FilePath $whisperExe `
            -ArgumentList @('-no-open', '-listen', $ListenAddr) `
            -WindowStyle Hidden `
            -PassThru

        $ready = $false
        for ($i = 0; $i -lt 150; $i++) {
            if (Test-WhisperReady) {
                $ready = $true
                break
            }
            if ($daemonProc.HasExited) {
                throw "qveil-whisper.exe exited prematurely (exit code $($daemonProc.ExitCode))."
            }
            Start-Sleep -Milliseconds 80
        }

        if (-not $ready) {
            throw "Timed out waiting for Q-Veil Whisper on $AppUrl."
        }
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
                Stop-Process -Id $daemonProc.Id -Force -ErrorAction SilentlyContinue
            }
        } catch {
            # Best-effort cleanup on exit
        }
    }
}
