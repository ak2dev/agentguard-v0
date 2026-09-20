[CmdletBinding()]
param(
  [ValidateSet('Start','Stop','Restart','EnableStartup','DisableStartup','Status')]
  [string]$Action = 'Start',
  [switch]$OpenBrowser,
  [string]$StartupDirectory
)

$ErrorActionPreference = 'Stop'
$agentGuardRoot = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..'))
$agentGuardRuntime = Join-Path $agentGuardRoot '.agentguard-runtime'
$agentGuardStop = Join-Path $agentGuardRuntime 'stop.request'
$agentGuardState = Join-Path $agentGuardRuntime 'state.json'
$agentGuardUrl = 'http://127.0.0.1:43188'
$agentGuardPowerShell = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'

function Assert-Unlinked([string]$ItemPath) {
  $cursor = [IO.Path]::GetFullPath($ItemPath)
  while ($cursor) {
    if (Test-Path -LiteralPath $cursor) {
      $item = Get-Item -LiteralPath $cursor -Force
      if ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'Linked launcher paths are not supported. Use a normal project folder.' }
    }
    $parent = [IO.Path]::GetDirectoryName($cursor)
    if ($parent -eq $cursor) { break }
    $cursor = $parent
  }
}

function Initialize-Runtime {
  Assert-Unlinked $agentGuardRuntime
  [IO.Directory]::CreateDirectory($agentGuardRuntime) | Out-Null
  Assert-Unlinked $agentGuardStop
  Assert-Unlinked $agentGuardState
}

function Get-BackgroundState {
  try {
    Assert-Unlinked $agentGuardState
    if ((Test-Path -LiteralPath $agentGuardState) -and (Get-Item -LiteralPath $agentGuardState).Length -le 16384) {
      return ([IO.File]::ReadAllText($agentGuardState) | ConvertFrom-Json)
    }
  } catch { }
  return $null
}

function Test-AgentGuardHealth {
  $response = $null
  try {
    $request = [Net.HttpWebRequest]::Create($agentGuardUrl + '/health')
    $request.Proxy = $null
    $request.AllowAutoRedirect = $false
    $request.Timeout = 1500
    $request.ReadWriteTimeout = 1500
    $response = $request.GetResponse()
    if ([int]$response.StatusCode -ne 200 -or $response.ContentLength -gt 1024) { return $false }
    $stream = $response.GetResponseStream()
    $buffer = New-Object byte[] 1025
    $count = 0
    do {
      $read = $stream.Read($buffer, $count, $buffer.Length - $count)
      $count += $read
    } while ($read -gt 0 -and $count -lt $buffer.Length)
    if ($count -gt 1024) { return $false }
    $health = [Text.Encoding]::UTF8.GetString($buffer, 0, $count) | ConvertFrom-Json
    return ($health.service -eq 'AgentGuard' -and $health.status -eq 'ok')
  } catch { return $false }
  finally { if ($response) { $response.Close() } }
}

function Start-AgentGuard {
  Initialize-Runtime
  $nodeCommand = Get-Command node.exe -CommandType Application -ErrorAction Stop | Select-Object -First 1
  $nodeVersion = & $nodeCommand.Source --version
  if ($LASTEXITCODE -ne 0 -or $nodeVersion -notmatch '^v(\d+)\.' -or [int]$Matches[1] -lt 22) { throw 'Install Node.js 22 or newer, then start AgentGuard again.' }
  $background = Join-Path $PSScriptRoot 'background.js'
  Assert-Unlinked $background
  if (-not (Test-Path -LiteralPath $background -PathType Leaf)) { throw 'The AgentGuard background launcher is missing. Restore the project files.' }
  if (Test-Path -LiteralPath $agentGuardStop) { Remove-Item -LiteralPath $agentGuardStop -Force }
  # Pass a quoted file argument directly to Node. No shell-built commands or keys.
  $previousIdentity = $env:AGENTGUARD_LAUNCH_USER
  try {
    $env:AGENTGUARD_LAUNCH_USER = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
    $process = Start-Process -FilePath $nodeCommand.Source -ArgumentList ('"' + $background + '"') -WorkingDirectory $agentGuardRoot -WindowStyle Hidden -PassThru
  } finally { $env:AGENTGUARD_LAUNCH_USER = $previousIdentity }
  try {
    for ($attempt = 0; $attempt -lt 40; $attempt++) {
      if (Test-AgentGuardHealth) {
        Write-Output ('AgentGuard is ready at ' + $agentGuardUrl + '. You can close this window.')
        if ($OpenBrowser) { Start-Process -FilePath $agentGuardUrl }
        return
      }
      Start-Sleep -Milliseconds 250
    }
    throw 'AgentGuard did not become ready. Check .agentguard-runtime\supervisor.log for the startup reason. Another app may be using port 43188.'
  } finally { $process.Dispose() }
}

function Stop-AgentGuard {
  Initialize-Runtime
  if (-not (Test-Path -LiteralPath $agentGuardStop)) {
    $marker = [IO.File]::Open($agentGuardStop, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write, [IO.FileShare]::Read)
    $marker.Dispose()
  }
  for ($attempt = 0; $attempt -lt 40; $attempt++) {
    $state = Get-BackgroundState
    if (-not $state -or $state.status -eq 'stopped') {
      if (Test-AgentGuardHealth) { Write-Output 'The background launcher is stopped. An AgentGuard server started elsewhere is still running; this launcher will not terminate it.' }
      else { Write-Output 'AgentGuard is stopped. Automatic startup settings are unchanged.' }
      return
    }
    Start-Sleep -Milliseconds 250
  }
  throw 'The background launcher has not confirmed shutdown. The stop request remains in place; no unrelated process was terminated.'
}

function Get-StartupShortcutPath {
  $folder = $StartupDirectory
  if (-not $folder) { $folder = [Environment]::GetFolderPath('Startup') }
  if (-not $folder -or -not [IO.Path]::IsPathRooted($folder)) { throw 'Windows could not locate the current user Startup folder.' }
  Assert-Unlinked $folder
  if (-not (Test-Path -LiteralPath $folder -PathType Container)) { throw 'The selected Startup folder does not exist.' }
  return Join-Path ([IO.Path]::GetFullPath($folder)) 'AgentGuard Background.lnk'
}

function Update-StartupShortcut([bool]$Enable) {
  $shortcutPath = Get-StartupShortcutPath
  Assert-Unlinked $shortcutPath
  $shell = New-Object -ComObject WScript.Shell
  try {
    $shortcut = $shell.CreateShortcut($shortcutPath)
    if (Test-Path -LiteralPath $shortcutPath) {
      if ($shortcut.WorkingDirectory -ne $agentGuardRoot -or $shortcut.Description -ne 'AgentGuard background startup') { throw 'An unrelated startup shortcut already has this name. It was not changed.' }
    }
    if ($Enable) {
      $shortcut.TargetPath = $agentGuardPowerShell
      $shortcut.Arguments = '-NoLogo -NoProfile -NonInteractive -WindowStyle Hidden -ExecutionPolicy RemoteSigned -File "' + $PSCommandPath + '" -Action Start'
      $shortcut.WorkingDirectory = $agentGuardRoot
      $shortcut.Description = 'AgentGuard background startup'
      $shortcut.WindowStyle = 7
      $shortcut.Save()
      Write-Output 'AgentGuard will start in the background at your next Windows sign-in.'
    } else {
      if (Test-Path -LiteralPath $shortcutPath) { Remove-Item -LiteralPath $shortcutPath -Force }
      Write-Output 'Automatic startup is disabled. Run Stop AgentGuard.cmd to stop a running background server.'
    }
  } finally { [Runtime.InteropServices.Marshal]::FinalReleaseComObject($shell) | Out-Null }
}

try {
  Assert-Unlinked $agentGuardRoot
  switch ($Action) {
    'Start' { Start-AgentGuard }
    'Stop' { Stop-AgentGuard }
    'Restart' { Stop-AgentGuard; Start-AgentGuard }
    'EnableStartup' { Update-StartupShortcut $true }
    'DisableStartup' { Update-StartupShortcut $false }
    'Status' {
      [PSCustomObject]@{ url = $agentGuardUrl; reachable = Test-AgentGuardHealth; background = Get-BackgroundState; automaticStartup = Test-Path -LiteralPath (Get-StartupShortcutPath) } | ConvertTo-Json -Depth 4
    }
  }
} catch {
  # Launcher errors contain fixed instructions or local launcher paths, never keys.
  Write-Error $_.Exception.Message
  exit 1
}
