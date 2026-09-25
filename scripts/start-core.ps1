[CmdletBinding()]
param([switch]$Stop, [switch]$NoBrowser)
$ErrorActionPreference = 'Stop'
$coreRoot = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..'))
$corePython = Join-Path $coreRoot '.venv\Scripts\python.exe'
$coreScript = Join-Path $PSScriptRoot 'local-core.py'
$coreRuntime = Join-Path $coreRoot '.agentguard-core\launcher'
$coreUrl = 'http://127.0.0.1:8000'

try {
  Set-Location -LiteralPath $coreRoot
  # Reject redirected launcher paths before creating any local state.
  foreach ($target in @($coreRuntime, $corePython, $coreScript)) {
    $cursor = $target
    while ($cursor) {
      if ((Test-Path -LiteralPath $cursor) -and ((Get-Item -LiteralPath $cursor -Force).Attributes -band [IO.FileAttributes]::ReparsePoint)) {
        throw 'Linked launcher paths are not supported.'
      }
      $cursor = [IO.Path]::GetDirectoryName($cursor)
    }
  }
  [IO.Directory]::CreateDirectory($coreRuntime) | Out-Null
  if ($Stop) {
    [IO.File]::WriteAllText((Join-Path $coreRuntime 'stop.request'), 'stop')
    for ($attempt = 0; $attempt -lt 60; $attempt++) {
      if (-not (Test-Path -LiteralPath (Join-Path $coreRuntime 'running.json'))) {
        Write-Output 'AgentGuard Core is stopped.'
        return
      }
      Start-Sleep -Milliseconds 250
    }
    throw 'Shutdown has not completed. The stop request remains in place; no unrelated process was stopped.'
  }
  if (-not (Test-Path -LiteralPath $corePython)) { throw 'Install the local Python environment first. See docs\CORE_APPLICATION.md.' }
  $sessionOutput = & $corePython $coreScript prepare
  if ($LASTEXITCODE -ne 0) { throw 'AgentGuard setup failed. See the error above and docs\CORE_APPLICATION.md.' }
  $session = $sessionOutput | ConvertFrom-Json
  $headers = @{Authorization = 'Bearer ' + $session.token}
  function Test-CoreReady {
    try {
      # Authenticated readiness also confirms this database, not just a process on the port.
      $identity = Invoke-RestMethod -Uri ($coreUrl + '/api/me') -Headers $headers -TimeoutSec 1 -MaximumRedirection 0
      return $identity.subject -eq 'local-desktop'
    } catch { return $false }
  }
  if (-not (Test-CoreReady)) {
    $process = Start-Process -FilePath $corePython -ArgumentList ('"' + $coreScript + '" serve') -WorkingDirectory $coreRoot -WindowStyle Hidden -PassThru -RedirectStandardOutput (Join-Path $coreRuntime 'launcher.log') -RedirectStandardError (Join-Path $coreRuntime 'launcher-error.log')
    $process.Dispose()
    for ($attempt = 0; $attempt -lt 60; $attempt++) {
      if (Test-CoreReady) { break }
      Start-Sleep -Milliseconds 250
    }
    if (-not (Test-CoreReady)) { throw 'Startup failed. Check .agentguard-core\launcher\services.log; port 8000 may already be in use.' }
  }
  if (-not $NoBrowser) {
    # A fragment is not sent to HTTP servers; the dashboard immediately removes it.
    Start-Process -FilePath ($coreUrl + '/#access_token=' + [Uri]::EscapeDataString($session.token))
  }
  Write-Output ('AgentGuard Core is ready at ' + $coreUrl + '. API and static worker are running.')
} catch {
  Write-Error $_.Exception.Message
  exit 1
}
