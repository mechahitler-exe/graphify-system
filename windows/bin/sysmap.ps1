<#
sysmap - query the pre-built map of THIS machine (cheap lookups; prefer over live scans).
Backed by Graphify's `system` subcommand. Skill: %USERPROFILE%\.claude\skills\system-map\SKILL.md

Windows twin of the Mac `sysmap` shell wrapper. Dispatches:
  explain | path | query   -> graphify <cmd> ... --graph <GRAPH>
  find | stats             -> python sysmap_query.py <GRAPH> <cmd> ...
  refresh | remap          -> graphify system <existing deep roots> ... (GRAPHIFY_OUT=<GDIR>)
  viz                      -> open graph.html
#>
$ErrorActionPreference = 'Stop'

$GDIR  = Join-Path $env:USERPROFILE '.graphify\system'
$GRAPH = Join-Path $GDIR 'graph.json'
$QUERY = Join-Path $GDIR 'sysmap_query.py'

# Resolve a Python interpreter (graphify itself runs on 3.x; `python` is on PATH).
$PY = (Get-Command python -ErrorAction SilentlyContinue).Source
if (-not $PY) { $PY = (Get-Command py -ErrorAction SilentlyContinue).Source }

# Candidate deep roots for refresh/remap - only existing ones are passed.
# Edit this list for your machine: add your own project/code folders, drop ones
# you do not want indexed. These are common defaults; non-existent ones are skipped.
$CandidateRoots = @(
  (Join-Path $env:USERPROFILE 'OneDrive\Desktop'),
  (Join-Path $env:USERPROFILE 'OneDrive\Documents'),
  (Join-Path $env:USERPROFILE 'Desktop'),
  (Join-Path $env:USERPROFILE 'Documents'),
  (Join-Path $env:USERPROFILE 'Downloads'),
  (Join-Path $env:USERPROFILE '.config'),
  (Join-Path $env:USERPROFILE 'Projects'),
  (Join-Path $env:USERPROFILE 'source'),
  (Join-Path $env:USERPROFILE 'repos'),
  (Join-Path $env:USERPROFILE 'code'),
  (Join-Path $env:USERPROFILE 'dev'),
  (Join-Path $env:USERPROFILE 'src'),
  (Join-Path $env:USERPROFILE 'workspace'),
  'C:\Program Files',
  'C:\Program Files (x86)'
)

function Get-DeepRootArgs {
  $a = @()
  foreach ($r in $CandidateRoots) {
    if (Test-Path -LiteralPath $r) { $a += @('--deep-root', $r) }
  }
  return $a
}

$cmd = if ($args.Count -gt 0) { $args[0] } else { '' }
$rest = if ($args.Count -gt 1) { $args[1..($args.Count - 1)] } else { @() }

switch ($cmd) {
  'explain' {
    if (-not $rest -or $rest.Count -eq 0) { Write-Host 'usage: sysmap explain <name>'; exit 1 }
    # Join so a multi-word name works even when the calling shell splits tokens.
    & graphify explain ($rest -join ' ') --graph $GRAPH
  }
  'path'    { & graphify path @rest --graph $GRAPH }
  'query'   {
    if (-not $rest -or $rest.Count -eq 0) { Write-Host 'usage: sysmap query <text>'; exit 1 }
    & graphify query ($rest -join ' ') --graph $GRAPH
  }
  { $_ -in 'find', 'where', 'search' } {
    if (-not $rest -or $rest.Count -eq 0) { Write-Host 'usage: sysmap find <text>'; exit 1 }
    if (-not $PY) { Write-Host 'sysmap: no python interpreter found for find/stats'; exit 1 }
    & $PY $QUERY $GRAPH 'find' ($rest -join ' ')
  }
  'stats' {
    if (-not $PY) { Write-Host 'sysmap: no python interpreter found for find/stats'; exit 1 }
    & $PY $QUERY $GRAPH 'stats'
  }
  'refresh' {
    $env:GRAPHIFY_OUT = $GDIR
    & graphify system @(Get-DeepRootArgs) --max-files 12000 --max-depth 6 --no-cluster @rest
  }
  'remap' {
    $env:GRAPHIFY_OUT = $GDIR
    & graphify system @(Get-DeepRootArgs) --max-files 12000 --max-depth 6 --remap @rest
  }
  'viz' {
    if (Test-Path -LiteralPath (Join-Path $GDIR 'graph.html')) { Invoke-Item (Join-Path $GDIR 'graph.html') }
    else { Write-Host 'sysmap: no graph.html yet - run: sysmap refresh' }
  }
  'serve' {
    if (-not $PY) { Write-Host 'sysmap: no python interpreter found for serve'; exit 1 }
    if ($rest -contains '--lan') {
      # LAN access needs a Windows Firewall rule. Scope it to LocalSubnet so only
      # devices on this network segment (e.g. your phone) can reach it - not the
      # open internet. Profile Any so it works even when the LAN is categorized
      # Public. Adding a rule needs admin: self-elevate once (a UAC prompt).
      $ruleName = 'sysmap map (LAN)'
      $haveRule = $null -ne (Get-NetFirewallRule -DisplayName $ruleName -ErrorAction SilentlyContinue)
      if (-not $haveRule) {
        $fwPort = '8765-8784'
        $numeric = ($rest | Where-Object { $_ -match '^\d+$' } | Select-Object -First 1)
        if ($numeric) { $fwPort = $numeric }
        Write-Host 'sysmap: adding a one-time Windows Firewall rule for LAN access (LocalSubnet only) - approve the UAC prompt...'
        $fw = "New-NetFirewallRule -DisplayName '$ruleName' -Description 'Allow same-subnet devices to reach the sysmap graph viewer' -Direction Inbound -Action Allow -Protocol TCP -LocalPort $fwPort -RemoteAddress LocalSubnet -Profile Any -Enabled True | Out-Null"
        try {
          Start-Process powershell -Verb RunAs -WindowStyle Hidden -Wait -ArgumentList '-NoProfile','-ExecutionPolicy','Bypass','-Command',$fw
          Write-Host 'sysmap: firewall rule added (remove later with: sysmap unshare).'
        } catch {
          Write-Host 'sysmap: firewall rule NOT added (UAC declined) - the phone may be blocked until you allow it.'
        }
      }
    }
    # Compute the REAL physical-LAN IPv4 (the adapter that owns the default
    # gateway), excluding virtual/VPN adapters (WSL/Hyper-V/Tailscale/NordVPN),
    # so the phone URL points at the reachable address - not a vEthernet/VPN IP.
    $serveArgs = @($GDIR) + $rest
    if ($rest -contains '--lan') {
      try {
        $cfg = Get-NetIPConfiguration -ErrorAction SilentlyContinue |
          Where-Object { $_.IPv4DefaultGateway -and $_.NetAdapter -and $_.NetAdapter.Status -eq 'Up' } |
          Where-Object { $_.InterfaceDescription -notmatch 'Hyper-V|Virtual|WSL|Tailscale|Nord|VPN|TAP|Loopback|Pseudo' } |
          Sort-Object { $_.NetAdapter.ifIndex } | Select-Object -First 1
        if ($cfg -and $cfg.IPv4Address) {
          $lanIp = $cfg.IPv4Address.IPAddress
          if ($lanIp) { $serveArgs += @('--advertise', $lanIp) }
        }
      } catch {}
    }
    & $PY (Join-Path $GDIR 'sysmap_serve.py') @serveArgs
  }
  'unshare' {
    # Remove the LAN firewall rule (self-elevate; reading/removing needs admin to delete).
    $ruleName = 'sysmap map (LAN)'
    $fw = "Get-NetFirewallRule -DisplayName '$ruleName' -ErrorAction SilentlyContinue | Remove-NetFirewallRule"
    Write-Host 'sysmap: removing the LAN firewall rule - approve the UAC prompt...'
    try { Start-Process powershell -Verb RunAs -WindowStyle Hidden -Wait -ArgumentList '-NoProfile','-ExecutionPolicy','Bypass','-Command',$fw; Write-Host 'sysmap: LAN sharing removed.' }
    catch { Write-Host 'sysmap: could not remove the rule (UAC declined).' }
  }
  { $_ -in '', 'help', '-h', '--help' } {
@'
sysmap - query the pre-built map of THIS machine (cheap; prefer over live scans)
  sysmap find <text>      search nodes (apps/services/settings/specs/files/network) - start here
  sysmap explain <name>   a node + its connections (installed_by, contains, runs, configured_by...)
  sysmap path <a> <b>     shortest path between two nodes
  sysmap query <text>     looser natural-language search
  sysmap stats            node counts by kind + last build time
  sysmap refresh          full re-scan (~20s)
  sysmap remap            incremental update (change-detection)
  sysmap viz              open the visual graph (file)
  sysmap serve [port]     serve the visual graph at http://127.0.0.1:8765 (this PC only)
  sysmap serve --lan      serve to your LAN (phone, etc.) at http://<this-PC-IP>:8765 (adds a LocalSubnet firewall rule)
  sysmap unshare          remove the LAN firewall rule added by `serve --lan`
'@ | Write-Host
  }
  default { Write-Host "sysmap: unknown command '$cmd' (try: sysmap help)"; exit 1 }
}
