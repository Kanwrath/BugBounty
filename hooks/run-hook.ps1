<#
.SYNOPSIS
  PowerShell shim for Kanwrath_SecAgents hooks.

.DESCRIPTION
  Equivalent of run-hook.sh for environments where hook commands run under
  PowerShell (for example a manual test from a PowerShell prompt, or a
  settings.json that invokes pwsh explicitly). Passes the hook payload from
  the pipeline or stdin through to hooks/secagents_gate.py with the requested mode.

.EXAMPLE
  Get-Content payload.json -Raw | .\hooks\run-hook.ps1 pre-bash
.EXAMPLE
  '{"tool_name":"Bash","tool_input":{"command":"nmap -sV 192.0.2.10"}}' | .\hooks\run-hook.ps1 pre-bash
#>
[CmdletBinding()]
param(
    [Parameter(Position = 0, Mandatory = $true)]
    [string]$Mode,

    [Parameter(ValueFromPipeline = $true)]
    [string[]]$Payload,

    [Parameter(Position = 1, ValueFromRemainingArguments = $true)]
    [string[]]$Rest
)

begin {
    $ErrorActionPreference = 'Stop'
    $here = Split-Path -Parent $MyInvocation.MyCommand.Path
    $gate = Join-Path $here 'secagents_gate.py'
    $lines = [System.Collections.Generic.List[string]]::new()
}

process {
    foreach ($p in $Payload) { if ($null -ne $p) { $lines.Add($p) } }
}

end {
    $python = $null
    foreach ($candidate in @('python3', 'python', 'py')) {
        $cmd = Get-Command $candidate -ErrorAction SilentlyContinue
        if ($cmd) { $python = $cmd.Source; break }
    }

    if (-not $python) {
        if ($Mode -in @('pre-bash', 'webfetch', 'agent', 'mcp')) {
            Write-Output '{"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"ask","permissionDecisionReason":"[secagents] No Python 3 interpreter found for the approval gate. Install Python 3.10+ and run pip install -r requirements-dev.txt."}}'
        }
        exit 0
    }

    # Pipeline input wins; otherwise read whatever is on stdin (redirected file or host).
    $stdin = if ($lines.Count -gt 0) { $lines -join "`n" } elseif ([Console]::IsInputRedirected) { [Console]::In.ReadToEnd() } else { '' }

    $argv = @($gate, $Mode) + $Rest
    if ((Split-Path -Leaf $python) -in @('py', 'py.exe')) { $argv = @('-3') + $argv }  # only the Windows py launcher takes -3
    $stdin | & $python @argv
    exit 0
}
