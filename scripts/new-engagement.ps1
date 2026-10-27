<#
.SYNOPSIS
  Create engagements/<id>/ from the template and activate it.
.EXAMPLE
  .\scripts\new-engagement.ps1 EX-2026-001 --environment lab --type web-pentest
#>
[CmdletBinding()]
param([Parameter(ValueFromRemainingArguments = $true)][string[]]$Args)
$ErrorActionPreference = 'Stop'
$here = Split-Path -Parent $MyInvocation.MyCommand.Path
$python = $null
foreach ($c in @('python3', 'python', 'py')) { $cmd = Get-Command $c -ErrorAction SilentlyContinue; if ($cmd) { $python = $cmd.Source; break } }
if (-not $python) { Write-Error 'python 3 not found'; exit 1 }
$argv = @((Join-Path $here 'new_engagement.py')) + $Args
if ((Split-Path -Leaf $python) -in @('py', 'py.exe')) { $argv = @('-3') + $argv }  # only the Windows py launcher takes -3
& $python @argv
exit $LASTEXITCODE
