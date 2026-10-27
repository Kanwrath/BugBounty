<#
.SYNOPSIS
  Import a HackerOne program's structured scope into an engagement.
.DESCRIPTION
  Needs H1_USERNAME and H1_API_TOKEN in the environment. To set the token for
  this PowerShell session without echoing it (works on Windows PowerShell 5.1):
    $env:H1_USERNAME = 'yourname'
    $env:H1_API_TOKEN = [Net.NetworkCredential]::new('', (Read-Host 'H1 API token' -AsSecureString)).Password
.EXAMPLE
  .\scripts\h1-scope.ps1 example --create
#>
[CmdletBinding()]
param([Parameter(ValueFromRemainingArguments = $true)][string[]]$Args)
$ErrorActionPreference = 'Stop'
$here = Split-Path -Parent $MyInvocation.MyCommand.Path
$python = $null
foreach ($c in @('python3', 'python', 'py')) { $cmd = Get-Command $c -ErrorAction SilentlyContinue; if ($cmd) { $python = $cmd.Source; break } }
if (-not $python) { Write-Error 'python 3 not found'; exit 1 }
$argv = @((Join-Path $here 'h1_scope.py')) + $Args
if ((Split-Path -Leaf $python) -in @('py', 'py.exe')) { $argv = @('-3') + $argv }
& $python @argv
exit $LASTEXITCODE
