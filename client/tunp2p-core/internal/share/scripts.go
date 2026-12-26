package share

// The scripts in this file are the only SMB surface the core touches. Every one
// of them reads its values from the environment, and the test suite asserts that
// no user-supplied string appears in the script text, so what a peer can put in a
// share alias cannot reach the command parser.
//
// $ErrorActionPreference = 'Stop' is on every script that changes state: the
// cmdlets write an error record and carry on otherwise, and a share that was not
// created must not look like one that was.

// createShareScript publishes a folder to Everyone. The grant is what the
// firewall scope makes safe: only a machine that already holds the room's PSK can
// reach TCP/445 on this interface.
const createShareScript = `$ErrorActionPreference = 'Stop'
$params = [ordered]@{
  Name                  = $env:SHARE_NAME
  Path                  = $env:SHARE_PATH
  Description           = $env:SHARE_ALIAS
  FolderEnumValue       = 'DoNotEnumerate'
  ContinuouslyAvailable = $false
}
if ($env:SHARE_ACCESS -eq 'Read') {
  $params['Readonly'] = @('Everyone')
} else {
  $params['Change'] = @('Everyone')
}
$existing = Get-SmbShare -Name $env:SHARE_NAME -ErrorAction SilentlyContinue
if ($existing) {
  # Recreating is how the permission is changed, so an existing share with the
  # wrong access must be removed first rather than left half-updated.
  Remove-SmbShare -Name $env:SHARE_NAME -Confirm:$false
}
New-SmbShare @params | Select-Object Name, Path | ConvertTo-Json -Compress
`

const removeShareScript = `$ErrorActionPreference = 'SilentlyContinue'
Remove-SmbShare -Name $env:SHARE_NAME -Confirm:$false
`

const listSharesScript = `$ErrorActionPreference = 'SilentlyContinue'
Get-SmbShare | Where-Object { $_.Name -like 'TunP2P-*' } |
  Select-Object Name, Path | ConvertTo-Json -Compress
`

// listOpenFilesScript answers "who is reading my folder right now". Windows
// counts bytes per session rather than per file, so a transfer row carries a
// name and a client instead of a progress bar.
const listOpenFilesScript = `$ErrorActionPreference = 'SilentlyContinue'
Get-SmbOpenFile | Where-Object { $_.ShareName -like 'TunP2P-*' } |
  Select-Object ShareName, Path, ClientUserName, SessionId | ConvertTo-Json -Compress
`

// mountScript builds the UNC inside the script from a host and a share name that
// have both already been validated, which is what keeps a peer's alias out of
// any path the shell could interpret.
const mountScript = `$ErrorActionPreference = 'Stop'
$unc = '\\' + $env:REMOTE_HOST + '\' + $env:REMOTE_SHARE
New-SmbMapping -LocalPath $env:LOCAL_PATH -RemotePath $unc -Persistent $false |
  Select-Object LocalPath, RemotePath, Status | ConvertTo-Json -Compress
`

const unmountScript = `$ErrorActionPreference = 'SilentlyContinue'
Remove-SmbMapping -LocalPath $env:LOCAL_PATH -Force -Confirm:$false
`

const listMappingsScript = `$ErrorActionPreference = 'SilentlyContinue'
Get-SmbMapping | Select-Object LocalPath, RemotePath, Status | ConvertTo-Json -Compress
`

// listDrivesScript answers one question about one letter: is it taken? Both a
// live volume and a stale mapping count as taken, because New-SmbMapping refuses
// either and a mapped drive the user can see in Explorer is data loss if we
// overwrite it.
const listDrivesScript = `$ErrorActionPreference = 'SilentlyContinue'
$path = $env:DRIVE + ':\'
$busy = (Test-Path -LiteralPath $path) -or [System.IO.DriveInfo]::new($path).DriveType -ne 'Unknown'
if ($busy) { 'busy' } else { 'free' }
`

// guestAccessScript is the one part of this package that changes how the whole
// machine behaves, so it runs only when the caller asked for guest mapping.
//
// Windows 10 and later refuse an insecure guest logon by default and demand
// signing that a plain share does not offer. The two switches below are what the
// documented SMB-over-VPN guidance also sets; the room's traffic is private and
// encrypted at the data plane, but the trade-off is host-wide and belongs in the
// help text rather than being hidden here.
const guestAccessScript = `$ErrorActionPreference = 'Stop'
$key = 'HKLM:\SYSTEM\CurrentControlSet\Services\LanmanWorkstation\Parameters'
if (-not (Test-Path $key)) { New-Item -Path $key -Force | Out-Null }
Set-ItemProperty -Path $key -Name AllowInsecureGuestAuth -Value 1 -Type DWord
try {
  Set-SmbClientConfiguration -RequireSecuritySignature $false -Confirm:$false -ErrorAction Stop | Out-Null
} catch {
  # A client without the SMB service running cannot map anything anyway; the
  # mount that follows reports the real failure.
}
`

// serviceScript reports whether the machine can host shares at all. The status
// and start type are compared as enum names rather than shown to the parser, so
// a localised build of Windows answers the same way an English one does.
const serviceScript = `$ErrorActionPreference = 'SilentlyContinue'
$s = Get-Service -Name LanmanServer
[PSCustomObject]@{
  status     = [string]$s.Status
  startType  = [string]$s.StartType
} | ConvertTo-Json -Compress
`

// firewallScript reads back the one rule this package owns. netsh prints
// localised labels, so the check goes through the cmdlets and compares enum
// names, which are the same in every language.
const firewallScript = `$ErrorActionPreference = 'SilentlyContinue'
$rule = Get-NetFirewallRule -DisplayName $env:RULE_NAME -ErrorAction SilentlyContinue
if (-not $rule) {
  [PSCustomObject]@{ present = $false } | ConvertTo-Json -Compress
  return
}
$filter = $rule | Get-NetFirewallInterfaceFilter
[PSCustomObject]@{
  present     = $true
  enabled     = ($rule.Enabled -eq 'True')
  profile     = [string]$rule.Profile
  localPort   = (($rule | Get-NetFirewallPortFilter).LocalPort | Out-String).Trim()
  interfaces  = @($filter.InterfaceAlias)
} | ConvertTo-Json -Compress
`
