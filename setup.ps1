param([string]$Target = '.', [ValidateSet('Both','Server','Client')][string]$Role = 'Both')
$ErrorActionPreference = 'Stop'
$keytool = (Get-Command keytool -ErrorAction Stop).Source
$root = (New-Item -ItemType Directory -Path $Target -Force).FullName

function New-Profile([string]$name) {
    $dir = Join-Path $root $name
    if (Test-Path -LiteralPath $dir) { throw "Profile already exists: $dir" }
    New-Item -ItemType Directory -Path $dir | Out-Null
    $bytes = New-Object byte[] 32
    $rng = [Security.Cryptography.RandomNumberGenerator]::Create()
    try { $rng.GetBytes($bytes) } finally { $rng.Dispose() }
    [IO.File]::WriteAllText((Join-Path $dir 'password.txt'), [Convert]::ToBase64String($bytes))
    return $dir
}
function New-Key([string]$dir, [string]$alias, [string]$algorithm, [string[]]$extra) {
    $common = @('-alias',$alias,'-keystore',(Join-Path $dir 'identity.p12'),'-storetype','PKCS12',
        '-storepass:file',(Join-Path $dir 'password.txt'))
    & $keytool -genkeypair @common -keyalg $algorithm -dname "CN=$alias" -validity 365 @extra
    if ($LASTEXITCODE -ne 0) { throw "Key generation failed: $alias" }
    & $keytool -exportcert @common -file (Join-Path $dir "$alias.cer")
    if ($LASTEXITCODE -ne 0) { throw "Certificate export failed: $alias" }
}
$names = if ($Role -eq 'Both') { @('server','client') } else { @($Role.ToLowerInvariant()) }
foreach ($name in $names) {
    if (Test-Path -LiteralPath (Join-Path $root $name)) { throw "Profile already exists: $name" }
}
if ($names -contains 'server') {
    $server = New-Profile 'server'
    New-Key $server 'server' 'EC' @('-groupname','secp256r1','-ext','EKU=serverAuth')
}
if ($names -contains 'client') {
    $client = New-Profile 'client'
    New-Key $client 'ed25519' 'Ed25519' @()
    New-Key $client 'ecdsa' 'EC' @('-groupname','secp256r1')
}
if ($Role -eq 'Both') {
    Copy-Item -LiteralPath (Join-Path $server 'server.cer') -Destination $client
    foreach ($alias in 'ed25519','ecdsa') {
        Copy-Item -LiteralPath (Join-Path $client "$alias.cer") -Destination $server
    }
}
Write-Output 'Profiles created. Keep identity.p12 and password.txt on their owner machine.'
