#Requires -RunAsAdministrator
#Requires -Version 5.1
<#
Copyright (C) 2025 SylPaMir
GPL-3.0-or-later
https://www.gnu.org/licenses/gpl-3.0.html
Version 0.4
Pour pouvoir executer ce script il faut : passer cette commande le terminal PowerShell (5.1)
Set-ExecutionPolicy -ExecutionPolicy Unrestricted -Scope LocalMachine

.\CreateRootCA-v0.4.ps1 -Action install
.\CreateRootCA-v0.4.ps1 -Action root
.\CreateRootCA-v0.4.ps1 -Action csr -SubCAName Server-SubCA -Profile SERVER
.\CreateRootCA-v0.4.ps1 -Action sign -SubCAName Server-SubCA -Profile SERVER
.\CreateRootCA-v0.4.ps1 -Action crl
.\CreateRootCA-v0.4.ps1 -Action bundle
#>
#######################################################################
# Collecte et validation des paramètres d'entrée
#######################################################################

[CmdletBinding()]
param(
    [Parameter(Mandatory)]
    [ValidateSet("install", "root", "csr", "sign", "crl", "cdp", "bundle")]
    [string]$Action,

    [ValidateNotNullOrEmpty()]
    [string]$ConfigPath = "C:\PKI\CA.conf",

    [ValidateSet("ROOT", "POLICY", "ISSUING")]
    [string]$CAType = "ISSUING",

    [ValidateSet("SERVER", "CLIENT", "CODESIGN", "MIXED")]
    [string]$Profile = "SERVER",

    [ValidatePattern('^[A-Za-z0-9][A-Za-z0-9._-]*$')]
    [string]$SubCAName
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

#######################################################################
# Verification du ficher de configuration de la RootCA
#######################################################################
$BaseDir = "C:\PKI"

if (-not (Test-Path -LiteralPath $BaseDir)) {
    New-Item -ItemType Directory -Path $BaseDir -Force | Out-Null
}

if (-not (Test-Path -LiteralPath $ConfigPath)) {
    @"
# Configuration de l'autorité de certification
CAName=SyD-CA
Domain=sypamir
Org=local
KeyType=RSA
RootValidityYears=20
CRLPeriodYears=5
"@ | Set-Content -LiteralPath $ConfigPath -Encoding ASCII

    throw "Le fichier $ConfigPath a été créé. Vérifiez ses valeurs puis relancez le script."
}

$settings = @{}
$allowedKeys = @(
    "CAName",
    "Domain",
    "Org",
    "KeyType",
    "RootValidityYears",
    "CRLPeriodYears"
)

foreach ($line in Get-Content -LiteralPath $ConfigPath) {
    $text = $line.Trim()

    if ([string]::IsNullOrWhiteSpace($text) -or
        $text.StartsWith("#") -or
        $text.StartsWith(";")) {
        continue
    }

    if ($text -notmatch '^([^=]+?)\s*=\s*(.*)$') {
        throw "Ligne invalide dans $ConfigPath : $line"
    }

    $key = $matches[1].Trim()
    $value = $matches[2].Trim()

    if ($key -notin $allowedKeys) {
        throw "Clé inconnue dans $ConfigPath : $key"
    }

    if ([string]::IsNullOrWhiteSpace($value)) {
        throw "La valeur de '$key' est vide dans $ConfigPath."
    }

    $settings[$key] = $value
}

foreach ($key in $allowedKeys) {
    if (-not $settings.ContainsKey($key)) {
        throw "La clé '$key' est absente de $ConfigPath."
    }
}

$CAName = [string]$settings["CAName"]
$Domain = [string]$settings["Domain"]
$Org = [string]$settings["Org"]
$KeyType = ([string]$settings["KeyType"]).ToUpperInvariant()

if ($KeyType -notin @("RSA", "ECDSA")) {
    throw "KeyType doit être RSA ou ECDSA dans $ConfigPath."
}

[int]$RootValidityYears = 0
if (-not [int]::TryParse(
    [string]$settings["RootValidityYears"],
    [ref]$RootValidityYears
) -or $RootValidityYears -lt 1 -or $RootValidityYears -gt 100) {
    throw "RootValidityYears doit être un nombre entre 1 et 100."
}

[int]$CRLPeriodYears = 0
if (-not [int]::TryParse(
    [string]$settings["CRLPeriodYears"],
    [ref]$CRLPeriodYears
) -or $CRLPeriodYears -lt 1 -or $CRLPeriodYears -gt 20) {
    throw "CRLPeriodYears doit être un nombre entre 1 et 20."
}

$FQDN = "$Domain.$Org"

#######################################################################
#Functions
#######################################################################
function Test-Administrator {
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = [Security.Principal.WindowsPrincipal]::new($identity)

    return $principal.IsInRole(
        [Security.Principal.WindowsBuiltInRole]::Administrator
    )
}

function Assert-LastExitCode {
    param(
        [Parameter(Mandatory)]
        [int]$ExitCode,

        [Parameter(Mandatory)]
        [string]$Operation
    )

    if ($ExitCode -ne 0) {
        throw "$Operation failed with exit code $ExitCode."
    }
}

function Install-ADCSRole {
    Write-Host "`nInstalling ADCS role..." -ForegroundColor Cyan

    try {
        Import-Module ServerManager -ErrorAction Stop
    }
    catch {
        throw "Impossible de charger ServerManager. Lancez le script dans Windows PowerShell 5.1 sur Windows Server. Détail : $_"
    }

    if (-not (Get-Command Install-WindowsFeature -ErrorAction SilentlyContinue)) {
        throw "Install-WindowsFeature est indisponible dans cette session PowerShell."
    }

    $result = Install-WindowsFeature `
        -Name ADCS-Cert-Authority `
        -IncludeManagementTools `
        -ErrorAction Stop

    if (-not $result.Success) {
        throw "L'installation du rôle AD CS a échoué. État : $($result.ExitCode)"
    }

    Write-Host "Résultat de l'installation : $($result.ExitCode)"
}

function Get-KeyParameters {
    param([string]$KeyType)

    switch ($KeyType) {
        "RSA" {
            [pscustomobject]@{
                Provider = "RSA#Microsoft Software Key Storage Provider"
                Hash = "SHA384"
                Length = 4096
            }
        }
        "ECDSA" {
            [pscustomobject]@{
                Provider = "ECDSA_P384#Microsoft Software Key Storage Provider"
                Hash = "SHA384"
                Length = 0
            }
        }
    }
}

function Get-PathLength {
    param([string]$CAType)

    switch ($CAType) {
        "ROOT"    { return 2 }
        "POLICY"  { return 1 }
        "ISSUING" { return 0 }
    }
}

function New-RootCA {
    $crypto = Get-KeyParameters -KeyType $KeyType
    $rootCAName = "$CAName"

    Write-Host "`nCreating Root CA: $rootCAName" -ForegroundColor Cyan

    $parameters = @{
        CAType = "StandaloneRootCA"
        CACommonName = $rootCAName
        CADistinguishedNameSuffix = "DC=$Domain,DC=$Org"
        CryptoProviderName = $crypto.Provider
        HashAlgorithmName = $crypto.Hash
        ValidityPeriod = "Years"
        ValidityPeriodUnits = $RootValidityYears
        DatabaseDirectory = "C:\Windows\System32\CertLog"
        LogDirectory = "C:\Windows\System32\CertLog"
        Force = $true
    }

    if ($KeyType -eq "RSA") {
        $parameters["KeyLength"] = $crypto.Length
    }

    Install-AdcsCertificationAuthority @parameters

    & certutil.exe -setreg "CA\AuditFilter" 127
    Assert-LastExitCode -ExitCode $LASTEXITCODE -Operation "Setting CA audit filter"

    & certutil.exe -setreg "CA\ValidityPeriodUnits" 20
    Assert-LastExitCode -ExitCode $LASTEXITCODE -Operation "Setting CA validity period"

    & certutil.exe -setreg "CA\CRLPeriodUnits" 5
    Assert-LastExitCode -ExitCode $LASTEXITCODE -Operation "Setting CRL period units"

    & certutil.exe -setreg "CA\CRLPeriod" "Years"
    Assert-LastExitCode -ExitCode $LASTEXITCODE -Operation "Setting CRL period"

    Restart-Service CertSvc -Force
    Configure-CDPAIA
}

function Configure-CDPAIA {
    Write-Host "`nConfiguring CDP/AIA" -ForegroundColor Cyan

    $configRoot = 'SYSTEM\CurrentControlSet\Services\CertSvc\Configuration'
    $configKeyPath = "HKLM:\$configRoot"
    $activeCA = (Get-ItemProperty -LiteralPath $configKeyPath -Name Active -ErrorAction Stop).Active

    if ([string]::IsNullOrWhiteSpace($activeCA)) {
        throw "Impossible de déterminer l'instance AD CS active dans le registre."
    }

    $registryPath = "$configRoot\$activeCA"
    $key = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey($registryPath, $true)

    if ($null -eq $key) {
        throw "Impossible d'ouvrir la configuration AD CS en écriture : HKLM:\$registryPath"
    }

    try {
        # Chaque élément du tableau devient une entrée REG_MULTI_SZ distincte.
        [string[]]$aiaEntries = @(
            '1:C:\Windows\System32\CertSrv\CertEnroll\%1_%3%4.crt'
            "2:http://pki.$FQDN/AIA/%1_%3%4.crt"
        )

        [string[]]$crlEntries = @(
            '1:C:\Windows\System32\CertSrv\CertEnroll\%3%8%9.crl'
            "2:http://pki.$FQDN/CRL/%3%8%9.crl"
        )

        $key.SetValue(
            'CACertPublicationURLs',
            $aiaEntries,
            [Microsoft.Win32.RegistryValueKind]::MultiString
        )

        $key.SetValue(
            'CRLPublicationURLs',
            $crlEntries,
            [Microsoft.Win32.RegistryValueKind]::MultiString
        )
    }
    finally {
        $key.Dispose()
    }

    Restart-Service CertSvc -Force

    Write-Host "`nConfiguration enregistrée :"
    & certutil.exe -getreg 'CA\CACertPublicationURLs'
    & certutil.exe -getreg 'CA\CRLPublicationURLs'
}

function Convert-CIDRToMask {
    param([Parameter(Mandatory)][string]$CIDR)

    $parts = $CIDR.Split('/')
    if ($parts.Count -ne 2) {
        throw "Invalid CIDR address: $CIDR"
    }

    $network = $parts[0]
    $prefixText = $parts[1]

    if (-not [IPAddress]::TryParse($network,[ref]$null)) {
        throw "Invalid IPv4 network address: $network"
    }

    [int]$prefix = 0
    if (-not [int]::TryParse($prefixText,[ref]$prefix) -or
        $prefix -lt 0 -or $prefix -gt 32) {
        throw "Invalid IPv4 prefix: $prefixText"
    }

    [uint32]$mask = 0
    for ($i = 0; $i -lt $prefix; $i++) {
        $mask = $mask -bor [uint32](1 -shl (31 - $i))
    }

    $maskIP = "{0}.{1}.{2}.{3}" -f `
        (($mask -shr 24) -band 255),
        (($mask -shr 16) -band 255),
        (($mask -shr 8) -band 255),
        ($mask -band 255)

    return "$network $maskIP"
}

function Get-SubCAProfile {
    param([Parameter(Mandatory)][string]$Profile)

    switch ($Profile.ToUpperInvariant()) {
        "SERVER" {
            [pscustomobject]@{
                Name = "SERVER"
                Description = "TLS Server CA"
                EKU = @("1.3.6.1.5.5.7.3.1")
            }
        }
        "CLIENT" {
            [pscustomobject]@{
                Name = "CLIENT"
                Description = "User Authentication CA"
                EKU = @("1.3.6.1.5.5.7.3.2")
            }
        }
        "CODESIGN" {
            [pscustomobject]@{
                Name = "CODESIGN"
                Description = "Code Signing CA"
                EKU = @("1.3.6.1.5.5.7.3.3")
            }
        }
        "MIXED" {
            [pscustomobject]@{
                Name = "MIXED"
                Description = "Server + Client CA"
                EKU = @(
                    "1.3.6.1.5.5.7.3.1"
                    "1.3.6.1.5.5.7.3.2"
                )
            }
        }
        default {
            throw "Unknown profile: $Profile"
        }
    }
}

function Get-SubConstraints {
    param([Parameter(Mandatory)][string]$SubCAName)

    switch ($SubCAName.ToUpperInvariant()) {
        "TLS-SERVERS-CA" {
            [pscustomobject]@{
                PathLength = 0
                DNS = @(
                    ".servers.$Domain.$Org"
                    ".apps.$Domain.$Org"
                    ".api.$Domain.$Org"
                )
                UPN = @()
                RFC822 = @()
                URI = @()
                IP = @(
                    "10.0.0.0/8"
                    "172.16.0.0/12"
                )
            }
        }
        "CLIENTS-CA" {
            [pscustomobject]@{
                PathLength = 0
                DNS = @()
                UPN = @("@$FQDN")
                RFC822 = @()
                URI = @()
                IP = @()
            }
        }
        "CODESIGN-CA" {
            [pscustomobject]@{
                PathLength = 0
                DNS = @()
                UPN = @()
                RFC822 = @("@dev.$FQDN")
                URI = @()
                IP = @()
            }
        }
        default {
            [pscustomobject]@{
                PathLength = 0
                DNS = @()
                UPN = @()
                RFC822 = @()
                URI = @()
                IP = @()
            }
        }
    }
}

function New-CSRINF {
    param(
        [Parameter(Mandatory)]
        [ValidatePattern('^[A-Za-z0-9][A-Za-z0-9._-]*$')]
        [string]$SubCAName,

        [Parameter(Mandatory)]
        [ValidateSet("RSA", "ECDSA")]
        [string]$KeyType
    )

    $infFile = Join-Path $BaseDir "$SubCAName.inf"

    $requestLines = @(
        '[Version]'
        'Signature="`$Windows NT`$"'
        ''
        '[NewRequest]'
        "Subject = `"CN=$SubCAName`""
    )

    if ($KeyType -eq "RSA") {
        $requestLines += @(
            'KeyAlgorithm = RSA'
            'KeyLength = 4096'
            'HashAlgorithm = SHA384'
            'KeySpec = 1'
            'KeyUsage = 0x06'
        )
    }
    else {
        $requestLines += @(
            'KeyAlgorithm = ECDSA_P384'
            'HashAlgorithm = SHA384'
            'KeySpec = 1'
            'KeyUsage = 0x06'
        )
    }

    $requestLines += @(
        'MachineKeySet = TRUE'
        'Exportable = FALSE'
        'RequestType = PKCS10'
        'ProviderName = "Microsoft Software Key Storage Provider"'
        'Silent = TRUE'
        ''
        '[Extensions]'
        '2.5.29.19 = "{critical}{text}"'
        '_continue_ = "ca=TRUE&pathlength=0"'
        '2.5.29.15 = "{critical}{hex}03 02 01 06"'
    )

    Set-Content -LiteralPath $infFile -Value $requestLines -Encoding ASCII
    return $infFile
}

function New-SubCACSR {
    param(
        [Parameter(Mandatory)][string]$SubCAName,
        [Parameter(Mandatory)][string]$Profile,
        [Parameter(Mandatory)][string]$KeyType
    )

    $profileData = Get-SubCAProfile -Profile $Profile

    Write-Host "`nGenerating SubCA CSR..." -ForegroundColor Cyan
    Write-Host "Profile: $($profileData.Name)"
    Write-Host "Description: $($profileData.Description)"

    $infFile = New-CSRINF -SubCAName $SubCAName -KeyType $KeyType
    $reqFile = Join-Path $BaseDir "$SubCAName.req"

    & certreq.exe -new $infFile $reqFile
    Assert-LastExitCode -ExitCode $LASTEXITCODE -Operation "CSR generation"

    if (-not (Test-Path -LiteralPath $reqFile)) {
        throw "CSR generation failed: $reqFile was not created."
    }

    Write-Host "`nCSR generated:"
    Write-Host $reqFile
    return $reqFile
}

function Show-SubCAConstraints {
    param([Parameter(Mandatory)][string]$SubCAName)

    $constraints = Get-SubConstraints -SubCAName $SubCAName

    Write-Host "`n============================="
    Write-Host "Name Constraints"
    Write-Host "=============================`n"
    Write-Host "PathLength: $($constraints.PathLength)"

    foreach ($item in @(
        @{ Name = "DNS"; Values = $constraints.DNS }
        @{ Name = "UPN"; Values = $constraints.UPN }
        @{ Name = "RFC822"; Values = $constraints.RFC822 }
        @{ Name = "URI"; Values = $constraints.URI }
        @{ Name = "IP"; Values = $constraints.IP }
    )) {
        if ($item.Values.Count -gt 0) {
            Write-Host "`n$($item.Name):"
            foreach ($value in $item.Values) {
                Write-Host "  $value"
            }
        }
    }
}

function New-PolicyINF {
    param(
        [Parameter(Mandatory)][string]$SubCAName,
        [Parameter(Mandatory)][string]$Profile
    )

    $constraints = Get-SubConstraints -SubCAName $SubCAName
    $policyFile = Join-Path $BaseDir "$SubCAName-policy.inf"
    $policy = [System.Collections.Generic.List[string]]::new()

    $policy.Add("[Version]")
    $policy.Add('Signature="$Windows NT$"')
    $policy.Add("")
    $policy.Add("[Extensions]")
    $policy.Add("")

    $policy.Add('2.5.29.19 = "{critical}{text}"')
    $policy.Add("ca=true")
    $policy.Add("pathlength=$($constraints.PathLength)")
    $policy.Add("")

    $policy.Add('2.5.29.15 = "{critical}{text}"')
    $policy.Add("keyCertSign")
    $policy.Add("cRLSign")
    $policy.Add("")

    $policy.Add('2.5.29.32 = "{text}"')
    switch ($Profile.ToUpperInvariant()) {
        "SERVER"   { $policy.Add("1.3.6.1.4.1.99999.1.1") }
        "CLIENT"   { $policy.Add("1.3.6.1.4.1.99999.1.2") }
        "CODESIGN" { $policy.Add("1.3.6.1.4.1.99999.1.3") }
        "MIXED"    { $policy.Add("1.3.6.1.4.1.99999.1.4") }
        default    { throw "Unknown profile: $Profile" }
    }
    $policy.Add("")

    $nameConstraints = [System.Collections.Generic.List[string]]::new()

    foreach ($value in $constraints.DNS) {
        $nameConstraints.Add("subtree=include")
        $nameConstraints.Add("dns=$value")
    }
    foreach ($value in $constraints.UPN) {
        $nameConstraints.Add("subtree=include")
        $nameConstraints.Add("upn=$value")
    }
    foreach ($value in $constraints.RFC822) {
        $nameConstraints.Add("subtree=include")
        $nameConstraints.Add("rfc822=$value")
    }
    foreach ($value in $constraints.URI) {
        $nameConstraints.Add("subtree=include")
        $nameConstraints.Add("url=$value")
    }
    foreach ($value in $constraints.IP) {
        $networkAndMask = Convert-CIDRToMask -CIDR $value
        $nameConstraints.Add("subtree=include")
        $nameConstraints.Add("ip=$networkAndMask")
    }

    if ($nameConstraints.Count -gt 0) {
        $policy.Add('2.5.29.30 = "{critical}{text}"')
        foreach ($line in $nameConstraints) {
            $policy.Add($line)
        }
        $policy.Add("")
    }

    $policy | Set-Content -LiteralPath $policyFile -Encoding ASCII
    return $policyFile
}

function Sign-SubCA {
    param(
        [Parameter(Mandatory)]
        [ValidateNotNullOrEmpty()]
        [string]$SubCAName,

        [Parameter(Mandatory)]
        [ValidateNotNullOrEmpty()]
        [string]$Profile,

        # Nom DNS ou NetBIOS du serveur hébergeant la Root CA.
        # Par défaut, on suppose que la Root CA est sur la machine courante.
        [ValidateNotNullOrEmpty()]
        [string]$CAHostName = $env:COMPUTERNAME,

        # À fournir lors d'un second passage si la demande a été mise en attente.
        [string]$RequestId
    )

    $requestFile = Join-Path $BaseDir "$SubCAName.req"
    if (-not (Test-Path -LiteralPath $requestFile)) {
        throw "CSR not found: $requestFile"
    }

    if ([string]::IsNullOrWhiteSpace($script:CAName)) {
        throw "La variable CAName du script n'est pas définie."
    }

    # Même convention que dans New-RootCA : <CAName>
    $rootCAName = '{0}' -f $script:CAName
    $caConfig = '{0}\{1}' -f $CAHostName, $rootCAName
    $certificateFile = Join-Path $BaseDir "$SubCAName.cer"

    if (-not $RequestId -and (Test-Path -LiteralPath $certificateFile)) {
        throw "Le fichier existe déjà : $certificateFile. Déplacez-le ou renommez-le avant de soumettre une nouvelle demande."
    }

    Write-Host "`nSigning SubCA..." -ForegroundColor Cyan
    Write-Host "CA: $caConfig"

    # Vérifie que cette configuration d'AC est joignable avant la soumission.
    & certutil.exe -config $caConfig -ping
    Assert-LastExitCode `
        -ExitCode $LASTEXITCODE `
        -Operation "Connecting to the Root CA"

    if ($RequestId) {
        $certreqArgs = @(
            "-retrieve"
            "-config"
            $caConfig
            $RequestId
            $certificateFile
        )
    }
    else {
        # -policy n'est pas une option valide pour certreq -submit.
        $certreqArgs = @(
            "-submit"
            "-config"
            $caConfig
            $requestFile
            $certificateFile
        )
    }

    & certreq.exe @certreqArgs
    Assert-LastExitCode `
        -ExitCode $LASTEXITCODE `
        -Operation "Subordinate CA request"

    if (-not (Test-Path -LiteralPath $certificateFile)) {
        Write-Warning "Aucun certificat n'a été récupéré. Si la demande est en attente, notez son Request ID, approuvez-la sur l'AC, puis relancez avec -RequestId."
        return
    }

    & certreq.exe -accept -machine $certificateFile
    Assert-LastExitCode `
        -ExitCode $LASTEXITCODE `
        -Operation "Installing the issued SubCA certificate"

    Write-Host "`nCertificate issued and installed:"
    Write-Host $certificateFile
}

function Publish-CRL {
    Write-Host "`nGenerating CRL..." -ForegroundColor Cyan

    $enrollDir = "C:\Windows\System32\CertSrv\CertEnroll"
    if (-not (Test-Path -LiteralPath $enrollDir -PathType Container)) {
        throw "Le dossier de publication local est introuvable : $enrollDir"
    }

    $service = Get-Service -Name CertSvc -ErrorAction Stop
    if ($service.Status -ne "Running") {
        throw "Le service Active Directory Certificate Services (CertSvc) n'est pas démarré."
    }

    Write-Host "`nCRL publication configuration:"
    $configOutput = & certutil.exe -getreg "CA\CRLPublicationURLs" 2>&1
    $configExitCode = $LASTEXITCODE
    $configOutput | ForEach-Object { Write-Host $_ }

    if ($configExitCode -ne 0) {
        throw "Impossible de lire CA\CRLPublicationURLs (code $configExitCode)."
    }

    Write-Host "`nRunning certutil -crl..."
    $crlOutput = & certutil.exe -crl 2>&1
    $crlExitCode = $LASTEXITCODE
    $crlOutput | ForEach-Object { Write-Host $_ }

    if ($crlExitCode -ne 0) {
        throw "La génération de la CRL a échoué (code $crlExitCode). Vérifiez les URL et les chemins configurés dans CA\CRLPublicationURLs."
    }

    Write-Host "`nCRL generated successfully."
    Get-ChildItem -LiteralPath $enrollDir -Filter "*.crl" |
        Sort-Object LastWriteTime -Descending |
        Select-Object -First 5 Name, LastWriteTime
}

function Export-RootBundle {
    $exportDir = Join-Path $BaseDir "Export"

    if (-not (Test-Path -LiteralPath $exportDir)) {
        New-Item -ItemType Directory -Path $exportDir -Force | Out-Null
    }

    & certutil.exe -ca.cert "$exportDir\RootCA.cer"
    Assert-LastExitCode -ExitCode $LASTEXITCODE -Operation "Exporting Root CA"

    & certutil.exe -crl
    Assert-LastExitCode -ExitCode $LASTEXITCODE -Operation "Generating CRL"

    Copy-Item `
        -LiteralPath "C:\Windows\System32\CertSrv\CertEnroll" `
        -Destination $exportDir `
        -Recurse `
        -Force

    Write-Host "`nBundle exported:"
    Write-Host $exportDir
}

#######################################################################
# Main
#######################################################################

if (-not (Test-Administrator)) {
    throw "Administrator privileges required."
}

switch ($Action) {
    "install" {
        Install-ADCSRole
    }
    "root" {
        New-RootCA
    }
    "csr" {
        if ([string]::IsNullOrWhiteSpace($SubCAName)) {
            throw "SubCAName is required."
        }
        New-SubCACSR `
            -SubCAName $SubCAName `
            -Profile $Profile `
            -KeyType $KeyType
    }
    "sign" {
        if ([string]::IsNullOrWhiteSpace($SubCAName)) {
            throw "SubCAName is required."
        }
        Sign-SubCA `
            -SubCAName $SubCAName `
            -Profile $Profile
    }
    "crl" {
        Publish-CRL
    }
    "cdp" {
        Configure-CDPAIA
    }
    "bundle" {
        Export-RootBundle
    }
}
