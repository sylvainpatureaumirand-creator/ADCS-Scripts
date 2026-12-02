#Requires -RunAsAdministrator

#/*
# * Copyright (C) 2025 SylPaMir <sylvain.patureau.mirand@gmail.com>
# * This file is part of PowerShell Project.
# *
# * SyD is free software: you can redistribute it and/or modify
# * it under the terms of the GNU General Public License as published by
# * the Free Software Foundation, either version 3 of the License, or
# * (at your option) any later version.
# *
# * SyD is distributed in the hope that it will be useful,
# * but WITHOUT ANY WARRANTY; without even the implied warranty of
# * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
# * GNU General Public License for more details.
# *
# * You should have received a copy of the GNU General Public License
# * along with this project.  If not, see <https://www.gnu.org/licenses/>.
#*/ 

###########################################################################################################
# Script de déploiement d'un ADCS et de création de la RootCa de sa CRL, de creation de Sub
###########################################################################################################


param(

    [Parameter(Mandatory=$true)]
    [ValidateSet(
        "install",
        "root",
        "csr",
        "sign",
        "crl",
        "bundle"
    )]
    [string]$Action,

    [string]$CAName = "CORP",

    [string]$Domain = "corp",

    [string]$Org = "local",

    [ValidateSet(
        "RSA",
        "ECDSA"
    )]
    [string]$KeyType = "RSA",

    [ValidateSet(
        "ROOT",
        "POLICY",
        "ISSUING"
    )]
    [string]$CAType = "ISSUING",

    [ValidateSet(
        "SERVER",
        "CLIENT",
        "CODESIGN",
        "MIXED"
    )]
    [string]$Profile = "SERVER",

    [string]$SubCAName

)

$FQDN = "$Domain.$Org"

$BaseDir = "C:\PKI"

if(!(Test-Path $BaseDir))
{
    New-Item `
        -ItemType Directory `
        -Path $BaseDir `
        -Force | Out-Null
}

###########################################################
# ADMIN CHECK
###########################################################

function Test-Administrator {

    $CurrentUser = New-Object Security.Principal.WindowsPrincipal(
        [Security.Principal.WindowsIdentity]::GetCurrent()
    )

    return $CurrentUser.IsInRole(
        [Security.Principal.WindowsBuiltInRole]::Administrator
    )
}

###########################################################
# INSTALL ADCS
###########################################################

function Install-ADCSRole {

    Write-Host ""
    Write-Host "Installing ADCS..."
    Write-Host ""

    Install-WindowsFeature `
        ADCS-Cert-Authority `
        -IncludeManagementTools
}

###########################################################
# CRYPTO PARAMETERS
###########################################################

function Get-KeyParameters {

    param(
        [string]$KeyType
    )

    switch($KeyType)
    {
        "RSA" {

            return @{

                Provider = "RSA#Microsoft Software Key Storage Provider"
                Hash = "SHA384"
                Length = 4096
            }
        }

        "ECDSA" {

            return @{

                Provider = "ECDSA_P384#Microsoft Software Key Storage Provider"
                Hash = "SHA384"
                Length = 0
            }
        }
    }
}

###########################################################
# PATH LENGTH
###########################################################

function Get-PathLength {

    param(
        [string]$CAType
    )

    switch($CAType)
    {
        "ROOT"    { return 2 }
        "POLICY"  { return 1 }
        "ISSUING" { return 0 }
    }
}

###########################################################
# ROOT CA CREATION
###########################################################

function New-RootCA {

    $Crypto = Get-KeyParameters $KeyType

    $RootCAName = "$CAName-ROOT-CA"

    Write-Host ""
    Write-Host "Creating Root CA : $RootCAName"
    Write-Host ""

    if($KeyType -eq "RSA")
    {
        Install-AdcsCertificationAuthority `
            -CAType StandaloneRootCA `
            -CACommonName $RootCAName `
            -CADistinguishedNameSuffix "DC=$Domain,DC=$Org" `
            -CryptoProviderName $Crypto.Provider `
            -HashAlgorithmName $Crypto.Hash `
            -KeyLength $Crypto.Length `
            -ValidityPeriod Years `
            -ValidityPeriodUnits 20 `
            -DatabaseDirectory "C:\Windows\System32\CertLog" `
            -LogDirectory "C:\Windows\System32\CertLog" `
            -Force
    }
    else
    {
        Install-AdcsCertificationAuthority `
            -CAType StandaloneRootCA `
            -CACommonName $RootCAName `
            -CADistinguishedNameSuffix "DC=$Domain,DC=$Org" `
            -CryptoProviderName $Crypto.Provider `
            -HashAlgorithmName $Crypto.Hash `
            -ValidityPeriod Years `
            -ValidityPeriodUnits 20 `
            -DatabaseDirectory "C:\Windows\System32\CertLog" `
            -LogDirectory "C:\Windows\System32\CertLog" `
            -Force
    }

    certutil -setreg CA\AuditFilter 127

    certutil -setreg CA\ValidityPeriodUnits 20

    certutil -setreg CA\CRLPeriodUnits 5

    certutil -setreg CA\CRLPeriod "Years"

    Restart-Service CertSvc

    Configure-CDPAIA
}

###########################################################
# CONFIGURE AIA CDP
###########################################################

function Configure-CDPAIA {

    Write-Host ""
    Write-Host "Configuring CDP/AIA"
    Write-Host ""

    certutil -setreg CA\CACertPublicationURLs `
"1:C:\Windows\System32\CertSrv\CertEnroll\%1_%3%4.crt
2:http://pki.$FQDN/aia/%1_%3%4.crt"

    certutil -setreg CA\CRLPublicationURLs `
"1:C:\Windows\System32\CertSrv\CertEnroll\%3%8%9.crl
2:http://pki.$FQDN/crl/%3%8%9.crl"

    Restart-Service CertSvc
}

###########################################################
# CIDR TO MASK
###########################################################

function Convert-CIDRToMask {

    param(
        [string]$CIDR
    )

    $Network,$Prefix = $CIDR.Split('/')
    $Mask = [uint32]0

    for($i=0;$i -lt $Prefix;$i++)
    {
        $Mask = $Mask -bor (1 -shl (31-$i))
    }

    $MaskIP = "{0}.{1}.{2}.{3}" -f `
        (($Mask -shr 24)-band 255),
        (($Mask -shr 16)-band 255),
        (($Mask -shr 8)-band 255),
        ($Mask-band 255)

    return "$Network $MaskIP"
}

###########################################################
# SUBCA PROFILES
###########################################################

function Get-SubCAProfile {

    param(
        [string]$Profile
    )

    switch($Profile.ToUpper())
    {

        "SERVER" {
            return @{
                Name = "SERVER"
                Description = "TLS Server CA"
                EKU = @(
                    "1.3.6.1.5.5.7.3.1"
                )
            }
        }

        "CLIENT" {

            return @{
                Name = "CLIENT"
                Description = "User Authentication CA"
                EKU = @(
                    "1.3.6.1.5.5.7.3.2"
                )
            }
        }

        "CODESIGN" {

            return @{
                Name = "CODESIGN"
                Description = "Code Signing CA"
                EKU = @(
                    "1.3.6.1.5.5.7.3.3"
                )
            }
        }

        "MIXED" {

            return @{
                Name = "MIXED"
                Description = "Server + Client CA"
                EKU = @(
                    "1.3.6.1.5.5.7.3.1"
                    "1.3.6.1.5.5.7.3.2"
                )
            }
        }

        default {

            throw "Unknown profile : $Profile"
        }
    }
}

###########################################################
# NAME CONSTRAINT PROFILES
###########################################################

function Get-SubConstraints {

    param(
        [string]$SubCAName
    )

    switch($SubCAName.ToUpper())
    {

        ###################################################
        # TLS SERVERS
        ###################################################

        "TLS-SERVERS-CA" {

            return @{

                PathLength = 0

                DNS = @(
                    ".servers.corp.local"
                    ".apps.corp.local"
                    ".api.corp.local"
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

        ###################################################
        # CLIENTS
        ###################################################

        "CLIENTS-CA" {
            return @{
                PathLength = 0
                DNS = @()
                UPN = @(
                    "@corp.local"
                )
                RFC822 = @()
                URI = @()
                IP = @()
            }
        }

        ###################################################
        # DEVELOPER CA
        ###################################################

        "CODESIGN-CA" {
            return @{
                PathLength = 0
                DNS = @()
                UPN = @()
                RFC822 = @(
                    "@dev.corp.local"
                )
                URI = @()
                IP = @()
            }
        }

        ###################################################
        # DEFAULT
        ###################################################

        default {
            return @{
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

###########################################################
# BUILD CSR INF
###########################################################

function New-CSRINF {

    param(
        [string]$SubCAName,
        [string]$KeyType
    )

    $INFFile = Join-Path $BaseDir "$SubCAName.inf"
    if($KeyType -eq "RSA")
    {

@"
[Version]
Signature=`"$Windows NT$`"
[NewRequest]
Subject = `"CN=$SubCAName`"
KeyAlgorithm = RSA
KeyLength = 4096
HashAlgorithm = SHA384
MachineKeySet = TRUE
Exportable = FALSE
RequestType = PKCS10
KeySpec = 1
KeyUsage = 0x06
ProviderName = `"Microsoft Software Key Storage Provider`"
Silent = TRUE
"@ | Out-File $INFFile -Encoding ASCII

    }
    else
    {

@"
[Version]
Signature=`"$Windows NT$`"
[NewRequest]
Subject = `"CN=$SubCAName`"
KeyAlgorithm = ECDSA_P384
HashAlgorithm = SHA384
MachineKeySet = TRUE
Exportable = FALSE
RequestType = PKCS10
KeySpec = 1
KeyUsage = 0x06
ProviderName = `"Microsoft Software Key Storage Provider`"
Silent = TRUE

"@ | Out-File $INFFile -Encoding ASCII
    }
    return $INFFile
}

###########################################################
# CREATE SUBCA CSR
###########################################################

function New-SubCACSR {
    param(
        [Parameter(Mandatory)]
        [string]$SubCAName,
        [Parameter(Mandatory)]
        [string]$Profile,
        [Parameter(Mandatory)]
        [string]$KeyType
    )

    Write-Host ""
    Write-Host "Generating SubCA CSR..."
    Write-Host ""

    $ProfileData = Get-SubCAProfile $Profile

    Write-Host "Profile : $($ProfileData.Name)"
    Write-Host "Description : $($ProfileData.Description)"
    Write-Host ""

    $INFFile = New-CSRINF `
        -SubCAName $SubCAName `
        -KeyType $KeyType

    $REQFile = Join-Path $BaseDir "$SubCAName.req"

    certreq `
        -new `
        $INFFile `
        $REQFile

    if(!(Test-Path $REQFile))
    {
        throw "CSR generation failed."
    }

    Write-Host ""
    Write-Host "CSR generated:"
    Write-Host $REQFile
    Write-Host ""

    return $REQFile
}

###########################################################
# DISPLAY CONSTRAINTS
###########################################################

function Show-SubCAConstraints {

    param(
        [string]$SubCAName
    )

    $Constraints = Get-SubConstraints $SubCAName

    Write-Host ""
    Write-Host "============================="
    Write-Host "Name Constraints"
    Write-Host "============================="
    Write-Host ""

    Write-Host "PathLength : $($Constraints.PathLength)"

    if($Constraints.DNS.Count -gt 0)
    {
        Write-Host ""
        Write-Host "DNS :"

        foreach($Value in $Constraints.DNS)
        {
            Write-Host "  $Value"
        }
    }

    if($Constraints.UPN.Count -gt 0)
    {
        Write-Host ""
        Write-Host "UPN :"

        foreach($Value in $Constraints.UPN)
        {
            Write-Host "  $Value"
        }
    }

    if($Constraints.RFC822.Count -gt 0)
    {
        Write-Host ""
        Write-Host "RFC822 :"

        foreach($Value in $Constraints.RFC822)
        {
            Write-Host "  $Value"
        }
    }

    if($Constraints.URI.Count -gt 0)
    {
        Write-Host ""
        Write-Host "URI :"

        foreach($Value in $Constraints.URI)
        {
            Write-Host "  $Value"
        }
    }

    if($Constraints.IP.Count -gt 0)
    {
        Write-Host ""
        Write-Host "IP :"

        foreach($Value in $Constraints.IP)
        {
            Write-Host "  $Value"
        }
    }
    Write-Host ""
}

###########################################################
# POLICY INF GENERATION
###########################################################

function New-PolicyINF {

    param(

        [string]$SubCAName,
        [string]$Profile

    )

    $Constraints = Get-SubConstraints $SubCAName
    $PolicyFile = Join-Path $BaseDir "$SubCAName-policy.inf"
    $Policy = @()

    #######################################################
    # VERSION
    #######################################################

    $Policy += "[Version]"
    $Policy += 'Signature="$Windows NT$"'
    $Policy += ""

    #######################################################
    # EXTENSIONS
    #######################################################

    $Policy += "[Extensions]"

    #######################################################
    # BASIC CONSTRAINTS
    #######################################################

    $Policy += '2.5.29.19="{critical}{text}"'
    $Policy += "CA=TRUE&PathLength=$($Constraints.PathLength)"
    $Policy += ""

    #######################################################
    # KEY USAGE
    #######################################################

    $Policy += '2.5.29.15="{critical}{text}"'
    $Policy += "KeyCertSign"
    $Policy += "CRLSign"
    $Policy += ""

    #######################################################
    # CERTIFICATE POLICIES
    #######################################################

    $Policy += '2.5.29.32="{text}"'

    switch($Profile)
    {
        "SERVER" {
            $Policy += "1.3.6.1.4.1.99999.1.1"
        }
        "CLIENT" {
            $Policy += "1.3.6.1.4.1.99999.1.2"
        }
        "CODESIGN" {
            $Policy += "1.3.6.1.4.1.99999.1.3"
        }
        "MIXED" {
            $Policy += "1.3.6.1.4.1.99999.1.4"
        }
    }

    $Policy += ""

    #######################################################
    # NAME CONSTRAINTS
    #######################################################

    $NC = @()

    foreach($DNS in $Constraints.DNS)
    {
        $NC += "SubTree=Include&DNS=$DNS"
    }

    foreach($UPN in $Constraints.UPN)
    {
        $NC += "SubTree=Include&UPN=$UPN"
    }

    foreach($RFC822 in $Constraints.RFC822)
    {
        $NC += "SubTree=Include&RFC822=$RFC822"
    }

    foreach($URI in $Constraints.URI)
    {
        $NC += "SubTree=Include&URL=$URI"
    }

    foreach($IP in $Constraints.IP)
    {
        $MaskIP = Convert-CIDRToMask $IP

        $NC += "SubTree=Include&IP=$MaskIP"
    }

    if($NC.Count -gt 0)
    {
        $Policy += '2.5.29.30="{critical}{text}"'
        foreach($Line in $NC)
        {
            $Policy += $Line
        }
        $Policy += ""
    }

    #######################################################
    # WRITE FILE
    #######################################################

    $Policy | Out-File `
        $PolicyFile `
        -Encoding ASCII

    return $PolicyFile
}

###########################################################
# SIGN SUBCA
###########################################################

function Sign-SubCA {

    param(

        [Parameter(Mandatory)]
        [string]$SubCAName,
        [Parameter(Mandatory)]
        [string]$Profile

    )

    $RequestFile = Join-Path `
        $BaseDir `
        "$SubCAName.req"

    if(!(Test-Path $RequestFile))
    {
        throw "CSR not found : $RequestFile"
    }

    $PolicyFile = New-PolicyINF `
        -SubCAName $SubCAName `
        -Profile $Profile

    $CertificateFile = Join-Path `
        $BaseDir `
        "$SubCAName.cer"

    Write-Host ""
    Write-Host "Signing SubCA..."
    Write-Host ""

    certreq `
        -submit `
        -policy $PolicyFile `
        $RequestFile `
        $CertificateFile

    if($LASTEXITCODE -ne 0)
    {
        throw "Certificate issuance failed."
    }

    Write-Host ""
    Write-Host "Certificate issued:"
    Write-Host $CertificateFile
    Write-Host ""
}

###########################################################
# GENERATE CRL
###########################################################

function Publish-CRL {

    Write-Host ""
    Write-Host "Generating CRL..."
    Write-Host ""

    certutil -crl

    if($LASTEXITCODE -ne 0)
    {
        throw "CRL generation failed."
    }

    Write-Host ""
    Write-Host "CRL generated."
    Write-Host ""
}

###########################################################
# EXPORT ROOT BUNDLE
###########################################################

function Export-RootBundle {

    $ExportDir = Join-Path `
        $BaseDir `
        "Export"

    if(!(Test-Path $ExportDir))
    {
        New-Item `
            -ItemType Directory `
            -Path $ExportDir `
            -Force | Out-Null
    }

    certutil -ca.cert `
        "$ExportDir\RootCA.cer"

    certutil -crl

    Copy-Item `
        "C:\Windows\System32\CertSrv\CertEnroll\*" `
        $ExportDir `
        -Force

    Write-Host ""
    Write-Host "Bundle exported :"
    Write-Host $ExportDir
    Write-Host ""
}

###########################################################
# DISPLAY HIERARCHY
###########################################################

function Show-PKIHierarchy {

    Write-Host ""
    Write-Host "==============================="
    Write-Host "PKI HIERARCHY"
    Write-Host "==============================="
    Write-Host ""

    Write-Host "ROOT CA"
    Write-Host "  |"
    Write-Host "  +-- TLS-SERVERS-CA"
    Write-Host "  |      DNS=.servers.corp.local"
    Write-Host "  |      DNS=.apps.corp.local"
    Write-Host "  |"
    Write-Host "  +-- CLIENTS-CA"
    Write-Host "  |      UPN=@corp.local"
    Write-Host "  |"
    Write-Host "  +-- CODESIGN-CA"
    Write-Host "         RFC822=@dev.corp.local"

    Write-Host ""
}

###########################################################
# PQC PREPARATION
###########################################################

function Show-PQCStatus {

    Write-Host ""
    Write-Host "==============================="
    Write-Host "PQC PREPARATION"
    Write-Host "==============================="
    Write-Host ""

    Write-Host "Current ADCS status :"
    Write-Host "  RSA      : Supported"
    Write-Host "  ECDSA    : Supported"

    Write-Host ""
    Write-Host "Future Hybrid Profiles :"
    Write-Host ""

    Write-Host "  RSA4096 + ML-DSA-65"
    Write-Host "  ECDSA-P384 + ML-DSA-65"
    Write-Host "  ECDSA-P384 + SLH-DSA-128f"

    Write-Host ""
    Write-Host "NIST Standards:"
    Write-Host "  FIPS 203 (ML-KEM)"
    Write-Host "  FIPS 204 (ML-DSA)"
    Write-Host "  FIPS 205 (SLH-DSA)"

    Write-Host ""
}

###########################################################
# MAIN
###########################################################

if(-not (Test-Administrator))
{
    throw "Administrator privileges required."
}

switch($Action)
{
    "install" {
        Install-ADCSRole
    }

    "root" {
        New-RootCA
    }

    "csr" {
        if([string]::IsNullOrWhiteSpace($SubCAName))
        {
            throw "SubCAName required."
        }
        New-SubCACSR `
            -SubCAName $SubCAName `
            -Profile $Profile `
            -KeyType $KeyType
    }

    "sign" {
        if([string]::IsNullOrWhiteSpace($SubCAName))
        {
            throw "SubCAName required."
        }
        Sign-SubCA `
            -SubCAName $SubCAName `
            -Profile $Profile
    }

    "crl" {
        Publish-CRL
    }

    "bundle" {
        Export-RootBundle
    }

    default {

        Write-Host ""
        Write-Host "Usage examples :"
        Write-Host ""
        Write-Host ".\CreateRootCA-v0.4.ps1 -Action install"
        Write-Host ".\CreateRootCA-v0.4.ps1 -Action root -CAName CORP -KeyType RSA"
        Write-Host ".\CreateRootCA-v0.4.ps1 -Action csr -SubCAName TLS-SERVERS-CA -Profile SERVER"
        Write-Host ".\CreateRootCA-v0.4.ps1 -Action sign -SubCAName TLS-SERVERS-CA -Profile SERVER"
        Write-Host ".\CreateRootCA-v0.4.ps1 -Action crl"
        Write-Host ".\CreateRootCA-v0.4.ps1 -Action bundle"
        Write-Host ""
    }
}