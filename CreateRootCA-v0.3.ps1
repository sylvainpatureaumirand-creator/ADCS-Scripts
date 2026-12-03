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
# Script de déploiement d'un ADCS et de création de la RootCa et de sa CRL
###########################################################################################################
# Pour pouvoir executer ce script il faut : passer cette commande le terminal PowerShell (5.1) pas l'ISE (7.1)
# Set-ExecutionPolicy -ExecutionPolicy Unrestricted -Scope LocalMachine

###########################################################################################################
# Collecte des paramètres en entrée du script et vérification


# Vérifie que le nombre d'arguments est suffisant
# Affiche l'aide si aucune option n'est fournie ou si l'utilisateur la demande.
if ($args.Count -eq 0 -or $args[0] -in @("-h", "--help", "/?")) {
    Usage
    exit 0
}

[string]$USAGE   = $args[0]
[string]$Nom     = if ($args.Count -ge 2) { $args[1] } else { "" }
[string]$Domaine = if ($args.Count -ge 3) { $args[2] } else { "local" }
[string]$Org     = if ($args.Count -ge 4) { $args[3] } else { "org" }
[string]$Fqdn    = "$Domaine.$Org"

if ($USAGE -eq "-ca" -and [string]::IsNullOrWhiteSpace($Nom)) {
    Write-Error "Le nom de la CA est requis avec l'option -ca."
    Usage
    exit 1
}

###########################################################################################################
function Usage {
    Write-Host ""
    Write-Host "Syntaxe du script :"
    Write-Host "  .\CreateRootCA-v0.3.ps1 -h"
    Write-Host "  .\CreateRootCA-v0.3.ps1 -add"
    Write-Host "  .\CreateRootCA-v0.3.ps1 -ca Nom_de_la_CA Domaine Org"
    Write-Host "  .\CreateRootCA-v0.3.ps1 -crl Nom_de_la_CA"
    Write-Host ""
}

# Aucune option ou demande d'aide : afficher l'usage sans erreur.
if ($args.Count -eq 0 -or $args[0] -in @("-h", "--help", "/?")) {
    Usage
    exit 0
}

[string]$USAGE   = $args[0]
[string]$Nom     = if ($args.Count -ge 2) { $args[1] } else { "" }
[string]$Domaine = if ($args.Count -ge 3) { $args[2] } else { "local" }
[string]$Org     = if ($args.Count -ge 4) { $args[3] } else { "org" }
[string]$Fqdn    = "$Domaine.$Org"

if (($USAGE -eq "-ca" -or $USAGE -eq "-crl") -and [string]::IsNullOrWhiteSpace($Nom)) {
    Write-Error "Le nom de la CA est requis avec l'option $USAGE."
    Usage
    exit 1
}

###########################################################################################################
function AdminRight {
    if (-not ([Security.Principal.WindowsPrincipal] [Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole] "Administrator")) {
        Write-Error "Ce script doit être exécuté avec les droits administrateur."
        exit 1
    }
}   

###########################################################################################################
function DeployRootCA {
    try {
        Import-Module ServerManager -ErrorAction Stop
        $feature = Get-WindowsFeature -Name ADCS-Cert-Authority -ErrorAction Stop

        if ($feature.Installed) {
            Write-Host "Le rôle 'ADCS-Cert-Authority' est déjà installé."
            return
        }

        Write-Host "Installation du rôle 'ADCS-Cert-Authority'..."
        $result = Install-WindowsFeature -Name ADCS-Cert-Authority -IncludeManagementTools -ErrorAction Stop

        if (-not $result.Success) {
            throw "L'installation du rôle AD CS a échoué."
        }

        Write-Host "Rôle installé avec succès."
    }
    catch {
        Write-Error "Impossible de vérifier ou d'installer le rôle AD CS. Vérifiez que le script s'exécute sur Windows Server avec les droits administrateur. Détail : $_"
        exit 1
    }
}

###########################################################################################################
function CreateRootCA {
    Write-Host "Création de : $Nom-ROOT-CA"

    Install-AdcsCertificationAuthority `
        -CAType "StandaloneRootCA" `
        -CACommonName "$Nom-ROOT-CA" `
        -CADistinguishedNameSuffix "dc=$Domaine,dc=local" `
        -ValidityPeriod "Years" `
        -ValidityPeriodUnits 10 `
        -CryptoProviderName "RSA#Microsoft Software Key Storage Provider" `
        -HashAlgorithmName "SHA256" `
        -KeyLength 4096 `
        -DatabaseDirectory "C:\Windows\system32\CertLog" `
        -LogDirectory "C:\Windows\system32\CertLog" `
        -Force

    Start-Sleep -Milliseconds 500
    certutil -setreg CA\Loglevel 4
    certutil -setreg CA\AuditFilter 127
    Restart-Service CertSvc
    Start-Sleep -Milliseconds 500

    Get-CACrlDistributionPoint | Remove-CACrlDistributionPoint -Force
    Add-CACrlDistributionPoint -Uri "http://pki.$Fqdn/$Nom-ROOT-CA.crl" -AddToCertificateCdp -AddToFreshestCrl -Force
    Add-CACrlDistributionPoint -Uri "C:\Windows\system32\CertSrv\CertEnroll\$Nom-ROOT-CA.crl" -PublishToServer -PublishDeltaToServer -Force
    Restart-Service CertSvc
    Start-Sleep -Seconds 1

    Get-CAAuthorityInformationAccess | Where-Object { $_.Uri -like '*ldap*' -or $_.Uri -like '*http*' -or $_.Uri -like '*file*' } | Remove-CAAuthorityInformationAccess -Force
    Add-CAAuthorityInformationAccess -Uri "http://pki.$Fqdn/$Nom-ROOT-CA.crt" -AddToCertificateAia -Force
    Restart-Service CertSvc
    Start-Sleep -Seconds 1

    certutil -setreg CA\ValidityPeriodUnits 10
    certutil -setreg CA\CRLPeriodUnits 10
    certutil -setreg CA\CRLPeriod "Years"
    Restart-Service CertSvc
    Start-Sleep -Seconds 1

    Write-Host "Autorité racine créée et configurée localement."
}

###########################################################################################################
function CreateCRL {
    Write-Host "Génération de la liste de révocation (CRL)..."

    try {
        certutil -crl | Out-Null
        Write-Host "La CRL a été générée avec succès."
    } catch {
        Write-Error "Échec de la génération de la CRL : $_"
        exit 1
    }
}

###########################################################################################################
function Main {
    switch ($USAGE) {
        "-add" {
            AdminRight
            DeployRootCA
        }
        "-ca" {
            AdminRight
            CreateRootCA
        }
        "-crl" {
            AdminRight
            CreateCRL
        }
        default {
            Usage
            Write-Error "Option inconnue : $USAGE"
            exit 2
        }
    }
}

###########################################################################################################
Main
