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

#############################################################################
# Script d'export des certificats d'un ADCS
#############################################################################
Clear-Host
#############################################################################
# demande des paramètres en entrée du Script
param (
    [Parameter(Mandatory = $true)]
    [string]$OutputCsv
)

#############################################################################
# Variables globales
$Datetime = Get-Date -Format "yyyyMMdd_HHmmss"
$Time_Start = Get-Date
$BatchSize = 20
$MaxRecords = 100000
$Columns = @("RequestID", "CommonName", "CertificateTemplate", "NotBefore", "NotAfter", "SerialNumber")
$results = @()

#############################################################################
# fonction de log du programme
function Write-Log {
    param (
        [string]$Message,
        [ValidateSet("INFO", "WARNING", "ERROR", "DEBUG")]
        [string]$Level = "INFO",
        [string]$LogFile = "C:\PKI\ADCS_Export.log"
    )
    $timestamp = Get-Date -Format "yyyy-MM-dd HH:mm:ss"
    Add-Content -Path $LogFile -Value "$timestamp [$Level] $Message"
}
#############################################################################
# Vérifie si le script est lancé en tant qu'administrateur
function Verify-Right {
    if (-not ([Security.Principal.WindowsPrincipal] [Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole] "Administrator")) {
        Write-Error "Ce script doit être exécuté avec les droits administrateur."
        Write-Log -Message "Droits insuffisants pour exécuter certutil." -Level "ERROR"
        exit 1
    }
}
#############################################################################
# Vérifie si certutil est disponible
function Verify-Certutil {
    try {
        certutil -config - | Out-Null
    } catch {
        Write-Error "La commande 'certutil' est indisponible ou inaccessible."
        Write-Log -Message "Erreur certutil : $_" -Level "ERROR"
        exit 1
    }
}
#############################################################################
# Vérifie l'accès à la base ADCS
function Verify-ADCS-BDD {
    try {
        $testView = (New-Object -ComObject CertificateAuthority.Admin).OpenView("SELECT RequestID FROM Request WHERE Disposition=20")
        $testRow = $testView.Next()
        Write-Host "Accès à la base ADCS confirmé."
    } catch {
        Write-Error "Impossible d'accéder à la base ADCS."
        Write-Log -Message "Erreur accès BDD ADCS : $_" -Level "ERROR"
        exit 1
    }
}

#############################################################################
# Extraction des informations des certificats
function Get-CertExtensions {
    param ([int]$RequestID)

    $basicConstraints = $null
    $san = $null

    try {
        $certData = certutil -view -restrict "RequestID=$RequestID" -out "RawCertificate" |
            Select-String "-----BEGIN CERTIFICATE-----" -Context 0,100 |
            ForEach-Object { $_.Context.PostContext } | Out-String

        $certBytes = [System.Text.Encoding]::ASCII.GetBytes($certData)
        $cert = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2
        $cert.Import($certBytes)

        foreach ($ext in $cert.Extensions) {
            if ($ext.Oid.FriendlyName -eq "Basic Constraints") {
                $basicConstraints = $ext.Format($true)
            } elseif ($ext.Oid.FriendlyName -eq "Subject Alternative Name") {
                $san = $ext.Format($true)
            }
        }
    } catch {
        Write-Warning "Échec de l'extraction des extensions pour RequestID $RequestID : $_"
        $basicConstraints = "Erreur"
        $san = "Erreur"
    }

    return @{
        BasicConstraints = $basicConstraints
        SAN = $san
    }
}

#############################################################################
# Generation du rapport
function Export-CSV {
    $results | Export-Csv -Path $OutputCsv -NoTypeInformation -Encoding UTF8
    Write-Host "Export terminé : $recordCount certificats enregistrés dans $OutputCsv"
}

#############################################################################
# Fonction principale
function Main {
    try {
        Verify-Right
        Verify-Certutil
        Verify-ADCS-BDD

        $ca = New-Object -ComObject CertificateAuthority.Admin
        $view = $ca.OpenView("SELECT " + ($Columns -join ", ") + " FROM Request WHERE Disposition=20")
        $view.SetResultColumnCount($Columns.Count)

        $recordCount = 0
        Write-Host "Extraction des certificats émis..."

        while ($recordCount -lt $MaxRecords) {
            $batch = @()
            for ($i = 0; $i -lt $BatchSize; $i++) {
                $row = $view.Next()
                if ($null -eq $row) { break }

                $obj = [PSCustomObject]@{}
                for ($j = 0; $j -lt $Columns.Count; $j++) {
                    $obj | Add-Member -NotePropertyName $Columns[$j] -NotePropertyValue ($row.GetString($j))
                }

                $ext = Get-CertExtensions -RequestID $obj.RequestID
                $obj | Add-Member -NotePropertyName "BasicConstraints" -NotePropertyValue $ext.BasicConstraints
                $obj | Add-Member -NotePropertyName "SAN" -NotePropertyValue $ext.SAN

                $batch += $obj
                $recordCount++
            }

            if ($batch.Count -eq 0) { break }

            $results += $batch
            Write-Host "→ $recordCount certificats traités."
            Start-Sleep -Milliseconds 300
        }

        Export-CSV
    } catch {
        Write-Error "Erreur inattendue : $_"
        Write-Log -Message "Erreur globale : $_" -Level "ERROR"
        exit 1
    }
}

#############################################################################
Main
#############################################################################
$Time_Stop = Get-Date
$Time_Delay = $Time_Stop - $Time_Start
Write-Host "Temps de traitement : $($Time_Delay.ToString())"

