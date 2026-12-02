#requires -Version 5.1
#requires -Modules Microsoft.Graph.Identity.DirectoryManagement
<#
.SYNOPSIS
  Entra Federation Health Check, Update and optional Creation for a Keycloak SAML federation.
.DESCRIPTION
  Default is read-only DRY-RUN. Use -Apply to enable changes. A verified Managed domain can be federated after an explicit prompt.
#>
[CmdletBinding()]
param(
    [string]$Domain = "zockn.com",
    [string]$MetadataUrl = "https://login.sghrz-int.com/realms/m365-zockn-com/protocol/saml/descriptor",
    [string]$BackupDirectory = ".\Backups",
    [switch]$Apply,
    [switch]$SkipTranscript,
    [switch]$CreateFederation
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"
$script:Changes = [System.Collections.Generic.List[object]]::new()
$script:UpdateBody = @{}
$script:Warnings = [System.Collections.Generic.List[string]]::new()
$script:TranscriptStarted = $false

function Section([string]$Title) {
    Write-Host ""
    Write-Host ("=" * 72) -ForegroundColor Cyan
    Write-Host " $Title" -ForegroundColor Cyan
    Write-Host ("=" * 72) -ForegroundColor Cyan
}
function Status([ValidateSet("OK","CHANGE","WARN","FAIL","INFO")][string]$Level,[string]$Message) {
    $color = switch ($Level) {
        "OK" {"Green"} "CHANGE" {"Red"} "WARN" {"Yellow"} "FAIL" {"Red"} default {"Gray"}
    }
    Write-Host "[$Level] $Message" -ForegroundColor $color
}
function Norm([AllowNull()][object]$Value) {
    if ($null -eq $Value) { return "" }
    if ($Value -is [bool]) { return $Value.ToString().ToLowerInvariant() }
    return ([string]$Value).Trim()
}
function NormCert([AllowNull()][string]$Value) {
    if ([string]::IsNullOrWhiteSpace($Value)) { return "" }
    return ($Value -replace '\s','')
}
function Get-Property([object]$Object,[string]$Name) {
    if ($null -eq $Object) { return $null }
    $p = $Object.PSObject.Properties[$Name]
    if ($null -eq $p) { return $null }
    return $p.Value
}
function Get-Endpoint([xml]$Xml,[string]$ServiceName) {
    $nodes = $Xml.SelectNodes("//*[local-name()='$ServiceName']")
    if ($null -eq $nodes -or $nodes.Count -eq 0) { throw "SAML-Endpunkt $ServiceName fehlt." }
    $selected = $nodes | Where-Object { $_.GetAttribute("Binding") -eq "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect" } | Select-Object -First 1
    if ($null -eq $selected) {
        $selected = $nodes | Where-Object { $_.GetAttribute("Binding") -eq "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" } | Select-Object -First 1
    }
    if ($null -eq $selected) { throw "Kein HTTP-Redirect- oder HTTP-POST-Endpunkt für $ServiceName gefunden." }
    $uri = $null
    if (-not [uri]::TryCreate($selected.GetAttribute("Location"),[UriKind]::Absolute,[ref]$uri)) { throw "Ungültige URL für $ServiceName." }
    if ($uri.Scheme -ne "https") { throw "SAML-Endpunkt $ServiceName verwendet kein HTTPS: $uri" }
    return $uri.AbsoluteUri
}
function Get-Federation([string]$DomainName) {
    $items = @(Get-MgDomainFederationConfiguration -DomainId $DomainName -ErrorAction Stop)
    if ($items.Count -gt 1) { throw "Für $DomainName wurden $($items.Count) Federation-Konfigurationen gefunden; erwartet wird maximal eine." }
    if ($items.Count -eq 0) { return $null }
    return $items[0]
}
function Compare-Setting([string]$Name,[object]$Current,[object]$Target,[string]$Property,[switch]$Managed) {
    $a = Norm $Current
    $b = Norm $Target
    if ($Name -eq "SigningCertificate") {
        $a = NormCert ([string]$Current)
        $b = NormCert ([string]$Target)
    }
    $different = $a -cne $b
    if ($Managed -and $different) {
        $script:UpdateBody[$Property] = $Target
        $script:Changes.Add([pscustomobject]@{Property=$Property;Before=$Current;After=$Target})
        Status CHANGE "$Name weicht ab und wird geändert."
    } elseif ($Managed) {
        Status OK "$Name ist bereits korrekt."
    } else {
        Status INFO "$Name wird nur angezeigt und nicht verändert."
    }
    if ($Name -eq "SigningCertificate") {
        $currentText = if ($a) {"vorhanden; siehe Fingerprint"} else {"<leer>"}
        $targetText = "Keycloak-Zertifikat; siehe Fingerprint"
    } else {
        $currentText = if ([string]::IsNullOrWhiteSpace([string]$Current)) {"<leer>"} else {[string]$Current}
        $targetText = if ([string]::IsNullOrWhiteSpace([string]$Target)) {"<leer>"} else {[string]$Target}
    }
    Write-Host "    Ist : $currentText"
    Write-Host "    Soll: $targetText"
}

try {
    if (-not $SkipTranscript) {
        $logDir = Join-Path (Get-Location) "Logs"
        if (-not (Test-Path $logDir)) { New-Item -ItemType Directory -Path $logDir -Force | Out-Null }
        $logFile = Join-Path $logDir ("EntraFederation_{0}_{1}.log" -f ($Domain -replace '[^a-zA-Z0-9.-]','_'),(Get-Date -Format "yyyyMMdd_HHmmss"))
        Start-Transcript -Path $logFile -Append | Out-Null
        $script:TranscriptStarted = $true
    }

    Section "1. Microsoft Graph und Voraussetzungen"
    if (-not (Get-Module -ListAvailable -Name Microsoft.Graph.Identity.DirectoryManagement)) {
        throw "Microsoft.Graph.Identity.DirectoryManagement fehlt. Installation: Install-Module Microsoft.Graph -Scope CurrentUser"
    }
    Import-Module Microsoft.Graph.Identity.DirectoryManagement -ErrorAction Stop
    if ($null -eq (Get-MgContext)) {
        Connect-MgGraph -Scopes "Domain.Read.All","Domain.ReadWrite.All" -ErrorAction Stop | Out-Null
    }
    $ctx = Get-MgContext
    if ($null -eq $ctx) { throw "Microsoft Graph Anmeldung fehlgeschlagen." }
    Status OK "Graph angemeldet als $($ctx.Account)."
    if (@($ctx.Scopes) -notcontains "Domain.ReadWrite.All") {
        $script:Warnings.Add("Domain.ReadWrite.All ist in der aktuellen Sitzung nicht erkennbar; Apply kann an fehlenden Rechten scheitern.")
        Status WARN $script:Warnings[-1]
    }

    Section "2. Domain und Federation auslesen"
    $domainObject = Get-MgDomain -DomainId $Domain -ErrorAction Stop
    Write-Host "Domain: $($domainObject.Id)"
    Write-Host "AuthenticationType: $($domainObject.AuthenticationType)"
    Write-Host "IsVerified: $($domainObject.IsVerified)"
    if ($domainObject.IsVerified -ne $true) { throw "Domain ist nicht verifiziert. Eine Föderation wird nur für verifizierte Domains unterstützt." }
    if ($domainObject.AuthenticationType -notin @("Federated","Managed")) {
        throw "Nicht unterstützter AuthenticationType '$($domainObject.AuthenticationType)'."
    }
    $current = Get-Federation $Domain
    $isCreate = $false
    if ($domainObject.AuthenticationType -eq "Federated") {
        if ($null -eq $current) { throw "Domain ist als Federated markiert, aber es wurde keine Federation-Konfiguration gefunden. Inkonsistenter Zustand; manuelle Prüfung erforderlich." }
        $federationId = [string]$current.Id
        Status OK "Domain ist verifiziert und föderiert. Federation-ID: $federationId"
        if ($CreateFederation) { throw "-CreateFederation wurde angegeben, die Domain besitzt aber bereits eine Federation. Verwende den Update-Modus." }
    } else {
        if ($null -ne $current) { throw "Domain ist Managed, aber es existiert bereits eine Federation-Konfiguration. Inkonsistenter Zustand; manuelle Prüfung erforderlich." }
        if (-not $CreateFederation) {
            $createAnswer = Read-Host "Die Domain ist Managed und hat keine Federation. Soll eine neue Keycloak-SAML-Federation erstellt werden? (JA/NEIN)"
            if ($createAnswer -cne "JA") { Status WARN "Neuanlage abgebrochen; es wurden keine Änderungen vorgenommen."; return }
        }
        $isCreate = $true
        $federationId = $null
        Status WARN "Neue Federation wird vorbereitet. Die Domain wird bei Apply von Managed auf Federated umgestellt."
    }

    Section "3. Keycloak-Metadaten prüfen"
    Write-Host "Metadata URL: $MetadataUrl"
    $response = Invoke-WebRequest -Uri $MetadataUrl -UseBasicParsing -TimeoutSec 30 -ErrorAction Stop
    if ([int]$response.StatusCode -ne 200) { throw "Metadata URL lieferte HTTP $($response.StatusCode)." }

    $settings = [System.Xml.XmlReaderSettings]::new()
    $settings.DtdProcessing = [System.Xml.DtdProcessing]::Prohibit
    $settings.XmlResolver = $null
    $sr = [System.IO.StringReader]::new([string]$response.Content)
    $xr = [System.Xml.XmlReader]::Create($sr,$settings)
    try {
        $metadata = [xml]::new()
        $metadata.XmlResolver = $null
        $metadata.Load($xr)
    } finally {
        $xr.Dispose()
        $sr.Dispose()
    }

    $entity = $metadata.SelectSingleNode("//*[local-name()='EntityDescriptor']")
    if ($null -eq $entity) { throw "EntityDescriptor fehlt." }
    $issuer = $entity.GetAttribute("entityID")
    $issuerUriObj = $null
    if (-not [uri]::TryCreate($issuer,[UriKind]::Absolute,[ref]$issuerUriObj) -or $issuerUriObj.Scheme -ne "https") { throw "EntityID ist keine gültige HTTPS-URI: $issuer" }

    $idp = $metadata.SelectSingleNode("//*[local-name()='IDPSSODescriptor']")
    if ($null -eq $idp) { throw "IDPSSODescriptor fehlt; Metadaten scheinen keine IdP-Metadaten zu sein." }
    if ($idp.GetAttribute("protocolSupportEnumeration") -notmatch "urn:oasis:names:tc:SAML:2.0:protocol") { throw "SAML 2.0 wird in den Metadaten nicht deklariert." }

    $passive = Get-Endpoint $metadata "SingleSignOnService"
    $logout = Get-Endpoint $metadata "SingleLogoutService"
    $signedText = $idp.GetAttribute("WantAuthnRequestsSigned")
    if ([string]::IsNullOrWhiteSpace($signedText)) { throw "WantAuthnRequestsSigned fehlt in den Metadaten." }
    $signedRequests = [System.Xml.XmlConvert]::ToBoolean($signedText)

    $certNodes = @($metadata.SelectNodes("//*[local-name()='KeyDescriptor' and (@use='signing' or not(@use))]//*[local-name()='X509Certificate']"))
    if ($certNodes.Count -ne 1) { throw "Es wurden $($certNodes.Count) potenzielle Signing-Zertifikate gefunden. Erwartet wird genau eines; Zertifikatsrotation muss manuell bewertet werden." }
    $certBase64 = NormCert $certNodes[0].InnerText
    $certBytes = [Convert]::FromBase64String($certBase64)
    $idpCert = [System.Security.Cryptography.X509Certificates.X509Certificate2]::new($certBytes)
    $now = Get-Date
    if ($now -lt $idpCert.NotBefore -or $now -gt $idpCert.NotAfter) { throw "Keycloak-Zertifikat ist nicht gültig. Zeitraum: $($idpCert.NotBefore) bis $($idpCert.NotAfter)." }
    $sha = [System.Security.Cryptography.SHA256]::Create()
    try { $fingerprint = ([BitConverter]::ToString($sha.ComputeHash($idpCert.RawData))).Replace("-","") } finally { $sha.Dispose() }
    if ($idpCert.NotAfter -lt $now.AddDays(30)) {
        $script:Warnings.Add("Keycloak-Signing-Zertifikat läuft in weniger als 30 Tagen ab: $($idpCert.NotAfter).")
    }
    Status OK "HTTP 200, XML, SAML 2.0, HTTPS-Endpunkte und Zertifikat geprüft."
    Write-Host "Issuer: $issuer"
    Write-Host "SSO: $passive"
    Write-Host "Logout: $logout"
    Write-Host "WantAuthnRequestsSigned: $signedRequests"
    Write-Host "Zertifikat: $($idpCert.Subject)"
    Write-Host "SHA-256: $fingerprint"
    Write-Host "Gültig bis: $($idpCert.NotAfter)"
    foreach ($w in $script:Warnings) { Status WARN $w }

    Section "4. Soll-/Ist-Vergleich"
    if ($isCreate) {
        $script:UpdateBody = @{
            DisplayName = $Domain
            PassiveSignInUri = $passive
            SignOutUri = $logout
            IssuerUri = $issuer
            PreferredAuthenticationProtocol = "saml"
            SigningCertificate = $certBase64
            IsSignedAuthenticationRequestRequired = $signedRequests
        }
        foreach ($property in $script:UpdateBody.Keys) {
            $script:Changes.Add([pscustomobject]@{Property=$property;Before=$null;After=$script:UpdateBody[$property]})
            Status CHANGE "$property wird bei der Neuanlage gesetzt."
        }
        Status INFO "ActiveSignInUri und MetadataExchangeUri bleiben für Keycloak-SAML bewusst leer."
    } else {
        Compare-Setting "PassiveSignInUri" $current.PassiveSignInUri $passive "PassiveSignInUri" -Managed
        Compare-Setting "SignOutUri" $current.SignOutUri $logout "SignOutUri" -Managed
        Compare-Setting "IssuerUri" $current.IssuerUri $issuer "IssuerUri" -Managed
        Compare-Setting "PreferredAuthenticationProtocol" $current.PreferredAuthenticationProtocol "saml" "PreferredAuthenticationProtocol" -Managed
        Compare-Setting "SigningCertificate" $current.SigningCertificate $certBase64 "SigningCertificate" -Managed
        Compare-Setting "IsSignedAuthenticationRequestRequired" $current.IsSignedAuthenticationRequestRequired $signedRequests "IsSignedAuthenticationRequestRequired" -Managed
    }

    Section "5. Weitere Eigenschaften (nur Anzeige)"
    foreach ($name in @("ActiveSignInUri","MetadataExchangeUri","DisplayName","FederatedIdpMfaBehavior","PromptLoginBehavior","NextSigningCertificate","SigningCertificateUpdateStatus")) {
        $v = if ($null -ne $current) { Get-Property $current $name } else { $null }
        if ($name -match "Certificate" -and -not [string]::IsNullOrWhiteSpace([string]$v)) { $v = "vorhanden (Wert ausgelesen)" }
        if ($null -eq $v -or [string]::IsNullOrWhiteSpace([string]$v)) { $v = "<leer>" }
        Status INFO "$name = $v"
    }

    Section "6. Änderungsübersicht"
    Write-Host "Domain: $Domain"
    Write-Host "Modus: $(if ($isCreate) {'Neuanlage'} else {'Update'})"
    Write-Host "Federation ID: $(if ($federationId) {$federationId} else {'wird neu erzeugt'})"
    Write-Host "Änderungen: $($script:Changes.Count)"
    Write-Host "Warnungen: $($script:Warnings.Count)"
    if ($script:Changes.Count -eq 0) {
        Status OK "Alle verwalteten Eigenschaften sind bereits korrekt. Kein Update notwendig."
        return
    }
    foreach ($c in $script:Changes) { Status CHANGE "$($c.Property) wird aktualisiert." }

    if (-not $Apply) {
        Status WARN "DRY-RUN: Es wurden keine Änderungen vorgenommen. Zum Anwenden mit -Apply erneut starten."
        return
    }

    Section "7. Bestätigung"
    $answer = Read-Host "Zum Anwenden exakt JA eingeben"
    if ($answer -cne "JA") { Status WARN "Abgebrochen; keine Änderungen vorgenommen."; return }

    Section "8. Erneut prüfen und Backup erstellen"
    $domainAgain = Get-MgDomain -DomainId $Domain -ErrorAction Stop
    if ($domainAgain.IsVerified -ne $true) { throw "Domain ist nicht mehr verifiziert. Abbruch." }
    $currentAgain = Get-Federation $Domain
    if ($isCreate) {
        if ($domainAgain.AuthenticationType -ne "Managed" -or $null -ne $currentAgain) {
            throw "Domainstatus oder Federation-Konfiguration hat sich seit der Prüfung geändert. Neuanlage abgebrochen."
        }
    } else {
        if ($domainAgain.AuthenticationType -ne "Federated" -or $null -eq $currentAgain) { throw "Domainstatus hat sich geändert. Abbruch." }
        if ([string]$currentAgain.Id -ne $federationId) { throw "Federation-ID hat sich geändert. Abbruch." }
        foreach ($c in $script:Changes) {
            $old = Norm (Get-Property $current $c.Property)
            $new = Norm (Get-Property $currentAgain $c.Property)
            if ($c.Property -eq "SigningCertificate") {
                $old = NormCert ([string]$c.Before)
                $new = NormCert ([string](Get-Property $currentAgain $c.Property))
            }
            if ($old -cne $new) { throw "Eigenschaft $($c.Property) wurde zwischenzeitlich geändert. Abbruch." }
        }
    }
    Status OK "Keine zwischenzeitlichen Änderungen erkannt."

    if (-not (Test-Path $BackupDirectory)) { New-Item -ItemType Directory -Path $BackupDirectory -Force | Out-Null }
    $backupPath = Join-Path $BackupDirectory ("Federation_{0}_{1}.json" -f ($Domain -replace '[^a-zA-Z0-9.-]','_'),(Get-Date -Format "yyyyMMdd_HHmmss"))
    [ordered]@{
        CreatedAt = (Get-Date).ToString("o")
        Domain = $Domain
        FederationId = $federationId
        Operation = if ($isCreate) { "Create" } else { "Update" }
        MetadataUrl = $MetadataUrl
        DomainObject = $domainObject
        FederationConfiguration = $current
        MetadataEntityId = $issuer
        KeycloakCertificateSha256 = $fingerprint
        PlannedChanges = @($script:Changes)
    } | ConvertTo-Json -Depth 30 | Set-Content -LiteralPath $backupPath -Encoding UTF8
    Status OK "Backup erstellt: $backupPath"

    Section "9. $(if ($isCreate) {'Federation anlegen'} else {'Federation aktualisieren'})"
    if ($isCreate) {
        $created = New-MgDomainFederationConfiguration -DomainId $Domain -BodyParameter $script:UpdateBody -ErrorAction Stop
        if ($null -eq $created -or [string]::IsNullOrWhiteSpace([string]$created.Id)) {
            throw "Microsoft Graph hat keine verwendbare neue Federation-Konfiguration zurückgegeben. Domainstatus sofort prüfen."
        }
        $federationId = [string]$created.Id
        Status OK "Neue Federation wurde von Microsoft Graph angelegt: $federationId"
    } else {
        Update-MgDomainFederationConfiguration -DomainId $Domain -InternalDomainFederationId $federationId -BodyParameter $script:UpdateBody -ErrorAction Stop | Out-Null
        Status OK "Update wurde von Microsoft Graph angenommen."
    }

    Section "10. Verifikation"
    $after = Get-Federation $Domain
    $failed = $false
    foreach ($property in $script:UpdateBody.Keys) {
        $expected = Norm $script:UpdateBody[$property]
        $actual = Norm (Get-Property $after $property)
        if ($property -eq "SigningCertificate") {
            $expected = NormCert ([string]$script:UpdateBody[$property])
            $actual = NormCert ([string](Get-Property $after $property))
        }
        if ($expected -ceq $actual) { Status OK "$property erfolgreich verifiziert." }
        else { Status FAIL "$property stimmt nach dem Update nicht mit dem Sollwert überein."; $failed = $true }
    }
    $domainFinal = Get-MgDomain -DomainId $Domain -ErrorAction Stop
    if ($domainFinal.AuthenticationType -ne "Federated" -or $domainFinal.IsVerified -ne $true) {
        Status FAIL "Domainstatus nach Update unerwartet."
        $failed = $true
    } else { Status OK "Domain bleibt verifiziert und föderiert." }

    if ($failed) { throw "Nachkontrolle fehlgeschlagen. Backup prüfen und Anmeldung testen." }
    Section "FERTIG"
    Status OK "Alle geänderten Werte wurden erfolgreich nachkontrolliert."
    Write-Host "Backup: $backupPath"
}
catch {
    Write-Host ""
    Status FAIL $_.Exception.Message
    throw
}
finally {
    if ($script:TranscriptStarted) { Stop-Transcript | Out-Null }
}
