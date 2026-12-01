# Entra Federation Health Check & Update

PowerShell-Werkzeug zum Prüfen und kontrollierten Aktualisieren einer bestehenden Microsoft Entra ID Domain-Föderation mit Keycloak als SAML Identity Provider.

## Funktionen

- Domainstatus und aktuelle Federation-Konfiguration aus Microsoft Graph auslesen.
- Prüfen, dass die Domain bereits verifiziert und föderiert ist.
- Keycloak-Metadaten auf HTTP 200, XML-Struktur, SAML 2.0, HTTPS-Endpunkte und Signing-Zertifikat prüfen.
- Sechs verwaltete Eigenschaften vergleichen und farbig anzeigen.
- Weitere Federation-Eigenschaften nur anzeigen, nicht verändern.
- Standardmäßig Dry-Run; Änderungen nur mit -Apply und manueller Eingabe von JA.
- Vor dem Update auf zwischenzeitliche Änderungen prüfen.
- JSON-Backup vor dem Update erstellen.
- Nach dem Update erneut auslesen und verifizieren.
- Transcript-Log schreiben.

## Voraussetzungen

- Windows PowerShell 5.1 oder PowerShell 7
- Microsoft Graph PowerShell Modul: Install-Module Microsoft.Graph -Scope CurrentUser
- Berechtigungen: Domain.Read.All und für Änderungen Domain.ReadWrite.All
- Bereits verifizierte und föderierte Entra-Domain
- Erreichbare HTTPS-Metadaten-URL des Keycloak-Realm

## Ausführen

Dry-Run (Standard):

    .\Entra-FederationHealthCheck.ps1

Änderungen anwenden:

    .\Entra-FederationHealthCheck.ps1 -Apply

Anderen Domainnamen und Metadaten-Endpunkt verwenden:

    .\Entra-FederationHealthCheck.ps1 -Domain example.com -MetadataUrl https://login.example.com/realms/example/protocol/saml/descriptor

Erst nach Eingabe von JA wird ein Backup erstellt und das Update ausgeführt.

## Verwaltete Eigenschaften

- PassiveSignInUri
- SignOutUri
- IssuerUri
- PreferredAuthenticationProtocol
- SigningCertificate
- IsSignedAuthenticationRequestRequired

ActiveSignInUri und MetadataExchangeUri werden bewusst nicht automatisch gesetzt. Ein SAML HTTP-Endpunkt ist kein WS-Trust-Endpunkt.

## Backup und Logs

- Backups: .\Backups
- Transcript-Logs: .\Logs

Die JSON-Backups enthalten die vollständige ausgelesene Federation-Konfiguration einschließlich Zertifikatsmaterial. Sie müssen daher geschützt und dürfen nicht öffentlich abgelegt werden.

## Wichtige Hinweise

- Das Skript schaltet eine Domain niemals automatisch zwischen Managed und Federated um.
- Es bricht ab, wenn keine oder mehrere Federation-Konfigurationen gefunden werden.
- Es bricht ab, wenn mehr als ein potenzielles Signing-Zertifikat in den Metadaten gefunden wird. Eine Zertifikatsrotation muss bewusst behandelt werden.
- Ein erfolgreicher Graph-Update- und Nachkontrolllauf ersetzt keinen echten Browser-Anmeldetest. Nach einer Änderung sollte die Anmeldung mit einem Testkonto geprüft werden.
- Vor dem produktiven Einsatz zunächst im Dry-Run testen und das Backup sicher aufbewahren.

## Standardwerte

- Domain: zockn.com
- Keycloak Metadata URL: https://login.sghrz-int.com/realms/m365-zockn-com/protocol/saml/descriptor
