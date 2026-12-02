# Entra Federation Health Check & Update

PowerShell-Werkzeug zum Prüfen, kontrollierten Aktualisieren und optionalen Neuanlegen einer Microsoft Entra ID Domain-Föderation mit Keycloak als SAML Identity Provider.

## Funktionen

- Domainstatus und aktuelle Federation-Konfiguration aus Microsoft Graph auslesen.
- Prüfen, dass die Domain verifiziert ist; bestehende Federations werden aktualisiert, Managed-Domains können nach expliziter Rückfrage neu föderiert werden.
- Keycloak-Metadaten auf HTTP 200, XML-Struktur, SAML 2.0, HTTPS-Endpunkte und Signing-Zertifikat prüfen.
- Sechs verwaltete Eigenschaften vergleichen und farbig anzeigen.
- Weitere Federation-Eigenschaften nur anzeigen, nicht verändern.
- Vollständig interaktive Bedienung ohne Kommandozeilenparameter; Änderungen erst nach manueller Eingabe von JA.
- Vor dem Update auf zwischenzeitliche Änderungen prüfen.
- JSON-Backup vor dem Update erstellen.
- Nach dem Update erneut auslesen und verifizieren.
- Transcript-Log schreiben.

## Voraussetzungen

- Windows PowerShell 5.1 oder PowerShell 7
- Microsoft Graph PowerShell Modul: Install-Module Microsoft.Graph -Scope CurrentUser
- Berechtigungen: Domain.Read.All und für Änderungen Domain.ReadWrite.All
- Bereits verifizierte Entra-Domain (Managed für Neuanlage oder Federated für Update)
- Erreichbare HTTPS-Metadaten-URL des Keycloak-Realm

## Ausführen

Das Skript wird ohne Parameter gestartet:

    .\Entra-FederationHealthCheck.ps1

Beim Start werden die Entra-Domäne und die Keycloak-Metadaten-URL abgefragt. Für beide Eingaben wird ein Beispiel angezeigt. Mit Enter kann jeweils der angezeigte Standardwert übernommen werden.

- Bei einer bereits föderierten Domain wird die vorhandene Federation geprüft und ein Update vorbereitet.
- Bei einer Managed-Domain fragt das Skript, ob eine neue Federation erstellt werden soll.
- Nach Anzeige aller geplanten Änderungen fragt das Skript, ob diese tatsächlich ausgeführt werden sollen. Nur die exakte Eingabe JA startet die Schreiboperation.
- Bei jeder anderen Eingabe wird ohne Änderungen abgebrochen.

Es gibt keine Schalter wie -Apply oder -CreateFederation mehr.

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

- Die Neuanlage einer Federation schaltet die Domain über Microsoft Graph von Managed auf Federated um. Dies geschieht nur nach expliziter Rückfrage und Bestätigung. Das Skript führt keine Rückschaltung von Federated auf Managed durch.
- Bei Update bricht es ab, wenn keine oder mehrere Federation-Konfigurationen gefunden werden. Bei Neuanlage wird genau geprüft, dass keine bestehende Federation vorhanden ist.
- Es bricht ab, wenn mehr als ein potenzielles Signing-Zertifikat in den Metadaten gefunden wird. Eine Zertifikatsrotation muss bewusst behandelt werden.
- Ein erfolgreicher Graph-Update- und Nachkontrolllauf ersetzt keinen echten Browser-Anmeldetest. Nach einer Änderung sollte die Anmeldung mit einem Testkonto geprüft werden.
- Vor dem produktiven Einsatz zunächst im Dry-Run testen und das Backup sicher aufbewahren.

## Standardwerte

- Domain: zockn.com
- Keycloak Metadata URL: https://login.sghrz-int.com/realms/m365-zockn-com/protocol/saml/descriptor
