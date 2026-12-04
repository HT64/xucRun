<!--
Purpose: Explains how users install xucRun in German.
Approach: Walks through package verification, installer choices, and post-install checks.
-->
# xucRun installieren

**Sprache:** Deutsch | [English](../en/INSTALLATION.md)

## Voraussetzungen

- ein x64-Windows-System,
- die 64-Bit-Fassung von Windows PowerShell 5.1 oder eine stabile 64-Bit-PowerShell ab Version 7,
  die für alle Benutzer installiert ist,
- der Installer oder das vollständig entpackte ZIP-Paket aus einem xucRun-Release,
- Administratorrechte.

Für Signierung und Installation unterstützt der Installer die 64-Bit-Fassung von Windows
PowerShell 5.1 sowie stabile 64-Bit-PowerShell-Installationen ab Version 7, die für alle Benutzer
installiert sind. Für alle Benutzer eingerichtete PowerShell-Installationen werden auch an
abweichenden Speicherorten erkannt. Lediglich kopierte, portable und Preview-Versionen werden
nicht angeboten, ebenso wenig Installationen, die nur für ein einzelnes Benutzerkonto eingerichtet
sind. Das betrifft in der Regel auch eine über den Microsoft Store installierte PowerShell. Vor
der Auswahl prüft der Installer Pfadschutz, Microsoft-Signatur, 64-Bit-Architektur und Version.
Die erforderlichen Cmdlets der ausgewählten Installation prüft er, bevor er fortfährt.

## Releasepaket

xucRun ist ein Open-Source-Projekt unter der [Apache License 2.0](../../LICENSE).
Ein öffentliches Core-Release enthält:

```text
xucRun-Installer-<Version>-x64.exe
xucRun-<Version>-x64.zip
BUILD-TOOLCHAIN.txt
SHA256SUMS.txt
```

`BUILD-TOOLCHAIN.txt` nennt den Quellcommit und die beim Build tatsächlich aufgelösten Versionen
von Visual Studio, MSBuild, MSVC und Windows SDK. Seine SHA-256-Prüfsumme steht ebenfalls in
`SHA256SUMS.txt`.

Laden Sie die benötigten Dateien ausschließlich aus demselben
[xucRun-GitHub-Release](https://github.com/HT64/xucRun/releases/latest) herunter. Die bereitgestellte
Installer-Datei ist nicht Authenticode-signiert. Windows kann deshalb beim ersten Start einen
unbekannten Herausgeber melden.

Die lokale SHA-256-Prüfsumme des Installers kann beispielsweise so angezeigt werden:

```powershell
Get-FileHash .\xucRun-Installer-*-x64.exe -Algorithm SHA256
```

Der ausgegebene Hash muss vollständig mit dem Eintrag für diese Datei in `SHA256SUMS.txt`
übereinstimmen. Bei einer Abweichung die Datei nicht ausführen.

Das ZIP-Paket enthält die ausführbaren Dateien, Sprachressourcen, Installationsskripte, den
grafischen Installer sowie `LICENSE` und `NOTICE`. Es ist für die nachfolgend beschriebene
skriptbasierte Installation vorgesehen und kein portables Programmpaket.

## Grafische Installation

Der empfohlene Installationsweg ist ein Doppelklick auf:

```text
xucRun-Installer-<Version>-x64.exe
```

Die Windows-Benutzerkontensteuerung fordert die erforderlichen Administratorrechte an. Sind mehrere
PowerShell-Installationen verfügbar, fragt der Installer zuerst, welche verwendet werden soll; ist
nur eine verfügbar, verwendet er sie automatisch.

![PowerShell-Auswahl bei mehreren verfügbaren Installationen](images/powershell-selection.png)

Die ausgewählte PowerShell startet anschließend die Installationsoberfläche, führt Signierung und
Installation aus und wird für die spätere Deinstallation festgehalten. In der Oberfläche können
Programmsprache und Maschinen-PATH ausgewählt werden.

![Grafischer xucRun-Installer](images/installer.png)

Bei jeder Installation und Aktualisierung müssen die Benutzer den Lizenzbedingungen zustimmen und
bestätigen, dass sie die Sicherheitsinformationen verstanden haben. Lizenztext, rechtliche
Hinweise sowie die Informationen der README zu Projektstatus und Sicherheit stehen auf getrennten
Registerkarten auch offline zur Verfügung. Ein Link öffnet die README.

Die Oberfläche zeigt außerdem an, ob Windows-UAC systemweit aktiviert ist und ob der
Administratorbestätigungsmodus für das integrierte Konto `Administrator` aktiviert ist. Ist eine
der beiden Einstellungen deaktiviert oder nicht ermittelbar, führt ein zusätzlicher Link zur
zugehörigen Erklärung im Sicherheitsmodell. Der Installer verändert diese Windows-Einstellungen
nicht.

Bei einer vorhandenen Installation zeigt die Oberfläche deren registrierte Version und den
Zeitpunkt der Installation beziehungsweise letzten Aktualisierung an.

Fehlt Microsoft Visual C++ Redistributable v14 für x64, bietet der Installer den Download über den
offiziellen Microsoft-Link oder die Auswahl einer vorhandenen `vc_redist.x64.exe` an. Vor der
Ausführung prüft er Microsoft-Signatur und Originaldateiname.

## Lokale Signierung und Vertrauen

Der grafische Installer führt die lokale Signierung automatisch aus. Bei der manuellen
Installation wird derselbe Ablauf vor dem Installationsskript separat gestartet.

Der Installer sucht automatisch nach einem bereits vorhandenen gültigen lokalen xucRun-
Codesignaturzertifikat mit privatem Schlüssel und verwendet es erneut. Ist keines vorhanden,
erzeugt er ein neues nicht exportierbares, rechnerlokales Zertifikat. Er richtet das Vertrauen
ausschließlich auf diesem Rechner ein und signiert alle installierbaren xucRun-Komponenten
einheitlich. Die Oberfläche zeigt vorab, ob das Zertifikat wiederverwendet oder neu erstellt wird.
Bei einem vorhandenen Zertifikat zeigt sie außerdem „Gültig seit“, „Gültig bis“ und den
Fingerabdruck an.

Das Zertifikat ermöglicht Windows und xucRun die Prüfung, dass die installierten Programmteile zu
derselben Installation gehören und nicht verändert oder durch abweichend signierte Dateien
ersetzt wurden. Der Broker akzeptiert sicherheitsrelevante Anfragen nur von passend signierten
xucRun-Komponenten. Das eindeutige selbstsignierte Zertifikat wird während der Installation lokal
erzeugt oder wiederverwendet und nicht mit dem öffentlichen Paket verteilt. Das Standardzertifikat
wird mit seinem nicht exportierbaren privaten Schlüssel in `LocalMachine\My` gespeichert
und für das lokale Vertrauen zusätzlich in `LocalMachine\Root` und `LocalMachine\TrustedPublisher`
eingetragen. Es
begründet ausschließlich technisches Vertrauen auf diesem Rechner und belegt nicht die Herkunft
des heruntergeladenen Pakets.

Das lokale Zertifikat darf nicht auf andere Rechner verteilt werden. Bei der Deinstallation
entfernt xucRun sein verifiziertes rechnerlokales Standardzertifikat einschließlich privatem
Schlüssel aus den Zertifikatspeichern `My`, `Root` und `TrustedPublisher`. Individuell benannte,
separat erzeugte Testzertifikate werden nicht pauschal gelöscht.

## Kein portables Programmpaket

Beide Installationswege legen `LICENSE-xucRun.txt` und `NOTICE-xucRun.txt` unter
`%ProgramFiles%\xucRun\Licenses` ab. Diese Textdateien sind nicht Authenticode-signiert.

Das bloße Kopieren oder direkte Starten der enthaltenen EXE- und DLL-Dateien stellt keine
vollständige und unterstützte xucRun-Installation her. Es fehlen dann insbesondere:

- das lokale xucRun-Signaturzertifikat und seine Vertrauenseinträge;
- einheitlich lokal signierte Programmdateien;
- das geschützte Installations- und Sprachverzeichnis unter `%ProgramFiles%\xucRun`;
- der als `LocalSystem` ausgeführte Brokerdienst einschließlich Dienst-SID und eingeschränkter
  Dienst-DACL;
- Ereignisquelle und Brokerkonfiguration;
- die Bindung sensibler Brokeranfragen an kanonischen Clientpfad und Signierer;
- `xucRun.ini` und der Windows-Deinstallationseintrag.

Führen Sie deshalb entweder den grafischen Installer aus oder verwenden Sie die nachfolgende
manuelle Installation. „Manuell“ bedeutet dabei die Installation mit den mitgelieferten
PowerShell-Skripten, nicht das einzelne Kopieren der Programmdateien.

## Manuelle Installation

Die Skripte ermöglichen Installation und Signierung ohne grafische Oberfläche. Dazu wird im
Paketverzeichnis die 64-Bit-Fassung von Windows PowerShell 5.1 oder eine stabile
64-Bit-PowerShell ab Version 7, die für alle Benutzer installiert ist, als Administrator
gestartet. Die folgenden Befehle ermitteln den vollständigen Pfad dieser laufenden PowerShell,
anstatt Windows PowerShell 5.1 fest vorauszusetzen.

### Lokale Paketsignierung

Für den manuellen Installationsweg wird die lokale Signierung separat gestartet:

```powershell
$powerShell = (Get-Process -Id $PID).Path
& $powerShell -NoProfile -ExecutionPolicy Bypass `
  -File .\UserCodeSigning\Sign-xucRunPackage.ps1 `
  -PackageDirectory .
```

Das Skript verwendet ein bereits vorhandenes gültiges lokales xucRun-Codesignaturzertifikat mit
privatem Schlüssel erneut oder erzeugt das unter
[Lokale Signierung und Vertrauen](#lokale-signierung-und-vertrauen) beschriebene Zertifikat. Es
signiert die installierbaren xucRun-Komponenten und, sofern vorhanden, den versionierten
grafischen Installer und aktualisiert `SHA256SUMS.json`.

### Installieren

Deutsch mit Maschinen-PATH:

```powershell
$powerShell = (Get-Process -Id $PID).Path
& $powerShell -NoProfile -ExecutionPolicy Bypass `
  -File .\Install-xucRun.ps1 `
  -PackageDirectory . `
  -Language de `
  -AddToSystemPath
```

Für Englisch ist `de` durch `en` zu ersetzen. Ohne `-Language` wird Deutsch bei einer deutschen
Windows-Anzeigesprache gewählt, andernfalls Englisch. Ohne `-AddToSystemPath` bleibt der
Maschinen-PATH unverändert.

Das Installationsskript prüft Paket und Signierer erneut, installiert nach
`C:\Program Files\xucRun`, konfiguriert den bedarfsgestarteten Brokerdienst und bindet dessen
sensible Clientanforderungen an Pfad und Signierer des installierten Clients.

## Installation prüfen

Nach der grafischen oder manuellen Installation können die Laufzeitinformationen und die
sicherheitsrelevanten Eigenschaften der Installation geprüft werden:

```powershell
& 'C:\Program Files\xucRun\xucRun.exe' /info
& 'C:\Program Files\xucRun\xucRun.exe' /audit
```

`/info` zeigt unter anderem Version, Signierzertifikat, Brokerstatus und Konfiguration. `/audit`
prüft die sicherheitsrelevanten Dateien, Signaturen, Berechtigungen und Windows-Schutzfunktionen
der laufenden Installation.

## Aktualisieren und reparieren

Ein neueres Paket wird erneut mit seinem versionierten grafischen Installer installiert. Dabei
wird das vorhandene gültige lokale xucRun-Zertifikat wiederverwendet. Beim manuellen Weg muss
zuerst die lokale Paketsignierung und danach derselbe Installationsbefehl ausgeführt werden. Auch
eine erneute Installation derselben Version erzeugt keine doppelten PATH-Einträge.

Eine Aktualisierung derselben PowerShell am unveränderten Installationsort erfordert normalerweise
keine Anpassung. Eine als MSIX-Paket installierte PowerShell erhält dagegen mit jedem Update einen
neuen Installationsort und ist danach wie eine verschobene Installation zu behandeln. Bevor die
zuvor gewählte PowerShell-Installation entfernt oder an einen anderen Installationsort verschoben
wird, wird der passende grafische xucRun-Installer erneut gestartet und eine andere verfügbare
PowerShell-Installation gewählt. Wurde sie bereits entfernt oder verschoben, repariert derselbe
Installerlauf den gespeicherten Pfad und den Deinstallationsbefehl. Mindestens eine unterstützte
PowerShell-Installation muss verfügbar sein.

Bei einer erneuten Installation derselben xucRun-Version kann das separat installierte optionale
[xucRun-Tray-Add-on](https://github.com/HT64/xucRun-Tray/blob/main/docs/de/INSTALLATION.md)
installiert bleiben, wenn seine
registrierte Version, Dateiversion und Signierer weiterhin exakt zum Core-Paket passen. Vor einem
Versionswechsel muss es über seinen eigenen Windows-Deinstallationseintrag entfernt werden. Nach
dem xucRun-Update kann anhand der verlinkten Tray-Installationsanleitung eine Tray-Version mit exakt
derselben vierteiligen Version installiert werden.
Der grafische Installer zeigt diese Kompatibilität bereits vor Beginn der Installation an und
deaktiviert die Installation bei einem erkannten Konflikt. Das Installationsskript prüft sie
unmittelbar vor jeder Installation erneut; dies gilt auch beim manuellen Aufruf.
War der Brokerdienst vor der erneuten Installation aktiv, startet ihn der Installer nach dem
Dateiaustausch automatisch wieder und stellt damit seinen vorherigen Laufzustand wieder her. Ein
zuvor gestoppter oder deaktivierter Brokerdienst bleibt gestoppt beziehungsweise deaktiviert.

## Deinstallieren

Die Deinstallation über **Installierte Apps** verwendet die bei der Installation gewählte
PowerShell-Installation. Ist sie nicht mehr verfügbar, muss vor der Deinstallation die gespeicherte
Auswahl durch erneutes Ausführen des passenden Installers aktualisiert werden.
Alternativ können Sie das installierte Skript direkt aufrufen:

```powershell
$powerShell = (Get-Process -Id $PID).Path
& $powerShell -NoProfile -ExecutionPolicy Bypass `
  -File 'C:\Program Files\xucRun\Install-xucRun.ps1' `
  -Uninstall
```

Verwenden Sie die Anleitung zur [manuellen Entfernung](MANUAL_REMOVAL.md) nur, wenn die normale
Deinstallation nicht verfügbar ist oder nicht abgeschlossen werden kann. Sie dokumentiert die vom
Verfahren erfassten xucRun-eigenen Artefakte und erhält die erforderliche Reihenfolge, in der die
vom Broker verwalteten Geheimnisse vor Dienst und Dateien gelöscht werden.

> **Achtung:** Die Deinstallation löscht unwiderruflich alle von xucRun gespeicherten
> Anmeldedaten und Freigaben aller Windows-Benutzer sowie sämtliche lokalen xucRun-Sicherungen,
> Sicherheitsmerkmale und zugehörigen Metadaten.

Zusätzlich entfernt die Deinstallation Dienst, installierte Dateien, Uninstall-Eintrag, einen vom
Installer hinzugefügten PATH-Eintrag und das verifizierte rechnerlokale
xucRun-Standardzertifikat samt privatem Schlüssel und Vertrauenseinträgen. Die normale
Deinstallation verlangt vor der ersten Änderung eine ausdrückliche Bestätigung. Bei Abbruch
bleiben Installation und Daten unverändert. Separat erzeugte, individuell benannte
Testzertifikate werden nicht entfernt.

Ein Fehler der normalen Deinstallation wird auch beim Start über **Installierte Apps** in einem
sichtbaren Dialog angezeigt. Das technische Diagnoseprotokoll wird nach Möglichkeit unter
`%ProgramData%\xucRun\InstallerLogs` geschrieben und sein konkreter Pfad im Dialog angezeigt. Das
Protokoll enthält Fehler-, Skript- und Systeminformationen, aber keine gespeicherten Kennwörter.
Eine später erfolgreiche Core-Deinstallation entfernt auch diese Protokolle.

Vor der xucRun-Deinstallation muss das optionale Tray-Add-on entfernt werden. Solange es
installiert ist, entfernt die Core-Deinstallation keine Bestandteile oder gespeicherten Daten und
fordert dazu auf, zuerst **xucRun Tray** über **Installierte Apps** zu deinstallieren.
