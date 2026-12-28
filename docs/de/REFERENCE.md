<!--
Purpose: Enthält die vollständige xucRun-Befehls- und Konfigurationsreferenz.
Approach: Ordnet Syntax, erweiterte Befehle, Konfiguration, Datensicherungen und Diagnose zum Nachschlagen.
-->
# Befehls- und Konfigurationsreferenz

**Sprache:** [English](../en/REFERENCE.md) | Deutsch

Diese Referenz beschreibt Aufrufsyntax, erweiterte Startmodi, Konfiguration, Datensicherungen und
Diagnose. Praktische Anleitungen und Beispiele enthält [xucRun verwenden](USAGE.md).

## Aufrufsyntax und Kontowahl

Die allgemeine Aufrufform lautet:

```text
xucrun [Optionen] [<Programm> [Argumente ...]]
```

Ohne Zielprogramm ersetzt xucRun die aufrufende Shell – Eingabeaufforderung (`cmd.exe`),
Windows PowerShell (`powershell.exe`), PowerShell 7 (`pwsh.exe`) oder TCC (`tcc.exe`) – durch
denselben Shelltyp unter dem automatisch gewählten Konto und mit den dafür bestimmten Rechten.
TCC ist der [Kommandozeilenprozessor von JP Software](https://jpsoft.com/products/tcc.html).
Mit einem Zielprogramm gelten folgende Formen:

| Aufruf | Verhalten |
|---|---|
| `xucrun <Programm> [Argumente ...]` | Konto automatisch bestimmen; bei Bedarf erhöhte Rechte anfordern |
| `xucrun /user <Programm> [Argumente ...]` | Konto wählen, für das xucRun-Anmeldedaten gespeichert sind, ohne zusätzliche Erhöhung durch xucRun |
| `xucrun /user:* <Programm> [Argumente ...]` | immer ein aktiviertes lokales Konto wählen, ohne zusätzliche Erhöhung durch xucRun |
| `xucrun /user:<Konto> <Programm> [Argumente ...]` | bestimmtes Konto verwenden, ohne zusätzliche Erhöhung durch xucRun |
| `xucrun /user-elevated <Programm> [Argumente ...]` | aktuelles Konto verwenden, wenn es Mitglied der lokalen Administratorengruppe ist, und bei Bedarf über UAC erhöhen; andernfalls passendes Konto mit gespeicherten xucRun-Anmeldedaten wählen |
| `xucrun /user-elevated:* <Programm> [Argumente ...]` | immer ein aktiviertes lokales Konto wählen, das Mitglied der lokalen Administratorengruppe ist, und erhöht starten |
| `xucrun /user-elevated:<Konto> <Programm> [Argumente ...]` | bestimmtes Konto verwenden und erhöht starten; ist es kein Mitglied der lokalen Administratorengruppe, wird der Start abgebrochen |

Kontowahl und Rechtemodus sind getrennte Entscheidungen. Das praktische Verhalten bei der ersten
Verwendung, automatischer Auswahl und fehlenden Anmeldedaten beschreibt
[Kontowahl und Rechtemodus](USAGE.md#kontowahl-und-rechtemodus).

## Programme, Argumente und Sonderzeichen


Das erste Argument, das kein xucRun-Schalter ist, bezeichnet das Zielprogramm. Alle danach
folgenden Argumente werden an dieses Programm weitergegeben:

```powershell
xucrun cmd.exe /c dir
xucrun /user:Administrator app.exe /config:value
```

`/c` und `/config:value` werden hier nicht von xucRun ausgewertet. Shell-interne Befehle müssen
über die jeweilige Shell gestartet werden, beispielsweise `cmd.exe /c dir` oder
`powershell.exe -Command Get-Process`.

Programmpfade und einzelne Argumente mit Leerzeichen werden wie üblich in Anführungszeichen
gesetzt. xucRun unterstützt auch Batchdateien und überträgt typische Shell-Sonderzeichen über die
zusätzlichen Prozessgrenzen. Welche Zeichen von `cmd.exe`, PowerShell oder einer anderen
aufrufenden Shell schon vor dem Start von xucRun ausgewertet werden, richtet sich weiterhin nach
dieser Shell.

Aus Sicherheitsgründen weist xucRun Zielargumente mit nicht druckbaren Steuerzeichen, etwa
Tabulatoren oder Zeilenumbrüchen, sowie mit bestimmten unsichtbaren oder bidirektionalen
Unicode-Steuerzeichen ab. Die zuvor beschriebenen Regeln für Quoting und Shell-Metazeichen gelten
unabhängig von dieser Einschränkung.

Bei einem vom xucRun-Brokerdienst – der privilegierten Komponente zur Prüfung und Ausführung
erlaubter Programmstarts – vermittelten Start einer `.bat`- oder `.cmd`-Datei, deren Dateiname eines
der CMD-Metazeichen `& | ( ) ! % ^` enthält, erzeugt der Broker einen temporären Wrapper mit dem Namen
`xucRun_wrapper_<128-Bit-Zufall>.bat`. Er legt ihn bevorzugt auf einem geeigneten Volume namens
`RamDisk` ab, andernfalls im `%TEMP%`-Verzeichnis des Zielkontos. Der Broker schützt den Wrapper bis
zum Ende des gestarteten Prozesses und versucht ihn anschließend oder bei einem fehlgeschlagenen
Start während der Fehlerbereinigung zu löschen. Bleibt er wegen eines Löschfehlers oder
unerwarteten Brokerendes zurück, kann ein lokaler Administrator ihn manuell entfernen, sobald
die Datei nicht mehr verwendet wird. Eine automatische Nachbereinigung gibt es nicht; der Wrapper enthält keine
Anmeldedaten, gespeicherten Argumente oder wiederverwendbare Autorisierung.

Der Broker öffnet das Zielprogramm und das Arbeitsverzeichnis, aus dem xucRun aufgerufen wurde,
selbst, um sie zu prüfen. Beide müssen deshalb auf einem lokalen Datenträger des Rechners liegen;
dazu zählen auch Wechseldatenträger. Netzwerkpfade wie `\\server\share\app.exe`, zugeordnete
Netzlaufwerke und Gerätepfade weist der Broker ab, bevor er sie öffnet; die Langpfadform
`\\?\C:\...` eines lokalen Pfads wird akzeptiert. Ein über xucRun gestartetes Programm kann
weiterhin mit den Berechtigungen seines Kontos auf Netzwerkfreigaben zugreifen.

## Nützliche Befehle


| Befehl | Zweck |
|---|---|
| `xucrun /addcred [<Konto>]` | Anmeldedaten speichern |
| `xucrun /deletecred [<Konto>]` | gespeicherte Anmeldedaten auswählen und löschen |
| `xucrun /showcred` | Konten anzeigen, für die xucRun-Anmeldedaten gespeichert sind |
| `xucrun /showapprovals` | gespeicherte Freigaben anzeigen |
| `xucrun /resetapprovals[:<Konto>]` | Freigaben zurücksetzen |
| `xucrun /system [<Anwendung> [Argumente...]]` | eine lokale Anwendung oder Ersatz-Shell als `LocalSystem` starten |
| `xucrun /trustedinstaller [<Anwendung> [Argumente...]]` | eine lokale Anwendung oder Ersatz-Shell mit `LocalSystem`-Rechten und der TrustedInstaller-Dienstidentität starten |
| `xucrun /info` | Version, Copyright, Apache License 2.0, Signierzertifikat, Brokerstatus und aktuelle Konfiguration anzeigen |
| `xucrun /admin-status` | Daten aller Windows-Benutzer erhöht anzeigen und verwalten |
| `xucrun /backup` | lokale Datensicherungen verwalten |
| `xucrun /audit` | Sicherheitsdiagnose ausführen |
| `xucrun /disable-service` | den Broker nach Bestätigung für alle Benutzer deaktivieren und beenden |
| `xucrun /enable-service` | einen deaktivierten Broker nach Windows-UAC wieder aktivieren und starten |
| `xucrun /clear-all` | gespeicherte Anmeldedaten, Freigaben, in geschützten xucRun-Dialogen angezeigte benutzerbezogene Merkmale und zugehörige Metadaten löschen, anschließend den Brokerdienst beenden |
| `xucrun /help` | vollständige Hilfe anzeigen; `xucrun --help` und `xucrun /?` sind gleichbedeutend |

### Programmfenster verbergen und Fehler melden

`/hidden` startet das unmittelbar aufgerufene Zielprogramm mit der Windows-Vorgabe für einen
verborgenen Fensterstart. Grafische Programme können dennoch Fenster anzeigen.
`/hidden-monitor` überwacht zusätzlich
den Exitcode des unmittelbar gestarteten Zielprogramms und zeigt einen Hinweis, wenn das
Programm einen Fehlerexitcode zurückgibt. Ausgewertet wird dabei ausschließlich dieser Exitcode;
die Ausgabe des Programms erfasst xucRun nicht. Beide Optionen eignen sich beispielsweise für
Hilfsbefehle oder zwischengeschaltete Konsolen, deren Fenster beim Aufruf aus einer Verknüpfung
oder einem Dateimanager verborgen bleiben sollen, und können auch als `--hidden` beziehungsweise
`--hidden-monitor` geschrieben werden. Dialoge und Kindprozesse werden dadurch nicht verborgen
oder überwacht; erforderliche Bestätigungsdialoge bleiben sichtbar.

Ein Beispiel mit einer verborgenen zwischengeschalteten Eingabeaufforderung zeigt die
[Integration in Total Commander](USAGE.md#integration-in-total-commander).

### Exitcodes

`xucRun.exe` verwendet Exitcode `0` für einen erfolgreichen Vorgang und Exitcode `1`, wenn der
Vorgang fehlschlägt, abgelehnt oder abgebrochen wird. Der Exitcode eines gestarteten Zielprogramms
wird nicht als Exitcode von `xucRun.exe` zurückgegeben.

## LocalSystem und TrustedInstaller

`xucrun /system [<Anwendung> [Argumente...]]` startet die angegebene lokale Anwendung unter
dem Windows-Konto `LocalSystem` in der interaktiven Sitzung des Aufrufers.
`xucrun /trustedinstaller [<Anwendung> [Argumente...]]` startet sie mit `LocalSystem`-Rechten
und zusätzlich der wirksamen Dienstidentität `NT SERVICE\TrustedInstaller`.

Beide Modi stehen nur Mitgliedern der lokalen Administratorengruppe zur Verfügung. Ein noch nicht
erhöht gestarteter Administrator erhält eine Windows-UAC-Abfrage; ein bereits erhöhter
Administrator führt den Start ohne weitere UAC-Abfrage aus. Standardbenutzer werden vor einer
Erhöhungsanforderung abgewiesen. Das erhöhte Konto, das Mitglied der lokalen
Administratorengruppe ist, darf vom in der interaktiven Sitzung angemeldeten Konto abweichen;
beide Modi können deshalb auch aus einer erhöhten Ersatz-Shell in der Sitzung eines anderen
Benutzers aufgerufen werden.

Ohne Anwendung ersetzen beide Modi die aufrufende Eingabeaufforderung, Windows PowerShell,
PowerShell 7 oder TCC durch denselben Shelltyp unter der gewählten Identität.
Das aktuelle Arbeitsverzeichnis bleibt erhalten, die neue Shell wird in den Vordergrund gebracht
und die bisherige Shell erst nach dem bestätigten und erfolgreichen Ersatzstart geschlossen.
Unbekannte Eltern-Shells werden abgewiesen.

Keiner der beiden Modi verwendet gespeicherte Anmeldedaten oder Freigaben: `LocalSystem` und
`TrustedInstaller` sind keine Benutzerkonten mit Kennwort, und eine gespeicherte Freigabe würde
jedem späteren Start derselben Programmdatei unbemerkt vollständige Systemkontrolle gewähren.
Jeder Aufruf muss deshalb separat im signierten xucRun-Freigabehelper bestätigt werden, der die
geschützten Bestätigungsdialoge anzeigt. Der Dialog erscheint auf dem geschützten privaten
xucRun-Desktop und zeigt die genaue Programmdatei, alle Argumente und das Arbeitsverzeichnis; bei
`/trustedinstaller` ergänzt er eine besondere Warnung vor Änderungen geschützter Windows-Dateien
und Registrierungseinträge. Die Bestätigung gilt nur für diesen einen Aufruf, kann nicht
gespeichert werden und autorisiert das gewählte Programm für seine gesamte Laufzeit,
einschließlich Bedienhandlungen und Kindprozessen, die seinen privilegierten Kontext erben oder
anderweitig verwenden. Ein Dateimanager, Registrierungs-Editor, eine Shell oder ein
Skriptinterpreter ermöglicht deshalb sehr weitreichende Systemkontrolle. xucRun prüft die
Programmdatei unmittelbar vor dem Start erneut.

| Bestätigung für `/system` | Bestätigung für `/trustedinstaller` mit besonderer Warnung |
|:---:|:---:|
| ![Bestätigung eines LocalSystem-Starts auf dem privaten Desktop](images/system-confirmation.png) | ![Bestätigung eines TrustedInstaller-Starts mit besonderer Warnung](images/trustedinstaller-confirmation.png) |

Der private Desktop schützt die Bestätigung vor normalen Anwendungen auf dem normalen Desktop. Er
kann jedoch nicht vor Schadsoftware schützen, die bereits mit erhöhten Administratorrechten in
derselben Anmeldesitzung ausgeführt wird. Verwenden Sie beide Modi deshalb nur aus einer
vertrauenswürdigen erhöhten Administratorsitzung.

Als `LocalSystem` ausgeführte Anwendungen besitzen weitreichende Kontrolle über den Rechner.
Insbesondere bezeichnet `HKEY_CURRENT_USER` das Profil von `LocalSystem` und nicht das Profil des
angemeldeten Benutzers.

TrustedInstaller ist keine allgemeine Berechtigungsstufe oberhalb von `LocalSystem`. Dieser Modus
verbindet `LocalSystem`-Rechte mit der TrustedInstaller-Dienstidentität und ermöglicht
zusätzlichen Zugriff daher nur auf Objekte, für die Windows dieser Identität entsprechende Rechte
gewährt. Ist der benötigte Windows-Dienst gestoppt, darf xucRun ihn starten, verändert aber weder
seine Startkonfiguration noch beendet es ihn anschließend. Ein so gestarteter Dienst läuft
deshalb zunächst weiter und beendet sich üblicherweise selbst, sobald Windows ihn nicht mehr
benötigt; ein bereits gestartetes Programm behält seine Rechte davon unabhängig. Kann xucRun die
erforderliche TrustedInstaller-Identität nicht herstellen, schlägt der Start fehl; es gibt keinen
Rückfall auf einen normalen `/system`-Start.

```cmd
xucrun /system "C:\Windows\regedit.exe" /m
xucrun /trustedinstaller "C:\Windows\regedit.exe"
```

Verwenden Sie beide Modi nur bewusst für Wartung und Diagnose. Die TrustedInstaller-Identität
macht manuelle Änderungen nicht zu unterstützter Windows-Komponentenwartung. Änderungen an
geschützten Dateien oder Registrierungsdaten können den Komponentenstore inkonsistent machen oder
Windows Update, Komponentenreparatur beziehungsweise Systemstart beschädigen. Verwenden Sie
Windows Update oder einen anderen dokumentierten Windows-Wartungsweg, wenn ein solcher existiert.

## Datensicherungen


`xucrun /backup` öffnet die interaktive Verwaltung lokaler Datensicherungen. Zusätzlich stehen
folgende Befehle zur Verfügung:

![Verwaltung lokaler Datensicherungen](images/data-backups.png)

```text
xucrun /backup-create [<Beschreibung>]
xucrun /backup-list
xucrun /backup-restore
xucrun /backup-restore:<Backup-ID>
xucrun /backup-delete-all
```

Eine Sicherung umfasst gespeicherte Anmeldedaten, Freigaben, Sicherheitsmerkmale und zugehörige
Metadaten. Datensicherungen werden getrennt von den aktiven Anmeldedaten und Freigaben unter
`%ProgramData%\xucRun\BrokerBackups` gespeichert. Für die Speicherung verwendet xucRun
Windows-APIs und bindet die Datensicherungen an die Windows-Installation dieses Rechners. xucRun
stellt sie nur in dieser Windows-Installation wieder her; sie sind kein portabler Kennwortexport.
Nach einer Neuinstallation von Windows lassen sie sich auch auf demselben Rechner nicht mehr
wiederherstellen, selbst wenn der Ordner zuvor kopiert wurde. Datensicherungen schützen deshalb
nicht vor dem Verlust der Windows-Installation oder des Datenträgers; sie dienen dazu, innerhalb
derselben Installation zu einem früheren Stand zurückzukehren.

`xucrun /backup-restore:<Backup-ID>` und `xucrun /backup-delete-all` ersetzen beziehungsweise
löschen gespeicherte Daten. Nach einer gegebenenfalls erforderlichen Windows-UAC-Bestätigung
fragt xucRun deshalb in einem eigenen Dialog nach und zeigt bei einer Wiederherstellung Datum und
ID der Sicherung. Diese beiden Befehle können nicht unbeaufsichtigt ablaufen. Wird die Rückfrage
abgelehnt oder bleibt sie zwei Minuten unbeantwortet, wird nichts geändert, und der Befehl endet
mit Exitcode 1.

Auch die [Deinstallation](INSTALLATION.md#deinstallieren) entfernt die lokalen Sicherungen.

## Fehlerdiagnose

`xucrun /help` zeigt die vollständige lokale Befehlsübersicht. `xucrun /disable-service` fragt nach,
bevor der Brokerdienst für alle Benutzer deaktiviert und beendet wird. Der Befehl erfordert keine
Administratorrechte. `xucrun /enable-service` fordert bei Bedarf selbst Windows-UAC an, stellt den
bedarfsgesteuerten Start wieder her und startet den Dienst.

<a id="laufzeitinformationen"></a>

### Laufzeitinformationen anzeigen

`xucrun /info` zeigt die auch vom separat installierten optionalen xucRun-Tray-Add-on
verwendeten gemeinsamen Client-Laufzeitinformationen: Version, Broker-Protokollversion, Copyright,
Pfad, Architektur,
wirksame Sprache und geladene Sprach-DLL, Signierzertifikat, aktuelles Konto einschließlich SID
und Rechteerhöhung, Konfigurationsdatei und Client-Protokollierung. Der gemeinsame
Konfigurationsabschnitt nennt außerdem das installierte Wartungsskript. Core-spezifische
Abschnitte ergänzen Brokerstatus, Broker-Informationsereignisse und Anzahlen gespeicherter Daten.

![xucRun-Laufzeitinformationen](images/runtime-information.png)

<a id="sicherheitsdiagnose"></a>

### Installation auf Sicherheitsprobleme prüfen

`xucrun /audit` prüft sicherheitsrelevante Eigenschaften der laufenden Installation und nennt
bei gültiger Clientsignatur ebenfalls das geprüfte Zertifikat. Ist xucRun Tray separat
installiert, prüft die Diagnose zusätzlich dessen installierte Dateien und Signaturen,
Deinstallationsregistrierung und vorhandene benutzerbezogene Autostartaufgaben. Ist kein Autostart
eingerichtet, meldet die Diagnose das nicht als Abweichung.

Die Diagnose prüft ausdrücklich den Dateiobjektschutz, das Authenticode-Vertrauen und den
erwarteten Signierer des installierten Wartungsskripts `Install-xucRun.ps1` sowie bei installiertem
Tray von `Install-xucRunTray.ps1`. Die Prüfung verwendet diese feste Produktdateiliste; beliebige
zusätzliche PowerShell-Dateien im Installationsverzeichnis werden nicht als xucRun-Komponenten
behandelt.
Der Bericht bestätigt außerdem, ob alle erforderlichen Windows-Schutzfunktionen des laufenden
Brokerprozesses aktiv sind. Bei Erfolg fasst er die geschützten Bereiche zusammen; bei einer
Abweichung nennt er die betroffene Schutzfunktion sowie eine Empfehlung zu Neustart und
Neuinstallation.

![xucRun-Sicherheitsdiagnose](images/security-audit.png)

### Blockierter erhöhter Start

Meldet xucRun, dass ein erhöhter Start wegen fehlender UAC-Bestätigung blockiert wurde, ist für
das ausgewählte andere Konto, das Mitglied der lokalen Administratorengruppe ist, der
Windows-Administratorbestätigungsmodus nicht wirksam. Das kann insbesondere das integrierte Konto
`Administrator` betreffen.

![Blockierter kontenübergreifender erhöhter Start wegen fehlender UAC-Bestätigung](images/cross-account-elevation-blocked.png)

### Protokolle zur Fehlerdiagnose

Für eine weitergehende Fehlerdiagnose kann über `ClientLogDirectory` das Client-Dateilog mit
Dateien im Format `xucRun_YYYYMMDD.log` aktiviert werden. Warnungen und Fehler des Brokers werden
immer im Windows-Anwendungsereignislog unter der Quelle `xucRunBroker` erfasst und können in der
Windows-Ereignisanzeige unter **Windows-Protokolle → Anwendung** eingesehen werden. Einzelheiten
zur Konfiguration enthält der Abschnitt
[Konfiguration, Sprache und Protokollierung](#konfiguration-sprache-und-protokollierung).

<a id="konfigurationsdatei-und-sprache"></a>

## Konfiguration, Sprache und Protokollierung

xucRun verwendet die maschinenweite Konfigurationsdatei
`%ProgramFiles%\xucRun\xucRun.ini`. Der Installer legt sie an und aktualisiert bei einer
Installation oder einem Update die gewählte Sprache, ohne die übrigen vorhandenen Einstellungen
zu entfernen. Weil die Datei unter `%ProgramFiles%` liegt, sind zum manuellen Bearbeiten
normalerweise Administratorrechte erforderlich.

Die unterstützte Struktur ist:

```ini
[xucRun]
Language=auto

[Logging]
ClientLogDirectory=
BrokerInformationEvents=false
```

Kommentarzeilen beginnen mit einem Semikolon (`;`). Kommentare sollten in eigenen Zeilen stehen
und nicht an eine Einstellung angehängt werden.

- `Language=auto` folgt der Windows-Anzeigesprache des aktuellen Benutzers und verwendet bei einer
  deutschen Anzeigesprache Deutsch, andernfalls Englisch. `Language=de` wählt ausdrücklich Deutsch,
  `Language=en` ausdrücklich Englisch. Die Änderung gilt für neu gestartete xucRun-Prozesse.
  Andere bereits laufende xucRun-Prozesse übernehmen die Änderung nicht. Die aktuelle Version
  unterstützt Deutsch und Englisch über getrennte, signierte Sprachressourcendateien.
- Ein fehlendes oder leeres `ClientLogDirectory` deaktiviert das Client-Dateilog. Ein eingetragener
  Pfad aktiviert es. Umgebungsvariablen werden im Kontext des jeweils startenden Clients
  aufgelöst. Der Pfad muss für jedes verwendete Client- und Wrapperkonto erreichbar und mit den
  zum Erstellen, Anhängen und Löschen der Protokolldateien erforderlichen Rechten versehen sein.
  Ist das konfigurierte Verzeichnis, insbesondere ein Netzwerkpfad, nicht erreichbar, können
  Windows-Dateisystemzeitüberschreitungen betroffene Clientfunktionen verzögern. xucRun verändert
  die Zugriffsrechte des Verzeichnisses nicht. Bei einem gemeinsamen Pfad muss der Administrator
  deshalb die vorgesehenen Leser und Schreiber festlegen; Konten mit Änderungsrechten können die
  Protokolle auch verändern oder löschen. Änderungen gelten für neu gestartete Client- und
  Wrapperprozesse. In jedes aufgelöste Protokollverzeichnis schreibt xucRun pro Tag eine datierte
  Protokolldatei, rotiert oder löscht Client-Protokolle jedoch nicht automatisch. Diese Protokolle
  können Programmpfade, Kontonamen, Befehlszeilen und Argumente des Zielprogramms enthalten.
  Kennwörter oder andere Geheimnisse sollten deshalb nicht als Befehlszeilenargumente übergeben
  werden. Wie das optionale Tray Sprach- und Loggingänderungen übernimmt, beschreibt dessen
  Abschnitt [Sprache und Protokolle](https://github.com/HT64/xucRun-Tray/blob/main/README.de.md#sprache-und-protokolle).
- Warnungen, Fehler sowie Dienst- und ACL-Startmeldungen schreibt der Broker immer in das unter
  [Fehlerdiagnose](#fehlerdiagnose) genannte Ereignisprotokoll.
  `BrokerInformationEvents=true` ergänzt dort routinemäßige Informationsmeldungen zur Verarbeitung
  von Pipe-Anfragen. Bei fehlendem, leerem, `false` oder anderem Wert bleiben nur diese
  zusätzlichen Informationsmeldungen deaktiviert. Änderungen gelten nach einem Neustart des
  Brokerdienstes; ein Neustart von Client oder Tray genügt nicht.

Eine fehlende Konfigurationsdatei, ein ungültiger Sprachwert oder eine fehlende beziehungsweise
nicht passend signierte Sprachdatei führt aus Sicherheitsgründen zum Startabbruch statt zu einem
stillen Sprachwechsel.
