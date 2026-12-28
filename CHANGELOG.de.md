# Änderungsprotokoll

**Sprache:** [English](CHANGELOG.md) | Deutsch

Dieses Änderungsprotokoll beschreibt ausschließlich Änderungen, die für Anwender von xucRun
relevant sind. Interne Entwicklungs- und Veröffentlichungsabläufe werden nicht
aufgeführt.

Die Versionskennzeichnung `0.x.x.x` ist keine Qualitätsbewertung.

## [0.9.2.2] - 2026-12-28

### Hinzugefügt

- `/showapprovals` und `/admin-status` kennzeichnen Freigaben, die nicht an genau einen Aufruf
  gebunden sind, in der Spalte „Aufrufbindung“. Freigaben für universelle Interpreter wie `cmd.exe`
  oder PowerShell sowie Freigaben für alle Programme sind dort als weitreichend ausgewiesen. Die
  Details nennen, welche Teile eines Aufrufs nicht Teil der Freigabe sind.
- `/showapprovals` und `/admin-status` zeigen für jede Freigabe in der Spalte „Gespeichert“, wann
  sie gespeichert wurde. Ein Klick auf die Spaltenüberschrift sortiert nach diesem Zeitpunkt.

### Geändert

- Im Freigabedialog ist für wiederverwendbare Freigaben jetzt bei jedem Programm „Genau dieser
  Aufruf“ vorausgewählt, nicht mehr nur bei Shells und Interpretern. Eine Freigabe „Nur für dieses
  Zielprogramm“ deckt auch spätere Aufrufe mit anderen Argumenten ab und bleibt als bewusste
  Auswahl verfügbar. Bereits gespeicherte Freigaben ändern sich nicht.
- Der Freigabedialog behandelt jetzt auch `mshta.exe`, `bash.exe`, `sh.exe` und `wsl.exe` als
  universelle Interpreter. Er weist auf deren weiterreichende Fähigkeiten hin und verlangt die
  zweite ausdrückliche Bestätigung, bevor eine wiederverwendbare Freigabe ohne exakte
  Aufrufbindung gespeichert wird. `/showapprovals` und `/admin-status` kennzeichnen solche
  Freigaben als weitreichende Interpreterfreigabe. Bereits gespeicherte Freigaben bleiben gültig.
- `/admin-status` führt „Gespeichert“ und „Laufzeit“ als getrennte Spalten statt der gemeinsamen
  Spalte „Zuletzt aktualisiert / Laufzeit“. Bei Anmeldedaten nennt „Gespeichert“ die letzte
  Aktualisierung.
- Die Deinstallation von xucRun entfernt ein installiertes xucRun Tray jetzt zuerst selbst, statt
  mit der Aufforderung abzubrechen, xucRun Tray vorher zu deinstallieren. Bestätigung und
  Erfolgsmeldung nennen xucRun Tray in diesem Fall zusätzlich; eine unbeaufsichtigte
  Deinstallation, etwa über einen Paketmanager, entfernt es ohne Rückfrage. Lässt sich xucRun Tray
  nicht entfernen, endet die Deinstallation, bevor sie Bestandteile oder gespeicherte Daten von
  xucRun entfernt. Ein xucRun Tray vor Version 0.9.2.1 unterstützt die dafür nötige
  unbeaufsichtigte Entfernung nicht und muss weiterhin zuerst selbst deinstalliert werden.

### Behoben

- Bricht die Deinstallation ab, weil Dateien von xucRun Tray ohne eigenen Deinstallationseintrag
  vorhanden sind, zeigt die deutsche Meldung ihre Umlaute unter Windows PowerShell 5.1 wieder
  korrekt an.

## [0.9.2.1] - 2026-12-06

### Hinzugefügt

- Der Installer unterstützt mit `/silent` eine unbeaufsichtigte Installation ohne Fenster, wie sie
  Paketmanager und Skripte benötigen. Dabei verwendet er die dokumentierten Standardoptionen,
  meldet Fehler über den Exitcode und vermerkt sie in einem Diagnoseprotokoll. Zusätzlich
  registriert er eine dialogfreie Deinstallation, die Fehler ebenfalls protokolliert. Mit `/?`,
  `/help`, `-?`, `-h` oder `--help` zeigt er seine Aufrufparameter an.
- `xucrun /info` zeigt die Broker-Protokollversion an, die über die Kompatibilität mit xucRun Tray
  entscheidet.

### Geändert

- Die Laufzeitkompatibilität von xucRun und xucRun Tray richtet sich jetzt nach der
  Broker-Protokollversion statt nach einer exakt übereinstimmenden Produktversion. Dadurch können
  kompatible Versionen von xucRun und xucRun Tray unabhängig voneinander aktualisiert werden.
  Ändert ein xucRun-Update das Protokoll, bleibt das installierte Tray erhalten. Der Broker weist
  seine Anfragen jedoch bis zur Installation einer kompatiblen Tray-Version zurück, sodass
  Statusabfrage und Tray-Aktionen in dieser Zeit nicht funktionieren.
- Der Installer verlangt die Microsoft Visual C++ Runtime x64 jetzt mindestens in der Version der
  Buildwerkzeuge, mit denen die jeweilige xucRun-Version erstellt wurde, statt in einer fest
  hinterlegten Version. Eine Aktualisierung von xucRun kann deshalb eine neuere Runtime erfordern;
  der Installer bietet sie wie bisher an.
- Die Deinstallation fordert die erforderlichen Administratorrechte jetzt selbst über die
  Windows-UAC an, wenn sie ohne sie gestartet wird.
### Behoben

- Fehlermeldungen eines fehlgeschlagenen Installationsschritts zeigt der Installer mit korrekten
  Umlauten und ohne Steuerzeichen an.
- `xucrun /audit` beanstandet es nicht mehr, wenn für xucRun Tray kein Autostart eingerichtet ist.
  Vorhandene Autostartaufgaben prüft die Diagnose weiterhin.

## [0.9.2.0] - 2026-12-04

### Hinzugefügt

- `xucrun /disable-service` deaktiviert und beendet den Brokerdienst nach Bestätigung für alle
  Benutzer. Der Befehl erfordert keine Administratorrechte. Solange der Dienst deaktiviert ist,
  kann xucRun keine Anwendungen starten.
- Der Installer unterstützt neben der 64-Bit-Fassung von Windows PowerShell 5.1 jetzt auch
  stabile 64-Bit-PowerShell-Installationen ab Version 7, die für alle Benutzer installiert sind.
  Sind mehrere PowerShell-Installationen verfügbar, fragt er, welche verwendet werden soll. Ist
  nur eine verfügbar, verwendet er sie automatisch.
- Der Installer zeigt an, ob Windows-UAC systemweit aktiviert ist und ob der
  Administratorbestätigungsmodus für das integrierte Konto `Administrator` aktiviert ist. Bei
  Bedarf führt ein Link zur zugehörigen Erklärung im Sicherheitsmodell. Der Installer verändert
  diese Windows-Einstellungen nicht.
- Im Installer kann für die Programmsprache jetzt **Automatisch** gewählt werden. Diese
  Voreinstellung folgt der Windows-Anzeigesprache des jeweiligen Benutzers.

### Geändert

- Die bei der Installation verwendete PowerShell-Installation wird gespeichert und für die
  spätere Deinstallation verwendet. Bevor sie entfernt oder an einen anderen Installationsort
  verschoben wird, ist der Installer erneut auszuführen und eine andere PowerShell-Installation
  zu wählen. Wurde sie bereits entfernt oder verschoben, repariert ein erneuter Lauf des
  Installers die gespeicherte Auswahl.
- Der Parameter `/enable-broker` wurde durch `/enable-service` ersetzt. Der bisherige Parameter wird
  nicht mehr unterstützt. Der Befehl fordert die erforderliche Windows-UAC-Bestätigung jetzt selbst
  an und muss nicht mehr aus einer erhöht gestarteten Konsole aufgerufen werden. Die Hilfe führt
  `/disable-service` und `/enable-service` auf.
- Bei einer vorhandenen Installation zeigt der Installer zusätzlich die bei der letzten
  Installation verwendete PowerShell an. Die Registerkarte **Ablauf und Deinstallation**
  erläutert das Vorgehen bei einem Wechsel der PowerShell-Installation.
- Skriptbasierte Installation, lokale Paketsignierung und manuelle Entfernung lassen sich
  ebenfalls mit PowerShell ab Version 7 ausführen. Die Befehlsbeispiele der Installationsanleitung
  setzen Windows PowerShell 5.1 nicht mehr fest voraus.
- Die Sicherheitshinweise in README, Sicherheitsmodell und Installer wurden präzisiert. Sie
  erläutern jetzt unter anderem, dass der Dienst außerhalb der Nutzungszeiten deaktiviert werden
  kann und wie Umfang und Dauer wiederverwendbarer Freigaben Bedienkomfort und Begrenzung
  beeinflussen.

### Behoben

- Freigaben mit sehr langen Pfaden konnten bisher angenommen werden, obwohl sie sich anschließend
  nicht speichern ließen. xucRun lehnt Einträge, die die Größenbegrenzung des
  Windows-Anmeldeinformationsspeichers überschreiten würden, jetzt einheitlich vor dem Speichern
  ab. Bereits gespeicherte Freigaben oberhalb dieser Grenze werden entfernt und müssen bei Bedarf
  neu erteilt werden.

### Sicherheit

- Vor der Verwendung einer PowerShell-Installation prüfen Installer und Installationsskripte
  deren Pfadschutz, Microsoft-Signatur, 64-Bit-Architektur und Version. Lediglich kopierte,
  portable und Preview-Versionen werden nicht angeboten, ebenso wenig Installationen, die nur für
  ein einzelnes Benutzerkonto eingerichtet sind. Das betrifft in der Regel auch eine über den
  Microsoft Store installierte PowerShell.
- Die Deinstallation über die Windows-Einstellungen startet die gespeicherte
  PowerShell-Installation über ihren vollständigen Pfad, statt nach dem Programmnamen zu suchen.
- Der Installer lädt Systembibliotheken ausschließlich aus dem Windows-Systemverzeichnis und
  nicht aus dem Ordner, aus dem er gestartet wird.
- Die mit Administratorrechten laufenden Installationsskripte laden PowerShell-Module nur noch
  aus den Verzeichnissen der verwendeten PowerShell und des Systems.
- `xucRun.exe` wird jetzt mit denselben zusätzlichen Schutzoptionen des Compilers erstellt wie
  die übrigen Programmdateien.

## [0.9.1.10] - 2026-11-29

Diese Wartungsversion erläutert ausschließlich die bereits dokumentierten Sicherheitshinweise
ausführlicher und verständlicher. Das Sicherheitsverhalten und der Funktionsumfang von xucRun
bleiben unverändert.

## [0.9.1.9] - 2026-11-28

Diese Wartungsversion konzentriert sich auf die Härtung bestehender Funktionen und
präzisiert die zugehörigen Sicherheitshinweise. Sie führt keine neuen Funktionen ein.

### Geändert

- Die direkte Wiederherstellung (`/backup-restore:<Backup-ID>`) und das Löschen aller
  Sicherungen (`/backup-delete-all`) erfordern jetzt eine Bestätigung. Bei Ablehnung oder nach
  zwei Minuten ohne Antwort bleiben die Daten unverändert.
- Die Sicherheitshinweise im Installer wurden präzisiert. Die Dokumentation erklärt jetzt,
  dass Programme, die ohne Rechteerhöhung unter einem anderen Konto gestartet werden, für
  Eingaben nicht vom Desktop des angemeldeten Benutzers getrennt sind.
- Die Installationsanleitung nennt jetzt Windows PowerShell 5.1 als Voraussetzung für die
  Installation und Deinstallation. Andere PowerShell-Versionen sind kein Ersatz.

### Behoben

- Beim Ersetzen einer PowerShell-Sitzung wird das Arbeitsverzeichnis jetzt als wörtlicher Pfad
  behandelt, auch wenn es Apostrophe enthält.
- Bei `Language=auto` folgt jetzt auch der Freigabedialog auf dem geschützten Desktop der
  Windows-Anzeigesprache des aufrufenden Benutzers, unabhängig vom verwendeten Ziel- oder
  Bestätigungskonto.

### Sicherheit

- Der Broker verlangt lokale Zielprogramme und Arbeitsverzeichnisse. Das gilt auch dann, wenn
  nur das aktuelle Verzeichnis auf einer Netzwerkfreigabe liegt.
- Freigabedialoge stellen unsichtbare Steuerzeichen sichtbar dar. Vom Client gestartete
  Freigabeassistenten sind an ihren privaten Desktop gebunden.
- Beim Start ohne Rechteerhöhung unter einem anderen Konto erhält die gemeinsame Anmeldesitzung
  standardmäßig keinen Zugriff mehr auf den Zielprozess. Das gestartete Programm kann den
  Desktop weiterhin verwenden.
- Beim Umgang mit gespeicherten Anmeldedaten und Sicherungen werden der Dateibesitzer und der
  von Windows angewandte Schutz der verschlüsselten Daten geprüft.
- Bei der Deinstallation über die Windows-Einstellungen wird Windows PowerShell direkt aus
  dem Systemverzeichnis gestartet, statt nach dem Programmnamen zu suchen.
- Hilfsprozesse mit erhöhten Rechten können Ergebnisse zurückmelden, ohne dass der empfangende
  Prozess ihre Identität übernehmen kann.
- Temporäre Dateien und Unterordner, die der Installer entpackt, erben die Zugriffsrechte
  des geschützten Entpackverzeichnisses.

## [0.9.1.8] - 2026-11-14

### Geändert

- Die offiziellen Core- und Tray-Release-Dateien werden jetzt automatisiert aus dem getaggten
  Quellstand auf GitHub-Actions-Runnern erstellt, geprüft und mit Herkunftsnachweisen sowie einem
  Bericht der verwendeten Build-Toolchain veröffentlicht.

## [0.9.1.7] - 2026-11-13

### Geändert

- Der Installer legt die Lizenz- und Urheberhinweise im Unterverzeichnis `Licenses` ab.
- Der grafische Installer zeigt Lizenztext, Urheberhinweise sowie Status- und Sicherheitshinweise
  offline auf eigenen Registerkarten an und verlangt bei jeder Installation oder Aktualisierung
  deren Bestätigung.
- Der Core-Installer prüft eine vorhandene Tray-Installation vor einer Installation oder
  Aktualisierung. Bei inkompatibler Version, unvollständiger Installation oder nicht
  wiederverwendbarer Signiererbindung wird die Installation blockiert und zur vorherigen
  Tray-Deinstallation aufgefordert.

### Behoben

- Die anfängliche Sprache des Installers folgt jetzt den Windows-Sprachpräferenzen des interaktiv
  angemeldeten Benutzers.

## [0.9.1.6] - 2026-11-10

Diese Version enthält sicherheitsrelevante Korrekturen, die alle früheren Versionen betreffen.
Die behobenen Schwächen wurden bei einer internen Sicherheitsüberprüfung gefunden; Angriffe sind
nicht bekannt. Sie lassen sich nur von Schadcode ausnutzen, der bereits auf demselben Rechner
ausgeführt wird. Eine Aktualisierung wird empfohlen; Installer früherer Versionen sollten nicht
mehr verwendet werden.

### Sicherheit

- Die temporären Arbeitskopien des Installers und des Skripts zum Signieren eines Pakets sind
  jetzt nur noch für Administratoren und SYSTEM zugänglich.
- Ein Weg wurde geschlossen, über den Schadcode im Konto des Benutzers ohne Freigabe eine
  Konsole unter einem gespeicherten Zielkonto öffnen konnte.
- Broker, Client und Installer wurden zusätzlich gegen manipulierte lokale Umgebungen gehärtet.

## [0.9.1.5] - 2026-11-09

### Hinzugefügt

- Der Startmodus `/trustedinstaller` wurde ergänzt. Er startet eine lokale Anwendung oder ersetzt
  die aufrufende Eltern-Shell mit `LocalSystem`-Rechten und der wirksamen Dienstidentität
  `NT SERVICE\TrustedInstaller`. Wie `/system` steht er nur Mitgliedern der lokalen
  Administratorengruppe zur Verfügung, verwendet weder gespeicherte Anmeldedaten noch Freigaben
  und verlangt bei jedem Aufruf eine eigene, nicht speicherbare Bestätigung auf dem geschützten
  privaten Desktop. Der Bestätigungsdialog warnt ausdrücklich vor Änderungen geschützter
  Windows-Dateien und Registrierungseinträge. Kann die TrustedInstaller-Identität nicht
  hergestellt werden, schlägt der Start fehl; es gibt keinen Rückfall auf einen normalen
  `/system`-Start.
- Der Broker meldet jetzt die validierte wirksame Identität verfolgter erhöhter Prozesse
  (erhöhtes Administratorkonto, `LocalSystem` oder TrustedInstaller), damit xucRun Tray sie
  anzeigen kann.

### Geändert

- Wird ein erhöhter kontenübergreifender Start blockiert, weil für das Zielkonto der
  Administratorbestätigungsmodus deaktiviert ist, erklären der Fehlerdialog und der Hinweis in
  der lokalen Kontoauswahl jetzt, wie der Modus aktiviert wird, und zeigen keinen irreführenden
  Windows-Fehlercode mehr an.
- Die README beschreibt die Startmodi für `LocalSystem` und TrustedInstaller jetzt in einem
  gemeinsamen Abschnitt mit Screenshots beider Bestätigungsdialoge und erklärt, warum diese Modi
  weder gespeicherte Anmeldedaten noch Freigaben verwenden.

## [0.9.1.4] - 2026-11-07

### Hinzugefügt

- In der README wurden Demonstrationsvideos ergänzt und angepasst.

### Behoben

- Wenn Windows eingegebene Anmeldedaten zurückweist, zeigt xucRun jetzt den von Windows gemeldeten
  Grund an und öffnet den geschützten Anmeldedatendialog erneut, statt den laufenden Vorgang zu
  beenden.
- Im geschützten Anmeldedatendialog werden das Sicherheitsmerkmal und der Hinweis zur Eingabe der
  Anmeldedaten jetzt korrekt voneinander getrennt.

### Sicherheit

- xucRun weist jetzt Zielargumente mit nicht druckbaren, unsichtbaren oder bidirektionalen
  Steuerzeichen zurück, bevor sie in Freigabe- oder LocalSystem-Bestätigungsdialogen angezeigt
  werden können. Dadurch können diese Zeichen die dargestellten Startdetails nicht optisch
  verändern.

## [0.9.1.3] - 2026-11-04

### Hinzugefügt

- Kontoanzeigen in der Anmeldedaten-, Freigaben- und administrativen Statusverwaltung sowie in der
  lokalen Kontoauswahl kennzeichnen jetzt die Mitgliedschaft in der lokalen Administratorengruppe
  mit `[A]`, Standardkonten mit `[S]` und eine nicht ermittelbare Mitgliedschaft mit `[?]`. Die
  betroffenen Dialoge erläutern diese Kennzeichnungen.
- Die lokale Kontoauswahl warnt jetzt, wenn Windows-UAC deaktiviert ist oder der
  Administratorbestätigungsmodus für das integrierte Konto `Administrator` nicht verfügbar ist
  und dadurch eine kontenübergreifende Erhöhung verhindert würde.

### Geändert

- Die Erfassung von Anmeldedaten zum Öffnen des geschützten Freigabedialogs verwendet jetzt eine
  rollenspezifische Formulierung und unterscheidet dieses Hilfskonto vom Zielkonto. Der Dialog
  erklärt, dass die Anmeldedaten in xucRun gespeichert und beim aktuellen Start zum Öffnen des
  geschützten Freigabedialogs verwendet werden.
- Die Titel der Informations-, Sicherheitsdiagnose-, administrativen Status-, lokalen
  Kontoauswahl- und Freigabedialoge enthalten jetzt den Computernamen. Lokale Konten werden ohne
  redundanten lokalen Rechnerpräfix angezeigt.
- Hinweise in der Anmeldedatenverwaltung passen ihre Höhe jetzt an den lokalisierten Text und die
  aktuelle Fensterbreite an.
- Die Dokumentation wurde neu gegliedert und erweitert, um Kontowahl, Rechteerhöhung, bewusst
  eingeschränkte Zielkonten, Profil- und Ressourcenverhalten, Freigaben, Windows-UAC, Windows Sudo
  und `runas.exe` genauer zu erklären.

## [0.9.1.1] - 2026-11-01

### Hinzugefügt

- In `/showcred` öffnet ein Doppelklick auf ein Zielkonto mit Freigaben jetzt die für dieses Konto
  geltenden Freigaben. Das Kontextmenü bietet dieselbe gefilterte Ansicht und eine kopierbare
  Detailansicht der Anmeldedaten. Die gefilterte Liste enthält Freigaben für das ausgewählte Konto
  sowie profilweite Freigaben, die für alle Zielkonten gelten.
- `/showapprovals` und `/admin-status` bieten jetzt kopierbare Zeilendetails per Doppelklick und
  über **Details anzeigen...** im Kontextmenü. Anmeldedatendetails und Freigaben für ein bestimmtes
  Zielkonto enthalten dessen SID. Freigabedetails enthalten den vollständigen Zielhash, sofern
  vorhanden.

### Geändert

- Zielhashes werden nicht mehr in den Tabellen der Freigaben- und administrativen Statusansicht
  angezeigt. Sie bleiben in den zugehörigen Details verfügbar. Die Detailansichten lassen Felder
  weg, die leer sind oder für den ausgewählten Eintrag nicht gelten.

## [0.9.1.0] - 2026-11-01

### Hinzugefügt

- `/user:*` und `/user-elevated:*` zeigen immer die Auswahl lokaler Konten. Der Dialog kennzeichnet
  das aktuelle Konto und Konten mit gespeicherten xucRun-Anmeldedaten; bei der Auswahl eines
  anderen Kontos ohne gespeicherte Anmeldedaten wird der ursprüngliche Start nach der
  Passworteingabe auf einem separaten Windows-Desktop fortgesetzt.
- Der Freigabedialog fasst jetzt relevante vorhandene Freigaben für dasselbe Ziel zusammen und
  nennt abweichende Bindungen wie Programmdatei, Zielkonto, Erhöhungsmodus, Argumente,
  Arbeitsverzeichnis, Sichtbarkeit oder direktes Skript. Die Wirkung der aktuellen Auswahl erklärt,
  ob sie eine Freigabe ergänzt, erweitert, ersetzt oder weiterhin von einer vorhandenen Freigabe
  überlagert wird.

### Geändert

- `/user-elevated` verwendet jetzt das aktuelle Konto, wenn es bereits ein Administrator ist, und
  fordert die UAC-Erhöhung nur bei Bedarf an. Andernfalls wählt xucRun ein Administratorkonto mit
  gespeicherten Anmeldedaten aus oder bietet die Erfassung der Anmeldedaten auf einem separaten
  Windows-Desktop an.
- Der Freigabedialog trennt jetzt den vom Broker ermittelten Client- und Kontokontext von den
  scrollbaren Startdetails. Für das Zielprogramm und ein direkt erkanntes Skript zeigt er
  ausführliche Authenticode-Informationen einschließlich Signaturart, Signierer, Aussteller,
  Zertifikatfingerabdruck und -gültigkeit sowie vorhandener Zeitstempelinformationen.
- Die Bestätigung einer geänderten Programmdatei überträgt jetzt sowohl Zielprogrammfreigaben als
  auch Freigaben für den genauen Aufruf auf den neuen Programmhash. Die Bindungen des genauen
  Aufrufs an Argumente, Arbeitsverzeichnis, Sichtbarkeit und direktes Skript bleiben unverändert.
- `/info` und die Informationsansicht des Trays verwenden jetzt ein einheitliches Format für
  Laufzeitinformationen zu Programmidentität, Architektur, Sprachressourcen, Signierzertifikat,
  Konto und Erhöhung, Konfiguration, Wartungsskripten und Clientprotokollierung.

### Sicherheit

- Die Authenticode-Diagnose unterscheidet jetzt eine fehlende Signaturzuordnung von Fehlern
  eingebetteter Signaturen, Kataloge, Zertifikatsketten, Gültigkeit, Sperrprüfung und Richtlinien.
  Die Signaturinformationen ergänzen die bestehenden Prüfungen von finalem Pfad und SHA-256. Diese
  Diagnose stellt nicht fest, dass ein signiertes oder unsigniertes Ziel frei von schädlichem
  Verhalten ist.
- `/audit` meldet jetzt die Ergebnisse von Prüfungen der konfigurierten Windows-Schutzmechanismen
  des laufenden Brokerprozesses sowie von ACL-Schutz, Authenticode-Vertrauen und erwartetem
  Signierer der festgelegten Core- und Tray-Wartungsskripte. Ein erfolgreicher Bericht beschreibt
  den während der Prüfung beobachteten Zustand und ist keine Garantie gegen Fehler oder spätere
  Änderungen.
- Für wiederverwendbare Freigaben eines genauen Aufrufs mit direkt erkanntem Skript darf die
  ACL-Prüfung des Brokers keine unzulässigen Schreib- oder Löschrechte des Clients in der
  Skriptpfadkette feststellen. Die Freigabe bindet finalen Skriptpfad und SHA-256-Hash; der Broker
  validiert und sperrt die gebundene Programm- und Skriptdatei erneut bis zur Prozesserzeugung.
  Später durch den freigegebenen Prozess geladene Programme, Skripte, Module oder andere Dateien
  sind nicht Teil dieser Bindung.

## [0.9.0.3] - 2026-10-29

### Hinzugefügt

- `/system [<Anwendung> [Argumente...]]` startet eine lokale Anwendung als `LocalSystem` in der
  interaktiven Sitzung des Aufrufers.
- Der parameterlose `/system`-Aufruf ersetzt die aktuelle Shell. Der Ersatz übernimmt das
  Arbeitsverzeichnis und schließt die bisherige Shell erst nach erfolgreichem Start der neuen
  Shell.

### Sicherheit

- Jeder `/system`-Start erfordert eine separate, nicht speicherbare Bestätigung im signierten
  xucRun-Freigabehelper auf dem geschützten privaten Desktop. Die Bestätigung zeigt die genaue
  Programmdatei, alle Argumente und das Arbeitsverzeichnis und ist an eine kurzlebige
  Einmal-Challenge gebunden.
- Der Broker sperrt und validiert die aufgelöste Programmdatei und ihren Pfad erneut und hält die
  Sperren, bis der `LocalSystem`-Prozess erzeugt wurde.

## [0.9.0.2] - 2026-10-23

### Hinweis

- Dies ist die erste öffentliche Veröffentlichung von xucRun.
- Erforderlich ist Microsoft Visual C++ Redistributable v14 für x64 ab Version `14.51.36247.0`.
  Der grafische Installer prüft diese Voraussetzung und bietet bei Bedarf den offiziellen
  Microsoft-Download an.

[0.9.2.2]: https://github.com/HT64/xucRun/releases/tag/v0.9.2.2
[0.9.2.1]: https://github.com/HT64/xucRun/releases/tag/v0.9.2.1
[0.9.2.0]: https://github.com/HT64/xucRun/releases/tag/v0.9.2.0
[0.9.1.10]: https://github.com/HT64/xucRun/releases/tag/v0.9.1.10
[0.9.1.9]: https://github.com/HT64/xucRun/releases/tag/v0.9.1.9
[0.9.1.8]: https://github.com/HT64/xucRun/releases/tag/v0.9.1.8
[0.9.1.7]: https://github.com/HT64/xucRun/releases/tag/v0.9.1.7
[0.9.1.6]: https://github.com/HT64/xucRun/releases/tag/v0.9.1.6
[0.9.1.5]: https://github.com/HT64/xucRun/releases/tag/v0.9.1.5
[0.9.1.4]: https://github.com/HT64/xucRun/releases/tag/v0.9.1.4
[0.9.1.3]: https://github.com/HT64/xucRun/releases/tag/v0.9.1.3
[0.9.1.1]: https://github.com/HT64/xucRun/releases/tag/v0.9.1.1
[0.9.1.0]: https://github.com/HT64/xucRun/releases/tag/v0.9.1.0
[0.9.0.3]: https://github.com/HT64/xucRun/releases/tag/v0.9.0.3
[0.9.0.2]: https://github.com/HT64/xucRun/releases/tag/v0.9.0.2
