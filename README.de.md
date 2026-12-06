<!--
Purpose: Führt in xucRun ein und leitet durch Installation, erste Nutzung und weiterführende Dokumentation.
Approach: Zeigt den kürzesten sicheren Weg zum ersten Start und verweist danach auf kanonische Fachanleitungen.
-->
# xucRun

**Sprache:** [English](README.md) | Deutsch

**Download:** [Aktuelle Version](https://github.com/HT64/xucRun/releases/latest)

**Dokumentation:** [Installation](docs/de/INSTALLATION.md) |
[xucRun verwenden](docs/de/USAGE.md) | [Referenz](docs/de/REFERENCE.md) |
[Sicherheitsmodell](docs/de/SECURITY_MODEL.md) | [Vergleich](docs/de/COMPARISON.md) |
[Build-Anleitung](docs/de/BUILDING.md)

**xucRun** steht für **eXecute Under User Context**.

**Projektstatus:** xucRun wird aktiv gepflegt.<br>
**Lizenz:** [Apache License 2.0](LICENSE)

## Überblick

xucRun führt ein Programm, einen Befehl oder ein Skript unter dem dafür ausgewählten Benutzerkonto
aus, während der Anwender in seiner aktuellen Windows-Sitzung bleibt. Das Zielkonto kann ein
Standardkonto sein oder der lokalen Administratorengruppe angehören; im zweiten Fall ist optional
ein Start mit erhöhten Rechten möglich. Der zentrale Anwendungsfall ist ein erfahrener
Windows-Anwender, der normalerweise mit einem Standardkonto arbeitet und eine bestimmte
administrative Aktion ausführen möchte, ohne in eine separate Administratorsitzung zu wechseln
oder bei jedem passenden Aufruf Kontoname und Kennwort erneut einzugeben.

![Mit xucRun unter dem Zielkonto gestartetes Programm in der Windows-Sitzung des angemeldeten Standardbenutzers](docs/de/images/overview.svg)

xucRun hält das angemeldete Konto und das gewählte Zielkonto getrennt. Es macht einen
Standardbenutzer nicht vorübergehend zum Administrator. Programme verwenden Identität,
Berechtigungen und Benutzerprofil des gewählten Zielkontos. Kontowahl und Rechteerhöhung bleiben
getrennte Entscheidungen.

Eine gesonderte Ersteinrichtung ist nicht erforderlich. xucRun fragt Zielkonto, Anmeldedaten,
UAC-Bestätigung und Freigabe ab, sobald sie erstmals benötigt werden. Sind passende Freigaben
vorhanden, genügen im Alltag meist Programm und Argumente. Das
[Sicherheitsmodell](docs/de/SECURITY_MODEL.md) erklärt Kontentrennung, Autorisierungsmodell,
Schutzmaßnahmen und verbleibende Risiken.

## Wann xucRun sinnvoll ist

Wer bereits ein Konto verwendet, das Mitglied der lokalen Administratorengruppe ist, und Programme
nur unter demselben Konto erhöhen möchte, kann normalerweise Windows-UAC oder Windows Sudo
verwenden. xucRun ist vor allem sinnvoll, wenn das angemeldete Standardkonto und das Konto für
administrative Aktionen getrennt bleiben sollen und wiederkehrende Starts ohne erneute
Kennworteingabe möglich sein sollen, der Anwender aber weiterhin entscheiden möchte, ob nur genau
derselbe Aufruf oder beispielsweise auch andere Argumente erlaubt sind. Kontowahl und
Rechteerhöhung bleiben dabei getrennte Entscheidungen.

xucRun richtet sich an erfahrene Windows-Anwender, die Windows-Konten, UAC und Berechtigungen
verstehen. Der
[Vergleich und die Entscheidungshilfe](docs/de/COMPARISON.md)
erklären die Unterschiede zu schnellem Benutzerwechsel, UAC, Windows Sudo, `runas.exe /savecred`
und anderen Ansätzen.

## xucRun installieren

1. Das aktuelle x64-Paket oder den grafischen Installer unter
   [Releases](https://github.com/HT64/xucRun/releases/latest) herunterladen.
2. Optional den SHA-256-Hash der heruntergeladenen Datei mit `SHA256SUMS.txt` aus der
   Veröffentlichung vergleichen. Bei Abweichung die Datei nicht ausführen.
3. `xucRun-Installer-<Version>-x64.exe` starten und die Windows-UAC-Anforderung bestätigen.
4. Optional xucRun durch den Installer in den maschinenweiten PATH aufnehmen lassen, damit
   `xucrun` in interaktiven Befehlen ohne absoluten Pfad funktioniert.

Windows kann beim ersten Start einen unbekannten Herausgeber melden, weil der öffentliche
Installer nicht Authenticode-signiert ist. Der Installer erzeugt oder verwendet ein
geschütztes rechnerlokales Zertifikat und stellt damit das
Vertrauen zwischen den installierten xucRun-Komponenten her. xucRun ist nicht portabel: Die
Installation richtet einen Windows-Dienst, geschützte Zugriffsrechte und ein rechnerlokales
Zertifikat für das Vertrauen zwischen den Komponenten ein.

Die [Installationsanleitung](docs/de/INSTALLATION.md) beschreibt den empfohlenen grafischen
Installer, die unbeaufsichtigte Installation, die unterstützte skriptbasierte Alternative,
geeignete PowerShell-Installationen und deren Auswahl sowie Paketprüfung, Voraussetzungen,
Aktualisierung, Tray-Kompatibilität und Deinstallation.

## Erster Start

Nach der Installation PowerShell oder Eingabeaufforderung öffnen. Der kürzeste typische Aufruf
lautet:

```powershell
xucrun
```

Ohne Argumente ersetzt xucRun eine unterstützte Eltern-Shell durch denselben Shelltyp im
automatisch gewählten Benutzer- und Berechtigungskontext und behält das Arbeitsverzeichnis bei.
Der Hauptanwendungsfall ist der schnelle Wechsel von der aktuellen Shell zu demselben Shelltyp
unter einem Administratorkonto mit erhöhten Rechten. Das funktioniert mit der Eingabeaufforderung
(`cmd.exe`), Windows PowerShell (`powershell.exe`) und PowerShell 7 (`pwsh.exe`). Der Aufruf enthält
weder den Namen eines Zielkontos noch ein Kennwort.

Das [kurze Demonstrationsvideo](docs/media/xucRun-simple-elevation.mp4) zeigt diesen Shellwechsel
sowie den erhöhten Start eines einzelnen Programms.

Programme und ihre Argumente können direkt gestartet werden:

```powershell
xucrun powershell.exe -NoExit
xucrun sc.exe stop BeispielDienst
```

Der zweite Aufruf beendet einen laufenden Dienst mit Administratorrechten. Ersetzen Sie
`BeispielDienst` durch den tatsächlichen Dienstnamen.

Fehlen noch erforderliche Angaben oder Bestätigungen, fordert xucRun sie bei Bedarf an:

1. ein aktiviertes lokales Zielkonto auswählen;
2. dessen Anmeldedaten auf dem getrennten geschützten xucRun-Desktop eingeben;
3. Windows-UAC bestätigen, wenn erhöhte Rechte angefordert werden;
4. Dauer und Umfang der xucRun-Freigabe auswählen.

Bei späteren passenden Aufrufen dürfen gespeicherte Anmeldedaten ohne erneute Kennworteingabe
verwendet werden, wenn die geltende Freigabe dies erlaubt.

| Zielkonto auswählen | Anmeldedaten eingeben | Speicherung bestätigen |
|:---:|:---:|:---:|
| ![Lokales Zielkonto auswählen](docs/de/images/target-user-selection.png) | ![Anmeldedaten eingeben](docs/de/images/credential-entry.png) | ![Gespeicherte Anmeldedaten bestätigen](docs/de/images/credential-stored.png) |

Kontokennzeichnungen unterscheiden Mitglieder der Administratorengruppe (`[A]`), Standardkonten
(`[S]`) und Konten mit unbekannter Mitgliedschaft (`[?]`). Den vollständigen Ablauf und alle
Schalter zur Kontowahl beschreibt
[xucRun verwenden](docs/de/USAGE.md#kontowahl-und-rechtemodus).

## Weitere Beispiele

Die folgenden Beispiele zeigen, wie xucRun Kontowahl, optionale Rechteerhöhung, gespeicherte
Anmeldedaten, Freigaben und Argumentübergabe in einem Aufruf verbindet. Viele der einzeiligen
`cmd`-Beispiele eignen sich mit absoluten Programmpfaden auch gut als Ziele von
Desktopverknüpfungen.

Windows-Verwaltungswerkzeuge aus einer Standardbenutzersitzung mit erhöhten Rechten öffnen:

```cmd
xucrun /user-elevated "C:\Windows\System32\mmc.exe" "C:\Windows\System32\devmgmt.msc"
xucrun /user-elevated "C:\Windows\System32\mmc.exe" "C:\Windows\System32\diskmgmt.msc"
```

xucRun behandelt die jeweilige `.msc`-Datei als Argument der ausdrücklich angegebenen `mmc.exe`.

Der erste Aufruf öffnet den Gerätemanager, der zweite die Windows-Datenträgerverwaltung. Beide
Aufrufe enthalten weder das Administratorkonto noch dessen Kennwort. Die Beispiele verwenden
`/user-elevated`, um ausdrücklich einen erhöhten Start unter einem geeigneten Konto aus der lokalen
Administratorengruppe anzufordern. **Ergibt die automatische Kontowahl bereits eindeutig einen
solchen Start, kann der Schalter entfallen. Das gilt auch für die nachfolgenden Beispiele mit
`/user-elevated`.**

PowerShell unter einem für diesen Start ausgewählten Konto öffnen:

```cmd
"C:\Program Files\xucRun\xucRun.exe" /user:* "C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe" -NoExit
```

`/user:*` öffnet immer die Auswahl aktivierter lokaler Konten und startet PowerShell ohne
zusätzliche Rechteerhöhung durch xucRun unter dem gewählten Konto. Fehlende Anmeldedaten werden vor
dem Start angefordert.

[Thunderbird](https://www.thunderbird.net/de/) aus PowerShell mit Profil und Identität des
Windows-Kontos `MailUser` ohne
angeforderte Erhöhung starten:

```powershell
& 'C:\Program Files\xucRun\xucRun.exe' `
    /user:MailUser `
    'C:\Program Files\Mozilla Thunderbird\thunderbird.exe'
```

Dieses Beispiel wechselt gezielt das Windows-Konto, ohne eine Rechteerhöhung anzufordern.
Thunderbird verwendet Profil, Einstellungen und gespeicherte Anwendungsanmeldungen des Zielkontos.

Mehrere strukturierte Argumente einschließlich Werten und eines Pfads mit Leerzeichen direkt an
`netsh.exe` übergeben:

```cmd
xucrun /user-elevated "C:\Windows\System32\netsh.exe" advfirewall firewall add rule name="Lokaler Beispielserver" dir=in action=allow program="C:\Program Files\Beispielserver\server.exe" enable=yes profile=private
```

xucRun hält das Zielprogramm und seine Argumente über die erforderlichen Prozessgrenzen hinweg
getrennt; der Aufruf benötigt keine verschachtelte Befehlszeile für eine Werkzeugkette aus
Kontowechsel und Rechteerhöhung.

Auch grafische Programme mit mehreren strukturierten Argumenten können direkt gestartet werden,
beispielsweise [Total Commander](https://www.ghisler.com/deutsch.htm) mit vorgegebenen
Panelpfaden:

```cmd
xucrun /user-elevated "C:\totalcmd\TOTALCMD64.EXE" /L="C:\Windows\System32\config" /R="C:\Program Files" /P=L
```

Dasselbe Programm kann stattdessen ohne angeforderte Rechteerhöhung unter dem Windows-Konto
`Robert` mit dessen `%LOCALAPPDATA%`-Verzeichnis geöffnet werden:

```cmd
xucrun /user:Robert "C:\totalcmd\TOTALCMD64.EXE" /L=^%LOCALAPPDATA^% /R="C:\Program Files" /P=L
```

Die Carets verhindern, dass `cmd.exe` `%LOCALAPPDATA%` bereits im Kontext des aufrufenden Kontos
auflöst; xucRun reicht die Variable unverändert durch, und das gestartete Programm wertet sie erst
nach dem Kontowechsel aus.

Für besondere Wartungsarbeiten sind auch Starts als LocalSystem (`/system`) oder mit
TrustedInstaller-Identität (`/trustedinstaller`) möglich, damit für diese speziellen Fälle keine
zusätzlichen Werkzeuge benötigt werden. Beispielsweise lässt sich der Registrierungseditor mit
TrustedInstaller-Identität starten:

```cmd
xucrun /trustedinstaller regedit.exe
```

Beide Modi erfordern Administratorrechte und eine gesonderte Bestätigung bei jedem Aufruf.
[Hinweise und Beispiele](docs/de/REFERENCE.md#localsystem-und-trustedinstaller)

Interaktive Befehle können Programmnamen verwenden. Skripte, Verknüpfungen, geplante Aufgaben und
andere fest konfigurierte Aufrufe sollten die tatsächlichen absoluten Pfade von `xucRun.exe` und
dem Zielprogramm verwenden, um Risiken durch die Windows-Programmsuche zu verringern. Weitere
Beispiele, Shell-Ersetzung, Batchdateien, Explorer, Desktopverknüpfungen und eine mögliche
Integration über benutzerdefinierte Befehle in Total Commander stehen unter
[xucRun verwenden](docs/de/USAGE.md).

## Anmeldedaten und Freigaben

xucRun speichert Anmeldedaten über Windows-APIs und verwendet sie nur, wenn eine passende Freigabe
den angeforderten Start erlaubt. Freigaben können Zielkonto, Programm, Dateihash, Argumente,
Arbeitsverzeichnis und weitere Merkmale mit unterschiedlichen Umfängen und Laufzeiten binden.
Windows-UAC bleibt, soweit erforderlich, ein eigener interaktiver Schritt.

`/showcred` zeigt gespeicherte Zielkonten, `/showapprovals` die aktiven Freigaben. Wie gespeicherte
Anmeldedaten und Freigaben angezeigt und verwaltet werden, beschreibt
[xucRun verwenden](docs/de/USAGE.md#anmeldedaten-und-freigaben-verwalten). Das
[Sicherheitsmodell](docs/de/SECURITY_MODEL.md#freigaben-und-windows-uac) erklärt das zugrunde
liegende Autorisierungsmodell.

## Wichtige Befehle

| Befehl | Zweck |
|---|---|
| `xucrun [<Programm> [Argumente...]]` | Programm starten oder eine unterstützte Eltern-Shell ersetzen |
| `xucrun /addcred [<Konto>]` | Anmeldedaten optional vor dem ersten Programmstart speichern |
| `xucrun /showcred` | Konten mit gespeicherten xucRun-Anmeldedaten anzeigen |
| `xucrun /showapprovals` | aktive Freigaben anzeigen |
| `xucrun /backup` | lokale Datensicherungen verwalten |
| `xucrun /info` | Version, Signierung, Broker und Konfiguration anzeigen |
| `xucrun /audit` | Sicherheitsdiagnose ausführen |
| `xucrun /help` | vollständige integrierte Hilfe anzeigen |

Die [Befehls- und Konfigurationsreferenz](docs/de/REFERENCE.md) dokumentiert alle Schalter,
erweiterte Starts als LocalSystem oder TrustedInstaller, Exitcodes, Datensicherungen, Konfiguration
und Diagnose.

## Voraussetzungen und Sicherheitshinweise

xucRun unterstützt x64-Ausgaben von Windows 10 und Windows 11 und benötigt Microsoft Visual C++
Redistributable v14 für x64.

Bei Standardinstallationen der derzeit unterstützten Versionen von Windows 10 und Windows 11 ist
Windows-UAC systemweit aktiviert und muss für die vorgesehenen Bestätigungs- und Erhöhungsabläufe
von xucRun aktiviert bleiben. Für kontenübergreifende erhöhte Starts muss außerdem der
Windows-Administratorbestätigungsmodus für das ausgewählte Administratorkonto aktiviert sein. Beim
integrierten Konto `Administrator` ist dieser Modus nach aktuellem Stand standardmäßig deaktiviert
und muss vor seiner Verwendung für kontenübergreifende erhöhte Starts aktiviert werden, sofern
dies nicht bereits aus anderen Gründen geschehen ist. Weitere Details dazu finden Sie im Abschnitt
[Voraussetzungen und Einsatzbereich](docs/de/SECURITY_MODEL.md#voraussetzungen-und-einsatzbereich).

> **Sicherheitshinweise:** xucRun verwendet Windows-APIs zur
> Speicherung von Anmeldedaten und muss sie vorübergehend verarbeiten, um ein Programm unter
> einem anderen Benutzerkonto zu starten. Gegen das Auslesen oder den Missbrauch durch ausreichend
> privilegierte Malware oder ein kompromittiertes System kann es keinen vollständigen Schutz
> bieten.
>
> Dies gilt zwar für nahezu jede Software, ist bei Werkzeugen zur Rechteerhöhung jedoch aus einem
> weiteren Grund zu beachten: Schadsoftware mit eingeschränkten Rechten könnte versuchen, ein
> solches Werkzeug als Sprungbrett zu höheren Rechten zu nutzen. Bei xucRun könnte sie dazu einen
> Start anstoßen, der zu einer
> noch gültigen Freigabe passt. Oder sie könnte einen vorgesehenen Aufruf manipulieren, wenn sie
> Einfluss auf dessen Parameter hätte, beziehungsweise dessen Wirkung über veränderbare Skripte,
> Konfigurationsdateien oder andere von der gestarteten Anwendung verwendete Daten beeinflussen.
> Ob xucRun bei einem manipulierten Aufruf auf Abweichungen von einer gespeicherten Freigabe
> hinweist und eine neue Freigabe verlangt, hängt unter anderem davon ab, welchen Umfang der
> Benutzer für die bestehende Freigabe gewählt hat.
> Eine vor der Ausführung erforderliche Windows-UAC-Bestätigung bleibt davon unabhängig, belegt
> für sich genommen jedoch nicht, dass der Aufruf unverändert ist.
>
> Wie jeder mit Systemrechten ausgeführte Dienst bildet auch der im Hintergrund laufende
> xucRun-Broker eine lokale Angriffsfläche. Seine
> eingeschränkten Schnittstellen, die umfangreichen, mehrstufigen Prüfungen und weitere
> Härtungsmaßnahmen begrenzen diese Angriffsfläche, können Implementierungsfehler oder unbekannte
> Schwachstellen jedoch nicht vollständig ausschließen.
>
> Setzen Sie xucRun nur auf vertrauenswürdigen, selbst verwalteten Systemen ohne erhöhten
> Schutzbedarf ein. Verwenden Sie für xucRun-Aufrufe nur vertrauenswürdige Anwendungen, Skripte,
> Verknüpfungen und Konfigurationsdateien. Schützen Sie diese vor unbefugten Änderungen. Wenn Sie
> xucRun nur zeitweise benötigen, können Sie den Broker außerhalb dieser Nutzungszeiten
> deaktivieren. Die erneute Aktivierung erfordert Windows-UAC und bei Verwendung eines
> Standardkontos die Anmeldedaten eines Administratorkontos. Wählen Sie Umfang und Dauer
> wiederverwendbarer Freigaben passend zu Ihrem Anwendungsfall: Längere und weiter gefasste
> Freigaben können den Bedienkomfort erhöhen, während kürzere und enger gefasste Freigaben die
> Möglichkeiten einer unerwünschten oder missbräuchlichen Wiederverwendung stärker begrenzen und
> dafür häufiger eine erneute Freigabeentscheidung erfordern. Die Wahl des Zielkontos ergibt sich
> aus der für den Start benötigten Benutzeridentität und den erforderlichen Rechten. Stellen Sie
> sicher, dass Sie die Auswirkungen der gewählten Benutzeridentität und Rechte verstehen,
> insbesondere bei der Wahl eines höher privilegierten Zielkontos.

Die [Befehlsreferenz](docs/de/REFERENCE.md) beschreibt die Bedienung zum Deaktivieren und erneuten
Aktivieren des Brokers. Das vollständige [Sicherheitsmodell](docs/de/SECURITY_MODEL.md) erläutert
die Prüfungen, Schutzmaßnahmen und verbleibenden Grenzen.

## Optionales Tray

Das separat installierte [xucRun-Tray-Add-on](https://github.com/HT64/xucRun-Tray) bietet
Statusinformationen und schnellen Zugriff auf häufige Verwaltungsfunktionen. xucRun und sein
Broker bleiben ohne installiertes oder laufendes Tray vollständig nutzbar. Core- und Tray-Version
sind kompatibel, wenn sie dieselbe Broker-Protokollversion verwenden; `xucrun /info` und
`xucRunTray /info` zeigen sie für die installierten Programme an.

## Projekthintergrund

[Hintergrund und Entstehung](docs/de/BACKGROUND.md) beschreibt, aus welchem praktischen Bedarf
xucRun entstand und welche Faktoren seine Entwicklung geprägt haben.

## Projekt unterstützen

Die Entwicklung kann freiwillig über [Patreon](https://www.patreon.com/xucRun) unterstützt werden.
Eine Unterstützung ist keine Voraussetzung für Download oder Nutzung von xucRun und gewährt keine
exklusive Software, Funktionen, Veröffentlichungen, Downloads, persönlichen Support oder bestimmte
Reaktionszeiten.

## Schwachstellen melden

Ungepatchte oder vermutete Schwachstellen dürfen nicht öffentlich gemeldet werden. Der
vertrauliche Meldeweg und die unterstützten Versionen stehen in [SECURITY.de.md](SECURITY.de.md).

## Selbst bauen und installieren

Die [Buildanleitung](docs/de/BUILDING.md) beschreibt die Erzeugung eines xucRun-Pakets aus dem
Quellcode. Die [Installationsanleitung](docs/de/INSTALLATION.md) behandelt dessen Installation. Ist
die normale Deinstallation nicht verfügbar, gilt die Anleitung zur
[manuellen Entfernung](docs/de/MANUAL_REMOVAL.md).

## Lizenz

xucRun ist Open Source und wird unter der [Apache License 2.0](LICENSE) angeboten. [NOTICE](NOTICE)
enthält Urheberhinweise.

Externe Codebeiträge werden derzeit nicht angenommen; Einzelheiten stehen in
[CONTRIBUTING.de.md](CONTRIBUTING.de.md).
