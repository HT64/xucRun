<!--
Purpose: Beschreibt Motivation und persönliche Entstehungsgeschichte von xucRun.
Approach: Bewahrt die Maintainer-Erzählung getrennt von der aufgabenorientierten Anwenderdokumentation.
-->
# Hintergrund und Entstehung von xucRun

**Sprache:** [English](../en/BACKGROUND.md) | Deutsch

## Persönliche Notiz

Der Ausgangspunkt für xucRun war ein über Jahre wiederkehrender Bedarf auf mehreren Rechnern im
privaten Umfeld, von denen einige auch von anderen Personen genutzt wurden. Ich arbeite
grundsätzlich mit Windows-Standardkonten, möchte aber dennoch einzelne Programme mit erhöhten
Rechten oder unter einem anderen Konto starten, ohne dafür in eine separate Sitzung zu wechseln
oder bei jedem Start dieselben Anmeldedaten einzugeben. Ein zentraler Anwendungsfall ist das Öffnen
eines Dateimanagers im Kontext eines anderen Kontos aus meiner bestehenden Sitzung heraus; daraus
gingen die Konfigurationsbeispiele für Total Commander im
[Benutzerhandbuch](USAGE.md#integration-in-total-commander) hervor. Über die Jahre verband ich
dafür frei verfügbare Tools und Windows-eigene Befehle in
zunehmend komplexen Skripten. Aber alle diese Lösungen waren Kompromisse. So entschied ich mich,
das Thema von Grund auf anzugehen, und entwickelte eine eigenständige native Lösung in C++.

Nachdem mit der Zeit immer mehr Arbeit in xucRun geflossen war, erschien es mir zu schade, das
Werkzeug nur für mich zu behalten. Deshalb entschied ich mich, es als öffentliches
Open-Source-Projekt auf GitHub zu veröffentlichen. Die Aufbereitung für andere Anwender erforderte
jedoch viel zusätzliche Arbeit an Sicherheit, Bedienbarkeit, Installation und Dokumentation.
Erst nachdem xucRun einen aus meiner Sicht angemessenen Reifegrad erreicht hatte, stellte ich die
erste öffentliche Version bereit.

Bei der Aufbereitung war mir besonders wichtig, den zusätzlichen Bedienkomfort nicht durch eine
pauschale, weitreichende Freigabe zu erkaufen. Stattdessen sollen Anwender das Verhältnis zwischen
Bedienkomfort und enger Begrenzung für ihren konkreten Anwendungsfall selbst festlegen und die
Wirkung ihrer Auswahl nachvollziehen können. Daraus entstand unter anderem der
differenzierte
[Freigabedialog mit wählbarer Dauer und wählbarem Umfang](SECURITY_MODEL.md#freigabedialog-dauer-und-umfang).

KI-gestützte Entwicklungswerkzeuge machten es mir als Einzelentwickler erst möglich, xucRun über
meinen eigenen Anwendungsfall hinaus so weit auszuarbeiten, dass es für andere nutzbar und umfassend
dokumentiert veröffentlicht werden konnte.

Ich entwickle xucRun in vielen aufeinander aufbauenden Schritten. KI-gestützte Werkzeuge helfen
mir, in jedem dieser Schritte die Details auszuarbeiten. Die Werkzeuge unterstützen mich unter
anderem beim Refaktorieren, bei der Suche nach Schwachstellen, der Bewertung von
Sicherheitsrisiken und der Auswahl und Umsetzung geeigneter Härtungsmaßnahmen sowie beim Erstellen
und Ausführen automatisierter Tests und bei der Dokumentation. Ich prüfe jede vorgeschlagene
Änderung im Detail und entscheide, ob und in welcher Form ich sie übernehme.

Die Ergebnisse prüfe ich anhand des Quellcodes und der Tests. Außerdem nutze ich die Zwischenstände
bei meinen alltäglichen Tätigkeiten am PC. Die Verantwortung für die Software und die Entscheidung
über ihre Veröffentlichung liegen bei mir.

xucRun ist zwar kein Werkzeug, auf das die Welt gewartet hat, für das flexible Ausführen von
Anwendungen in einem anderen Benutzerkontext – mit oder ohne Rechteerhöhung – jedoch eine Art
Schweizer Taschenmesser.

Weil xucRun gespeicherte Anmeldedaten verarbeitet und einen privilegierten Dienst verwendet, war
mir eine nachvollziehbare Darstellung der Sicherheitsziele, Schutzmaßnahmen und verbleibenden
Grenzen besonders wichtig.

Ich entwickle xucRun ohne kommerzielle Absicht als öffentliches Open-Source-Projekt.

Ich würde mich freuen, wenn xucRun auch für andere Privatanwender so nützlich ist wie für mich.
Rückmeldungen und Anregungen zur Nutzung sind willkommen.

— HT64
