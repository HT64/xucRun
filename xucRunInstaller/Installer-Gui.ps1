<#
.SYNOPSIS
Displays the bilingual graphical xucRun installation workflow.

.DESCRIPTION
Builds a German or English Windows Forms installer UI for selecting automatic,
German, or English application language and system-PATH registration. It uses
the PowerShell installation selected in the native installer dialog. Automatic
is selected by default, while the installer UI follows the Windows language
preferences of the interactive session user, including when UAC uses a different
administrator account. Explicitly selecting German or English also changes the
installer UI. It displays the bundled license, notices, and security information
and requires their acknowledgment for every installation or update. The red
approval icon identifies the elevated installer window, while the standard
xucRun application icon is displayed in the header. It reports the configured
Windows UAC and built-in Administrator Admin Approval Mode states without
changing them and links to contextual documentation when either state is not
enabled.
A README link is opened through the desktop shell. It displays the
Windows-resolved installation and data paths and inspects the local signing certificate,
installed product, optional Tray compatibility, and Microsoft Visual C++ x64 runtime.
The runtime must be at least as recent as MinimumVcRuntimeVersion, which the
native installer derives from the MSVC toolset that built the package.
Incomplete, unregistered, or differently signed Tray installations disable installation before
any runtime or signing action. The machine installation script performs the authoritative broker
protocol check and reports when Tray needs a compatible update after Core installation.
If necessary, it lets
the user download the runtime from Microsoft's fixed URL or select an existing
redistributable, stages and validates its Microsoft signature, original file
name, and minimum version, and installs it. The workflow then invokes the
package signing script and installation script in hidden processes of the
selected PowerShell installation and reports their results. Its process and
uninstallation information explains how to repair the recorded PowerShell
selection before or after that installation is removed or relocated.
With Silent, the same validations and installation steps run without windows
or prompts. Automatic application language and system-PATH registration are
selected, and a missing or outdated runtime is downloaded from the fixed
Microsoft URL. A log of an earlier unattended run is removed at the start, and
a failure is recorded in xucRun-Installer.log in the temporary directory of
the running account.

.PARAMETER PackageDirectory
Specifies the mandatory directory containing the extracted xucRun package,
including LICENSE, NOTICE, the signing and installation scripts, and payloads.
The workflow may also use this protected directory to stage a downloaded redistributable.

.PARAMETER PowerShellPath
Specifies the PowerShell executable selected and validated by the native installer.

.PARAMETER MinimumVcRuntimeVersion
Specifies the mandatory lowest accepted version of the installed Microsoft
Visual C++ x64 runtime and of a redistributable offered for installation, as a
four-part version. The native installer passes the version of the MSVC toolset
that built the package, followed by a zero as fourth component.

.PARAMETER Silent
Runs installation without displaying or requiring interactive UI. This mode is
used by the native installer's /silent switch.

.EXAMPLE
.\xucRunInstaller\Installer-Gui.ps1 `
    -PackageDirectory 'C:\ProgramData\xucRun-Installer-1234' `
    -PowerShellPath 'C:\Program Files\PowerShell\7\pwsh.exe' `
    -MinimumVcRuntimeVersion 14.51.36231.0

Opens the installer for an extracted package in a protected staging directory.

.EXAMPLE
.\xucRunInstaller\Installer-Gui.ps1 `
    -PackageDirectory 'C:\ProgramData\xucRun-Installer-1234' `
    -PowerShellPath 'C:\Program Files\PowerShell\7\pwsh.exe' `
    -MinimumVcRuntimeVersion 14.51.36231.0 -Silent

Installs unattended with automatic language selection and system-PATH registration.

.NOTES
Requires elevated 64-bit Windows PowerShell 5.1 or a stable 64-bit PowerShell
installation from version 7 onward that is available to all users. The native
installer obtains the user's selection before starting this interface; this
script validates that selected installation again.
Also requires Windows Forms, System.Drawing, and
access to Windows certificate, registry, service, and runtime information.
Completing installation can download or install the Microsoft Visual C++ x64
runtime, create and trust a nonexportable machine-local certificate, sign the
package, install xucRun, configure its service and registry entries, and change
the system PATH when selected. Selected local redistributables are copied into
protected staging before validation and execution; reparse-point inputs are
rejected. Temporary process logs and runtime staging are removed. Exit code 0
means installation completed. Closing or cancelling the UI returns 1223.
Operational failures are shown in the UI and leave it open for retry or
cancellation. With Silent, exit code 3010 means installation completed and
the runtime installation requires a restart; a failure terminates the script
without a dialog and with a nonzero exit code after a best-effort attempt to
write the diagnostic log. That log has a fixed name; an existing entry of that
name is deleted and the file is created anew, so that no existing file is
overwritten through it. Opening the README uses the
user's desktop shell and requires an available desktop and internet connection.
#>
param(
    [Parameter(Mandatory)][string]$PackageDirectory,
    [Parameter(Mandatory)][string]$PowerShellPath,
    [Parameter(Mandatory)][Version]$MinimumVcRuntimeVersion,
    [switch]$Silent
)

$ErrorActionPreference = 'Stop'
# An elevated run must not auto-load modules from per-user or inherited paths.
# Only .NET calls are used here because no cmdlet may be resolved before this.
$env:PSModulePath = @(
    [IO.Path]::Combine($PSHOME, 'Modules')
    [IO.Path]::Combine(
        [Environment]::GetFolderPath([Environment+SpecialFolder]::System),
        'WindowsPowerShell\v1.0\Modules')
) -join [IO.Path]::PathSeparator
$silentDiagnosticLogPath = [IO.Path]::Combine(
    [IO.Path]::GetTempPath(), 'xucRun-Installer.log')

function Write-SilentDiagnosticLog {
    param(
        [Parameter(Mandatory)][string]$Path,
        [Parameter(Mandatory)][Management.Automation.ErrorRecord]$ErrorRecord
    )

    $lines = @(
        "TimestampUtc=$([DateTimeOffset]::UtcNow.ToString('o'))",
        'Component=xucRun Core unattended installation',
        "Computer=$([Environment]::MachineName)",
        "PowerShell=$($PSVersionTable.PSVersion)",
        '',
        'Message:',
        $ErrorRecord.Exception.Message,
        '',
        'Position:',
        $ErrorRecord.InvocationInfo.PositionMessage,
        '',
        'ScriptStackTrace:',
        $ErrorRecord.ScriptStackTrace
    )
    # The file name is fixed, and non-elevated processes of the same account
    # can write to its temporary directory. Deleting the entry and creating
    # the file anew never overwrites a file that such an entry points to.
    [IO.File]::Delete($Path)
    $stream = [IO.FileStream]::new(
        $Path, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write,
        [IO.FileShare]::None)
    $writer = [IO.StreamWriter]::new($stream, [Text.UTF8Encoding]::new($true))
    try {
        $writer.Write($lines -join "`r`n")
    }
    finally {
        $writer.Dispose()
    }
}

if ($Silent) {
    try {
        [IO.File]::Delete($silentDiagnosticLogPath)
    }
    catch {
    }
}
# A failed unattended run leaves a diagnostic log because it shows no dialog.
# The error then continues exactly as it would without this handler.
trap {
    if ($Silent) {
        $silentFailure = $_
        try {
            Write-SilentDiagnosticLog -Path $silentDiagnosticLogPath `
                -ErrorRecord $silentFailure
        }
        catch {
        }
    }
    break
}
$currentPowerShellPath = [IO.Path]::GetFullPath(
    (Get-Process -Id $PID).Path)
$PowerShellPath = [IO.Path]::GetFullPath($PowerShellPath)
if (-not [string]::Equals(
    $currentPowerShellPath, $PowerShellPath,
    [StringComparison]::OrdinalIgnoreCase)) {
    throw 'The installer was not started by the selected PowerShell installation.'
}
Add-Type -AssemblyName System.Windows.Forms
Add-Type -AssemblyName System.Drawing
[Windows.Forms.Application]::EnableVisualStyles()

$vcRuntimeDownloadUri = 'https://aka.ms/vs/18/release/vc_redist.x64.exe'

function Get-WtsSessionValue {
    param(
        [Parameter(Mandatory)][int]$SessionId,
        [Parameter(Mandatory)][int]$InformationClass
    )

    if (-not ('Native.WtsSession' -as [type])) {
        Add-Type -Namespace Native -Name WtsSession -MemberDefinition @'
[DllImport("Wtsapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
public static extern bool WTSQuerySessionInformation(
    IntPtr server, int sessionId, int informationClass,
    out IntPtr buffer, out int bytesReturned);

[DllImport("Wtsapi32.dll")]
public static extern void WTSFreeMemory(IntPtr buffer);
'@
    }

    $buffer = [IntPtr]::Zero
    $bytesReturned = 0
    if (-not [Native.WtsSession]::WTSQuerySessionInformation(
        [IntPtr]::Zero, $SessionId, $InformationClass,
        [ref]$buffer, [ref]$bytesReturned)) {
        $errorCode = [Runtime.InteropServices.Marshal]::GetLastWin32Error()
        throw [ComponentModel.Win32Exception]::new(
            $errorCode, 'The interactive Windows session could not be queried.')
    }
    try {
        if ($buffer -eq [IntPtr]::Zero -or $bytesReturned -le 2) {
            return ''
        }
        return [Runtime.InteropServices.Marshal]::PtrToStringUni($buffer)
    }
    finally {
        if ($buffer -ne [IntPtr]::Zero) {
            [Native.WtsSession]::WTSFreeMemory($buffer)
        }
    }
}

function Get-CurrentSessionUserSid {
    $sessionId = [Diagnostics.Process]::GetCurrentProcess().SessionId
    $userName = Get-WtsSessionValue -SessionId $sessionId -InformationClass 5
    if ([string]::IsNullOrWhiteSpace($userName)) {
        return $null
    }
    $domainName = Get-WtsSessionValue -SessionId $sessionId -InformationClass 7
    $accountName = if ([string]::IsNullOrWhiteSpace($domainName)) {
        $userName
    }
    else {
        "$domainName\$userName"
    }
    return [Security.Principal.NTAccount]::new($accountName).Translate(
        [Security.Principal.SecurityIdentifier]).Value
}

function Assert-PowerShellHostPath {
    param([Parameter(Mandatory)][string]$Path)

    $current = [IO.Path]::GetFullPath($Path)
    while ($current) {
        if (-not (Test-Path -LiteralPath $current)) {
            throw "PowerShell executable path does not exist: $current"
        }
        $item = Get-Item -LiteralPath $current -Force
        if (($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) {
            throw "PowerShell executable paths must not contain reparse points: $current"
        }
        $parent = [IO.Path]::GetDirectoryName($current)
        if ([string]::IsNullOrEmpty($parent) -or $parent -eq $current) {
            break
        }
        $current = $parent
    }

    Assert-ProtectedPowerShellHostPath -Path $Path
    $signature = Get-AuthenticodeSignature -LiteralPath $Path
    if ($signature.Status -ne [Management.Automation.SignatureStatus]::Valid -or
        -not $signature.SignerCertificate -or
        $signature.SignerCertificate.Subject -notmatch
            '(^|,\s*)O=Microsoft Corporation(,|$)') {
        throw "PowerShell executable does not have a valid Microsoft signature: $Path"
    }
}

function Assert-ProtectedPowerShellHostPath {
    param([Parameter(Mandatory)][string]$Path)

    $allowedSids = [Collections.Generic.HashSet[string]]::new(
        [StringComparer]::OrdinalIgnoreCase)
    foreach ($sid in @('S-1-5-18', 'S-1-5-32-544')) {
        [void]$allowedSids.Add($sid)
    }
    $trustedInstallerSid =
        [Security.Principal.NTAccount]::new('NT SERVICE', 'TrustedInstaller').
            Translate([Security.Principal.SecurityIdentifier]).Value
    [void]$allowedSids.Add($trustedInstallerSid)

    $fullPath = [IO.Path]::GetFullPath($Path)
    $hostDirectory = [IO.Path]::GetDirectoryName($fullPath)
    $fileRights =
        [Security.AccessControl.FileSystemRights]::WriteData -bor
        [Security.AccessControl.FileSystemRights]::AppendData -bor
        [Security.AccessControl.FileSystemRights]::WriteExtendedAttributes -bor
        [Security.AccessControl.FileSystemRights]::WriteAttributes -bor
        [Security.AccessControl.FileSystemRights]::Delete -bor
        [Security.AccessControl.FileSystemRights]::ChangePermissions -bor
        [Security.AccessControl.FileSystemRights]::TakeOwnership
    $directoryRights = $fileRights -bor
        [Security.AccessControl.FileSystemRights]::DeleteSubdirectoriesAndFiles
    # Delete also covers renaming an ancestor away from under the host.
    $ancestorRights =
        [Security.AccessControl.FileSystemRights]::DeleteSubdirectoriesAndFiles -bor
        [Security.AccessControl.FileSystemRights]::Delete -bor
        [Security.AccessControl.FileSystemRights]::ChangePermissions -bor
        [Security.AccessControl.FileSystemRights]::TakeOwnership

    $current = $fullPath
    while ($current) {
        $acl = Get-Acl -LiteralPath $current
        $ownerSid = [Security.Principal.NTAccount]::new($acl.Owner).
            Translate([Security.Principal.SecurityIdentifier]).Value
        if (-not $allowedSids.Contains($ownerSid)) {
            throw "PowerShell installation path has an untrusted owner: $current"
        }
        $dangerousRights = if (
            [string]::Equals($current, $fullPath,
                [StringComparison]::OrdinalIgnoreCase)) {
            $fileRights
        }
        elseif ([string]::Equals($current, $hostDirectory,
            [StringComparison]::OrdinalIgnoreCase)) {
            $directoryRights
        }
        else {
            $ancestorRights
        }
        foreach ($rule in $acl.GetAccessRules(
            $true, $true, [Security.Principal.SecurityIdentifier])) {
            if ($rule.AccessControlType -ne
                    [Security.AccessControl.AccessControlType]::Allow -or
                ($rule.PropagationFlags -band
                    [Security.AccessControl.PropagationFlags]::InheritOnly) -ne 0 -or
                $allowedSids.Contains($rule.IdentityReference.Value)) {
                continue
            }
            if (($rule.FileSystemRights -band $dangerousRights) -ne 0) {
                throw "PowerShell installation path is writable by an unprivileged identity: $current"
            }
        }
        $parent = [IO.Path]::GetDirectoryName($current)
        if ([string]::IsNullOrEmpty($parent) -or $parent -eq $current) {
            break
        }
        $current = $parent
    }
}

function Get-SupportedPowerShellHosts {
    param([Parameter(Mandatory)][string]$Candidate)

    $probe = @'
$requiredCommands = @(
    'Export-Certificate'
    'Get-Acl'
    'Get-AuthenticodeSignature'
    'Get-CimInstance'
    'Get-ScheduledTask'
    'Import-Certificate'
    'New-ScheduledTaskAction'
    'New-ScheduledTaskPrincipal'
    'New-ScheduledTaskSettingsSet'
    'New-ScheduledTaskTrigger'
    'New-SelfSignedCertificate'
    'Register-ScheduledTask'
    'Set-Acl'
    'Set-AuthenticodeSignature'
    'Unregister-ScheduledTask'
)
[pscustomobject]@{
    Edition = $PSVersionTable.PSEdition
    Major = $PSVersionTable.PSVersion.Major
    Minor = $PSVersionTable.PSVersion.Minor
    Patch = if ($PSVersionTable.PSEdition -eq 'Core') {
        $PSVersionTable.PSVersion.Patch
    } else {
        $PSVersionTable.PSVersion.Build
    }
    PreReleaseLabel = [string]$PSVersionTable.PSVersion.PreReleaseLabel
    Is64Bit = [Environment]::Is64BitProcess
    MissingCommands = @($requiredCommands | Where-Object {
        -not (Get-Command $_ -ErrorAction SilentlyContinue)
    })
} | ConvertTo-Json -Compress
'@
    $encodedProbe =
        [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($probe))
    $hosts = @()
    foreach ($candidate in @($Candidate)) {
        if (-not (Test-Path -LiteralPath $candidate -PathType Leaf)) {
            continue
        }
        Assert-PowerShellHostPath -Path $candidate
        $output = @(& $candidate -NoLogo -NoProfile -NonInteractive `
            -EncodedCommand $encodedProbe 2>$null)
        if ($LASTEXITCODE -ne 0) {
            throw "PowerShell installation validation failed: $candidate"
        }
        $state = ($output -join "`n") | ConvertFrom-Json
        $version = [Version]::new(
            [int]$state.Major, [int]$state.Minor, [int]$state.Patch)
        $supported =
            [bool]$state.Is64Bit -and
            @($state.MissingCommands).Count -eq 0 -and (
                ($state.Edition -eq 'Desktop' -and
                    $version.Major -eq 5 -and $version.Minor -eq 1) -or
                ($state.Edition -eq 'Core' -and
                    $version.Major -ge 7 -and
                    [string]::IsNullOrWhiteSpace($state.PreReleaseLabel)))
        if (-not $supported) {
            continue
        }
        $name = if ($state.Edition -eq 'Desktop') {
            'Windows PowerShell'
        }
        else {
            'PowerShell'
        }
        $hosts += [pscustomobject]@{
            Path = [IO.Path]::GetFullPath($candidate)
            DisplayName = "$name $version - $candidate"
            Edition = [string]$state.Edition
            Version = $version
        }
    }
    if ($hosts.Count -eq 0) {
        throw 'No supported 64-bit Windows PowerShell 5.1 or stable PowerShell installation from version 7 onward available to all users was found.'
    }
    return @($hosts | Sort-Object `
        @{ Expression = { if ($_.Edition -eq 'Desktop') { 0 } else { 1 } } },
        @{ Expression = { $_.Version }; Descending = $true })
}

function Get-InitialInstallerLanguage {
    $sessionUserSid = Get-CurrentSessionUserSid
    if ($sessionUserSid) {
        foreach ($preference in @(
            @{
                SubKey = "$sessionUserSid\Control Panel\Desktop"
                Value = 'PreferredUILanguages'
            },
            @{
                SubKey = "$sessionUserSid\Control Panel\International\User Profile"
                Value = 'Languages'
            }
        )) {
            $key = [Microsoft.Win32.Registry]::Users.OpenSubKey($preference.SubKey)
            if (-not $key) {
                continue
            }
            try {
                $preferredLanguages = @($key.GetValue($preference.Value))
            }
            finally {
                $key.Dispose()
            }
            foreach ($cultureName in $preferredLanguages) {
                if (-not [string]::IsNullOrWhiteSpace($cultureName)) {
                    $culture = [Globalization.CultureInfo]::GetCultureInfo($cultureName)
                    return $(if ($culture.TwoLetterISOLanguageName -eq 'de') {
                        'de'
                    } else {
                        'en'
                    })
                }
            }
        }
    }

    return $(if (
        [Globalization.CultureInfo]::CurrentUICulture.TwoLetterISOLanguageName -eq 'de') {
        'de'
    } else {
        'en'
    })
}
function Set-SelectedLanguage {
    param(
        [Parameter(Mandatory)]
        [ValidateSet('auto', 'de', 'en')]
        [string]$SelectedLanguage
    )

    $script:selectedLanguage = $SelectedLanguage
    $script:language = if ($SelectedLanguage -eq 'auto') {
        $script:initialInstallerLanguage
    }
    else {
        $SelectedLanguage
    }
}

$script:initialInstallerLanguage = Get-InitialInstallerLanguage
Set-SelectedLanguage -SelectedLanguage 'auto'
$script:statusKey = 'StatusReady'
$script:statusArguments = @()
$script:installInProgress = $false

$texts = @{
    de = @{
        WindowTitle = 'xucRun Installer'
        Heading = 'xucRun installieren'
        Description = 'Installiert xucRun und den Broker nach {0}.'
        SettingsTab = 'Einstellungen'
        DetailsTab = 'Ablauf und Deinstallation'
        SecurityTab = 'Sicherheitshinweise'
        LicenseTab = 'Lizenzbedingungen'
        LicenseIntroduction = 'xucRun ist Open Source und steht unter der Apache License 2.0. Der vollständige Lizenztext und die Urheberhinweise werden unten angezeigt.'
        Acknowledgment = 'Ich stimme den Lizenzbedingungen zu und habe die Sicherheitshinweise verstanden.'
        ReadmeLink = 'Anwenderdokumentation auf GitHub öffnen'
        ReadmeUrl = 'https://github.com/HT64/xucRun/blob/main/README.de.md'
        DocumentationOpenFailed = 'Die Dokumentation konnte nicht über den Windows-Desktop geöffnet werden. Öffnen Sie diese Adresse in Ihrem Browser:'
        LicenseReadFailed = 'Lizenztext oder Hinweise konnten nicht gelesen werden. Die Installation kann nicht fortgesetzt werden.'
        KnownFolderFailed = 'Die Windows-Ordner für Programme oder Programmdaten konnten nicht ermittelt werden. Die Installation kann nicht fortgesetzt werden.'
        SecurityNotice = @'
xucRun verwendet Windows-APIs zur Speicherung von Anmeldedaten und muss sie vorübergehend verarbeiten, um ein Programm unter einem anderen Benutzerkonto zu starten. Gegen das Auslesen oder den Missbrauch durch ausreichend privilegierte Malware oder ein kompromittiertes System kann es keinen vollständigen Schutz bieten.

Dies gilt zwar für nahezu jede Software, ist bei Werkzeugen zur Rechteerhöhung jedoch aus einem weiteren Grund zu beachten: Schadsoftware mit eingeschränkten Rechten könnte versuchen, ein solches Werkzeug als Sprungbrett zu höheren Rechten zu nutzen. Bei xucRun könnte sie dazu einen Start anstoßen, der zu einer noch gültigen Freigabe passt. Oder sie könnte einen vorgesehenen Aufruf manipulieren, wenn sie Einfluss auf dessen Parameter hätte, beziehungsweise dessen Wirkung über veränderbare Skripte, Konfigurationsdateien oder andere von der gestarteten Anwendung verwendete Daten beeinflussen. Ob xucRun bei einem manipulierten Aufruf auf Abweichungen von einer gespeicherten Freigabe hinweist und eine neue Freigabe verlangt, hängt unter anderem davon ab, welchen Umfang der Benutzer für die bestehende Freigabe gewählt hat. Eine vor der Ausführung erforderliche Windows-UAC-Bestätigung bleibt davon unabhängig, belegt für sich genommen jedoch nicht, dass der Aufruf unverändert ist.

Wie jeder mit Systemrechten ausgeführte Dienst bildet auch der im Hintergrund laufende xucRun-Broker eine lokale Angriffsfläche. Seine eingeschränkten Schnittstellen, die umfangreichen, mehrstufigen Prüfungen und weitere Härtungsmaßnahmen begrenzen diese Angriffsfläche, können Implementierungsfehler oder unbekannte Schwachstellen jedoch nicht vollständig ausschließen.

Setzen Sie xucRun nur auf vertrauenswürdigen, selbst verwalteten Systemen ohne erhöhten Schutzbedarf ein. Verwenden Sie für xucRun-Aufrufe nur vertrauenswürdige Anwendungen, Skripte, Verknüpfungen und Konfigurationsdateien. Schützen Sie diese vor unbefugten Änderungen. Wenn Sie xucRun nur zeitweise benötigen, können Sie den Broker außerhalb dieser Nutzungszeiten deaktivieren. Die erneute Aktivierung erfordert Windows-UAC und bei Verwendung eines Standardkontos die Anmeldedaten eines Administratorkontos. Wählen Sie Umfang und Dauer wiederverwendbarer Freigaben passend zu Ihrem Anwendungsfall: Längere und weiter gefasste Freigaben können den Bedienkomfort erhöhen, während kürzere und enger gefasste Freigaben die Möglichkeiten einer unerwünschten oder missbräuchlichen Wiederverwendung stärker begrenzen und dafür häufiger eine erneute Freigabeentscheidung erfordern. Die Wahl des Zielkontos ergibt sich aus der für den Start benötigten Benutzeridentität und den erforderlichen Rechten. Stellen Sie sicher, dass Sie die Auswirkungen der gewählten Benutzeridentität und Rechte verstehen, insbesondere bei der Wahl eines höher privilegierten Zielkontos.
'@
        LanguageLabel = 'Programmsprache'
        LanguageAutomatic = 'Automatisch'
        LanguageGerman = 'Deutsch'
        LanguageEnglish = 'English'
        LanguageHint = 'Automatisch folgt der Windows-Anzeigesprache des jeweiligen Benutzers. Später über xucRun.ini, mit dem optionalen Tray-Add-on auch direkt in dessen Menü änderbar.'
        PowerShellLabel = 'PowerShell für Installation'
        PowerShellHint = 'Die gewählte PowerShell-Installation wird für die Installation und spätere Deinstallation gespeichert.'
        PathCheck = '{0} zum systemweiten PATH hinzufügen'
        RuntimeCompatible = 'Erkannte Version der Microsoft Visual C++ Runtime x64: {0} (kompatibel)'
        RuntimeTooOld = 'Erkannte Version der Microsoft Visual C++ Runtime x64: {0} (zu alt)'
        RuntimeMissing = 'Microsoft Visual C++ Runtime x64: nicht gefunden'
        UacGroup = 'Benutzerkontensteuerung (UAC)'
        UacEnabled = 'Windows-Benutzerkontensteuerung (UAC): Aktiviert'
        UacDisabled = 'Windows-Benutzerkontensteuerung (UAC): Deaktiviert - xucRun setzt aktivierte UAC voraus.'
        UacUnavailable = 'Windows-Benutzerkontensteuerung (UAC): Nicht ermittelbar ({0})'
        BuiltInAdministratorApprovalEnabled = 'Administratorbestätigungsmodus für das integrierte Konto "Administrator": Aktiviert'
        BuiltInAdministratorApprovalDisabled = 'Administratorbestätigungsmodus für das integrierte Konto "Administrator": Deaktiviert - die Aktivierung ist nur für erhöhte kontenübergreifende Starts unter diesem Konto erforderlich.'
        BuiltInAdministratorApprovalUnavailable = 'Administratorbestätigungsmodus für das integrierte Konto "Administrator": Nicht ermittelbar ({0})'
        UacDocumentationLink = 'Informationen zu UAC und Administratorbestätigungsmodus'
        UacDocumentationUrl = 'https://github.com/HT64/xucRun/blob/main/docs/de/SECURITY_MODEL.md#voraussetzungen-und-einsatzbereich'
        CertificateGroup = 'Vertrauen und Codesignierung'
        CertificateExisting = "Vorhandenes lokales xucRun-Zertifikat wird wiederverwendet.`r`nGültig seit: {0}   Gültig bis: {1}`r`nFingerabdruck: {2}"
        CertificateNew = 'Bei der Installation wird ein neues lokales xucRun-Zertifikat erstellt.'
        CertificateExpired = 'Das vorhandene lokale xucRun-Zertifikat ist abgelaufen. Bei der Installation wird ein neues Zertifikat erstellt.'
        CertificateAmbiguous = 'Es wurden mehrere verwendbare lokale xucRun-Zertifikate gefunden. Die Installation kann nicht eindeutig fortgesetzt werden.'
        CertificateWarning = 'Der private Schlüssel ist nicht exportierbar und bleibt auf diesem Computer.'
        RepairNotice = "Installierte Version: {0}`r`nInstalliert/zuletzt aktualisiert: {1}`r`nBei der letzten Installation verwendete PowerShell: {2}`r`nDie Installation wird mit den gewählten Einstellungen repariert."
        UpdateNotice = "Installierte Version: {0}`r`nInstalliert/zuletzt aktualisiert: {1}`r`nBei der letzten Installation verwendete PowerShell: {2}`r`nDie Installation wird mit den gewählten Einstellungen aktualisiert."
        NewInstallNotice = 'Es wurde keine vorhandene xucRun-Installation erkannt. xucRun wird mit den gewählten Einstellungen installiert.'
        UnknownInstallTime = 'nicht verfügbar'
        UnknownInstallPowerShell = 'nicht aufgezeichnet'
        TrayNotInstalled = 'xucRun Tray: nicht installiert.'
        TrayCompatible = 'xucRun Tray: Version {0} kann beibehalten werden. Die Broker-Protokollkompatibilität wird während der Installation geprüft.'
        TrayProtocolIncompatible = 'Das installierte xucRun Tray verwendet eine andere Broker-Protokollversion. Bis zur Installation eines kompatiblen Tray-Pakets weist der Broker seine Anfragen zurück, sodass Statusabfrage und Tray-Aktionen in dieser Zeit nicht funktionieren.'
        TrayLegacyInstallation = 'xucRun Tray wurde ohne eigenen Deinstallationseintrag gefunden. Entfernen Sie xucRun Tray zuerst mit dem Installer, mit dem es eingerichtet wurde, oder gemäß der Anleitung zur manuellen Entfernung.'
        TrayIncomplete = 'Die installierte xucRun-Tray-Version ist unvollständig: {0}. Deinstallieren Sie zuerst xucRun Tray.'
        TraySignerUnavailable = 'Das installierte xucRun Tray kann nicht beibehalten werden, weil das bisherige lokale xucRun-Zertifikat nicht eindeutig wiederverwendet werden kann. Deinstallieren Sie zuerst xucRun Tray.'
        TraySignatureInvalid = 'Die installierte xucRun-Tray-Datei besitzt keine gültige vertrauenswürdige Signatur: {0} ({1}). Deinstallieren Sie zuerst xucRun Tray.'
        TraySignerMismatch = 'Die installierte xucRun-Tray-Datei verwendet nicht das lokale Zertifikat, mit dem dieses Core-Paket signiert wird: {0}. Deinstallieren Sie zuerst xucRun Tray.'
        InstallButton = 'Installieren'
        CancelButton = 'Abbrechen'
        StatusReady = 'Bereit.'
        StatusCheckingRuntime = 'Microsoft Visual C++ Runtime wird geprüft ...'
        StatusInstallingRuntime = 'Microsoft Visual C++ Runtime wird installiert ...'
        StatusSigning = 'Lokales Zertifikat und Paketsignaturen werden eingerichtet ...'
        StatusInstalling = 'xucRun und Broker werden installiert ...'
        StatusSuccess = 'Installation erfolgreich abgeschlossen.'
        StatusFailed = 'Installation fehlgeschlagen.'
        InvalidMicrosoftSignature = 'Die ausgewählte Datei besitzt keine gültige Microsoft-Signatur.'
        InvalidRedistributableFile = 'Die ausgewählte Datei ist nicht vc_redist.x64.exe.'
        InvalidRedistributableVersion = "Die ausgewählte Microsoft Visual C++ Runtime x64 ist Version {0}. xucRun benötigt mindestens Version {1}. Wählen Sie eine neuere vc_redist.x64.exe aus."
        UnreadableRedistributableVersion = 'Die Version der ausgewählten Microsoft Visual C++ Runtime x64 konnte nicht ermittelt werden.'
        RuntimeInstallFailed = 'Die Microsoft Visual C++ Runtime konnte nicht installiert werden (Exitcode {0}).'
        RuntimeMissingAfterInstall = 'Die Microsoft Visual C++ Runtime wurde nach der Installation nicht gefunden.'
        RuntimeTooOldAfterInstall = 'Die Microsoft Visual C++ Runtime x64 ist nach der Installation weiterhin Version {0}. xucRun benötigt mindestens Version {1}.'
        RuntimeRestartMessage = 'Die Runtime wurde installiert. Windows benötigt einen Neustart, bevor xucRun verwendet wird.'
        RuntimeRestartTitle = 'Neustart erforderlich'
        RuntimeInstallPrompt = "xucRun benötigt Microsoft Visual C++ Redistributable x64 mindestens in Version {0}.`r`n`r`nJa: Von Microsoft herunterladen und installieren`r`nNein: Vorhandene vc_redist.x64.exe auswählen`r`nAbbrechen: Installation beenden"
        RuntimeUpdatePrompt = "Die installierte Microsoft Visual C++ Runtime x64 muss auf mindestens Version {0} aktualisiert werden.`r`n`r`nJa: Von Microsoft herunterladen und installieren`r`nNein: Vorhandene vc_redist.x64.exe auswählen`r`nAbbrechen: Installation beenden"
        RuntimeMissingTitle = 'Microsoft Visual C++ Runtime fehlt'
        RuntimeUpdateTitle = 'Microsoft Visual C++ Runtime aktualisieren'
        RuntimeDownloadFailed = "Das Redistributable konnte nicht heruntergeladen werden.`r`n{0}"
        RuntimeDialogTitle = 'Microsoft Visual C++ x64 Redistributable auswählen'
        RuntimeDialogFilter = 'VC_redist.x64.exe|vc_redist.x64.exe|Programme (*.exe)|*.exe'
        RuntimeNotSelected = 'Es wurde kein Microsoft Visual C++ Redistributable ausgewählt.'
        ProcessFailed = '{0} (Exitcode {1}).'
        LocalSigningFailed = 'Die lokale Signierung ist fehlgeschlagen'
        InstallationFailed = 'Die Installation ist fehlgeschlagen'
        InstallationSuccessNew = "xucRun und das lokale Zertifikat wurden erfolgreich installiert.`r`n`r`nZertifikat:`r`nName: {0}`r`nGültig seit: {1}`r`nGültig bis: {2}`r`nFingerabdruck: {3}"
        InstallationSuccessExisting = "xucRun wurde erfolgreich installiert. Das vorhandene lokale Zertifikat wurde wiederverwendet.`r`n`r`nZertifikat:`r`nName: {0}`r`nGültig seit: {1}`r`nGültig bis: {2}`r`nFingerabdruck: {3}"
        RuntimeInstalledSuccess = "Microsoft Visual C++ Runtime x64 wurde installiert.`r`nVersion: {0}"
        RuntimeUpdatedSuccess = "Microsoft Visual C++ Runtime x64 wurde aktualisiert.`r`nVersion: {0}"
        Details = @'
INSTALLATION

1. Der Installer benötigt Administratorrechte und entpackt die eingebetteten xucRun-Dateien vorübergehend in ein geschütztes Verzeichnis unter {0}. Nur SYSTEM und Administratoren erhalten Zugriff. Nach Abschluss oder Abbruch versucht der Installer, das Verzeichnis zu entfernen; schlägt dies fehl, zeigt er eine Warnung.

2. xucRun benötigt Microsoft Visual C++ Redistributable x64 mindestens in Version {3}. Fehlt eine passende Version oder ist sie zu alt, kann der Installer die Datei vom offiziellen Microsoft-Link herunterladen oder eine vorhandene vc_redist.x64.exe verwenden. Vor dem Start werden Microsoft-Signatur, Originaldateiname und Version geprüft.

3. Der Installer verwendet ein bereits vorhandenes gültiges lokales xucRun-Codesignaturzertifikat mit privatem Schlüssel. Ist keines vorhanden, erzeugt er ein neues Zertifikat mit nicht exportierbarem privaten Schlüssel. Er richtet das Vertrauen auf diesem Computer ein und signiert die sechs installierbaren Dateien.

4. Das Installationsskript prüft alle Signaturen erneut, installiert Client, Broker, Approval-Helper und Sprachdateien nach {1} und richtet den Broker-Dienst sowie den Deinstallationseintrag ein.

5. Die gewählte Sprache wird in xucRun.ini eingetragen. Der Installationsordner kann zum systemweiten PATH hinzugefügt werden. Bei Abwahl wird nur ein zuvor vom Installer hinzugefügter Eintrag entfernt.

AKTUALISIERUNG

Eine vorhandene xucRun-Installation wird aktualisiert. Bereits gespeicherte xucRun-Anmeldedaten, Freigaben und nicht vom Installer verwaltete INI-Einstellungen bleiben erhalten. Das separat installierte optionale xucRun-Tray-Add-on kann installiert bleiben, wenn seine Dateien vollständig sind und denselben Signierer verwenden. Das Installationsskript vergleicht seine Broker-Protokollversion mit dem neuen Core. Bei einer Abweichung wird Core aktualisiert; der Broker weist die Anfragen des Tray dann bis zur Installation eines kompatiblen Tray-Pakets zurück, sodass Statusabfrage und Tray-Aktionen in dieser Zeit nicht funktionieren.

War der Brokerdienst vor der Aktualisierung aktiv, wird er nach dem Dateiaustausch automatisch wieder gestartet. Ein zuvor bewusst gestoppter oder deaktivierter Brokerdienst bleibt gestoppt beziehungsweise deaktiviert.

DEINSTALLATION

Die Deinstallation erfolgt über „Installierte Apps“ beziehungsweise „Programme und Features“. Alternativ kann Install-xucRun.ps1 im Installationsverzeichnis mit -Uninstall ausgeführt werden.

Die ausgewählte PowerShell-Installation wird im Deinstallationseintrag gespeichert und muss für Wartung und Deinstallation verfügbar bleiben. Eine Aktualisierung derselben PowerShell am unveränderten Installationsort erfordert normalerweise keine Anpassung. Bevor die gespeicherte PowerShell entfernt oder an einen anderen Installationsort verschoben wird, muss dieser xucRun-Installer erneut ausgeführt und eine andere verfügbare PowerShell ausgewählt werden. Wurde sie bereits entfernt oder verschoben, repariert ein erneuter Installerlauf den Deinstallationseintrag.

Ein installiertes xucRun Tray muss zuvor separat deinstalliert werden. Beim Start über Installierte Apps bleibt das PowerShell-Fenster verborgen; ein manueller Skriptaufruf behält seine Konsolenausgabe.

Vor der ersten Änderung verlangt die normale Deinstallation eine ausdrückliche Bestätigung. Bei Abbruch bleiben Installation und Daten unverändert. Beim manuellen Aufruf mit -NoSuccessDialog entfallen Bestätigung sowie Erfolgs- und Fehlerdialoge.

ACHTUNG: Die Deinstallation löscht unwiderruflich alle gegebenenfalls vorhandenen xucRun-Anmeldedaten und Freigaben aller Windows-Benutzer sowie sämtliche lokalen xucRun-Sicherungen, Sicherheitsmerkmale und zugehörigen Metadaten. Außerdem entfernt sie Core, Brokerdienst, Programmdateien und das lokale xucRun-Standardzertifikat samt privatem Schlüssel und Vertrauenseinträgen.

Bei der normalen Deinstallation führt die Erfolgsbestätigung entfernte Komponenten, Daten und Zertifikatsdetails auf. Bei einem Fehler wird nach Möglichkeit ein Diagnoseprotokoll unter {2} geschrieben. Der Fehlerdialog zeigt den vollständigen Dateipfad und kann den Protokollordner öffnen; kann das Protokoll nicht geschrieben werden, meldet der Dialog dies. Das Protokoll enthält keine gespeicherten Kennwörter.
'@
    }
    en = @{
        WindowTitle = 'xucRun Installer'
        Heading = 'Install xucRun'
        Description = 'Installs xucRun and its broker in {0}.'
        SettingsTab = 'Settings'
        DetailsTab = 'Process and uninstallation'
        SecurityTab = 'Security information'
        LicenseTab = 'License terms'
        LicenseIntroduction = 'xucRun is open source and is licensed under the Apache License 2.0. The complete license text and attribution notices are shown below.'
        Acknowledgment = 'I agree to the license terms and understand the security information.'
        ReadmeLink = 'Open user documentation on GitHub'
        ReadmeUrl = 'https://github.com/HT64/xucRun/blob/main/README.md'
        DocumentationOpenFailed = 'The documentation could not be opened through the Windows desktop. Open this address in your browser:'
        LicenseReadFailed = 'The license text or notices could not be read. Installation cannot continue.'
        KnownFolderFailed = 'The Windows program or program data directory could not be determined. Installation cannot continue.'
        SecurityNotice = @'
xucRun uses Windows APIs to store credentials and must process them temporarily to start a program under another user account. It cannot provide complete protection against reading or misuse by sufficiently privileged malware or a compromised system.

Although this applies to almost any software, privilege-elevation tools require an additional consideration: malware running with limited privileges could try to use such a tool as a stepping stone to higher privileges. For xucRun, it could initiate a launch that matches an active approval. Alternatively, it could manipulate an intended invocation if it could influence its parameters, or affect its behavior through modifiable scripts, configuration files, or other data used by the launched application. Whether xucRun displays deviations from a stored approval and requires a new approval for a tampered invocation depends, among other things, on the scope the user chose for the existing approval. Any Windows UAC confirmation required before execution remains independent of that decision, but does not by itself establish that the invocation is unchanged.

Like any service running with system privileges, the xucRun broker operating in the background represents a local attack surface. Its restricted interfaces, extensive multi-stage validation, and additional hardening measures limit this attack surface but cannot completely rule out implementation defects or unknown vulnerabilities.

Use xucRun only on trusted, self-managed systems that do not require an elevated level of protection. Use only trusted applications, scripts, shortcuts, and configuration files for xucRun invocations. Protect them against unauthorized changes. If you use xucRun only occasionally, you can disable the broker outside those periods. Re-enabling it requires Windows UAC and, when using a standard account, the credentials of an administrator account. Choose the scope and duration of reusable approvals to suit your use case: Longer-lasting and more broadly scoped approvals can improve convenience, while shorter and more narrowly scoped approvals more tightly limit the opportunities for unwanted or malicious reuse and therefore require a new approval decision more often. The choice of target account follows from the user identity and privileges required for the launch. Make sure you understand the implications of the selected user identity and privileges, especially when choosing a more highly privileged target account.
'@
        LanguageLabel = 'Application language'
        LanguageAutomatic = 'Automatic'
        LanguageGerman = 'Deutsch'
        LanguageEnglish = 'English'
        LanguageHint = 'Automatic follows each user''s Windows display language. It can be changed later in xucRun.ini or, with the optional Tray add-on, directly in its menu.'
        PowerShellLabel = 'PowerShell for installation'
        PowerShellHint = 'The selected PowerShell installation is recorded for installation and later uninstallation.'
        PathCheck = 'Add {0} to the system-wide PATH'
        RuntimeCompatible = 'Detected Microsoft Visual C++ Runtime x64 version: {0} (compatible)'
        RuntimeTooOld = 'Detected Microsoft Visual C++ Runtime x64 version: {0} (too old)'
        RuntimeMissing = 'Microsoft Visual C++ Runtime x64: not found'
        UacGroup = 'User Account Control (UAC)'
        UacEnabled = 'Windows User Account Control (UAC): Enabled'
        UacDisabled = 'Windows User Account Control (UAC): Disabled - xucRun requires UAC to be enabled.'
        UacUnavailable = 'Windows User Account Control (UAC): Could not be determined ({0})'
        BuiltInAdministratorApprovalEnabled = 'Admin Approval Mode for the built-in "Administrator" account: Enabled'
        BuiltInAdministratorApprovalDisabled = 'Admin Approval Mode for the built-in "Administrator" account: Disabled - this mode only needs to be enabled for elevated cross-account launches under this account.'
        BuiltInAdministratorApprovalUnavailable = 'Admin Approval Mode for the built-in "Administrator" account: Could not be determined ({0})'
        UacDocumentationLink = 'Information about UAC and Admin Approval Mode'
        UacDocumentationUrl = 'https://github.com/HT64/xucRun/blob/main/docs/en/SECURITY_MODEL.md#requirements-and-intended-use'
        CertificateGroup = 'Trust and code signing'
        CertificateExisting = "The existing local xucRun certificate will be reused.`r`nValid from: {0}   Valid until: {1}`r`nThumbprint: {2}"
        CertificateNew = 'A new local xucRun certificate will be created during installation.'
        CertificateExpired = 'The existing local xucRun certificate has expired. A new certificate will be created during installation.'
        CertificateAmbiguous = 'Multiple usable local xucRun certificates were found. Installation cannot continue unambiguously.'
        CertificateWarning = 'The private key is non-exportable and remains on this computer.'
        RepairNotice = "Installed version: {0}`r`nInstalled/last updated: {1}`r`nPowerShell used for the last installation: {2}`r`nThe installation will be repaired with the selected settings."
        UpdateNotice = "Installed version: {0}`r`nInstalled/last updated: {1}`r`nPowerShell used for the last installation: {2}`r`nThe installation will be updated with the selected settings."
        NewInstallNotice = 'No existing xucRun installation was detected. xucRun will be installed with the selected settings.'
        UnknownInstallTime = 'not available'
        UnknownInstallPowerShell = 'not recorded'
        TrayNotInstalled = 'xucRun Tray: not installed.'
        TrayCompatible = 'xucRun Tray: version {0} can remain installed. Broker protocol compatibility is checked during installation.'
        TrayProtocolIncompatible = 'The installed xucRun Tray uses a different broker protocol version. Until a compatible Tray package is installed, the broker rejects its requests, so status queries and Tray actions do not work during that time.'
        TrayLegacyInstallation = 'xucRun Tray was found without its own uninstall entry. Remove xucRun Tray first with the installer that set it up, or follow the manual removal guide.'
        TrayIncomplete = 'The installed xucRun Tray version is incomplete: {0}. Uninstall xucRun Tray first.'
        TraySignerUnavailable = 'The installed xucRun Tray cannot remain because the previous local xucRun certificate cannot be reused unambiguously. Uninstall xucRun Tray first.'
        TraySignatureInvalid = 'The installed xucRun Tray file does not have a valid trusted signature: {0} ({1}). Uninstall xucRun Tray first.'
        TraySignerMismatch = 'The installed xucRun Tray file does not use the local certificate that will sign this Core package: {0}. Uninstall xucRun Tray first.'
        InstallButton = 'Install'
        CancelButton = 'Cancel'
        StatusReady = 'Ready.'
        StatusCheckingRuntime = 'Checking Microsoft Visual C++ Runtime ...'
        StatusInstallingRuntime = 'Installing Microsoft Visual C++ Runtime ...'
        StatusSigning = 'Configuring the local certificate and package signatures ...'
        StatusInstalling = 'Installing xucRun and the broker ...'
        StatusSuccess = 'Installation completed successfully.'
        StatusFailed = 'Installation failed.'
        InvalidMicrosoftSignature = 'The selected file does not have a valid Microsoft signature.'
        InvalidRedistributableFile = 'The selected file is not vc_redist.x64.exe.'
        InvalidRedistributableVersion = "The selected Microsoft Visual C++ Runtime x64 is version {0}. xucRun requires version {1} or later. Select a newer vc_redist.x64.exe."
        UnreadableRedistributableVersion = 'The version of the selected Microsoft Visual C++ Runtime x64 could not be determined.'
        RuntimeInstallFailed = 'Microsoft Visual C++ Runtime could not be installed (exit code {0}).'
        RuntimeMissingAfterInstall = 'Microsoft Visual C++ Runtime was not found after installation.'
        RuntimeTooOldAfterInstall = 'Microsoft Visual C++ Runtime x64 is still version {0} after installation. xucRun requires version {1} or later.'
        RuntimeRestartMessage = 'The runtime was installed. Windows must be restarted before xucRun can be used.'
        RuntimeRestartTitle = 'Restart required'
        RuntimeInstallPrompt = "xucRun requires Microsoft Visual C++ Redistributable x64 version {0} or later.`r`n`r`nYes: Download and install it from Microsoft`r`nNo: Select an existing vc_redist.x64.exe`r`nCancel: Stop installation"
        RuntimeUpdatePrompt = "The installed Microsoft Visual C++ Runtime x64 must be updated to version {0} or later.`r`n`r`nYes: Download and install it from Microsoft`r`nNo: Select an existing vc_redist.x64.exe`r`nCancel: Stop installation"
        RuntimeMissingTitle = 'Microsoft Visual C++ Runtime is missing'
        RuntimeUpdateTitle = 'Update Microsoft Visual C++ Runtime'
        RuntimeDownloadFailed = "The redistributable could not be downloaded.`r`n{0}"
        RuntimeDialogTitle = 'Select Microsoft Visual C++ x64 Redistributable'
        RuntimeDialogFilter = 'VC_redist.x64.exe|vc_redist.x64.exe|Applications (*.exe)|*.exe'
        RuntimeNotSelected = 'No Microsoft Visual C++ Redistributable was selected.'
        ProcessFailed = '{0} (exit code {1}).'
        LocalSigningFailed = 'Local signing failed'
        InstallationFailed = 'Installation failed'
        InstallationSuccessNew = "xucRun and the local certificate were installed successfully.`r`n`r`nCertificate:`r`nName: {0}`r`nValid from: {1}`r`nValid until: {2}`r`nThumbprint: {3}"
        InstallationSuccessExisting = "xucRun was installed successfully. The existing local certificate was reused.`r`n`r`nCertificate:`r`nName: {0}`r`nValid from: {1}`r`nValid until: {2}`r`nThumbprint: {3}"
        RuntimeInstalledSuccess = "Microsoft Visual C++ Runtime x64 was installed.`r`nVersion: {0}"
        RuntimeUpdatedSuccess = "Microsoft Visual C++ Runtime x64 was updated.`r`nVersion: {0}"
        Details = @'
INSTALLATION

1. The installer requires administrator privileges and temporarily extracts the embedded xucRun files to a protected directory below {0}. Only SYSTEM and administrators receive access. After completion or cancellation, it attempts to remove the directory and shows a warning if removal fails.

2. xucRun requires Microsoft Visual C++ Redistributable x64 version {3} or later. If a compatible version is missing or too old, the installer can download it from the official Microsoft link or use an existing vc_redist.x64.exe. The Microsoft signature, original file name, and version are checked before execution.

3. The installer reuses an existing valid local xucRun code-signing certificate with its private key. If none exists, it creates a new certificate with a non-exportable private key. It configures trust on this computer and signs the six installable files.

4. The installation script checks all signatures again, installs the client, broker, approval helper, and language files in {1}, and configures the broker service and uninstall entry.

5. The selected language is written to xucRun.ini. The installation directory can be added to the system-wide PATH. If the option is cleared, only an entry previously added by the installer is removed.

UPDATE

An existing xucRun installation is updated. Stored xucRun credentials, approvals, and INI settings not managed by the installer are preserved. The separately installed optional xucRun Tray add-on can remain when its files are complete and use the same signer. The installation script compares its broker protocol version with the new Core. If they differ, Core is updated; the broker then rejects Tray requests until a compatible Tray package is installed, so status queries and Tray actions do not work during that time.

If the broker service was running before the update, it is restarted automatically after the files have been replaced. A broker service that was deliberately stopped or disabled remains stopped or disabled.

UNINSTALLATION

Uninstall through “Installed apps” or “Programs and Features”. Alternatively, run Install-xucRun.ps1 in the installation directory with -Uninstall.

The selected PowerShell installation is recorded in the uninstall entry and must remain available for maintenance and uninstallation. Updating the same PowerShell at its unchanged installation location normally requires no action. Before removing the recorded PowerShell installation or moving it to another location, run this xucRun installer again and select another available PowerShell installation. If it was already removed or moved, running the installer again repairs the uninstall entry.

An installed xucRun Tray must be uninstalled separately first. When started through Installed apps, the PowerShell window remains hidden; a manual script invocation retains its console output.

Normal uninstallation requires explicit confirmation before making its first change. Cancelling leaves the installation and its data unchanged. A manual invocation with -NoSuccessDialog suppresses confirmation as well as success and error dialogs.

WARNING: Uninstall permanently deletes all credentials and approvals that may be stored by xucRun for every Windows user, together with all local xucRun backups, security markers, and associated metadata. It also removes Core, the broker service, program files, and the standard local xucRun certificate, including its private key and trust entries.

During normal uninstallation, the success confirmation lists removed components, data, and certificate details. On failure, a diagnostic log is written under {2} when possible. The error dialog shows the full file path and can open the log folder; if the log cannot be written, the dialog reports this. The log contains no stored passwords.
'@
    }
}

function Get-Text {
    param([Parameter(Mandatory)][string]$Key, [object[]]$Arguments = @())
    $value = $texts[$script:language][$Key]
    if ($Arguments.Count -ne 0) {
        return $value -f $Arguments
    }
    return $value
}

function Get-WindowsUacPolicyState {
    $key = $null
    try {
        try {
            $key = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey(
                'SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System')
            if (-not $key) {
                throw 'The Windows UAC policy registry key is missing.'
            }
        }
        catch {
            return [pscustomobject]@{
                Uac = 'Unavailable'
                UacError = $_.Exception.Message
                BuiltInAdministratorApproval = 'Unavailable'
                BuiltInAdministratorApprovalError = $_.Exception.Message
            }
        }

        $uac = 'Unavailable'
        $uacError = ''
        try {
            $enableLua = $key.GetValue(
                'EnableLUA', $null,
                [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
            if ($null -eq $enableLua -or $enableLua -isnot [int]) {
                throw 'The EnableLUA policy value is missing or invalid.'
            }
            $uac = if ($enableLua -ne 0) { 'Enabled' } else { 'Disabled' }
        }
        catch {
            $uacError = $_.Exception.Message
        }

        $builtInAdministratorApproval = 'Unavailable'
        $builtInAdministratorApprovalError = ''
        try {
            $filterAdministratorToken = $key.GetValue(
                'FilterAdministratorToken', $null,
                [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
            if ($null -eq $filterAdministratorToken) {
                $filterAdministratorToken = 0
            }
            elseif ($filterAdministratorToken -isnot [int]) {
                throw 'The FilterAdministratorToken policy value is invalid.'
            }
            $builtInAdministratorApproval =
                if ($filterAdministratorToken -ne 0) { 'Enabled' } else { 'Disabled' }
        }
        catch {
            $builtInAdministratorApprovalError = $_.Exception.Message
        }

        return [pscustomobject]@{
            Uac = $uac
            UacError = $uacError
            BuiltInAdministratorApproval = $builtInAdministratorApproval
            BuiltInAdministratorApprovalError =
                $builtInAdministratorApprovalError
        }
    }
    finally {
        if ($key) {
            $key.Dispose()
        }
    }
}

$programFilesDirectory = [Environment]::GetFolderPath(
    [Environment+SpecialFolder]::ProgramFiles)
$programDataDirectory = [Environment]::GetFolderPath(
    [Environment+SpecialFolder]::CommonApplicationData)
if ([string]::IsNullOrWhiteSpace($programFilesDirectory) -or
    [string]::IsNullOrWhiteSpace($programDataDirectory)) {
    if ($Silent) {
        throw (Get-Text -Key KnownFolderFailed)
    }
    else {
        [Windows.Forms.MessageBox]::Show(
            (Get-Text -Key KnownFolderFailed), (Get-Text -Key WindowTitle),
            'OK', 'Error') | Out-Null
        exit 1
    }
}
$installDirectory = Join-Path $programFilesDirectory 'xucRun'
$languageDirectory = Join-Path $installDirectory 'Languages'
$installerLogDirectory = Join-Path $programDataDirectory 'xucRun\InstallerLogs'
$script:uacPolicyState = Get-WindowsUacPolicyState

try {
    $licenseText = [IO.File]::ReadAllText(
        (Join-Path $PackageDirectory 'LICENSE'), [Text.Encoding]::UTF8)
    $noticeText = [IO.File]::ReadAllText(
        (Join-Path $PackageDirectory 'NOTICE'), [Text.Encoding]::UTF8)
}
catch {
    if ($Silent) {
        throw
    }
    else {
        [Windows.Forms.MessageBox]::Show(
            ((Get-Text -Key LicenseReadFailed) + "`r`n`r`n" +
                $_.Exception.Message),
            (Get-Text -Key WindowTitle), 'OK', 'Error') | Out-Null
        exit 1
    }
}

function Test-CodeSigningEku {
    param([Parameter(Mandatory)]
        [Security.Cryptography.X509Certificates.X509Certificate2]$Certificate)

    foreach ($extension in $Certificate.Extensions) {
        if ($extension -is
            [Security.Cryptography.X509Certificates.X509EnhancedKeyUsageExtension]) {
            foreach ($usage in $extension.EnhancedKeyUsages) {
                if ($usage.Value -eq '1.3.6.1.5.5.7.3.3') {
                    return $true
                }
            }
        }
    }
    return $false
}

function Get-LocalCertificateState {
    $subject = "CN=xucRun Local Signing ($env:COMPUTERNAME)"
    $now = Get-Date
    $matching = @(Get-ChildItem Cert:\LocalMachine\My -CodeSigningCert |
        Where-Object {
            $_.Subject -eq $subject -and $_.HasPrivateKey -and
            (Test-CodeSigningEku -Certificate $_)
        })
    $valid = @($matching | Where-Object {
        $_.NotBefore -le $now -and $_.NotAfter -gt $now
    })
    if ($valid.Count -gt 1) {
        return [pscustomobject]@{ Kind = 'Ambiguous'; Certificate = $null }
    }
    if ($valid.Count -eq 1) {
        return [pscustomobject]@{
            Kind = 'Existing'
            Certificate = $valid[0]
        }
    }
    return [pscustomobject]@{
        Kind = if ($matching.Count -gt 0) { 'Expired' } else { 'New' }
        Certificate = $null
    }
}

function Get-CertificateSha256 {
    param([Parameter(Mandatory)]
        [Security.Cryptography.X509Certificates.X509Certificate2]$Certificate)

    $sha256 = [Security.Cryptography.SHA256]::Create()
    try {
        return $sha256.ComputeHash($Certificate.RawData)
    }
    finally {
        $sha256.Dispose()
    }
}

function Get-TrayCompatibilityState {
    param(
        [Parameter(Mandatory)]$CertificateState
    )

    $trayPath = Join-Path $installDirectory 'xucRunTray.exe'
    if (-not (Test-Path -LiteralPath $trayPath -PathType Leaf)) {
        return [pscustomobject]@{
            Kind = 'NotInstalled'
            TextKey = 'TrayNotInstalled'
            Arguments = @()
        }
    }

    $trayUninstallPath =
        'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\xucRun Tray'
    if (-not (Test-Path -LiteralPath $trayUninstallPath)) {
        return [pscustomobject]@{
            Kind = 'Incompatible'
            TextKey = 'TrayLegacyInstallation'
            Arguments = @()
        }
    }

    $registeredTrayVersion = [string](
        Get-Item -LiteralPath $trayUninstallPath).GetValue('DisplayVersion', '')
    $trayFileVersion = [string](
        Get-Item -LiteralPath $trayPath).VersionInfo.ProductVersion

    $trayFiles = @(
        $trayPath,
        (Join-Path $languageDirectory 'xucRunTray.de-DE.dll'),
        (Join-Path $languageDirectory 'xucRunTray.en-US.dll')
    )
    foreach ($path in $trayFiles) {
        if (-not (Test-Path -LiteralPath $path -PathType Leaf)) {
            return [pscustomobject]@{
                Kind = 'Incompatible'
                TextKey = 'TrayIncomplete'
                Arguments = @($path)
            }
        }
    }

    if ($CertificateState.Kind -ne 'Existing') {
        return [pscustomobject]@{
            Kind = 'Incompatible'
            TextKey = 'TraySignerUnavailable'
            Arguments = @()
        }
    }

    $expectedSigner = [Convert]::ToBase64String(
        (Get-CertificateSha256 -Certificate $CertificateState.Certificate))
    foreach ($path in $trayFiles) {
        $signature = Get-AuthenticodeSignature -LiteralPath $path
        if ($signature.Status -ne
            [Management.Automation.SignatureStatus]::Valid -or
            -not $signature.SignerCertificate) {
            return [pscustomobject]@{
                Kind = 'Incompatible'
                TextKey = 'TraySignatureInvalid'
                Arguments = @($path, [string]$signature.Status)
            }
        }
        $actualSigner = [Convert]::ToBase64String(
            (Get-CertificateSha256 -Certificate $signature.SignerCertificate))
        if ($actualSigner -ne $expectedSigner) {
            return [pscustomobject]@{
                Kind = 'Incompatible'
                TextKey = 'TraySignerMismatch'
                Arguments = @($path)
            }
        }
    }

    return [pscustomobject]@{
        Kind = 'Compatible'
        TextKey = 'TrayCompatible'
        Arguments = @($registeredTrayVersion)
    }
}

function Get-TrayCompatibilityStatusText {
    return Get-Text -Key $script:trayCompatibilityState.TextKey `
        -Arguments $script:trayCompatibilityState.Arguments
}

function Get-CertificateStatusText {
    $state = $script:certificateState
    if ($state.Kind -eq 'Existing') {
        $cultureName = if ($script:language -eq 'de') { 'de-DE' } else { 'en-US' }
        $culture = [Globalization.CultureInfo]::GetCultureInfo($cultureName)
        return Get-Text -Key CertificateExisting -Arguments @(
            $state.Certificate.NotBefore.ToString('d', $culture),
            $state.Certificate.NotAfter.ToString('d', $culture),
            $state.Certificate.Thumbprint)
    }
    return Get-Text -Key ("Certificate$($state.Kind)")
}

function Get-InstallationSuccessText {
    param(
        [Parameter(Mandatory)]
        [Security.Cryptography.X509Certificates.X509Certificate2]$Certificate,
        [Parameter(Mandatory)][bool]$Reused,
        [AllowNull()][string]$RuntimeAction,
        [Parameter(Mandatory)][bool]$TrayProtocolIncompatible
    )

    $cultureName = if ($script:language -eq 'de') { 'de-DE' } else { 'en-US' }
    $culture = [Globalization.CultureInfo]::GetCultureInfo($cultureName)
    $name = $Certificate.GetNameInfo(
        [Security.Cryptography.X509Certificates.X509NameType]::SimpleName, $false)
    $key = if ($Reused) {
        'InstallationSuccessExisting'
    } else {
        'InstallationSuccessNew'
    }
    $text = Get-Text -Key $key -Arguments @(
        $name,
        $Certificate.NotBefore.ToString('g', $culture),
        $Certificate.NotAfter.ToString('g', $culture),
        $Certificate.Thumbprint)
    if (-not [string]::IsNullOrWhiteSpace($RuntimeAction)) {
        $runtimeKey = if ($RuntimeAction -eq 'Updated') {
            'RuntimeUpdatedSuccess'
        }
        else {
            'RuntimeInstalledSuccess'
        }
        $text += "`r`n`r`n" + (Get-Text -Key $runtimeKey `
            -Arguments $script:vcRuntimeState.Version)
    }
    if ($TrayProtocolIncompatible) {
        $text += "`r`n`r`n" + (Get-Text -Key TrayProtocolIncompatible)
    }
    return $text
}

function Get-InstalledProductState {
    $uninstallPath =
        'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\xucRun'
    if (-not (Test-Path -LiteralPath $uninstallPath)) {
        return $null
    }

    $key = Get-Item -LiteralPath $uninstallPath
    $version = [string]$key.GetValue('DisplayVersion', '')
    if ([string]::IsNullOrWhiteSpace($version)) {
        return $null
    }

    # Pre-0.9.1.11 entries can lack some or all metadata read below.
    $installedAt = [DateTimeOffset]::MinValue
    $timestamp = [string]$key.GetValue('InstallTimestampUtc', '')
    if (-not [DateTimeOffset]::TryParse(
        $timestamp,
        [Globalization.CultureInfo]::InvariantCulture,
        [Globalization.DateTimeStyles]::RoundtripKind,
        [ref]$installedAt)) {
        $installLocation = [string]$key.GetValue('InstallLocation', '')
        $clientPath = if (
            [string]::IsNullOrWhiteSpace($installLocation)) {
            $null
        } else {
            Join-Path $installLocation 'xucRun.exe'
        }
        $installedAt = if (
            -not [string]::IsNullOrWhiteSpace($clientPath) -and
            (Test-Path -LiteralPath $clientPath -PathType Leaf)) {
            [DateTimeOffset](Get-Item -LiteralPath $clientPath).CreationTime
        } else {
            $null
        }
    }

    $powerShellDisplayName = [string]$key.GetValue(
        'PowerShellHostDisplayName', '')
    if ([string]::IsNullOrWhiteSpace($powerShellDisplayName)) {
        $powerShellPath = [string]$key.GetValue('PowerShellHostPath', '')
        if (-not [string]::IsNullOrWhiteSpace($powerShellPath) -and
            (Test-Path -LiteralPath $powerShellPath -PathType Leaf)) {
            $executableName = [IO.Path]::GetFileName($powerShellPath)
            if ($executableName -eq 'powershell.exe') {
                $powerShellDisplayName = 'Windows PowerShell 5.1'
            }
            elseif ($executableName -eq 'pwsh.exe') {
                $productVersion = (Get-Item -LiteralPath $powerShellPath).
                    VersionInfo.ProductVersion
                if ($productVersion -match '^\d+\.\d+(?:\.\d+){0,2}') {
                    $powerShellDisplayName = "PowerShell $($Matches[0])"
                }
            }
        }
    }

    return [pscustomobject]@{
        Version = $version
        InstalledAt = $installedAt
        PowerShellDisplayName = $powerShellDisplayName
    }
}

function Get-InstallNoticeText {
    if (-not $script:installedProductState) {
        return Get-Text -Key NewInstallNotice
    }

    $cultureName = if ($script:language -eq 'de') { 'de-DE' } else { 'en-US' }
    $culture = [Globalization.CultureInfo]::GetCultureInfo($cultureName)
    $installedAtText = if ($script:installedProductState.InstalledAt) {
        $script:installedProductState.InstalledAt.ToLocalTime().ToString(
            'g', $culture)
    } else {
        Get-Text -Key UnknownInstallTime
    }
    $noticeKey = if (
        [Version]$script:installedProductState.Version -eq
            [Version]$packageProductVersion) {
        'RepairNotice'
    } else {
        'UpdateNotice'
    }
    $powerShellDisplayName =
        $script:installedProductState.PowerShellDisplayName
    if ([string]::IsNullOrWhiteSpace($powerShellDisplayName)) {
        $powerShellDisplayName = Get-Text -Key UnknownInstallPowerShell
    }
    return Get-Text -Key $noticeKey -Arguments @(
        $script:installedProductState.Version,
        $installedAtText,
        $powerShellDisplayName)
}

function Set-Status {
    param([Parameter(Mandatory)][string]$Key, [object[]]$Arguments = @())
    $script:statusKey = $Key
    $script:statusArguments = $Arguments
    $statusLabel.Text = Get-Text -Key $Key -Arguments $Arguments
    [Windows.Forms.Application]::DoEvents()
}

function Get-VcRuntimeState {
    $runtimeKeys = @(
        'HKLM:\SOFTWARE\Microsoft\VisualStudio\14.0\VC\Runtimes\x64',
        'HKLM:\SOFTWARE\WOW6432Node\Microsoft\VisualStudio\14.0\VC\Runtimes\x64'
    )
    $detectedVersion = $null
    foreach ($key in $runtimeKeys) {
        $runtime = Get-ItemProperty -LiteralPath $key -ErrorAction SilentlyContinue
        if ($runtime -and $runtime.Installed -eq 1) {
            try {
                $version = [Version](
                    "$($runtime.Major).$($runtime.Minor).$($runtime.Bld).$($runtime.Rbld)")
                if (-not $detectedVersion -or $version -gt $detectedVersion) {
                    $detectedVersion = $version
                }
            }
            catch {
                continue
            }
        }
    }
    return [pscustomobject]@{
        Installed = $null -ne $detectedVersion
        Version = $detectedVersion
        MeetsMinimum = $null -ne $detectedVersion -and
            $detectedVersion -ge $MinimumVcRuntimeVersion
    }
}

function Get-VcRuntimeStatusText {
    if ($script:vcRuntimeState.MeetsMinimum) {
        return Get-Text -Key RuntimeCompatible -Arguments $script:vcRuntimeState.Version
    }
    if ($script:vcRuntimeState.Installed) {
        return Get-Text -Key RuntimeTooOld -Arguments $script:vcRuntimeState.Version
    }
    return Get-Text -Key RuntimeMissing
}

function Update-VcRuntimeDisplay {
    $runtimeStatus.Text = Get-VcRuntimeStatusText
    if ($form) {
        Update-SettingsLayout
    }
}

function Assert-MicrosoftRedistributable {
    param([Parameter(Mandatory)][string]$Path)
    $resolvedPath = (Resolve-Path -LiteralPath $Path).ProviderPath
    $signature = Get-AuthenticodeSignature -LiteralPath $resolvedPath
    if ($signature.Status -ne [Management.Automation.SignatureStatus]::Valid -or
        -not $signature.SignerCertificate -or
        $signature.SignerCertificate.Subject -notmatch '(^|, )O=Microsoft Corporation(,|$)') {
        throw (Get-Text -Key InvalidMicrosoftSignature)
    }
    $versionInfo = (Get-Item -LiteralPath $resolvedPath).VersionInfo
    if ($versionInfo.OriginalFilename -ine 'VC_redist.x64.exe') {
        throw (Get-Text -Key InvalidRedistributableFile)
    }
    $versionMatch = [regex]::Match(
        [string]$versionInfo.ProductVersion,
        '(?<!\d)\d+\.\d+\.\d+\.\d+(?!\d)')
    if (-not $versionMatch.Success) {
        throw (Get-Text -Key UnreadableRedistributableVersion)
    }
    $redistributableVersion = [Version]$versionMatch.Value
    if ($redistributableVersion -lt $MinimumVcRuntimeVersion) {
        throw (Get-Text -Key InvalidRedistributableVersion -Arguments @(
            $redistributableVersion,
            $MinimumVcRuntimeVersion))
    }
    return $resolvedPath
}

function Assert-NotReparsePoint {
    param([Parameter(Mandatory)][string]$Path)

    if (Test-Path -LiteralPath $Path) {
        $item = Get-Item -LiteralPath $Path -Force
        if (($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) {
            throw "Installer paths must not be reparse points: $Path"
        }
    }
}

function Confirm-VcRuntime {
    param([switch]$Silent)

    if (-not $Silent) {
        Set-Status -Key StatusCheckingRuntime
    }
    $script:vcRuntimeState = Get-VcRuntimeState
    if (-not $Silent) {
        Update-VcRuntimeDisplay
    }
    if ($script:vcRuntimeState.MeetsMinimum) {
        return
    }
    $runtimeWasInstalled = $script:vcRuntimeState.Installed
    $promptKey = if ($script:vcRuntimeState.Installed) {
        'RuntimeUpdatePrompt'
    }
    else {
        'RuntimeInstallPrompt'
    }
    $titleKey = if ($script:vcRuntimeState.Installed) {
        'RuntimeUpdateTitle'
    }
    else {
        'RuntimeMissingTitle'
    }
    $choice = if ($Silent) {
        'Yes'
    }
    else {
        [Windows.Forms.MessageBox]::Show(
            (Get-Text -Key $promptKey -Arguments $MinimumVcRuntimeVersion),
            (Get-Text -Key $titleKey), 'YesNoCancel', 'Warning')
    }
    if ($choice -eq 'Cancel') {
        throw (Get-Text -Key RuntimeMissingTitle)
    }
    $redistributableStaging = $null
    try {
        if ($choice -eq 'Yes') {
            $redistributablePath = Join-Path $PackageDirectory 'vc_redist.x64.exe'
            try {
                Invoke-WebRequest -Uri $vcRuntimeDownloadUri `
                    -OutFile $redistributablePath -UseBasicParsing
            }
            catch {
                throw (Get-Text -Key RuntimeDownloadFailed `
                    -Arguments $_.Exception.Message)
            }
        }
        else {
            $dialog = [Windows.Forms.OpenFileDialog]::new()
            $dialog.Title = Get-Text -Key RuntimeDialogTitle
            $dialog.Filter = Get-Text -Key RuntimeDialogFilter
            $dialog.FileName = 'vc_redist.x64.exe'
            if ($dialog.ShowDialog() -ne 'OK') {
                throw (Get-Text -Key RuntimeNotSelected)
            }
            Assert-NotReparsePoint -Path $dialog.FileName
            Assert-NotReparsePoint -Path $PackageDirectory
            $redistributableStaging = Join-Path $PackageDirectory (
                '.vc-runtime-' + [Guid]::NewGuid().ToString('N'))
            New-Item -ItemType Directory -Path $redistributableStaging |
                Out-Null
            Assert-NotReparsePoint -Path $redistributableStaging
            $redistributablePath =
                Join-Path $redistributableStaging 'vc_redist.x64.exe'
            Copy-Item -LiteralPath $dialog.FileName `
                -Destination $redistributablePath
            Assert-NotReparsePoint -Path $redistributablePath
        }
        $redistributablePath =
            Assert-MicrosoftRedistributable -Path $redistributablePath
        if (-not $Silent) {
            Set-Status -Key StatusInstallingRuntime
        }
        $process = Start-Process -FilePath $redistributablePath `
            -ArgumentList '/install', '/quiet', '/norestart' -Wait -PassThru
        $script:vcRuntimeState = Get-VcRuntimeState
        if (-not $Silent) {
            Update-VcRuntimeDisplay
        }
        if ($process.ExitCode -notin @(0, 3010) -and
            -not $script:vcRuntimeState.MeetsMinimum) {
            throw (Get-Text -Key RuntimeInstallFailed -Arguments $process.ExitCode)
        }
        if (-not $script:vcRuntimeState.MeetsMinimum) {
            if ($script:vcRuntimeState.Installed) {
                throw (Get-Text -Key RuntimeTooOldAfterInstall -Arguments @(
                    $script:vcRuntimeState.Version,
                    $MinimumVcRuntimeVersion))
            }
            throw (Get-Text -Key RuntimeMissingAfterInstall)
        }
        $script:vcRuntimeAction = if ($runtimeWasInstalled) {
            'Updated'
        }
        else {
            'Installed'
        }
        if ($process.ExitCode -eq 3010) {
            $script:restartRequired = $true
            if (-not $Silent) {
                [Windows.Forms.MessageBox]::Show(
                    (Get-Text -Key RuntimeRestartMessage),
                    (Get-Text -Key RuntimeRestartTitle),
                    'OK', 'Warning') | Out-Null
            }
        }
    }
    finally {
        if ($redistributableStaging) {
            Remove-Item -LiteralPath $redistributableStaging -Recurse -Force `
                -ErrorAction SilentlyContinue
        }
    }
}

function Read-ChildProcessOutput {
    param([Parameter(Mandatory)][string]$Path)

    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) {
        return ''
    }
    # A hidden child console writes redirected text in the system OEM code page,
    # and PowerShell 7 adds ANSI color sequences to its error output.
    $encoding = try {
        [Text.Encoding]::GetEncoding([int](Get-ItemProperty -LiteralPath `
            'HKLM:\SYSTEM\CurrentControlSet\Control\Nls\CodePage').OEMCP)
    }
    catch {
        [Console]::OutputEncoding
    }
    $text = $encoding.GetString([IO.File]::ReadAllBytes($Path))
    return [regex]::Replace($text, "$([char]27)\[[0-?]*[ -/]*[@-~]", '')
}

function Invoke-HiddenPowerShell {
    param([Parameter(Mandatory)][string[]]$Arguments)
    $id = [Guid]::NewGuid().ToString('N')
    $logDirectory = [IO.Path]::GetTempPath()
    $standardOutputPath =
        Join-Path $logDirectory "xucRun-Installer-$id.stdout.log"
    $standardErrorPath =
        Join-Path $logDirectory "xucRun-Installer-$id.stderr.log"
    try {
        $process = Start-Process -FilePath $powerShellPath -ArgumentList $Arguments `
            -WindowStyle Hidden -RedirectStandardOutput $standardOutputPath `
            -RedirectStandardError $standardErrorPath -Wait -PassThru
        $details = @(
            Read-ChildProcessOutput -Path $standardErrorPath
            Read-ChildProcessOutput -Path $standardOutputPath
        ) | Where-Object { -not [string]::IsNullOrWhiteSpace($_) }
        return [pscustomobject]@{
            ExitCode = $process.ExitCode
            Details = ($details -join "`r`n").Trim()
        }
    }
    finally {
        Remove-Item -LiteralPath $standardOutputPath, $standardErrorPath `
            -Force -ErrorAction SilentlyContinue
    }
}

function Get-ProcessFailure {
    param([Parameter(Mandatory)][string]$Heading, [Parameter(Mandatory)]$Result)
    $message = Get-Text -Key ProcessFailed -Arguments $Heading, $Result.ExitCode
    if (-not [string]::IsNullOrWhiteSpace($Result.Details)) {
        $details = $Result.Details
        if ($details.Length -gt 5000) {
            $details = $details.Substring(0, 5000) + "`r`n..."
        }
        $message += "`r`n`r`n$details"
    }
    return $message
}

function Invoke-SilentInstallation {
    $certificateState = Get-LocalCertificateState
    if ($certificateState.Kind -eq 'Ambiguous') {
        throw 'Multiple valid local xucRun signing certificates were found.'
    }
    $trayState = Get-TrayCompatibilityState -CertificateState $certificateState
    if ($trayState.Kind -eq 'Incompatible') {
        throw (Get-Text -Key $trayState.TextKey -Arguments $trayState.Arguments)
    }

    $script:restartRequired = $false
    Confirm-VcRuntime -Silent
    $signScript =
        Join-Path $PackageDirectory 'UserCodeSigning\Sign-xucRunPackage.ps1'
    $signResult = Invoke-HiddenPowerShell -Arguments @(
        '-NoProfile', '-ExecutionPolicy', 'Bypass', '-File',
        ('"' + $signScript + '"'), '-PackageDirectory',
        ('"' + $PackageDirectory + '"'))
    if ($signResult.ExitCode -ne 0) {
        throw (Get-ProcessFailure -Heading 'Local signing failed' `
            -Result $signResult)
    }

    $machineInstaller = Join-Path $PackageDirectory 'Install-xucRun.ps1'
    $installResult = Invoke-HiddenPowerShell -Arguments @(
        '-NoProfile', '-ExecutionPolicy', 'Bypass', '-File',
        ('"' + $machineInstaller + '"'), '-PackageDirectory',
        ('"' + $PackageDirectory + '"'), '-Language', 'auto',
        '-AddToSystemPath')
    if ($installResult.ExitCode -ne 0) {
        throw (Get-ProcessFailure -Heading 'Installation failed' `
            -Result $installResult)
    }
    if (-not [string]::IsNullOrWhiteSpace($installResult.Details)) {
        Write-Output $installResult.Details
    }
    if ($script:restartRequired) {
        exit 3010
    }
}

if ($Silent) {
    Invoke-SilentInstallation
    exit 0
}

$script:certificateState = Get-LocalCertificateState
$script:installedProductState = Get-InstalledProductState
$script:vcRuntimeState = Get-VcRuntimeState
$powerShellHosts = @(Get-SupportedPowerShellHosts -Candidate $PowerShellPath)
$selectedPowerShell = $powerShellHosts[0]
$packageClientPath = Join-Path $PackageDirectory 'xucRun.exe'
$packageProductVersion = [string](
    Get-Item -LiteralPath $packageClientPath).VersionInfo.ProductVersion
if ([string]::IsNullOrWhiteSpace($packageProductVersion)) {
    throw "The Core package version could not be determined: $packageClientPath"
}
$script:trayCompatibilityState = Get-TrayCompatibilityState `
    -CertificateState $script:certificateState
$packageApprovalPath = Join-Path $PackageDirectory 'xucRunApproval.exe'
$windowIcon = [Drawing.Icon]::ExtractAssociatedIcon($packageApprovalPath)
if (-not $windowIcon) {
    throw "The xucRun approval icon could not be loaded: $packageApprovalPath"
}
$logoIcon = [Drawing.Icon]::ExtractAssociatedIcon($packageClientPath)
if (-not $logoIcon) {
    $windowIcon.Dispose()
    throw "The xucRun application icon could not be loaded: $packageClientPath"
}
$form = [Windows.Forms.Form]::new()
$form.ClientSize = [Drawing.Size]::new(620, 545)
$form.FormBorderStyle = 'FixedDialog'
$form.MaximizeBox = $false
$form.MinimizeBox = $false
$form.StartPosition = 'CenterScreen'
$form.Icon = $windowIcon

$logo = [Windows.Forms.PictureBox]::new()
$logo.Image = $logoIcon.ToBitmap()
$logo.Location = [Drawing.Point]::new(542, 18)
$logo.Size = [Drawing.Size]::new(48, 48)
$logo.SizeMode = 'Zoom'
$form.Controls.Add($logo)

$heading = [Windows.Forms.Label]::new()
$heading.Font = [Drawing.Font]::new('Segoe UI', 17, [Drawing.FontStyle]::Bold)
$heading.Location = [Drawing.Point]::new(28, 20)
$heading.Size = [Drawing.Size]::new(500, 38)
$form.Controls.Add($heading)

$description = [Windows.Forms.Label]::new()
$description.AutoSize = $true
$description.Location = [Drawing.Point]::new(30, 62)
$description.MaximumSize = [Drawing.Size]::new(490, 0)
$form.Controls.Add($description)

$tabs = [Windows.Forms.TabControl]::new()
$tabs.Location = [Drawing.Point]::new(28, 100)
$tabs.Size = [Drawing.Size]::new(562, 500)
$form.Controls.Add($tabs)
$settingsTab = [Windows.Forms.TabPage]::new()
$detailsTab = [Windows.Forms.TabPage]::new()
$securityTab = [Windows.Forms.TabPage]::new()
$licenseTab = [Windows.Forms.TabPage]::new()
$tabs.TabPages.AddRange(@($settingsTab, $detailsTab, $securityTab, $licenseTab))

$languageLabel = [Windows.Forms.Label]::new()
$languageLabel.Location = [Drawing.Point]::new(14, 18)
$languageLabel.Size = [Drawing.Size]::new(180, 24)
$settingsTab.Controls.Add($languageLabel)
$languageCombo = [Windows.Forms.ComboBox]::new()
$languageCombo.DropDownStyle = 'DropDownList'
$languageCombo.Location = [Drawing.Point]::new(210, 15)
$languageCombo.Size = [Drawing.Size]::new(326, 24)
[void]$languageCombo.Items.Add((Get-Text -Key LanguageAutomatic))
[void]$languageCombo.Items.Add((Get-Text -Key LanguageGerman))
[void]$languageCombo.Items.Add((Get-Text -Key LanguageEnglish))
$languageCombo.SelectedIndex = 0
$settingsTab.Controls.Add($languageCombo)

$languageHint = [Windows.Forms.Label]::new()
$languageHint.AutoSize = $true
$languageHint.Location = [Drawing.Point]::new(14, 45)
$languageHint.MaximumSize = [Drawing.Size]::new(522, 0)
$settingsTab.Controls.Add($languageHint)

$powerShellLabel = [Windows.Forms.Label]::new()
$powerShellLabel.Size = [Drawing.Size]::new(180, 24)
$settingsTab.Controls.Add($powerShellLabel)
$powerShellValue = [Windows.Forms.Label]::new()
$powerShellValue.AutoEllipsis = $true
$powerShellValue.Size = [Drawing.Size]::new(326, 36)
$powerShellValue.Text = $selectedPowerShell.DisplayName
$settingsTab.Controls.Add($powerShellValue)
$powerShellHint = [Windows.Forms.Label]::new()
$powerShellHint.AutoSize = $true
$powerShellHint.MaximumSize = [Drawing.Size]::new(522, 0)
$settingsTab.Controls.Add($powerShellHint)

$pathCheck = [Windows.Forms.CheckBox]::new()
$pathCheck.AutoSize = $true
$pathCheck.Location = [Drawing.Point]::new(14, 68)
$pathCheck.MaximumSize = [Drawing.Size]::new(522, 0)
$pathCheck.Checked = $true
$settingsTab.Controls.Add($pathCheck)

$runtimeStatus = [Windows.Forms.Label]::new()
$runtimeStatus.AutoSize = $true
$runtimeStatus.Location = [Drawing.Point]::new(14, 102)
$runtimeStatus.MaximumSize = [Drawing.Size]::new(522, 0)
$settingsTab.Controls.Add($runtimeStatus)

$uacGroup = [Windows.Forms.GroupBox]::new()
$uacGroup.Location = [Drawing.Point]::new(14, 132)
$uacGroup.Size = [Drawing.Size]::new(522, 100)
$settingsTab.Controls.Add($uacGroup)
$uacStatus = [Windows.Forms.Label]::new()
$uacStatus.AutoSize = $true
$uacStatus.Location = [Drawing.Point]::new(18, 24)
$uacStatus.MaximumSize = [Drawing.Size]::new(486, 0)
$uacGroup.Controls.Add($uacStatus)
$builtInAdministratorApprovalStatus = [Windows.Forms.Label]::new()
$builtInAdministratorApprovalStatus.AutoSize = $true
$builtInAdministratorApprovalStatus.Location = [Drawing.Point]::new(18, 46)
$builtInAdministratorApprovalStatus.MaximumSize = [Drawing.Size]::new(486, 0)
$uacGroup.Controls.Add($builtInAdministratorApprovalStatus)
$uacDocumentationLink = [Windows.Forms.LinkLabel]::new()
$uacDocumentationLink.AutoSize = $true
$uacDocumentationLink.Location = [Drawing.Point]::new(18, 68)
$uacDocumentationLink.MaximumSize = [Drawing.Size]::new(486, 0)
$uacGroup.Controls.Add($uacDocumentationLink)

$certificateGroup = [Windows.Forms.GroupBox]::new()
$certificateGroup.Location = [Drawing.Point]::new(14, 242)
$certificateGroup.Size = [Drawing.Size]::new(522, 116)
$settingsTab.Controls.Add($certificateGroup)
$localCertificate = [Windows.Forms.Label]::new()
$localCertificate.AutoSize = $true
$localCertificate.Location = [Drawing.Point]::new(18, 24)
$localCertificate.MaximumSize = [Drawing.Size]::new(486, 0)
$certificateGroup.Controls.Add($localCertificate)
$certificateWarning = [Windows.Forms.Label]::new()
$certificateWarning.AutoSize = $true
$certificateWarning.Location = [Drawing.Point]::new(18, 76)
$certificateWarning.MaximumSize = [Drawing.Size]::new(486, 0)
$certificateGroup.Controls.Add($certificateWarning)

$updateNotice = [Windows.Forms.Label]::new()
$updateNotice.AutoSize = $true
$updateNotice.Location = [Drawing.Point]::new(14, 228)
$updateNotice.MaximumSize = [Drawing.Size]::new(522, 0)
$settingsTab.Controls.Add($updateNotice)

$trayCompatibility = [Windows.Forms.Label]::new()
$trayCompatibility.AutoSize = $true
$trayCompatibility.Location = [Drawing.Point]::new(14, 274)
$trayCompatibility.MaximumSize = [Drawing.Size]::new(522, 0)
$settingsTab.Controls.Add($trayCompatibility)

$details = [Windows.Forms.TextBox]::new()
$details.Location = [Drawing.Point]::new(10, 12)
$details.Size = [Drawing.Size]::new(534, 244)
$details.Multiline = $true
$details.ReadOnly = $true
$details.ScrollBars = 'Vertical'
$details.BackColor = [Drawing.SystemColors]::Window
$detailsTab.Controls.Add($details)

$securityDetails = [Windows.Forms.TextBox]::new()
$securityDetails.Location = [Drawing.Point]::new(10, 12)
$securityDetails.Size = [Drawing.Size]::new(522, 190)
$securityDetails.Multiline = $true
$securityDetails.ReadOnly = $true
$securityDetails.ScrollBars = 'Vertical'
$securityDetails.BackColor = [Drawing.SystemColors]::Window
$securityTab.Controls.Add($securityDetails)
$readmeLink = [Windows.Forms.LinkLabel]::new()
$readmeLink.AutoSize = $true
$readmeLink.Location = [Drawing.Point]::new(10, 100)
$securityTab.Controls.Add($readmeLink)
$licenseIntroduction = [Windows.Forms.Label]::new()
$licenseIntroduction.AutoSize = $true
$licenseIntroduction.Location = [Drawing.Point]::new(10, 12)
$licenseIntroduction.MaximumSize = [Drawing.Size]::new(522, 0)
$licenseTab.Controls.Add($licenseIntroduction)
$licenseDetails = [Windows.Forms.TextBox]::new()
$licenseDetails.Location = [Drawing.Point]::new(10, 12)
$licenseDetails.Size = [Drawing.Size]::new(522, 244)
$licenseDetails.Multiline = $true
$licenseDetails.ReadOnly = $true
$licenseDetails.ScrollBars = 'Vertical'
$licenseDetails.BackColor = [Drawing.SystemColors]::Window
$licenseDetails.Text = (($licenseText + "`n`nNOTICE`n`n" + $noticeText) `
    -replace "`r?`n", "`r`n")
$licenseTab.Controls.Add($licenseDetails)

$acknowledgment = [Windows.Forms.CheckBox]::new()
$acknowledgment.AutoSize = $true
$acknowledgment.Location = [Drawing.Point]::new(28, 420)
$acknowledgment.MaximumSize = [Drawing.Size]::new(562, 0)
$acknowledgment.Checked = $false
$form.Controls.Add($acknowledgment)

$statusLabel = [Windows.Forms.Label]::new()
$statusLabel.Location = [Drawing.Point]::new(28, 432)
$statusLabel.Size = [Drawing.Size]::new(562, 18)
$form.Controls.Add($statusLabel)
$progress = [Windows.Forms.ProgressBar]::new()
$progress.Location = [Drawing.Point]::new(28, 454)
$progress.Size = [Drawing.Size]::new(562, 18)
$progress.Style = 'Marquee'
$progress.Visible = $false
$form.Controls.Add($progress)
$installButton = [Windows.Forms.Button]::new()
$installButton.Location = [Drawing.Point]::new(378, 495)
$installButton.Size = [Drawing.Size]::new(102, 34)
$installButton.Enabled = $false
$form.AcceptButton = $installButton
$form.Controls.Add($installButton)
$cancelButton = [Windows.Forms.Button]::new()
$cancelButton.Location = [Drawing.Point]::new(488, 495)
$cancelButton.Size = [Drawing.Size]::new(102, 34)
$cancelButton.DialogResult = 'Cancel'
$form.CancelButton = $cancelButton
$form.Controls.Add($cancelButton)

function Update-SettingsLayout {
    $tabs.Top = [Math]::Max(100, $description.Bottom + 8)
    $powerShellLabel.Location =
        [Drawing.Point]::new(14, $languageHint.Bottom + 8)
    $powerShellValue.Location =
        [Drawing.Point]::new(210, $powerShellLabel.Top - 3)
    $powerShellHint.Location = [Drawing.Point]::new(
        14, [Math]::Max($powerShellLabel.Bottom, $powerShellValue.Bottom) + 6)
    $pathCheck.Top = $powerShellHint.Bottom + 8
    $runtimeStatus.Top = $pathCheck.Bottom + 8
    $uacGroup.Top = $runtimeStatus.Bottom + 10
    $builtInAdministratorApprovalStatus.Top = $uacStatus.Bottom + 6
    $uacDocumentationLink.Top = $builtInAdministratorApprovalStatus.Bottom + 6
    $uacGroup.Height = if ([bool]$uacDocumentationLink.Tag) {
        $uacDocumentationLink.Bottom + 12
    }
    else {
        $builtInAdministratorApprovalStatus.Bottom + 12
    }
    $certificateGroup.Top = $uacGroup.Bottom + 10
    $certificateWarning.Top = $localCertificate.Bottom + 10
    $certificateGroup.Height = $certificateWarning.Bottom + 12
    $updateNotice.Top = $certificateGroup.Bottom + 10
    $trayCompatibility.Top = $updateNotice.Bottom + 10

    $tabs.Height = $trayCompatibility.Bottom + 38
    $details.Height = $tabs.Height - 56
    $securityDetails.Height = $tabs.Height - 85
    $readmeLink.Top = $securityDetails.Bottom + 8
    $licenseDetails.Top = $licenseIntroduction.Bottom + 10
    $licenseDetails.Height = $tabs.Height - $licenseDetails.Top - 44
    $acknowledgment.Top = $tabs.Bottom + 12
    $statusLabel.Top = $acknowledgment.Bottom + 12
    $progress.Top = $statusLabel.Bottom + 4
    $installButton.Top = $progress.Bottom + 24
    $cancelButton.Top = $installButton.Top
    $form.ClientSize = [Drawing.Size]::new(
        620, $installButton.Bottom + 16)
}

function Update-Language {
    $form.Text = Get-Text -Key WindowTitle
    $heading.Text = Get-Text -Key Heading
    $description.Text = Get-Text -Key Description -Arguments @($installDirectory)
    $settingsTab.Text = Get-Text -Key SettingsTab
    $detailsTab.Text = Get-Text -Key DetailsTab
    $securityTab.Text = Get-Text -Key SecurityTab
    $licenseTab.Text = Get-Text -Key LicenseTab
    $licenseIntroduction.Text = Get-Text -Key LicenseIntroduction
    $languageLabel.Text = Get-Text -Key LanguageLabel
    $languageCombo.Items[0] = Get-Text -Key LanguageAutomatic
    $languageCombo.Items[1] = Get-Text -Key LanguageGerman
    $languageCombo.Items[2] = Get-Text -Key LanguageEnglish
    $languageHint.Text = Get-Text -Key LanguageHint
    $powerShellLabel.Text = Get-Text -Key PowerShellLabel
    $powerShellHint.Text = Get-Text -Key PowerShellHint
    $pathCheck.Text = Get-Text -Key PathCheck -Arguments @($installDirectory)
    $runtimeStatus.Text = Get-VcRuntimeStatusText
    $uacGroup.Text = Get-Text -Key UacGroup
    $uacStatus.Text = switch ($script:uacPolicyState.Uac) {
        'Enabled' { Get-Text -Key UacEnabled }
        'Disabled' { Get-Text -Key UacDisabled }
        default {
            Get-Text -Key UacUnavailable `
                -Arguments @($script:uacPolicyState.UacError)
        }
    }
    $uacStatus.ForeColor = if ($script:uacPolicyState.Uac -eq 'Enabled') {
        [Drawing.SystemColors]::ControlText
    }
    else {
        [Drawing.Color]::Firebrick
    }
    $builtInAdministratorApprovalStatus.Text = switch (
        $script:uacPolicyState.BuiltInAdministratorApproval) {
        'Enabled' { Get-Text -Key BuiltInAdministratorApprovalEnabled }
        'Disabled' { Get-Text -Key BuiltInAdministratorApprovalDisabled }
        default {
            Get-Text -Key BuiltInAdministratorApprovalUnavailable `
                -Arguments @(
                    $script:uacPolicyState.BuiltInAdministratorApprovalError)
        }
    }
    $uacDocumentationLink.Text = Get-Text -Key UacDocumentationLink
    $uacDocumentationLink.Tag = (
        $script:uacPolicyState.Uac -ne 'Enabled' -or
        $script:uacPolicyState.BuiltInAdministratorApproval -ne 'Enabled')
    $uacDocumentationLink.Visible = [bool]$uacDocumentationLink.Tag
    $certificateGroup.Text = Get-Text -Key CertificateGroup
    $localCertificate.Text = Get-CertificateStatusText
    $certificateWarning.Text = Get-Text -Key CertificateWarning
    $updateNotice.Text = Get-InstallNoticeText
    $trayCompatibility.Text = Get-TrayCompatibilityStatusText
    $details.Text = (Get-Text -Key Details -Arguments @(
        $programDataDirectory, $installDirectory, $installerLogDirectory,
        $MinimumVcRuntimeVersion)).Trim()
    $securityDetails.Text = ((Get-Text -Key SecurityNotice).Trim() `
        -replace "`r?`n", "`r`n")
    $readmeLink.Text = Get-Text -Key ReadmeLink
    $acknowledgment.Text = Get-Text -Key Acknowledgment
    $statusLabel.Text = Get-Text -Key $script:statusKey `
        -Arguments $script:statusArguments
    $installButton.Text = Get-Text -Key InstallButton
    $cancelButton.Text = Get-Text -Key CancelButton
    Update-SettingsLayout
}

function Update-InstallAvailability {
    $installButton.Enabled = $acknowledgment.Checked -and
        $script:certificateState.Kind -ne 'Ambiguous' -and
        $script:trayCompatibilityState.Kind -ne 'Incompatible' -and
        -not $script:installInProgress
}

function Open-DocumentationUrl {
    param([Parameter(Mandatory)][string]$Url)

    try {
        $shell = New-Object -ComObject Shell.Application
        $desktopHandle = 0
        $desktop = $shell.Windows().FindWindowSW(0, 0, 8, [ref]$desktopHandle, 1)
        if ($null -eq $desktop) {
            throw 'The Windows desktop shell is unavailable.'
        }
        $desktop.Document.Application.ShellExecute($Url, '', '', 'open', 1)
    }
    catch {
        [Windows.Forms.MessageBox]::Show(
            ((Get-Text -Key DocumentationOpenFailed) + "`r`n`r`n" + $Url +
                "`r`n`r`n" + $_.Exception.Message),
            (Get-Text -Key WindowTitle), 'OK', 'Error') | Out-Null
    }
}

$acknowledgment.Add_CheckedChanged({ Update-InstallAvailability })
$readmeLink.Add_LinkClicked({
    Open-DocumentationUrl -Url (Get-Text -Key ReadmeUrl)
})
$uacDocumentationLink.Add_LinkClicked({
    Open-DocumentationUrl -Url (Get-Text -Key UacDocumentationUrl)
})

$languageCombo.Add_SelectedIndexChanged({
    Set-SelectedLanguage -SelectedLanguage @('auto', 'de', 'en')[
        $languageCombo.SelectedIndex]
    Update-Language
})

$installButton.Add_Click({
    $script:installInProgress = $true
    Update-InstallAvailability
    $acknowledgment.Enabled = $false
    $cancelButton.Enabled = $false
    $progress.Visible = $true
    $form.UseWaitCursor = $true
    [Windows.Forms.Application]::DoEvents()
    try {
        $reusedCertificate = $script:certificateState.Kind -eq 'Existing'
        $script:vcRuntimeAction = $null
        Confirm-VcRuntime
        Set-Status -Key StatusSigning
        $signScript =
            Join-Path $PackageDirectory 'UserCodeSigning\Sign-xucRunPackage.ps1'
        $signResult = Invoke-HiddenPowerShell -Arguments @(
            '-NoProfile', '-ExecutionPolicy', 'Bypass', '-File',
            ('"' + $signScript + '"'), '-PackageDirectory',
            ('"' + $PackageDirectory + '"'))
        if ($signResult.ExitCode -ne 0) {
            throw (Get-ProcessFailure -Heading (
                Get-Text -Key LocalSigningFailed) -Result $signResult)
        }
        $script:certificateState = Get-LocalCertificateState
        if ($script:certificateState.Kind -ne 'Existing') {
            throw (Get-Text -Key LocalSigningFailed)
        }

        $machineInstaller = Join-Path $PackageDirectory 'Install-xucRun.ps1'
        $arguments = @(
            '-NoProfile', '-ExecutionPolicy', 'Bypass', '-File',
            ('"' + $machineInstaller + '"'), '-PackageDirectory',
            ('"' + $PackageDirectory + '"'), '-Language', $script:selectedLanguage)
        if ($pathCheck.Checked) {
            $arguments += '-AddToSystemPath'
        }
        Set-Status -Key StatusInstalling
        $installResult = Invoke-HiddenPowerShell -Arguments $arguments
        if ($installResult.ExitCode -ne 0) {
            throw (Get-ProcessFailure -Heading (
                Get-Text -Key InstallationFailed) -Result $installResult)
        }
        $trayProtocolIncompatible = $installResult.Details -match
            '(?m)^XUCRUN_TRAY_PROTOCOL_COMPATIBILITY=Incompatible\s*$'

        Set-Status -Key StatusSuccess
        [Windows.Forms.MessageBox]::Show(
            (Get-InstallationSuccessText `
                -Certificate $script:certificateState.Certificate `
                -Reused $reusedCertificate `
                -RuntimeAction $script:vcRuntimeAction `
                -TrayProtocolIncompatible $trayProtocolIncompatible),
            (Get-Text -Key WindowTitle), 'OK', 'Information') | Out-Null
        $form.DialogResult = 'OK'
        $form.Close()
    }
    catch {
        Set-Status -Key StatusFailed
        [Windows.Forms.MessageBox]::Show(
            $_.Exception.Message, (Get-Text -Key WindowTitle),
            'OK', 'Error') | Out-Null
        $script:installInProgress = $false
        $acknowledgment.Enabled = $true
        Update-InstallAvailability
        $cancelButton.Enabled = $true
        $progress.Visible = $false
        $form.UseWaitCursor = $false
    }
})

Update-Language
$result = try {
    $form.ShowDialog()
}
finally {
    $logo.Image.Dispose()
    $logoIcon.Dispose()
    $windowIcon.Dispose()
    $form.Dispose()
}
if ($result -eq 'OK') {
    exit 0
}
exit 1223
