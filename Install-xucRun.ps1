<#
.SYNOPSIS
Installs, updates, or uninstalls xucRun on the local Windows computer.

.DESCRIPTION
In install mode, validates that every required executable and script has a valid,
trusted Authenticode signature from one common signer. Before anything is
copied, it prepares the broker data directory ProgramData\xucRun: a missing
directory is created together with an access control list for administrators
and SYSTEM only, and an existing one is accepted only if neither it nor any
directory below it is a reparse point or owned by an account other than
administrators or SYSTEM; otherwise installation stops without changes. It
then copies the
package into a staging directory that is created together with an access
control list for administrators and SYSTEM only, rechecks the staged copies
against the package signer, and records their SHA-256 hashes. The unsigned
LICENSE and NOTICE are staged and hash-checked separately and installed as
Licenses\LICENSE-xucRun.txt and Licenses\NOTICE-xucRun.txt. Legacy copies in
the installation root are removed after the new copies are verified. The staged files
are installed under Program Files, compared with the recorded hashes, and
verified once more against the package signer before the broker service and
authorization policy are configured. An installed Tray is retained when its
files and signer are valid. Its recorded broker protocol is compared with the
incoming broker protocol; legacy installations derive that value from the
previous exact-version contract. A mismatch is reported but does not block the
Core update, because the broker rejects the incompatible Tray until a matching
Tray package is installed. Finally the script writes the selected
language and registers uninstall metadata including an interactive and a
quiet uninstall command and the contract version
required by local development refreshes. Existing service state is preserved
during an update. In uninstall
mode, the script first requests administrator privileges through the Windows
elevation prompt when it was started without them. It then verifies the
installed broker and managed signer, optionally
asks for confirmation, purges broker data through the service, removes files,
registration and any installer-added PATH entry, and removes the managed local
certificate from the relevant machine stores. A registered xucRun Tray is
uninstalled first: after the confirmation, which then names xucRun Tray as
well, the script runs the installed Tray machine installer with -Uninstall
-NoSuccessDialog in the same PowerShell host. It does so only if that
installer registers an unattended uninstall command and carries a valid
signature from the managed signer. If the Tray removal fails or leaves the
Tray program file or its uninstall entry behind, the uninstall stops before
any xucRun component or stored data is removed.

.PARAMETER PackageDirectory
Specifies the signed package directory for installation. The default is the
directory containing this script. The resolved path and its existing ancestors
must not contain reparse points. This parameter belongs only to the Install
parameter set.

.PARAMETER Language
Selects the installed program language. Allowed values are auto, de, and en.
When omitted, auto is selected so that each user follows their Windows display
language. The selected value is written literally. This parameter belongs only
to the Install parameter set.

.PARAMETER AddToSystemPath
Adds the xucRun installation directory to the system PATH during installation.
If omitted, an installer-managed existing entry is removed during an update.
This switch belongs only to the Install parameter set.

.PARAMETER Uninstall
Selects the mandatory Uninstall parameter set and removes an existing xucRun
installation instead of installing a package.

.PARAMETER NoSuccessDialog
Suppresses uninstall confirmation and success or failure dialogs. This is
intended for unattended removal and belongs only to the Uninstall parameter
set; failures still terminate, are written to the caller, and are recorded in
the diagnostic log when possible. A registered xucRun Tray is then uninstalled
without a confirmation as well.

.PARAMETER NoElevation
Fails instead of requesting administrator privileges when uninstallation is
started without them. Without this switch, such a run starts the same
PowerShell host and this script again through the Windows elevation prompt,
waits for it, and returns its exit code; that elevated run receives this
switch. It belongs only to the Uninstall parameter set.

.EXAMPLE
.\Install-xucRun.ps1 -PackageDirectory . -Language en -AddToSystemPath

Installs the signed package from the current directory, selects English, and
registers the installation directory in the system PATH.

.EXAMPLE
& 'C:\Program Files\xucRun\Install-xucRun.ps1' -Uninstall

Verifies the installed product, asks for confirmation, and uninstalls xucRun.

.NOTES
Requires 64-bit Windows PowerShell 5.1 or a stable 64-bit PowerShell
installation from version 7 onward that is available to all users, elevation, Windows service and registry
facilities, and a complete package whose required files are validly signed by
the same trusted certificate. A PowerShell package installed from the
Microsoft Store for a single account is rejected. The uninstall entry uses the PowerShell host
selected during installation. Installation changes Program Files, HKLM,
machine PATH when requested, service configuration, and a temporary
ProgramData staging directory named xucRun-Installer-<32 hexadecimal
characters>. That directory is resolved through the Windows known folder, is
created together with an access control list for administrators and SYSTEM
only, and is removed on success and failure; an existing or differently
protected staging path aborts the installation. Installation also leaves the
persistent broker data directory ProgramData\xucRun in place, restricted to
administrators and SYSTEM; it refuses an existing data directory tree that
contains a reparse point or a directory owned by another account. Program Files, ProgramData,
and the Windows system directory that provides sc.exe are resolved through
Windows known folders, never through environment variables inherited from the
caller. Uninstallation deletes installed files, broker credentials and
approvals, registration data, and the managed local signing certificate, and
beforehand the program files, autostart tasks, and uninstall entry of a
registered xucRun Tray. It refuses unsafe reparse-point paths, signer
mismatches, and removal while an xucRun Tray remains that it cannot uninstall
itself: Tray files without their own uninstall entry, or a registered Tray
whose installed machine installer is missing, registers no unattended
uninstall command, or is not validly signed by the managed signer. Uninstall
failures write a diagnostic log under
ProgramData\xucRun\InstallerLogs when possible, with and without
NoSuccessDialog; a missing log directory is created already
restricted, and an existing one that is not owned by administrators or SYSTEM
is not used. Cancellation is not an error. Uninstallation started without
administrator privileges requests them through the Windows elevation prompt
unless NoElevation is specified; a declined request changes nothing and is a
terminating error. Unhandled
validation, service, registry, protocol-discovery, or file-system errors terminate the script and
produce a nonzero host exit code; success produces exit code 0.
#>
[CmdletBinding(DefaultParameterSetName = 'Install')]
param(
    [Parameter(ParameterSetName = 'Install')]
    [string]$PackageDirectory,

    [Parameter(ParameterSetName = 'Install')]
    [ValidateSet('auto', 'de', 'en')]
    [string]$Language,

    [Parameter(ParameterSetName = 'Install')]
    [switch]$AddToSystemPath,

    [Parameter(Mandatory, ParameterSetName = 'Uninstall')]
    [switch]$Uninstall,

    [Parameter(ParameterSetName = 'Uninstall')]
    [switch]$NoSuccessDialog,

    [Parameter(ParameterSetName = 'Uninstall')]
    [switch]$NoElevation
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
$serviceName = 'xucRunBroker'
# Contract 7 includes unattended uninstall registration.
$installationContractVersion = 7
$serviceDisplayName = 'xucRun Privileged Broker'
$programFilesDirectory = [Environment]::GetFolderPath(
    [Environment+SpecialFolder]::ProgramFiles)
if ([string]::IsNullOrWhiteSpace($programFilesDirectory)) {
    throw 'The Windows Program Files directory could not be resolved.'
}
$installDirectory = Join-Path $programFilesDirectory 'xucRun'
$languageDirectory = Join-Path $installDirectory 'Languages'
$legalDirectory = Join-Path $installDirectory 'Licenses'
$installedBroker = Join-Path $installDirectory 'xucRunBroker.exe'
$installedClient = Join-Path $installDirectory 'xucRun.exe'
$installedInstaller = Join-Path $installDirectory 'Install-xucRun.ps1'
$configurationPath = Join-Path $installDirectory 'xucRun.ini'
$parametersPath = "HKLM:\SYSTEM\CurrentControlSet\Services\$serviceName\Parameters"
$eventSourcePath = "HKLM:\SYSTEM\CurrentControlSet\Services\EventLog\Application\$serviceName"
$uninstallRegistryPath =
    'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\xucRun'
$installedTray = Join-Path $installDirectory 'xucRunTray.exe'
$installedTrayInstaller = Join-Path $installDirectory 'Install-xucRunTray.ps1'
$trayUninstallRegistryPath =
    'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\xucRun Tray'
$programDataDirectory = [Environment]::GetFolderPath(
    [Environment+SpecialFolder]::CommonApplicationData)
if ([string]::IsNullOrWhiteSpace($programDataDirectory)) {
    throw 'The Windows ProgramData directory could not be resolved.'
}
$brokerStoreDirectory = Join-Path $programDataDirectory 'xucRun'
$systemDirectory = [Environment]::GetFolderPath(
    [Environment+SpecialFolder]::System)
if ([string]::IsNullOrWhiteSpace($systemDirectory)) {
    throw 'The Windows system directory could not be resolved.'
}
$installerLogDirectory = Join-Path $brokerStoreDirectory 'InstallerLogs'
$machineEnvironmentPath =
    'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\Environment'
$serviceSecurityDescriptor =
    'D:(A;;CCLCSWRPWPDTLOCRRC;;;SY)(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;BA)(A;;CCLCRPRC;;;AU)'
$restrictedServiceSecurityDescriptor =
    'D:(A;;CCLCSWRPWPDTLOCRRC;;;SY)(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;BA)'

function Assert-SupportedPowerShell {
    $isWindowsPowerShell =
        $PSVersionTable.PSEdition -eq 'Desktop' -and
        $PSVersionTable.PSVersion.Major -eq 5 -and
        $PSVersionTable.PSVersion.Minor -eq 1
    $isRegisteredPowerShell =
        $PSVersionTable.PSEdition -eq 'Core' -and
        $PSVersionTable.PSVersion.Major -ge 7 -and
        [string]::IsNullOrWhiteSpace(
            [string]$PSVersionTable.PSVersion.PreReleaseLabel)
    if (-not [Environment]::Is64BitProcess -or
        (-not $isWindowsPowerShell -and -not $isRegisteredPowerShell)) {
        throw 'Run this installer with 64-bit Windows PowerShell 5.1 or a stable 64-bit PowerShell installation from version 7 onward that is available to all users.'
    }
    if ($isRegisteredPowerShell) {
        Assert-RequiredPowerShellCapabilities
    }
    $hostPath = (Get-Process -Id $PID).Path
    if ($isWindowsPowerShell) {
        $expectedPath =
        Join-Path ([Environment]::SystemDirectory) `
            'WindowsPowerShell\v1.0\powershell.exe'
        if (-not [string]::Equals(
            [IO.Path]::GetFullPath($hostPath), [IO.Path]::GetFullPath($expectedPath),
            [StringComparison]::OrdinalIgnoreCase)) {
            throw "Use the supported Windows PowerShell host: $expectedPath"
        }
    }
    else {
        $registeredPaths = @(Get-RegisteredPowerShellHostPaths)
        if (-not ($registeredPaths | Where-Object {
            [string]::Equals(
                [IO.Path]::GetFullPath($_), [IO.Path]::GetFullPath($hostPath),
                [StringComparison]::OrdinalIgnoreCase)
        })) {
            throw "The PowerShell executable does not belong to a supported installation available to all users: $hostPath"
        }
    }
    Assert-NotReparsePoint -Path $hostPath
    Assert-ProtectedPowerShellHostPath -Path $hostPath
    $signature = Get-AuthenticodeSignature -LiteralPath $hostPath
    if ($signature.Status -ne [Management.Automation.SignatureStatus]::Valid -or
        -not $signature.SignerCertificate -or
        $signature.SignerCertificate.Subject -notmatch
            '(^|,\s*)O=Microsoft Corporation(,|$)') {
        throw "The PowerShell host does not have a valid Microsoft signature: $hostPath"
    }
}

function Assert-RequiredPowerShellCapabilities {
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
    $missingCommands = @($requiredCommands | Where-Object {
        -not (Get-Command $_ -ErrorAction SilentlyContinue)
    })
    if ($missingCommands.Count -ne 0) {
        throw "The PowerShell host lacks required commands: $($missingCommands -join ', ')"
    }
}

function Assert-ProtectedPowerShellHostPath {
    param([Parameter(Mandatory)][string]$Path)

    # A validly signed executable still loads libraries from its own directory.
    # No account other than SYSTEM, administrators, or TrustedInstaller may
    # therefore be able to change, replace, or rename any part of the path.
    $sidType = [Security.Principal.SecurityIdentifier]
    $trustedSids = @(
        'S-1-5-18'
        'S-1-5-32-544'
        [Security.Principal.NTAccount]::new('NT SERVICE', 'TrustedInstaller').
            Translate($sidType).Value
    )
    $rights = [Security.AccessControl.FileSystemRights]
    $changeRights = $rights::WriteData -bor $rights::AppendData -bor
        $rights::WriteExtendedAttributes -bor $rights::WriteAttributes -bor
        $rights::Delete -bor $rights::ChangePermissions -bor $rights::TakeOwnership
    $directoryRights = $changeRights -bor $rights::DeleteSubdirectoriesAndFiles
    $ancestorRights = $rights::DeleteSubdirectoriesAndFiles -bor $rights::Delete -bor
        $rights::ChangePermissions -bor $rights::TakeOwnership
    # GENERIC_ALL and GENERIC_WRITE are not mapped to specific rights in an entry.
    $genericChangeRights = 0x10000000 -bor 0x40000000

    $fullPath = [IO.Path]::GetFullPath($Path)
    $hostDirectory = [IO.Path]::GetDirectoryName($fullPath)
    $current = $fullPath
    while ($current) {
        $item = Get-Item -LiteralPath $current -Force
        if (($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) {
            throw "PowerShell path contains a reparse point: $current"
        }
        $acl = Get-Acl -LiteralPath $current
        if ($acl.GetOwner($sidType).Value -notin $trustedSids) {
            throw "PowerShell path has an untrusted owner: $current"
        }
        $forbiddenRights = if ($current -eq $fullPath) {
            $changeRights
        }
        elseif ($current -eq $hostDirectory) {
            $directoryRights
        }
        else {
            $ancestorRights
        }
        foreach ($rule in $acl.GetAccessRules($true, $true, $sidType)) {
            if ($rule.AccessControlType -ne
                    [Security.AccessControl.AccessControlType]::Allow -or
                ($rule.PropagationFlags -band
                    [Security.AccessControl.PropagationFlags]::InheritOnly) -ne 0 -or
                $rule.IdentityReference.Value -in $trustedSids) {
                continue
            }
            if (([int]$rule.FileSystemRights -band
                    ([int]$forbiddenRights -bor $genericChangeRights)) -ne 0) {
                throw "PowerShell path can be changed by an unprivileged account: $current"
            }
        }
        $parent = [IO.Path]::GetDirectoryName($current)
        if ([string]::IsNullOrEmpty($parent) -or $parent -eq $current) {
            break
        }
        $current = $parent
    }
}

function Get-RegisteredPowerShellHostPaths {
    $paths = [Collections.Generic.List[string]]::new()
    $localMachine = [Microsoft.Win32.RegistryKey]::OpenBaseKey(
        [Microsoft.Win32.RegistryHive]::LocalMachine,
        [Microsoft.Win32.RegistryView]::Registry64)
    try {
        $installedVersions = $localMachine.OpenSubKey(
            'SOFTWARE\Microsoft\PowerShellCore\InstalledVersions')
        if ($installedVersions) {
            try {
                foreach ($subKeyName in $installedVersions.GetSubKeyNames()) {
                    $installedVersion = $installedVersions.OpenSubKey($subKeyName)
                    if (-not $installedVersion) {
                        continue
                    }
                    try {
                        $location =
                            [string]$installedVersion.GetValue('InstallLocation', '')
                    }
                    finally {
                        $installedVersion.Dispose()
                    }
                    if (-not [string]::IsNullOrWhiteSpace($location)) {
                        $paths.Add((Join-Path $location 'pwsh.exe'))
                    }
                }
            }
            finally {
                $installedVersions.Dispose()
            }
        }
    }
    finally {
        $localMachine.Dispose()
    }

    if ((Get-Command Get-AppxPackage -ErrorAction SilentlyContinue) -and
        (Get-Command Get-AppxProvisionedPackage -ErrorAction SilentlyContinue)) {
        $packages = @(foreach ($packageName in @(
            'Microsoft.PowerShell', 'Microsoft.PowerShell-LTS')) {
            Get-AppxPackage -AllUsers -Name $packageName
        })
        if ($packages.Count -ne 0) {
            # A Store package installed for one account is registered but not provisioned.
            $provisionedFamilies = @(
                Get-AppxProvisionedPackage -Online | ForEach-Object {
                    $nameParts = ([string]$_.PackageName).Split('_')
                    "$($nameParts[0])_$($nameParts[-1])"
                })
            foreach ($package in $packages) {
                if ($provisionedFamilies -contains $package.PackageFamilyName -and
                    -not [string]::IsNullOrWhiteSpace($package.InstallLocation)) {
                    $paths.Add((Join-Path $package.InstallLocation 'pwsh.exe'))
                }
            }
        }
    }
    return @($paths | Select-Object -Unique)
}

function Test-Administrator {
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = New-Object Security.Principal.WindowsPrincipal($identity)
    return $principal.IsInRole(
        [Security.Principal.WindowsBuiltInRole]::Administrator)
}

function Assert-Administrator {
    if (-not (Test-Administrator)) {
        throw 'Run PowerShell as administrator before starting this installer.'
    }
}

function Invoke-ElevatedUninstall {
    # Package managers start the registered uninstall command without
    # elevation. The same PowerShell host then runs this script again through
    # the Windows elevation prompt, and that run validates itself as usual
    # before it changes anything. NoElevation keeps that run from asking again.
    $arguments = '-NoProfile -WindowStyle Hidden -ExecutionPolicy Bypass ' +
        '-File "' + $PSCommandPath + '" -Uninstall -NoElevation'
    if ($NoSuccessDialog) {
        $arguments += ' -NoSuccessDialog'
    }
    $startInfo = New-Object Diagnostics.ProcessStartInfo
    $startInfo.FileName = [IO.Path]::GetFullPath((Get-Process -Id $PID).Path)
    $startInfo.Arguments = $arguments
    $startInfo.WorkingDirectory = $systemDirectory
    $startInfo.UseShellExecute = $true
    $startInfo.Verb = 'runas'
    $startInfo.WindowStyle = [Diagnostics.ProcessWindowStyle]::Hidden
    try {
        $process = [Diagnostics.Process]::Start($startInfo)
    }
    catch {
        $startError = $_.Exception.GetBaseException()
        if ($startError -is [ComponentModel.Win32Exception] -and
            $startError.NativeErrorCode -eq 1223) {
            throw 'The Windows request for administrator privileges was declined. Nothing was changed.'
        }
        throw
    }
    if (-not $process) {
        throw 'The elevated uninstallation could not be started.'
    }
    try {
        $process.WaitForExit()
        return $process.ExitCode
    }
    finally {
        $process.Dispose()
    }
}

function Send-EnvironmentChanged {
    if (-not ('Native.EnvironmentBroadcast' -as [type])) {
        Add-Type -Namespace Native -Name EnvironmentBroadcast -MemberDefinition @'
[DllImport("user32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
public static extern IntPtr SendMessageTimeout(
    IntPtr hWnd, uint Msg, IntPtr wParam, string lParam,
    uint flags, uint timeout, out IntPtr result);
'@
    }
    $result = [IntPtr]::Zero
    [void][Native.EnvironmentBroadcast]::SendMessageTimeout(
        [IntPtr]0xffff, 0x001a, [IntPtr]::Zero, 'Environment', 2, 5000, [ref]$result)
}

function Assert-NotReparsePoint {
    param([Parameter(Mandatory)][string]$Path)

    $current = [IO.Path]::GetFullPath($Path)
    while ($current) {
        if (Test-Path -LiteralPath $current) {
            $item = Get-Item -LiteralPath $current -Force
            if (($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) {
                throw "Installer paths must not contain reparse points: $current"
            }
        }
        $parent = [IO.Path]::GetDirectoryName($current)
        if ([string]::IsNullOrEmpty($parent) -or $parent -eq $current) {
            break
        }
        $current = $parent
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

function Get-VerifiedSignerSha256 {
    param([Parameter(Mandatory)][string]$Path)

    $signature = Get-AuthenticodeSignature -LiteralPath $Path
    if ($signature.Status -ne [Management.Automation.SignatureStatus]::Valid -or
        -not $signature.SignerCertificate) {
        throw "A valid trusted Authenticode signature is required: $Path " +
            "($($signature.Status))"
    }
    return ,(Get-CertificateSha256 -Certificate $signature.SignerCertificate)
}

function Remove-InstalledSigningCertificate {
    param(
        [Parameter(Mandatory)]
        [Security.Cryptography.X509Certificates.X509Certificate2]$Certificate,
        [Parameter(Mandatory)][byte[]]$ExpectedSha256
    )

    $expectedSubject = "CN=xucRun Local Signing ($env:COMPUTERNAME)"
    if ($Certificate.Subject -ne $expectedSubject -or
        $Certificate.Issuer -ne $expectedSubject -or
        [Convert]::ToBase64String(
            (Get-CertificateSha256 -Certificate $Certificate)) -ne
        [Convert]::ToBase64String($ExpectedSha256)) {
        throw 'The installed signer is not the managed local xucRun certificate.'
    }

    $expectedHash = [Convert]::ToBase64String($ExpectedSha256)
    $removedCount = 0
    foreach ($storeName in @('My', 'Root', 'TrustedPublisher')) {
        $storeCertificates = @(Get-ChildItem "Cert:\LocalMachine\$storeName" |
            Where-Object {
                [Convert]::ToBase64String(
                    (Get-CertificateSha256 -Certificate $_)) -eq $expectedHash
            })
        foreach ($storeCertificate in $storeCertificates) {
            $certificatePath =
                "Cert:\LocalMachine\$storeName\$($storeCertificate.Thumbprint)"
            if ($storeName -eq 'My') {
                Remove-Item -LiteralPath $certificatePath -DeleteKey -Force
            }
            else {
                Remove-Item -LiteralPath $certificatePath -Force
            }
            $removedCount++
        }
    }

    foreach ($storeName in @('My', 'Root', 'TrustedPublisher')) {
        $remaining = @(Get-ChildItem "Cert:\LocalMachine\$storeName" |
            Where-Object {
                [Convert]::ToBase64String(
                    (Get-CertificateSha256 -Certificate $_)) -eq $expectedHash
            })
        if ($remaining.Count -ne 0) {
            throw "The xucRun certificate remains in LocalMachine\$storeName."
        }
    }
    return $removedCount
}

function Confirm-Uninstall {
    param([switch]$IncludeTray)

    $german =
        [Globalization.CultureInfo]::CurrentUICulture.TwoLetterISOLanguageName -eq 'de'
    if ($german) {
        $privateKey = 'privatem Schl' + [char]0x00FC + 'ssel'
        $trustEntries = 'Vertrauenseintr' + [char]0x00E4 + 'gen'
        $trayEntry = if ($IncludeTray) {
            "- das installierte xucRun Tray samt seinen Autostartaufgaben`r`n"
        } else { '' }
        $message = @"
Bei der Deinstallation werden unwiderruflich entfernt:

$trayEntry- xucRun Core, Brokerdienst und Programmdateien
- alle gegebenenfalls vorhandenen gespeicherten Anmeldedaten und Freigaben
- lokale Sicherungen, Sicherheitsmerkmale und Metadaten
- das lokale xucRun-Standardzertifikat samt $privateKey und $trustEntries

xucRun jetzt deinstallieren?
"@
        $title = 'xucRun deinstallieren'
    }
    else {
        $trayEntry = if ($IncludeTray) {
            "- the installed xucRun Tray, including its autostart tasks`r`n"
        } else { '' }
        $message = @"
Uninstalling permanently removes:

$trayEntry- xucRun Core, the broker service, and program files
- all stored credentials and approvals, if present
- local backups, security markers, and metadata
- the standard local xucRun certificate, including its private key and trust entries

Uninstall xucRun now?
"@
        $title = 'Uninstall xucRun'
    }
    Add-Type -AssemblyName System.Windows.Forms
    return [Windows.Forms.MessageBox]::Show(
        $message.Trim(), $title, 'YesNo', 'Warning', 'Button2') -eq 'Yes'
}

function Show-UninstallSuccess {
    param(
        [Parameter(Mandatory)]
        [Security.Cryptography.X509Certificates.X509Certificate2]$Certificate,
        [Parameter(Mandatory)][int]$RemovedCount,
        [switch]$TrayRemoved
    )

    $german =
        [Globalization.CultureInfo]::CurrentUICulture.TwoLetterISOLanguageName -eq 'de'
    $culture = [Globalization.CultureInfo]::GetCultureInfo(
        $(if ($german) { 'de-DE' } else { 'en-US' }))
    $name = $Certificate.GetNameInfo(
        [Security.Cryptography.X509Certificates.X509NameType]::SimpleName, $false)
    $trayEntry = if (-not $TrayRemoved) {
        ''
    } elseif ($german) {
        "- xucRun Tray samt seinen Autostartaufgaben`r`n"
    } else {
        "- xucRun Tray, including its autostart tasks`r`n"
    }
    if ($german) {
        $valid = 'G' + [char]0x00FC + 'ltig'
        $heading = if ($RemovedCount -gt 0) {
            'Das lokale xucRun-Zertifikat wurde aus den Zertifikatspeichern entfernt.'
        } else {
            'Das lokale xucRun-Zertifikat war bereits aus den Zertifikatspeichern entfernt.'
        }
        $message = "xucRun wurde erfolgreich deinstalliert.`r`n`r`n" +
            "Entfernt wurden:`r`n$trayEntry" +
            "- xucRun Core, Brokerdienst und Programmdateien`r`n" +
            "- alle gegebenenfalls vorhandenen gespeicherten Anmeldedaten und Freigaben`r`n" +
            "- lokale Sicherungen, Sicherheitsmerkmale und Metadaten`r`n" +
            "- das lokale xucRun-Standardzertifikat`r`n`r`n$heading" +
            "`r`n`r`nName: $name" +
            "`r`n$valid seit: $($Certificate.NotBefore.ToString('g', $culture))" +
            "`r`n$valid bis: $($Certificate.NotAfter.ToString('g', $culture))" +
            "`r`nFingerabdruck: $($Certificate.Thumbprint)"
        $title = 'xucRun deinstallieren'
    }
    else {
        $heading = if ($RemovedCount -gt 0) {
            'The local xucRun certificate was removed from the certificate stores.'
        } else {
            'The local xucRun certificate had already been removed from the certificate stores.'
        }
        $message = "xucRun was uninstalled successfully.`r`n`r`n" +
            "Removed:`r`n$trayEntry" +
            "- xucRun Core, the broker service, and program files`r`n" +
            "- all stored credentials and approvals, if present`r`n" +
            "- local backups, security markers, and metadata`r`n" +
            "- the standard local xucRun certificate`r`n`r`n$heading" +
            "`r`n`r`nName: $name" +
            "`r`nValid from: $($Certificate.NotBefore.ToString('g', $culture))" +
            "`r`nValid until: $($Certificate.NotAfter.ToString('g', $culture))" +
            "`r`nThumbprint: $($Certificate.Thumbprint)"
        $title = 'Uninstall xucRun'
    }
    Add-Type -AssemblyName System.Windows.Forms
    [Windows.Forms.MessageBox]::Show(
        $message, $title, 'OK', 'Information') | Out-Null
}

function Initialize-InstallerLogDirectory {
    # The log directory and its parent may be missing or may have been created
    # by another account before xucRun was installed. Missing directories are
    # created already restricted; existing ones must belong to administrators
    # or SYSTEM before a diagnostic file is written into them.
    Assert-NotReparsePoint -Path $installerLogDirectory
    $sidType = [Security.Principal.SecurityIdentifier]
    foreach ($directory in @($brokerStoreDirectory, $installerLogDirectory)) {
        if (-not (Test-Path -LiteralPath $directory)) {
            New-ProtectedDirectory -Path $directory
            continue
        }
        $owner = (Get-Acl -LiteralPath $directory).GetOwner($sidType)
        if (-not (Test-Path -LiteralPath $directory -PathType Container) -or
            $owner.Value -notin @('S-1-5-18', 'S-1-5-32-544')) {
            throw "Log directory is not owned by administrators or SYSTEM: $directory"
        }
    }
    Set-InstallDirectoryAcl -Path $installerLogDirectory
}

function Initialize-BrokerDataDirectory {
    # The broker stores its data below this directory and takes over whatever
    # already exists there. Entries that another account created beforehand
    # would stay under that account's control. A missing directory is therefore
    # created already restricted, and an existing tree is accepted only when
    # every directory in it belongs to administrators or SYSTEM.
    Assert-NotReparsePoint -Path $brokerStoreDirectory
    if (-not (Test-Path -LiteralPath $brokerStoreDirectory)) {
        New-ProtectedDirectory -Path $brokerStoreDirectory
        return
    }
    if (-not (Test-Path -LiteralPath $brokerStoreDirectory -PathType Container)) {
        throw "The xucRun data path is not a directory: $brokerStoreDirectory"
    }
    $sidType = [Security.Principal.SecurityIdentifier]
    $pending = [Collections.Generic.Queue[string]]::new()
    $pending.Enqueue($brokerStoreDirectory)
    while ($pending.Count -gt 0) {
        $directory = [IO.DirectoryInfo]::new($pending.Dequeue())
        if (($directory.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) {
            throw "The xucRun data directory contains a reparse point: $($directory.FullName)"
        }
        $owner = (Get-Acl -LiteralPath $directory.FullName).GetOwner($sidType)
        if ($owner.Value -notin @('S-1-5-18', 'S-1-5-32-544')) {
            throw ('The xucRun data directory was not created by administrators or ' +
                "SYSTEM: $($directory.FullName). Inspect and remove it from an " +
                'elevated console, then run the installation again.')
        }
        foreach ($child in $directory.GetDirectories()) {
            $pending.Enqueue($child.FullName)
        }
    }
}

function Write-UninstallDiagnostic {
    param([Parameter(Mandatory)][Management.Automation.ErrorRecord]$ErrorRecord)

    Initialize-InstallerLogDirectory
    $logPath = Join-Path $installerLogDirectory (
        'xucRun-Uninstall-' + (Get-Date -Format 'yyyyMMdd-HHmmss-fff') + '.log')
    $lines = @(
        "TimestampUtc=$([DateTimeOffset]::UtcNow.ToString('o'))",
        'Component=xucRun Core uninstall',
        "Computer=$env:COMPUTERNAME",
        "PowerShell=$($PSVersionTable.PSVersion)",
        '',
        'ExceptionType:',
        $ErrorRecord.Exception.GetType().FullName,
        '',
        'Message:',
        $ErrorRecord.Exception.Message,
        '',
        'Category:',
        [string]$ErrorRecord.CategoryInfo,
        '',
        'FullyQualifiedErrorId:',
        $ErrorRecord.FullyQualifiedErrorId,
        '',
        'Position:',
        $ErrorRecord.InvocationInfo.PositionMessage,
        '',
        'ScriptStackTrace:',
        $ErrorRecord.ScriptStackTrace
    )
    Set-Content -LiteralPath $logPath -Value $lines -Encoding UTF8
    return $logPath
}

function Show-UninstallFailure {
    param(
        [Parameter(Mandatory)][string]$Details,
        [string]$LogPath,
        [string]$LogError
    )

    Add-Type -AssemblyName System.Windows.Forms
    Add-Type -AssemblyName System.Drawing
    $german =
        [Globalization.CultureInfo]::CurrentUICulture.TwoLetterISOLanguageName -eq 'de'
    if ($german) {
        $title = 'xucRun deinstallieren'
        $headingText = 'Die Deinstallation ist fehlgeschlagen.'
        $detailsText = 'Fehlerdetails:'
        $logText = 'Diagnoseprotokoll:'
        $openText = 'Protokollordner ' + [char]0x00F6 + 'ffnen'
        $closeText = 'Schlie' + [char]0x00DF + 'en'
        $logUnavailable = 'Das Diagnoseprotokoll konnte nicht geschrieben werden.'
        $openFailed = 'Der Protokollordner konnte nicht ge' +
            [char]0x00F6 + 'ffnet werden.'
    }
    else {
        $title = 'Uninstall xucRun'
        $headingText = 'Uninstall failed.'
        $detailsText = 'Error details:'
        $logText = 'Diagnostic log:'
        $openText = 'Open log folder'
        $closeText = 'Close'
        $logUnavailable = 'The diagnostic log could not be written.'
        $openFailed = 'The log folder could not be opened.'
    }

    $form = [Windows.Forms.Form]::new()
    $form.Text = $title
    $form.ClientSize = [Drawing.Size]::new(680, 330)
    $form.FormBorderStyle = 'FixedDialog'
    $form.MaximizeBox = $false
    $form.MinimizeBox = $false
    $form.StartPosition = 'CenterScreen'

    $heading = [Windows.Forms.Label]::new()
    $heading.AutoSize = $true
    $heading.Font = [Drawing.Font]::new(
        $form.Font, [Drawing.FontStyle]::Bold)
    $heading.Location = [Drawing.Point]::new(20, 18)
    $heading.Text = $headingText
    $form.Controls.Add($heading)

    $detailsLabel = [Windows.Forms.Label]::new()
    $detailsLabel.SetBounds(20, 52, 640, 20)
    $detailsLabel.Text = $detailsText
    $form.Controls.Add($detailsLabel)
    $detailsBox = [Windows.Forms.TextBox]::new()
    $detailsBox.SetBounds(20, 74, 640, 86)
    $detailsBox.Multiline = $true
    $detailsBox.ReadOnly = $true
    $detailsBox.ScrollBars = 'Vertical'
    $detailsBox.Text = $Details
    $form.Controls.Add($detailsBox)

    $logLabel = [Windows.Forms.Label]::new()
    $logLabel.SetBounds(20, 176, 640, 20)
    $logLabel.Text = $logText
    $form.Controls.Add($logLabel)
    $logBox = [Windows.Forms.TextBox]::new()
    $logBox.SetBounds(20, 198, 640, 24)
    $logBox.ReadOnly = $true
    $logBox.Text = if ($LogPath) {
        $LogPath
    } else {
        "$logUnavailable $LogError".Trim()
    }
    $form.Controls.Add($logBox)

    $openButton = [Windows.Forms.Button]::new()
    $openButton.SetBounds(378, 274, 180, 34)
    $openButton.Text = $openText
    $openButton.Enabled = -not [string]::IsNullOrWhiteSpace($LogPath)
    $openButton.Add_Click({
        try {
            [void][Diagnostics.Process]::Start(
                'explorer.exe',
                ('"{0}"' -f [IO.Path]::GetDirectoryName($LogPath)))
        }
        catch {
            [Windows.Forms.MessageBox]::Show(
                "$openFailed`r`n`r`n$($_.Exception.Message)",
                $title, 'OK', 'Error') | Out-Null
        }
    })
    $form.Controls.Add($openButton)

    $closeButton = [Windows.Forms.Button]::new()
    $closeButton.SetBounds(566, 274, 94, 34)
    $closeButton.Text = $closeText
    $closeButton.DialogResult = 'OK'
    $form.AcceptButton = $closeButton
    $form.CancelButton = $closeButton
    $form.Controls.Add($closeButton)

    [void]$form.ShowDialog()
}

function Get-PackageFiles {
    param([Parameter(Mandatory)][string]$Root)

    $relativePaths = @(
        'xucRun.exe',
        'xucRunBroker.exe',
        'xucRunApproval.exe',
        'Install-xucRun.ps1',
        'Languages\xucRun.de-DE.dll',
        'Languages\xucRun.en-US.dll'
    )
    foreach ($relativePath in $relativePaths) {
        $path = Join-Path $Root $relativePath
        if (-not (Test-Path -LiteralPath $path -PathType Leaf)) {
            throw "Package file is missing: $path"
        }
        [pscustomobject]@{
            RelativePath = $relativePath
            DestinationRelativePath = $relativePath
            Path = (Resolve-Path -LiteralPath $path).ProviderPath
        }
    }
}

function Get-PackageLegalFiles {
    param([Parameter(Mandatory)][string]$Root)

    foreach ($entry in @(
        @{ Source = 'LICENSE'; Destination = 'Licenses\LICENSE-xucRun.txt' },
        @{ Source = 'NOTICE'; Destination = 'Licenses\NOTICE-xucRun.txt' }
    )) {
        $path = Join-Path $Root $entry.Source
        Assert-NotReparsePoint -Path $path
        if (-not (Test-Path -LiteralPath $path -PathType Leaf)) {
            throw "Package legal file is missing: $path"
        }
        [pscustomobject]@{
            RelativePath = $entry.Source
            DestinationRelativePath = $entry.Destination
            Path = (Resolve-Path -LiteralPath $path).ProviderPath
        }
    }
}

function Remove-LegacyLegalFiles {
    param([Parameter(Mandatory)][string]$Root)

    foreach ($name in @('LICENSE-xucRun.txt', 'NOTICE-xucRun.txt')) {
        $legacyPath = Join-Path $Root $name
        Assert-NotReparsePoint -Path $legacyPath
        if (Test-Path -LiteralPath $legacyPath) {
            if (-not (Test-Path -LiteralPath $legacyPath -PathType Leaf)) {
                throw "Legacy legal file is not a file: $legacyPath"
            }
            Remove-Item -LiteralPath $legacyPath -Force
        }
    }
}

function Assert-ConsistentPackageSignatures {
    param([Parameter(Mandatory)][object[]]$Files)

    $expected = $null
    foreach ($file in $Files) {
        $signer = Get-VerifiedSignerSha256 -Path $file.Path
        $encodedSigner = [Convert]::ToBase64String($signer)
        if (-not $expected) {
            $expected = $encodedSigner
        }
        elseif ($encodedSigner -ne $expected) {
            throw 'All package files must have the same trusted signer.'
        }
    }
    return ,([Convert]::FromBase64String($expected))
}

function Invoke-ServiceControl {
    param([Parameter(Mandatory)][string[]]$Arguments)

    $output = & (Join-Path $systemDirectory 'sc.exe') @Arguments 2>&1
    if ($LASTEXITCODE -ne 0) {
        throw "sc.exe failed with exit code $LASTEXITCODE`: $($output -join ' ')"
    }
}

function Wait-ServiceState {
    param(
        [Parameter(Mandatory)][string]$Name,
        [Parameter(Mandatory)][string]$Status
    )

    $deadline = [DateTime]::UtcNow.AddSeconds(30)
    do {
        $service = Get-Service -Name $Name -ErrorAction SilentlyContinue
        if ($service -and $service.Status.ToString() -eq $Status) {
            return
        }
        Start-Sleep -Milliseconds 200
    } while ([DateTime]::UtcNow -lt $deadline)
    throw "Service '$Name' did not reach state '$Status'."
}

function Set-InstallDirectoryAcl {
    param([Parameter(Mandatory)][string]$Path)

    $inheritance = [Security.AccessControl.InheritanceFlags]'ContainerInherit, ObjectInherit'
    $propagation = [Security.AccessControl.PropagationFlags]::None
    $allow = [Security.AccessControl.AccessControlType]::Allow
    $systemSid = [Security.Principal.SecurityIdentifier]::new('S-1-5-18')
    $administratorsSid =
        [Security.Principal.SecurityIdentifier]::new('S-1-5-32-544')
    $usersSid = [Security.Principal.SecurityIdentifier]::new('S-1-5-32-545')
    $acl = [Security.AccessControl.DirectorySecurity]::new()
    $acl.SetAccessRuleProtection($true, $false)
    $acl.SetOwner($administratorsSid)
    $acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new(
        $systemSid, 'FullControl', $inheritance, $propagation, $allow))
    $acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new(
        $administratorsSid, 'FullControl', $inheritance, $propagation, $allow))
    $acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new(
        $usersSid, 'ReadAndExecute', $inheritance, $propagation, $allow))
    Set-Acl -LiteralPath $Path -AclObject $acl
}

function Assert-ProtectedDirectory {
    param([Parameter(Mandatory)][string]$Path)

    $directory = [IO.DirectoryInfo]::new($Path)
    if (-not $directory.Exists -or
        ($directory.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) {
        throw "Staging directory is missing or is a reparse point: $Path"
    }
    $trustedSids = @('S-1-5-18', 'S-1-5-32-544')
    $sidType = [Security.Principal.SecurityIdentifier]
    $acl = Get-Acl -LiteralPath $Path
    $rules = @($acl.GetAccessRules($true, $true, $sidType))
    $unexpectedRules = @($rules | Where-Object {
        $_.AccessControlType -ne [Security.AccessControl.AccessControlType]::Allow -or
        $_.IdentityReference.Value -notin $trustedSids
    })
    if ($acl.GetOwner($sidType).Value -ne 'S-1-5-32-544' -or
        -not $acl.AreAccessRulesProtected -or
        $rules.Count -eq 0 -or $unexpectedRules.Count -ne 0) {
        throw "Staging directory is not restricted to administrators and SYSTEM: $Path"
    }
    if (@([IO.Directory]::GetFileSystemEntries($Path)).Count -ne 0) {
        throw "Staging directory was not created empty: $Path"
    }
}

function New-ProtectedDirectory {
    param([Parameter(Mandatory)][string]$Path)

    if (Test-Path -LiteralPath $Path) {
        throw "Staging path already exists: $Path"
    }
    if ($PSVersionTable.PSEdition -ne 'Desktop' -and
        -not ('XucRun.SecureDirectory' -as [type])) {
        Add-Type -TypeDefinition @'
using System;
using System.ComponentModel;
using System.Runtime.InteropServices;

namespace XucRun
{
    public static class SecureDirectory
    {
        [StructLayout(LayoutKind.Sequential)]
        private struct SecurityAttributes
        {
            public int Length;
            public IntPtr SecurityDescriptor;
            public int InheritHandle;
        }

        [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern bool ConvertStringSecurityDescriptorToSecurityDescriptor(
            string descriptor, uint revision, out IntPtr securityDescriptor, IntPtr size);

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern bool CreateDirectory(
            string path, ref SecurityAttributes securityAttributes);

        [DllImport("kernel32.dll")]
        private static extern IntPtr LocalFree(IntPtr memory);

        public static void Create(string path)
        {
            const string descriptor =
                "O:BAG:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)";
            IntPtr securityDescriptor;
            if (!ConvertStringSecurityDescriptorToSecurityDescriptor(
                descriptor, 1, out securityDescriptor, IntPtr.Zero))
            {
                throw new Win32Exception(Marshal.GetLastWin32Error());
            }
            try
            {
                var attributes = new SecurityAttributes
                {
                    Length = Marshal.SizeOf(typeof(SecurityAttributes)),
                    SecurityDescriptor = securityDescriptor,
                    InheritHandle = 0
                };
                if (!CreateDirectory(path, ref attributes))
                    throw new Win32Exception(Marshal.GetLastWin32Error());
            }
            finally
            {
                LocalFree(securityDescriptor);
            }
        }
    }
}
'@
    }
    # The descriptor is part of the creation call so the directory is never
    # briefly writable through inherited ProgramData permissions.
    if ($PSVersionTable.PSEdition -eq 'Desktop') {
        # .NET Framework takes the descriptor in the creation call. Compiling the
        # native helper instead would pass through the caller's temporary directory.
        $directorySecurity = [Security.AccessControl.DirectorySecurity]::new()
        $directorySecurity.SetSecurityDescriptorSddlForm(
            'O:BAG:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)')
        [void][IO.Directory]::CreateDirectory($Path, $directorySecurity)
    }
    else {
        [XucRun.SecureDirectory]::Create($Path)
    }
    Assert-ProtectedDirectory -Path $Path
}

function Set-ConfigurationLanguage {
    param([Parameter(Mandatory)][string]$SelectedLanguage)

    $createConfiguration = -not (
        Test-Path -LiteralPath $configurationPath -PathType Leaf)
    if (-not $createConfiguration) {
        $existingLines = @([IO.File]::ReadAllLines($configurationPath))
        $meaningfulLines = @($existingLines | Where-Object {
            -not [string]::IsNullOrWhiteSpace($_) -and
            -not $_.TrimStart().StartsWith(';')
        })
        $createConfiguration = $meaningfulLines.Count -eq 1 -and
            $meaningfulLines[0] -match '^\s*Language\s*='
    }

    if ($createConfiguration) {
        $configurationLines = if (
            $SelectedLanguage -eq 'de' -or
            ($SelectedLanguage -eq 'auto' -and
                [Globalization.CultureInfo]::CurrentUICulture.TwoLetterISOLanguageName -eq 'de')) {
            @(
                '; Diese Datei konfiguriert xucRun fuer alle Benutzer dieses Computers.'
                '; Fehlt diese Datei, startet xucRun nicht.'
                '; Language gilt fuer neu gestartete xucRun-Prozesse.'
                '; Nach einer mit xucRun gesetzten Sprachanderung starten laufende Tray-Instanzen'
                '; neu. Eine manuelle Aenderung erkennt das Tray beim naechsten Oeffnen des Menues.'
                '; ClientLogDirectory gilt fuer neu gestartete Client- und Wrapperprozesse.'
                '; Das laufende Tray liest ClientLogDirectory beim naechsten Oeffnen des Menues neu.'
                '; BrokerInformationEvents wird nur beim Start des Broker-Dienstes gelesen.'
                '; Eine Aenderung erfordert einen Neustart des Broker-Dienstes.'
                ''
                '[xucRun]'
                '; Legt die Sprache der Clientoberflaeche fest.'
                '; Zulaessige Werte: Language=auto, Language=de oder Language=en'
                '; Language=auto folgt der Windows-Anzeigesprache des jeweiligen Benutzers.'
                '; Fehlt der Wert oder ist er leer, wird Englisch verwendet.'
                '; Bei einem anderen Wert startet der Client nicht.'
                "Language=$SelectedLanguage"
                ''
                '[Logging]'
                '; Bestimmt das Verzeichnis des Client-Dateilogs.'
                '; Ein fehlender oder leerer Wert deaktiviert das Client-Dateilog.'
                '; Umgebungsvariablen werden im Kontext jedes startenden Clients expandiert.'
                '; Der Pfad muss fuer jedes Client- und Wrapperkonto erreichbar sein.'
                '; Dort sind Aenderungsrechte zum Erstellen, Anhaengen und Loeschen erforderlich.'
                '; xucRun veraendert die Zugriffsrechte des Verzeichnisses nicht.'
                '; Bei gemeinsamen Pfaden legt der Administrator Leser und Schreiber fest.'
                '; Bei Netzwerkpfaden muessen Freigabe- und Dateisystemrechte dies erlauben.'
                '; Gemappte Laufwerke muessen in jedem Kontokontext verfuegbar sein.'
                '; Fuer gemeinsam genutzte Netzwerkpfade sind UNC-Pfade eindeutiger.'
                '; Zum Aktivieren einen Wert ohne Kommentarzeichen eintragen, zum Beispiel:'
                '; ClientLogDirectory=%LOCALAPPDATA%\xucRun\Logs'
                '; ClientLogDirectory='
                '; Steuert zusaetzliche Informationsereignisse des Broker-Dienstes.'
                '; Nur true aktiviert sie; Gross- und Kleinschreibung werden ignoriert.'
                '; Ein fehlender, leerer oder anderer Wert deaktiviert sie.'
                '; Warnungen, Fehler und grundlegende Dienstereignisse bleiben aktiv.'
                '; BrokerInformationEvents=true'
                '; BrokerInformationEvents=false'
            )
        }
        else {
            @(
                '; This file configures xucRun for all users of this computer.'
                '; xucRun does not start if this file is missing.'
                '; Language applies to newly started xucRun processes.'
                '; Running Tray instances restart after a language change made through xucRun.'
                '; After a manual edit, Tray checks Language when its menu is next opened.'
                '; ClientLogDirectory applies to newly started client and wrapper processes.'
                '; Running Tray reloads ClientLogDirectory when its menu is next opened.'
                '; BrokerInformationEvents is read only when the broker service starts.'
                '; Restart the broker service for a change to take effect.'
                ''
                '[xucRun]'
                '; Sets the language of the client user interface.'
                '; Valid values: Language=auto, Language=de, or Language=en'
                '; Language=auto follows each user''s Windows display language.'
                '; English is used if the value is missing or empty.'
                '; The client does not start for any other value.'
                "Language=$SelectedLanguage"
                ''
                '[Logging]'
                '; Sets the directory for client log files.'
                '; A missing or empty value disables client file logging.'
                '; Environment variables are expanded in each starting client context.'
                '; The path must be accessible to every client and wrapper account.'
                '; Modify access is required to create, append to, and delete log files.'
                '; xucRun does not change the directory access permissions.'
                '; For shared paths, the administrator defines the readers and writers.'
                '; Network paths require matching share and file system permissions.'
                '; Mapped drives must be available in every account context.'
                '; UNC paths are less ambiguous for shared network locations.'
                '; To enable it, enter an uncommented value, for example:'
                '; ClientLogDirectory=%LOCALAPPDATA%\xucRun\Logs'
                '; ClientLogDirectory='
                '; Controls additional broker service information events.'
                '; Only true enables them; matching is case-insensitive.'
                '; A missing, empty, or other value disables them.'
                '; Warnings, errors, and basic service events remain enabled.'
                '; BrokerInformationEvents=true'
                '; BrokerInformationEvents=false'
            )
        }
        Set-Content -LiteralPath $configurationPath -Encoding Ascii `
            -Value $configurationLines
        return
    }

    if (-not ('Native.IniFile' -as [type])) {
        Add-Type -Namespace Native -Name IniFile -MemberDefinition @'
[DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
[return: MarshalAs(UnmanagedType.Bool)]
public static extern bool WritePrivateProfileString(
    string section, string key, string value, string fileName);
'@
    }
    if (-not [Native.IniFile]::WritePrivateProfileString(
        'xucRun', 'Language', $SelectedLanguage, $configurationPath)) {
        throw "The language could not be written to $configurationPath."
    }
}

function Set-SystemPathRegistration {
    param([Parameter(Mandatory)][bool]$Enabled)

    $environmentKey = Get-Item -LiteralPath $machineEnvironmentPath
    $currentValue = [string]$environmentKey.GetValue(
        'Path', '', [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
    $parts = @($currentValue -split ';' | Where-Object {
        -not [string]::IsNullOrWhiteSpace($_) -and
        $_.TrimEnd('\') -ine $installDirectory.TrimEnd('\')
    })
    if ($Enabled) {
        $parts += $installDirectory
    }
    $newValue = $parts -join ';'
    Set-ItemProperty -LiteralPath $machineEnvironmentPath -Name Path `
        -Type ExpandString -Value $newValue
    Send-EnvironmentChanged
    return $Enabled
}

function Remove-PathCompletely {
    param([Parameter(Mandatory)][string]$Path)

    if (-not (Test-Path -LiteralPath $Path)) {
        return
    }
    Remove-Item -LiteralPath $Path -Recurse -Force
    if (Test-Path -LiteralPath $Path) {
        throw "Path could not be removed completely: $Path"
    }
}

function Assert-NoUnregisteredTrayInstallation {
    if (Test-Path -LiteralPath $installedTray -PathType Leaf) {
        $german =
            [Globalization.CultureInfo]::CurrentUICulture.TwoLetterISOLanguageName -eq 'de'
        if (Test-Path -LiteralPath $trayUninstallRegistryPath) {
            if ($german) {
                throw "xucRun Tray ist noch installiert.`r`n`r`n" +
                    'Deinstallieren Sie zuerst xucRun Tray und starten Sie danach ' +
                    'die Deinstallation von xucRun erneut.'
            }
            throw "xucRun Tray is still installed.`r`n`r`n" +
                'Uninstall xucRun Tray first and then start the xucRun uninstall again.'
        }
        if ($german) {
            throw 'xucRun Tray wurde ohne eigenen Deinstallationseintrag gefunden. ' +
                'Entfernen Sie xucRun Tray zuerst mit dem Installer, mit dem es eingerichtet ' +
                'wurde, oder gem' + [char]0x00E4 + [char]0x00DF +
                ' der Anleitung zur manuellen Entfernung.'
        }
        throw 'xucRun Tray was found without its own uninstall entry. Remove xucRun Tray ' +
            'first with the installer that set it up, or follow the manual removal guide.'
    }
}

function Get-RemovableTrayInstaller {
    # Returns the installed Tray machine installer when the uninstall can remove
    # a registered xucRun Tray through it, and nothing when no Tray is installed.
    # A registered unattended uninstall command shows that the installer accepts
    # -Uninstall -NoSuccessDialog; the command itself is never executed. Every
    # other Tray state keeps blocking the uninstall with its existing message.
    param([Parameter(Mandatory)][byte[]]$ExpectedSigner)

    if (-not (Test-Path -LiteralPath $installedTray -PathType Leaf)) {
        return $null
    }
    $removable = $false
    if ((Test-Path -LiteralPath $trayUninstallRegistryPath) -and
        (Test-Path -LiteralPath $installedTrayInstaller -PathType Leaf) -and
        -not [string]::IsNullOrWhiteSpace(
            [string](Get-Item -LiteralPath $trayUninstallRegistryPath).GetValue(
                'QuietUninstallString', ''))) {
        Assert-NotReparsePoint -Path $installedTrayInstaller
        try {
            $traySigner = Get-VerifiedSignerSha256 -Path $installedTrayInstaller
            $removable = [Convert]::ToBase64String($traySigner) -eq
                [Convert]::ToBase64String($ExpectedSigner)
        }
        catch {
            $removable = $false
        }
    }
    if (-not $removable) {
        Assert-NoUnregisteredTrayInstallation
        throw 'The installed xucRun Tray cannot be removed by the xucRun uninstall.'
    }
    return $installedTrayInstaller
}

function Uninstall-RegisteredTray {
    # Runs the verified Tray machine installer in a separate process of the
    # current PowerShell host, so its own checks and exit behavior apply
    # unchanged. Nothing of xucRun has been removed when this function throws.
    param([Parameter(Mandatory)][string]$InstallerPath)

    $startInfo = New-Object Diagnostics.ProcessStartInfo
    $startInfo.FileName = [IO.Path]::GetFullPath((Get-Process -Id $PID).Path)
    $startInfo.Arguments = '-NoProfile -WindowStyle Hidden -ExecutionPolicy Bypass ' +
        '-File "' + $InstallerPath + '" -Uninstall -NoSuccessDialog'
    $startInfo.WorkingDirectory = $systemDirectory
    $startInfo.UseShellExecute = $false
    $startInfo.CreateNoWindow = $true
    $process = [Diagnostics.Process]::Start($startInfo)
    if (-not $process) {
        throw 'The xucRun Tray uninstallation could not be started.'
    }
    try {
        $process.WaitForExit()
        $exitCode = $process.ExitCode
    }
    finally {
        $process.Dispose()
    }
    if ($exitCode -eq 0 -and
        -not (Test-Path -LiteralPath $installedTray) -and
        -not (Test-Path -LiteralPath $trayUninstallRegistryPath)) {
        return
    }
    if ([Globalization.CultureInfo]::CurrentUICulture.TwoLetterISOLanguageName -eq 'de') {
        throw "xucRun Tray konnte nicht deinstalliert werden (Exitcode $exitCode).`r`n`r`n" +
            'Von xucRun wurde nichts entfernt. Deinstallieren Sie zuerst xucRun Tray ' +
            'und starten Sie danach die Deinstallation von xucRun erneut.'
    }
    throw "xucRun Tray could not be uninstalled (exit code $exitCode).`r`n`r`n" +
        'Nothing was removed from xucRun. Uninstall xucRun Tray first and then ' +
        'start the xucRun uninstall again.'
}

function Get-BrokerProtocolVersion {
    param([Parameter(Mandatory)][string]$Path)

    $output = @(& $Path /version 2>&1)
    if ($LASTEXITCODE -ne 0) {
        throw "The broker protocol version could not be read from '$Path' " +
            "(exit code $LASTEXITCODE): $($output -join ' ')"
    }
    $text = ($output -join "`n").Trim()
    if ($text -notmatch '^xucRunBroker protocol ([1-9]\d*)$') {
        throw "The broker returned an invalid protocol version: $text"
    }
    [uint32]$protocolVersion = 0
    if (-not [uint32]::TryParse($Matches[1], [ref]$protocolVersion)) {
        throw "The broker returned an unsupported protocol version: $($Matches[1])"
    }
    return $protocolVersion
}

function Assert-TrayCompatibleWithCorePackage {
    param(
        [Parameter(Mandatory)][string]$ProductVersion,
        [Parameter(Mandatory)][string]$PackageBrokerPath,
        [Parameter(Mandatory)][byte[]]$SignerSha256
    )

    $script:trayProtocolCompatibility = 'NotInstalled'
    $trayPath = Join-Path $installDirectory 'xucRunTray.exe'
    if (-not (Test-Path -LiteralPath $trayPath -PathType Leaf)) {
        return
    }

    $trayUninstallPath =
        'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\xucRun Tray'
    if (-not (Test-Path -LiteralPath $trayUninstallPath)) {
        throw 'xucRun Tray was found without its own uninstall entry. Remove xucRun Tray ' +
            'first with the installer that set it up, or follow the manual removal guide.'
    }
    $trayUninstallKey = Get-Item -LiteralPath $trayUninstallPath
    $registeredTrayVersion = [string]$trayUninstallKey.GetValue(
        'DisplayVersion', '')
    $trayFileVersion = (Get-Item -LiteralPath $trayPath).VersionInfo.ProductVersion

    foreach ($path in @(
        $trayPath,
        (Join-Path $languageDirectory 'xucRunTray.de-DE.dll'),
        (Join-Path $languageDirectory 'xucRunTray.en-US.dll')
    )) {
        if (-not (Test-Path -LiteralPath $path -PathType Leaf)) {
            throw "The matching xucRun Tray installation is incomplete: $path"
        }
        $traySigner = Get-VerifiedSignerSha256 -Path $path
        if ([Convert]::ToBase64String($traySigner) -ne
            [Convert]::ToBase64String($SignerSha256)) {
            throw 'The installed xucRun Tray does not use the Core package signer. ' +
                'Remove xucRun Tray before reinstalling xucRun.'
        }
    }

    $packageProtocolVersion = Get-BrokerProtocolVersion -Path $PackageBrokerPath
    $registeredProtocolValue = $trayUninstallKey.GetValue(
        'BrokerProtocolVersion', $null)
    [uint32]$trayProtocolVersion = 0
    if ($null -ne $registeredProtocolValue -and
        [uint32]::TryParse(
            [string]$registeredProtocolValue, [ref]$trayProtocolVersion) -and
        $trayProtocolVersion -gt 0) {
        $script:trayProtocolCompatibility = if (
            $trayProtocolVersion -eq $packageProtocolVersion) {
            'Compatible'
        }
        else {
            'Incompatible'
        }
    }
    else {
        if (-not (Test-Path -LiteralPath $installedClient -PathType Leaf) -or
            -not (Test-Path -LiteralPath $installedBroker -PathType Leaf)) {
            throw 'The installed xucRun Tray has no broker protocol metadata, and ' +
                'the previous Core installation needed for migration is incomplete.'
        }
        $installedCoreVersion =
            (Get-Item -LiteralPath $installedClient).VersionInfo.ProductVersion
        if ($registeredTrayVersion -ne $installedCoreVersion -or
            $trayFileVersion -ne $installedCoreVersion) {
            throw "The legacy xucRun Tray version '$registeredTrayVersion' cannot " +
                "be associated with installed Core version '$installedCoreVersion'. " +
                'Remove xucRun Tray before updating xucRun.'
        }
        $installedBrokerSigner = Get-VerifiedSignerSha256 -Path $installedBroker
        if ([Convert]::ToBase64String($installedBrokerSigner) -ne
            [Convert]::ToBase64String($SignerSha256)) {
            throw 'The installed broker does not use the signer shared by Core and Tray.'
        }
        $trayProtocolVersion =
            Get-BrokerProtocolVersion -Path $installedBroker
        $script:trayProtocolCompatibility = if (
            $trayProtocolVersion -eq $packageProtocolVersion) {
            'Compatible'
        }
        else {
            'Incompatible'
        }
    }

    if ($script:trayProtocolCompatibility -eq 'Incompatible') {
        Write-Warning (
            "Installed xucRun Tray $registeredTrayVersion uses broker protocol " +
            "$trayProtocolVersion; Core $ProductVersion uses protocol " +
            "$packageProtocolVersion. Core will be updated, but the broker will " +
            'reject requests from the installed Tray until a compatible Tray ' +
            'package is installed.')
    }
}

function Uninstall-xucRun {
    if (-not (Test-Path -LiteralPath $installedBroker -PathType Leaf)) {
        throw "The installed broker is missing: $installedBroker"
    }
    if (-not (Test-Path -LiteralPath $parametersPath)) {
        throw 'The installed broker authorization policy is missing.'
    }
    $parameters = Get-Item -LiteralPath $parametersPath
    $expectedSigner = $parameters.GetValue('SensitiveClientSignerSha256', $null)
    if ($expectedSigner -isnot [byte[]] -or $expectedSigner.Count -ne 32) {
        throw 'The installed broker authorization signer is invalid.'
    }
    $actualSigner = Get-VerifiedSignerSha256 -Path $installedBroker
    if ([Convert]::ToBase64String($actualSigner) -ne
        [Convert]::ToBase64String($expectedSigner)) {
        throw 'The installed broker signer does not match its authorization policy.'
    }
    $signerCertificate =
        (Get-AuthenticodeSignature -LiteralPath $installedBroker).SignerCertificate
    $trayInstaller = Get-RemovableTrayInstaller -ExpectedSigner $expectedSigner
    $trayRemoved = $null -ne $trayInstaller

    if (-not $NoSuccessDialog -and
        -not (Confirm-Uninstall -IncludeTray:$trayRemoved)) {
        Write-Host 'xucRun uninstall was cancelled.'
        return $false
    }
    if ($trayRemoved) {
        Uninstall-RegisteredTray -InstallerPath $trayInstaller
        Write-Host 'xucRun Tray was uninstalled before xucRun.'
    }

    $service = Get-Service -Name $serviceName -ErrorAction SilentlyContinue
    if (-not $service) {
        $quotedBroker = '"' + $installedBroker + '"'
        Invoke-ServiceControl -Arguments @(
            'create', $serviceName, 'binPath=', $quotedBroker, 'start=', 'demand',
            'obj=', 'LocalSystem', 'DisplayName=', $serviceDisplayName)
        $service = Get-Service -Name $serviceName -ErrorAction Stop
    }
    if ($service.Status -ne 'Stopped') {
        Stop-Service -Name $serviceName -Force
        Wait-ServiceState -Name $serviceName -Status Stopped
    }
    $quotedBroker = '"' + $installedBroker + '"'
    Invoke-ServiceControl -Arguments @(
        'config', $serviceName, 'binPath=', $quotedBroker, 'start=', 'demand',
        'obj=', 'LocalSystem', 'DisplayName=', $serviceDisplayName)
    $purgeCompleted = $false
    try {
        Invoke-ServiceControl -Arguments @(
            'sdset', $serviceName, $restrictedServiceSecurityDescriptor)
        Invoke-ServiceControl -Arguments @('start', $serviceName, 'uninstall-purge')
        Wait-ServiceState -Name $serviceName -Status Stopped
        $stoppedService = Get-CimInstance -ClassName Win32_Service `
            -Filter "Name='$serviceName'"
        if ($stoppedService -and [int]$stoppedService.ExitCode -ne 0) {
            throw "The broker could not purge its stored data (error $($stoppedService.ExitCode))."
        }
        $purgeCompleted = $true
    }
    finally {
        if (-not $purgeCompleted -and
            (Get-Service -Name $serviceName -ErrorAction SilentlyContinue)) {
            Invoke-ServiceControl -Arguments @(
                'sdset', $serviceName, $serviceSecurityDescriptor)
        }
    }
    Invoke-ServiceControl -Arguments @('delete', $serviceName)

    Get-CimInstance -ClassName Win32_Process -Filter "Name='xucRun.exe'" |
        Where-Object {
            $_.ExecutablePath -and
            [IO.Path]::GetFullPath($_.ExecutablePath).StartsWith(
                [IO.Path]::GetFullPath($installDirectory) + '\',
                [StringComparison]::OrdinalIgnoreCase)
        } |
        ForEach-Object { Stop-Process -Id $_.ProcessId -Force }

    $addedToPath = if (Test-Path -LiteralPath $uninstallRegistryPath) {
        [int](Get-Item -LiteralPath $uninstallRegistryPath).GetValue(
            'AddedToSystemPath', 0) -eq 1
    }
    else {
        $false
    }
    if ($addedToPath) {
        [void](Set-SystemPathRegistration -Enabled $false)
    }
    Remove-PathCompletely -Path $eventSourcePath
    Remove-PathCompletely -Path $uninstallRegistryPath
    Remove-PathCompletely -Path $brokerStoreDirectory
    Remove-PathCompletely -Path $installDirectory
    $removedCertificateCount = Remove-InstalledSigningCertificate `
        -Certificate $signerCertificate -ExpectedSha256 $expectedSigner
    Write-Host 'xucRun and its stored product data were uninstalled.'
    Write-Host "The local signing certificate was removed from $removedCertificateCount store entries."
    if (-not $NoSuccessDialog) {
        Show-UninstallSuccess -Certificate $signerCertificate `
            -RemovedCount $removedCertificateCount -TrayRemoved:$trayRemoved
    }
    return $true
}

if ($Uninstall) {
    if (-not $NoElevation -and -not (Test-Administrator)) {
        exit (Invoke-ElevatedUninstall)
    }
    try {
        Assert-SupportedPowerShell
        Assert-Administrator
        Assert-NotReparsePoint -Path $installDirectory
        Assert-NotReparsePoint -Path $legalDirectory
        $uninstalled = Uninstall-xucRun
        if ($uninstalled -eq $false) {
            return
        }
    }
    catch {
        $uninstallError = $_
        $logPath = $null
        $logError = $null
        try {
            $logPath = Write-UninstallDiagnostic -ErrorRecord $uninstallError
        }
        catch {
            $logError = $_.Exception.Message
        }
        if (-not $NoSuccessDialog) {
            Show-UninstallFailure -Details $uninstallError.Exception.Message `
                -LogPath $logPath -LogError $logError
        }
        throw
    }
    return
}

Assert-SupportedPowerShell
Assert-Administrator
Assert-NotReparsePoint -Path $installDirectory

if ([string]::IsNullOrWhiteSpace($PackageDirectory)) {
    $PackageDirectory = $PSScriptRoot
}
$packageRoot = (Resolve-Path -LiteralPath $PackageDirectory).ProviderPath
Assert-NotReparsePoint -Path $packageRoot
$packageFiles = @(Get-PackageFiles -Root $packageRoot)
$packageLegalFiles = @(Get-PackageLegalFiles -Root $packageRoot)
$signerSha256 = Assert-ConsistentPackageSignatures -Files $packageFiles
$packageClient = $packageFiles | Where-Object RelativePath -eq 'xucRun.exe'
$packageBroker = $packageFiles | Where-Object RelativePath -eq 'xucRunBroker.exe'
$packageProductVersion =
    (Get-Item -LiteralPath $packageClient.Path).VersionInfo.ProductVersion
Assert-TrayCompatibleWithCorePackage `
    -ProductVersion $packageProductVersion `
    -PackageBrokerPath $packageBroker.Path `
    -SignerSha256 $signerSha256
$selectedLanguage = if ($Language) {
    $Language
}
else {
    'auto'
}

Initialize-BrokerDataDirectory
$stagingDirectory = Join-Path $programDataDirectory (
    'xucRun-Installer-' + [Guid]::NewGuid().ToString('N'))
New-ProtectedDirectory -Path $stagingDirectory
try {
    foreach ($file in @($packageFiles + $packageLegalFiles)) {
        $stagedPath = Join-Path $stagingDirectory $file.RelativePath
        $stagedParent = Split-Path -Parent $stagedPath
        if (-not (Test-Path -LiteralPath $stagedParent)) {
            New-ProtectedDirectory -Path $stagedParent
        }
        if (Test-Path -LiteralPath $stagedPath) {
            throw "Staged package file already exists: $($file.RelativePath)"
        }
        Copy-Item -LiteralPath $file.Path -Destination $stagedPath
        if ((Get-FileHash -LiteralPath $file.Path -Algorithm SHA256).Hash -ne
            (Get-FileHash -LiteralPath $stagedPath -Algorithm SHA256).Hash) {
            throw "Staged package file does not match its source: $($file.RelativePath)"
        }
    }
    $stagedFiles = @(Get-PackageFiles -Root $stagingDirectory)
    $stagedLegalFiles = @(Get-PackageLegalFiles -Root $stagingDirectory)
    $stagedSignerSha256 = Assert-ConsistentPackageSignatures -Files $stagedFiles
    if ([Convert]::ToBase64String($stagedSignerSha256) -ne
        [Convert]::ToBase64String($signerSha256)) {
        throw 'The staged package is not signed by the package signer.'
    }
    $verifiedHashes = @{}
    foreach ($file in @($stagedFiles + $stagedLegalFiles)) {
        $verifiedHashes[$file.RelativePath] =
            (Get-FileHash -LiteralPath $file.Path -Algorithm SHA256).Hash
    }

    $existingService = Get-Service -Name $serviceName -ErrorAction SilentlyContinue
    $existingServiceWasDisabled = $false
    $existingServiceWasRunning = $false
    if ($existingService) {
        $serviceConfiguration = Get-CimInstance -ClassName Win32_Service `
            -Filter "Name='$serviceName'"
        $existingServiceWasDisabled = $serviceConfiguration.StartMode -eq 'Disabled'
        $existingServiceWasRunning = $existingService.Status -eq 'Running'
        if ($existingService.Status -ne 'Stopped') {
            Stop-Service -Name $serviceName -Force
            Wait-ServiceState -Name $serviceName -Status Stopped
        }
    }

    New-Item -ItemType Directory -Path $installDirectory -Force | Out-Null
    Set-InstallDirectoryAcl -Path $installDirectory
    New-Item -ItemType Directory -Path $languageDirectory -Force | Out-Null
    Set-InstallDirectoryAcl -Path $languageDirectory
    Assert-NotReparsePoint -Path $legalDirectory
    New-Item -ItemType Directory -Path $legalDirectory -Force | Out-Null
    Set-InstallDirectoryAcl -Path $legalDirectory

    foreach ($file in @($stagedFiles + $stagedLegalFiles)) {
        $destination = Join-Path $installDirectory $file.DestinationRelativePath
        Assert-NotReparsePoint -Path $destination
        $verifiedHash = $verifiedHashes[$file.RelativePath]
        if ((Get-FileHash -LiteralPath $file.Path -Algorithm SHA256).Hash -ne
            $verifiedHash) {
            throw "Staged package file changed after verification: $($file.RelativePath)"
        }
        Copy-Item -LiteralPath $file.Path -Destination $destination -Force
        if ((Get-FileHash -LiteralPath $destination -Algorithm SHA256).Hash -ne
            $verifiedHash) {
            Remove-Item -LiteralPath $destination -Force
            throw "Installed package file does not match: $($file.RelativePath)"
        }
    }
    $installedSignerSha256 = Assert-ConsistentPackageSignatures `
        -Files @(Get-PackageFiles -Root $installDirectory)
    if ([Convert]::ToBase64String($installedSignerSha256) -ne
        [Convert]::ToBase64String($signerSha256)) {
        throw 'The installed files are not signed by the package signer.'
    }
    Remove-LegacyLegalFiles -Root $installDirectory
    Set-ConfigurationLanguage -SelectedLanguage $selectedLanguage

    $quotedBroker = '"' + $installedBroker + '"'
    if ($existingService) {
        $startMode = if ($existingServiceWasDisabled) { 'disabled' } else { 'demand' }
        Invoke-ServiceControl -Arguments @(
            'config', $serviceName, 'binPath=', $quotedBroker, 'start=', $startMode,
            'obj=', 'LocalSystem', 'DisplayName=', $serviceDisplayName)
    }
    else {
        Invoke-ServiceControl -Arguments @(
            'create', $serviceName, 'binPath=', $quotedBroker, 'start=', 'demand',
            'obj=', 'LocalSystem', 'DisplayName=', $serviceDisplayName)
    }
    Invoke-ServiceControl -Arguments @('sidtype', $serviceName, 'unrestricted')
    Invoke-ServiceControl -Arguments @(
        'sdset', $serviceName, $serviceSecurityDescriptor)
    Invoke-ServiceControl -Arguments @(
        'description', $serviceName,
        'Local privileged credential and process launch broker for xucRun.')

    New-Item -Path $eventSourcePath -Force | Out-Null
    New-ItemProperty -Path $eventSourcePath -Name TypesSupported `
        -PropertyType DWord -Value 7 -Force | Out-Null
    New-ItemProperty -Path $eventSourcePath -Name EventMessageFile `
        -PropertyType ExpandString `
        -Value (Join-Path $systemDirectory 'EventCreate.exe') -Force |
        Out-Null

    New-Item -Path $parametersPath -Force | Out-Null
    New-ItemProperty -Path $parametersPath -Name SensitiveClientImagePath `
        -PropertyType String -Value $installedClient -Force | Out-Null
    New-ItemProperty -Path $parametersPath -Name SensitiveClientSignerSha256 `
        -PropertyType Binary -Value $signerSha256 -Force | Out-Null

    $fileVersion = (Get-Item -LiteralPath $installedClient).VersionInfo.ProductVersion
    $pathWasPreviouslyAdded =
        (Test-Path -LiteralPath $uninstallRegistryPath) -and
        [int](Get-Item -LiteralPath $uninstallRegistryPath).GetValue(
            'AddedToSystemPath', 0) -eq 1
    New-Item -Path $uninstallRegistryPath -Force | Out-Null
    New-ItemProperty -Path $uninstallRegistryPath `
        -Name InstallationContractVersion -PropertyType DWord `
        -Value $installationContractVersion -Force | Out-Null
    New-ItemProperty -Path $uninstallRegistryPath -Name DisplayName `
        -PropertyType String -Value 'xucRun' -Force | Out-Null
    New-ItemProperty -Path $uninstallRegistryPath -Name DisplayVersion `
        -PropertyType String -Value $fileVersion -Force | Out-Null
    New-ItemProperty -Path $uninstallRegistryPath -Name InstallDate `
        -PropertyType String -Value (Get-Date -Format 'yyyyMMdd') -Force |
        Out-Null
    New-ItemProperty -Path $uninstallRegistryPath -Name InstallTimestampUtc `
        -PropertyType String -Value (
            [DateTimeOffset]::UtcNow.ToString(
                'o', [Globalization.CultureInfo]::InvariantCulture)) -Force |
        Out-Null
    New-ItemProperty -Path $uninstallRegistryPath -Name Publisher `
        -PropertyType String -Value 'HT64' -Force | Out-Null
    New-ItemProperty -Path $uninstallRegistryPath -Name InstallLocation `
        -PropertyType String -Value $installDirectory -Force | Out-Null
    New-ItemProperty -Path $uninstallRegistryPath -Name DisplayIcon `
        -PropertyType String -Value $installedClient -Force | Out-Null
    # Versions before 0.9.1.11 did not persist the selected PowerShell.
    $selectedPowerShell = (Get-Process -Id $PID).Path
    New-ItemProperty -Path $uninstallRegistryPath -Name PowerShellHostPath `
        -PropertyType String -Value $selectedPowerShell -Force | Out-Null
    $powerShellDisplayName = if ($PSVersionTable.PSEdition -eq 'Desktop') {
        'Windows PowerShell 5.1'
    }
    else {
        "PowerShell $($PSVersionTable.PSVersion)"
    }
    New-ItemProperty -Path $uninstallRegistryPath `
        -Name PowerShellHostDisplayName -PropertyType String `
        -Value $powerShellDisplayName -Force | Out-Null
    New-ItemProperty -Path $uninstallRegistryPath -Name UninstallString `
        -PropertyType String -Value (
            '"' + $selectedPowerShell + '" -NoProfile -WindowStyle Hidden ' +
            '-ExecutionPolicy Bypass -File "' +
            $installedInstaller + '" -Uninstall') -Force | Out-Null
    New-ItemProperty -Path $uninstallRegistryPath -Name QuietUninstallString `
        -PropertyType String -Value (
            '"' + $selectedPowerShell + '" -NoProfile -WindowStyle Hidden ' +
            '-ExecutionPolicy Bypass -File "' +
            $installedInstaller + '" -Uninstall -NoSuccessDialog') -Force |
        Out-Null
    New-ItemProperty -Path $uninstallRegistryPath -Name NoModify `
        -PropertyType DWord -Value 1 -Force | Out-Null
    New-ItemProperty -Path $uninstallRegistryPath -Name NoRepair `
        -PropertyType DWord -Value 1 -Force | Out-Null

    $pathWasAdded = $pathWasPreviouslyAdded
    if ($AddToSystemPath -and -not $pathWasPreviouslyAdded) {
        $pathWasAdded = Set-SystemPathRegistration -Enabled $true
    }
    elseif (-not $AddToSystemPath -and $pathWasPreviouslyAdded) {
        [void](Set-SystemPathRegistration -Enabled $false)
        $pathWasAdded = $false
    }
    New-ItemProperty -Path $uninstallRegistryPath -Name AddedToSystemPath `
        -PropertyType DWord -Value ([int]$pathWasAdded) -Force | Out-Null

    if ($existingServiceWasRunning) {
        Start-Service -Name $serviceName
        Wait-ServiceState -Name $serviceName -Status Running
    }

    Write-Host "xucRun was installed in $installDirectory."
    Write-Host "XUCRUN_TRAY_PROTOCOL_COMPATIBILITY=$script:trayProtocolCompatibility"
}
finally {
    if (Test-Path -LiteralPath $stagingDirectory) {
        Remove-PathCompletely -Path $stagingDirectory
    }
}
