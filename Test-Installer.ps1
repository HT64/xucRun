<#
.SYNOPSIS
Runs the destructive xucRun installer smoke test on a clean Windows runner.

.DESCRIPTION
Checks that the elevated machine is clean and that the staging directories of
the installer and the package signer are restricted to administrators and
SYSTEM from the moment they are created, reject an existing path, a planted
entry, and a directory that merely inherited the ProgramData rights. It then
creates and reuses a short-lived
local signing certificate, signs the supplied package, installs xucRun, and
verifies files, metadata, signatures, broker authorization, registry entries,
language, system PATH, the absence of staging remnants, and the client
information command. It repeats the
installation to test update behavior and legal-file migration. With a stand-in
Tray add-on whose installer is first unsigned and then signed with the test
certificate, it verifies that an unverifiable Tray installer blocks removal
and that this failure without dialogs writes a diagnostic log, that a failing
Tray removal leaves the installation intact, and that the uninstall otherwise
removes the Tray add-on first. It
then confirms that product data and the test
certificate are gone. Best-effort cleanup runs after success or failure.

.PARAMETER PackageDirectory
Specifies the mandatory unsigned package to test. It must contain
Install-xucRun.ps1, UserCodeSigning\Sign-xucRunPackage.ps1, and all files those
scripts require.

.EXAMPLE
.\Test-Installer.ps1 -PackageDirectory .\artifacts\Package\Release

Signs and exercises the Release package on an otherwise clean elevated test
machine, then removes the installation and test certificate.

.NOTES
Requires elevated Windows PowerShell 5.1 and a disposable clean Windows
environment with no xucRun broker service, product files, product data,
uninstall registration, or matching local test certificate. This test changes
LocalMachine certificate stores, Program Files, ProgramData, HKLM, services,
and the system PATH; do not run it on a machine containing an installation or
certificate that must be retained. It also modifies the supplied package by
signing its payload and regenerating SHA256SUMS.json. Assertion, signing,
installation, timeout, and cleanup-critical failures are terminating errors
and yield a nonzero host exit code. A complete pass returns exit code 0.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)]
    [string]$PackageDirectory
)

$ErrorActionPreference = 'Stop'
$expectedCopyright =
    'Copyright (C) 2024-2026 G' + [char]0x00FC + 'nther Thrum'
$serviceName = 'xucRunBroker'
$programFilesDirectory = [Environment]::GetFolderPath(
    [Environment+SpecialFolder]::ProgramFiles)
$installDirectory = Join-Path $programFilesDirectory 'xucRun'
$installedClient = Join-Path $installDirectory 'xucRun.exe'
$installedBroker = Join-Path $installDirectory 'xucRunBroker.exe'
$installedApproval = Join-Path $installDirectory 'xucRunApproval.exe'
$installedInstaller = Join-Path $installDirectory 'Install-xucRun.ps1'
$installedLanguageDirectory = Join-Path $installDirectory 'Languages'
$configurationPath = Join-Path $installDirectory 'xucRun.ini'
$parametersPath = "HKLM:\SYSTEM\CurrentControlSet\Services\$serviceName\Parameters"
$eventSourcePath =
    "HKLM:\SYSTEM\CurrentControlSet\Services\EventLog\Application\$serviceName"
$uninstallRegistryPath =
    'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\xucRun'
$trayUninstallRegistryPath =
    'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\xucRun Tray'
$brokerStoreDirectory = Join-Path $env:ProgramData 'xucRun'
$programDataDirectory = [Environment]::GetFolderPath(
    [Environment+SpecialFolder]::CommonApplicationData)
$machineEnvironmentPath =
    'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\Environment'
$certificateName = "xucRun Local Signing ($env:COMPUTERNAME)"
$certificateSubject = "CN=$certificateName"
$createdCertificateThumbprint = $null
$ownsCleanEnvironment = $false

function Assert-Condition {
    param(
        [Parameter(Mandatory)][bool]$Condition,
        [Parameter(Mandatory)][string]$Message
    )

    if (-not $Condition) {
        throw "Installer smoke test failed: $Message"
    }
}

function Assert-Administrator {
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = New-Object Security.Principal.WindowsPrincipal($identity)
    Assert-Condition $principal.IsInRole(
        [Security.Principal.WindowsBuiltInRole]::Administrator) `
        'The Windows runner process is not elevated.'
}

function Assert-Rejected {
    param(
        [Parameter(Mandatory)][scriptblock]$Action,
        [Parameter(Mandatory)][string]$Message
    )

    $rejected = $false
    try {
        & $Action
    }
    catch {
        $rejected = $true
    }
    Assert-Condition $rejected $Message
}

function Assert-StagingProtection {
    param([Parameter(Mandatory)][string]$ScriptPath)

    $tokens = $null
    $errors = $null
    $ast = [Management.Automation.Language.Parser]::ParseFile(
        $ScriptPath, [ref]$tokens, [ref]$errors)
    Assert-Condition ($errors.Count -eq 0) `
        "Staging script cannot be parsed: $ScriptPath"
    $definitions = @($ast.FindAll({
        param($node)
        $node -is [Management.Automation.Language.FunctionDefinitionAst] -and
        $node.Name -in @('Assert-ProtectedDirectory', 'New-ProtectedDirectory')
    }, $false))
    Assert-Condition ($definitions.Count -eq 2) `
        "Staging protection functions are missing: $ScriptPath"
    . ([scriptblock]::Create(($definitions.Extent.Text -join "`n")))

    $protected = Join-Path $programDataDirectory (
        'xucRun-StagingTest-' + [Guid]::NewGuid().ToString('N'))
    $inherited = Join-Path $programDataDirectory (
        'xucRun-StagingTest-' + [Guid]::NewGuid().ToString('N'))
    try {
        New-ProtectedDirectory -Path $protected
        $sidType = [Security.Principal.SecurityIdentifier]
        $acl = [IO.Directory]::GetAccessControl($protected,
            [Security.AccessControl.AccessControlSections]'Owner, Access')
        $identities = @($acl.GetAccessRules($true, $true, $sidType) |
            ForEach-Object { $_.IdentityReference.Value } |
            Sort-Object -Unique)
        Assert-Condition (
            $acl.AreAccessRulesProtected -and
            $acl.GetOwner($sidType).Value -eq 'S-1-5-32-544' -and
            ($identities -join ',') -eq 'S-1-5-18,S-1-5-32-544') `
            "A new staging directory is accessible beyond administrators and SYSTEM: $ScriptPath"

        Assert-Rejected { New-ProtectedDirectory -Path $protected } `
            "An existing staging path was accepted: $ScriptPath"
        [IO.File]::WriteAllText((Join-Path $protected 'planted.bin'), 'planted')
        Assert-Rejected { Assert-ProtectedDirectory -Path $protected } `
            "A staging directory with a planted entry was accepted: $ScriptPath"
        New-Item -ItemType Directory -Path $inherited | Out-Null
        Assert-Rejected { Assert-ProtectedDirectory -Path $inherited } `
            "A staging directory with inherited ProgramData rights was accepted: $ScriptPath"
    }
    finally {
        foreach ($path in @($protected, $inherited)) {
            if (Test-Path -LiteralPath $path) {
                Remove-Item -LiteralPath $path -Recurse -Force
            }
        }
    }
}

function Assert-NoStagingRemnants {
    $remnants = @(Get-ChildItem -LiteralPath $programDataDirectory -Directory -Force |
        Where-Object { $_.Name -match '^xucRun-(Installer|Signing)-[0-9a-f]{32}$' })
    Assert-Condition ($remnants.Count -eq 0) `
        "Staging directories were left behind: $($remnants.Name -join ', ')"
}

function Get-CertificateSha256 {
    param([Parameter(Mandatory)]
        [Security.Cryptography.X509Certificates.X509Certificate2]$Certificate)

    $sha256 = [Security.Cryptography.SHA256]::Create()
    try {
        return ,$sha256.ComputeHash($Certificate.RawData)
    }
    finally {
        $sha256.Dispose()
    }
}

function Test-SystemPathEntry {
    $environmentKey = Get-Item -LiteralPath $machineEnvironmentPath
    $pathValue = [string]$environmentKey.GetValue(
        'Path', '', [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
    return @($pathValue -split ';' | Where-Object {
        -not [string]::IsNullOrWhiteSpace($_) -and
        $_.TrimEnd('\') -ieq $installDirectory.TrimEnd('\')
    }).Count -eq 1
}

function Test-SystemPathValueKind {
    $environmentKey = Get-Item -LiteralPath $machineEnvironmentPath
    return $environmentKey.GetValueKind('Path') -eq
        [Microsoft.Win32.RegistryValueKind]::ExpandString
}

function Remove-SystemPathEntry {
    if (-not (Test-Path -LiteralPath $machineEnvironmentPath)) {
        return
    }
    $environmentKey = Get-Item -LiteralPath $machineEnvironmentPath
    $pathValue = [string]$environmentKey.GetValue(
        'Path', '', [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
    $updated = @($pathValue -split ';' | Where-Object {
        -not [string]::IsNullOrWhiteSpace($_) -and
        $_.TrimEnd('\') -ine $installDirectory.TrimEnd('\')
    }) -join ';'
    Set-ItemProperty -LiteralPath $machineEnvironmentPath -Name Path `
        -Type ExpandString -Value $updated
}

function Wait-ServiceAbsent {
    $deadline = [DateTime]::UtcNow.AddSeconds(30)
    do {
        if (-not (Get-Service -Name $serviceName -ErrorAction SilentlyContinue)) {
            return
        }
        Start-Sleep -Milliseconds 250
    } while ([DateTime]::UtcNow -lt $deadline)
    throw "Service '$serviceName' still exists after the uninstall."
}

function Invoke-InfoCheck {
    $process = Start-Process -FilePath $installedClient `
        -ArgumentList '/info' `
        -PassThru `
        -WindowStyle Hidden
    if (-not $process.WaitForExit(30000)) {
        Stop-Process -Id $process.Id -Force
        throw 'xucRun.exe /info did not exit within 30 seconds.'
    }
    $process.WaitForExit()
    $process.Refresh()
    $exitCode = $process.ExitCode
    Assert-Condition ($null -ne $exitCode) `
        'xucRun.exe /info did not expose an exit code.'
    Assert-Condition ($exitCode -eq 0) `
        "xucRun.exe /info failed with exit code $exitCode."
}

function Assert-InstalledState {
    foreach ($requiredPath in @(
        $installedClient,
        $installedBroker,
        $installedApproval,
        $installedInstaller,
        (Join-Path $installedLanguageDirectory 'xucRun.de-DE.dll'),
        (Join-Path $installedLanguageDirectory 'xucRun.en-US.dll'),
        $configurationPath
    )) {
        Assert-Condition (Test-Path -LiteralPath $requiredPath -PathType Leaf) `
            "Installed file is missing: $requiredPath"
    }
    foreach ($entry in @(
        @{ Source = 'LICENSE'; Installed = 'LICENSE-xucRun.txt' },
        @{ Source = 'NOTICE'; Installed = 'NOTICE-xucRun.txt' }
    )) {
        $installedLegal = Join-Path (Join-Path $installDirectory 'Licenses') $entry.Installed
        Assert-Condition (Test-Path -LiteralPath $installedLegal -PathType Leaf) `
            "Installed legal file is missing: $installedLegal"
        Assert-Condition (
            (Get-FileHash -LiteralPath $installedLegal -Algorithm SHA256).Hash -eq
            (Get-FileHash -LiteralPath (Join-Path $packageRoot $entry.Source) -Algorithm SHA256).Hash) `
            "Installed legal file does not match the package: $installedLegal"
    }

    $metadata = @(
        @{ Path = $installedBroker; OriginalFilename = 'xucRunBroker.exe' },
        @{ Path = $installedApproval; OriginalFilename = 'xucRunApproval.exe' },
        @{
            Path = Join-Path $installedLanguageDirectory 'xucRun.de-DE.dll'
            OriginalFilename = 'xucRun.de-DE.dll'
        },
        @{
            Path = Join-Path $installedLanguageDirectory 'xucRun.en-US.dll'
            OriginalFilename = 'xucRun.en-US.dll'
        }
    )
    foreach ($entry in $metadata) {
        $versionInfo = (Get-Item -LiteralPath $entry.Path).VersionInfo
        Assert-Condition (
            $versionInfo.CompanyName -eq 'HT64' -and
            $versionInfo.LegalCopyright -eq $expectedCopyright -and
            $versionInfo.FileVersion -eq '0.9.2.2' -and
            $versionInfo.ProductVersion -eq '0.9.2.2' -and
            -not [string]::IsNullOrWhiteSpace($versionInfo.FileDescription) -and
            $versionInfo.OriginalFilename -eq $entry.OriginalFilename) `
            "Installed file metadata is incomplete: $($entry.Path)"
    }

    $service = Get-CimInstance -ClassName Win32_Service `
        -Filter "Name='$serviceName'"
    Assert-Condition ($null -ne $service) 'The broker service is not registered.'
    Assert-Condition (
        [IO.Path]::GetFullPath($service.PathName.Trim('"')) -ieq
        [IO.Path]::GetFullPath($installedBroker)) `
        "The broker service image path is unexpected: $($service.PathName)"

    Assert-Condition (Test-Path -LiteralPath $parametersPath) `
        'The broker authorization registry key is missing.'
    $parameters = Get-Item -LiteralPath $parametersPath
    $authorizedClient = [string]$parameters.GetValue(
        'SensitiveClientImagePath', '')
    $authorizedSigner = $parameters.GetValue(
        'SensitiveClientSignerSha256', $null)
    Assert-Condition (
        [IO.Path]::GetFullPath($authorizedClient) -ieq
        [IO.Path]::GetFullPath($installedClient)) `
        "The authorized client path is unexpected: $authorizedClient"
    Assert-Condition (
        $authorizedSigner -is [byte[]] -and $authorizedSigner.Count -eq 32) `
        'The authorized client signer hash is invalid.'

    $clientSignature = Get-AuthenticodeSignature -LiteralPath $installedClient
    Assert-Condition (
        $clientSignature.Status -eq [Management.Automation.SignatureStatus]::Valid -and
        $null -ne $clientSignature.SignerCertificate) `
        "The installed client signature is invalid: $($clientSignature.Status)"
    $actualSigner = Get-CertificateSha256 `
        -Certificate $clientSignature.SignerCertificate
    Assert-Condition (
        [Convert]::ToBase64String($actualSigner) -eq
        [Convert]::ToBase64String($authorizedSigner)) `
        'The installed client signer does not match the broker authorization.'

    Assert-Condition (Test-Path -LiteralPath $uninstallRegistryPath) `
        'The uninstall registry entry is missing.'
    $uninstallKey = Get-Item -LiteralPath $uninstallRegistryPath
    Assert-Condition (
        [string]$uninstallKey.GetValue('DisplayName', '') -eq 'xucRun') `
        'The uninstall DisplayName is not xucRun.'
    Assert-Condition (
        [string]$uninstallKey.GetValue('DisplayVersion', '') -eq '0.9.2.2') `
        'The uninstall DisplayVersion is not 0.9.2.2.'
    Assert-Condition (
        [int]$uninstallKey.GetValue('InstallationContractVersion', 0) -eq 7) `
        'The installation contract version is missing or invalid.'
    Assert-Condition (
        [string]$uninstallKey.GetValue('InstallDate', '') -match '^\d{8}$') `
        'The uninstall InstallDate is missing or invalid.'
    $installTimestamp = [DateTimeOffset]::MinValue
    Assert-Condition (
        [DateTimeOffset]::TryParse(
            [string]$uninstallKey.GetValue('InstallTimestampUtc', ''),
            [Globalization.CultureInfo]::InvariantCulture,
            [Globalization.DateTimeStyles]::RoundtripKind,
            [ref]$installTimestamp)) `
        'The uninstall InstallTimestampUtc is missing or invalid.'
    Assert-Condition (
        [int]$uninstallKey.GetValue('AddedToSystemPath', 0) -eq 1) `
        'The uninstall entry does not record the PATH registration.'
    $systemPowerShell = Join-Path ([Environment]::SystemDirectory) `
        'WindowsPowerShell\v1.0\powershell.exe'
    $expectedUninstallCommand = ('"{0}" -NoProfile -WindowStyle Hidden ' +
        '-ExecutionPolicy Bypass -File "{1}" -Uninstall') -f `
        $systemPowerShell, $installedInstaller
    Assert-Condition (
        [string]$uninstallKey.GetValue('PowerShellHostPath', '') -eq $systemPowerShell) `
        'The uninstall entry does not record its PowerShell host path.'
    Assert-Condition (
        [string]$uninstallKey.GetValue(
            'PowerShellHostDisplayName', '') -eq 'Windows PowerShell 5.1') `
        'The uninstall entry does not record its PowerShell host display name.'
    Assert-Condition (
        [string]$uninstallKey.GetValue('UninstallString', '') -eq $expectedUninstallCommand) `
        'The uninstall entry does not launch the selected PowerShell host.'
    Assert-Condition (Test-SystemPathEntry) `
        'The installation directory is not registered exactly once in the system PATH.'
    Assert-Condition (Test-SystemPathValueKind) `
        'The system PATH registry value is not REG_EXPAND_SZ.'

    $configuration = [IO.File]::ReadAllText($configurationPath)
    Assert-Condition ($configuration -match '(?m)^Language=en\r?$') `
        'The installed configuration does not select English.'
}

function Remove-TestCertificate {
    $thumbprints = @()
    if (-not [string]::IsNullOrWhiteSpace($createdCertificateThumbprint)) {
        $thumbprints += $createdCertificateThumbprint
    }
    $thumbprints += @(Get-ChildItem Cert:\LocalMachine\My |
        Where-Object { $_.Subject -eq $certificateSubject } |
        ForEach-Object { $_.Thumbprint })
    foreach ($thumbprint in @($thumbprints | Select-Object -Unique)) {
        foreach ($storeName in @('My', 'Root', 'TrustedPublisher')) {
            $certificatePath =
                "Cert:\LocalMachine\$storeName\$thumbprint"
            if (Test-Path -LiteralPath $certificatePath) {
                Remove-Item -LiteralPath $certificatePath -Force
            }
        }
    }
}

function Invoke-BestEffortCleanup {
    if (-not $ownsCleanEnvironment) {
        return
    }
    if (Test-Path -LiteralPath $installedInstaller -PathType Leaf) {
        try {
            & $installedInstaller -Uninstall -NoSuccessDialog
        }
        catch {
            Write-Warning "Installed uninstaller cleanup failed: $_"
        }
    }
    $service = Get-Service -Name $serviceName -ErrorAction SilentlyContinue
    if ($service) {
        try {
            if ($service.Status -ne 'Stopped') {
                Stop-Service -Name $serviceName -Force
            }
            & "$env:SystemRoot\System32\sc.exe" delete $serviceName | Out-Null
        }
        catch {
            Write-Warning "Broker service cleanup failed: $_"
        }
    }
    foreach ($path in @(
        $eventSourcePath,
        $uninstallRegistryPath,
        $trayUninstallRegistryPath,
        $brokerStoreDirectory,
        $installDirectory
    )) {
        if (Test-Path -LiteralPath $path) {
            try {
                Remove-Item -LiteralPath $path -Recurse -Force
            }
            catch {
                Write-Warning "Path cleanup failed for '$path': $_"
            }
        }
    }
    try {
        Remove-SystemPathEntry
    }
    catch {
        Write-Warning "System PATH cleanup failed: $_"
    }
    try {
        Remove-TestCertificate
    }
    catch {
        Write-Warning "Certificate cleanup failed: $_"
    }
}

Assert-Condition (
    $PSVersionTable.PSEdition -eq 'Desktop' -and
    $PSVersionTable.PSVersion.Major -eq 5) `
    'The test must run with Windows PowerShell 5.1.'
Assert-Administrator
$packageRoot = (Resolve-Path -LiteralPath $PackageDirectory).ProviderPath
$signer = Join-Path $packageRoot 'UserCodeSigning\Sign-xucRunPackage.ps1'
$installer = Join-Path $packageRoot 'Install-xucRun.ps1'
Assert-Condition (Test-Path -LiteralPath $signer -PathType Leaf) `
    "Package signer is missing: $signer"
Assert-Condition (Test-Path -LiteralPath $installer -PathType Leaf) `
    "Installer is missing: $installer"
$installerSource = [IO.File]::ReadAllText($installer)
foreach ($requiredContract in @(
    'function Confirm-Uninstall',
    "'YesNo', 'Warning', 'Button2'",
    'Write-UninstallDiagnostic',
    'Show-UninstallFailure',
    'InstallerLogs',
    'Open log folder',
    'alle gegebenenfalls vorhandenen gespeicherten Anmeldedaten und Freigaben',
    'all stored credentials and approvals, if present',
    'Entfernt wurden:',
    'Removed:'
)) {
    Assert-Condition $installerSource.Contains($requiredContract) `
        "Installer uninstall confirmation contract is missing '$requiredContract'."
}
Assert-StagingProtection -ScriptPath $installer
Assert-StagingProtection -ScriptPath $signer
Assert-NoStagingRemnants

Assert-Condition (-not (Get-Service -Name $serviceName -ErrorAction SilentlyContinue)) `
    'The runner already has an xucRunBroker service.'
foreach ($path in @(
    $installDirectory,
    $uninstallRegistryPath,
    $brokerStoreDirectory
)) {
    Assert-Condition (-not (Test-Path -LiteralPath $path)) `
        "The runner is not clean: $path already exists."
}
$preexistingCertificate = @(Get-ChildItem Cert:\LocalMachine\My |
    Where-Object { $_.Subject -eq $certificateSubject })
Assert-Condition ($preexistingCertificate.Count -eq 0) `
    "The runner already contains the test certificate: $certificateSubject"
$ownsCleanEnvironment = $true

$testError = $null
try {
    & $signer `
        -PackageDirectory $packageRoot `
        -CertificateName $certificateName `
        -CertificateValidityYears 1

    $createdCertificates = @(Get-ChildItem Cert:\LocalMachine\My |
        Where-Object { $_.Subject -eq $certificateSubject })
    Assert-Condition ($createdCertificates.Count -eq 1) `
        'The local signing workflow did not create exactly one test certificate.'
    $createdCertificateThumbprint = $createdCertificates[0].Thumbprint

    & $signer `
        -PackageDirectory $packageRoot `
        -CertificateName $certificateName `
        -CertificateValidityYears 1
    $reusedCertificates = @(Get-ChildItem Cert:\LocalMachine\My |
        Where-Object { $_.Subject -eq $certificateSubject })
    Assert-Condition (
        $reusedCertificates.Count -eq 1 -and
        $reusedCertificates[0].Thumbprint -eq $createdCertificateThumbprint) `
        'The local signing workflow did not reuse its existing valid certificate.'
    Assert-NoStagingRemnants

    & $installer `
        -PackageDirectory $packageRoot `
        -Language en `
        -AddToSystemPath
    Assert-InstalledState
    Assert-NoStagingRemnants
    Invoke-InfoCheck

    Start-Service -Name $serviceName
    (Get-Service -Name $serviceName).WaitForStatus(
        [System.ServiceProcess.ServiceControllerStatus]::Running,
        [TimeSpan]::FromSeconds(30))
    foreach ($name in @('LICENSE', 'NOTICE')) {
        [IO.File]::WriteAllText((Join-Path $installDirectory "$name-xucRun.txt"), 'legacy')
        [IO.File]::WriteAllText((Join-Path $installDirectory "$name-xucRun-Tray.txt"), 'tray')
    }
    & $installer `
        -PackageDirectory $packageRoot `
        -Language en `
        -AddToSystemPath
    Assert-InstalledState
    foreach ($name in @('LICENSE', 'NOTICE')) {
        Assert-Condition (-not (Test-Path -LiteralPath (
            Join-Path $installDirectory "$name-xucRun.txt"))) `
            "The legacy Core $name was not removed."
        Assert-Condition ([IO.File]::ReadAllText(
            (Join-Path $installDirectory "$name-xucRun-Tray.txt")) -eq 'tray') `
            "Core installation changed the legacy Tray $name."
    }
    Assert-Condition (
        (Get-Service -Name $serviceName).Status -eq
        [System.ServiceProcess.ServiceControllerStatus]::Running) `
        'Repair installation did not restore the previously running broker service.'

    # A stand-in for the Tray machine installer: it accepts only the unattended
    # uninstall call, fails while the marker file exists, and otherwise removes
    # the stand-in Tray file, its uninstall entry, and itself.
    $installedTray = Join-Path $installDirectory 'xucRunTray.exe'
    $installedTrayInstaller = Join-Path $installDirectory 'Install-xucRunTray.ps1'
    $trayRemovalFailureMarker = Join-Path $installDirectory 'TrayRemovalFails.txt'
    Set-Content -LiteralPath $installedTray -Encoding Ascii -Value 'test'
    Set-Content -LiteralPath $installedTrayInstaller -Encoding Ascii -Value @(
        'param([switch]$Uninstall, [switch]$NoSuccessDialog)'
        '$ErrorActionPreference = ''Stop'''
        'if (-not $Uninstall -or -not $NoSuccessDialog) { exit 2 }'
        '$directory = Split-Path -Parent $PSCommandPath'
        'if (Test-Path -LiteralPath (Join-Path $directory ''TrayRemovalFails.txt'')) { exit 1 }'
        'Remove-Item -LiteralPath (Join-Path $directory ''xucRunTray.exe'') -Force'
        ('Remove-Item -LiteralPath ''' + $trayUninstallRegistryPath + ''' -Recurse -Force')
        'Remove-Item -LiteralPath $PSCommandPath -Force'
    )
    New-Item -Path $trayUninstallRegistryPath -Force | Out-Null
    New-ItemProperty -Path $trayUninstallRegistryPath -Name QuietUninstallString `
        -PropertyType String -Value 'registered' -Force | Out-Null
    $uninstallLogDirectory = Join-Path $brokerStoreDirectory 'InstallerLogs'
    $uninstallLogCount = @(Get-ChildItem -LiteralPath $uninstallLogDirectory `
        -Filter 'xucRun-Uninstall-*.log' -ErrorAction SilentlyContinue).Count
    $trayBlockedUninstall = $null
    try {
        & $installedInstaller -Uninstall -NoSuccessDialog
    }
    catch {
        $trayBlockedUninstall = $_
    }
    Assert-Condition ($null -ne $trayBlockedUninstall) `
        'Uninstall was not blocked by a Tray add-on whose installer is unsigned.'
    Assert-Condition (
        $trayBlockedUninstall.Exception.Message -match
        'xucRun Tray (ist noch installiert|is still installed)') `
        'Blocked uninstall did not explain that xucRun Tray must be removed first.'
    Assert-Condition (
        @(Get-ChildItem -LiteralPath $uninstallLogDirectory `
            -Filter 'xucRun-Uninstall-*.log' -ErrorAction SilentlyContinue).Count -eq
        $uninstallLogCount + 1) `
        'A failed uninstall without dialogs did not write its diagnostic log.'
    Assert-InstalledState

    $traySignature = Set-AuthenticodeSignature -FilePath $installedTrayInstaller `
        -Certificate (Get-Item -LiteralPath (
            "Cert:\LocalMachine\My\$createdCertificateThumbprint")) `
        -HashAlgorithm SHA256
    Assert-Condition (
        $traySignature.Status -eq [Management.Automation.SignatureStatus]::Valid) `
        "The stand-in Tray installer could not be signed: $($traySignature.Status)"
    Set-Content -LiteralPath $trayRemovalFailureMarker -Encoding Ascii -Value 'fail'
    $trayFailedUninstall = $null
    try {
        & $installedInstaller -Uninstall -NoSuccessDialog
    }
    catch {
        $trayFailedUninstall = $_
    }
    Assert-Condition ($null -ne $trayFailedUninstall) `
        'Uninstall continued although the Tray add-on could not be removed.'
    Assert-Condition (
        $trayFailedUninstall.Exception.Message -match
        'xucRun Tray (konnte nicht deinstalliert werden|could not be uninstalled)') `
        'Failed Tray removal did not explain why the uninstall stopped.'
    Assert-InstalledState
    Remove-Item -LiteralPath $trayRemovalFailureMarker -Force

    & $installedInstaller -Uninstall -NoSuccessDialog
    Wait-ServiceAbsent
    Assert-Condition (-not (Test-Path -LiteralPath $trayUninstallRegistryPath)) `
        'The Tray uninstall entry remains after uninstall.'
    Assert-Condition (-not (Test-Path -LiteralPath $installDirectory)) `
        'The install directory remains after uninstall.'
    Assert-Condition (-not (Test-Path -LiteralPath $uninstallRegistryPath)) `
        'The uninstall registry entry remains after uninstall.'
    Assert-Condition (-not (Test-SystemPathEntry)) `
        'The system PATH entry remains after uninstall.'
    Assert-Condition (Test-SystemPathValueKind) `
        'The system PATH registry value is not REG_EXPAND_SZ after uninstall.'
    Assert-Condition (-not (Test-Path -LiteralPath $brokerStoreDirectory)) `
        'Broker product data remains after uninstall.'
    foreach ($storeName in @('My', 'Root', 'TrustedPublisher')) {
        Assert-Condition (
            -not (Test-Path -LiteralPath (
                "Cert:\LocalMachine\$storeName\$createdCertificateThumbprint"))) `
            "The signing certificate remains in LocalMachine\$storeName."
    }

    Write-Host 'xucRun installer smoke test passed.'
}
catch {
    $testError = $_
}
finally {
    Invoke-BestEffortCleanup
}

if ($testError) {
    throw $testError
}
