<#
.SYNOPSIS
Validates repository file documentation and installer runtime staging.

.DESCRIPTION
Enumerates every tracked or unignored repository file, verifies exact
duplicate-free FILE_REGISTER.md coverage in an order by character code without
regard to case, which Windows PowerShell and PowerShell 7 evaluate identically,
and validates structured Purpose and
Approach metadata for each supported commentable format except the two
explicitly path-bound changelog exceptions. For PowerShell it preserves the
stronger comment-based-help contract and checks that documented parameters
match declared parameters. It then parses Installer-Gui.ps1 and checks that a
user-selected Visual C++ redistributable is copied into protected staging,
validated there, and only then executed. It checks that installation remains
disabled until license and security information are acknowledged, and during
installation or when the certificate is ambiguous. Finally it checks that the machine
installer remains authoritative for broker-protocol compatibility during both graphical and
manual installation, while the graphical installer disables installation for incomplete,
unregistered, or differently signed Tray files before runtime installation or package signing.
It verifies that automatic application
language is selected by default, remains separate from the effective installer UI language,
and is passed to the machine installer, while explicit German and English choices update both.
It exercises installed-product detection with legacy registry data that lacks
the newer installation-location and PowerShell-host values.
It verifies in an isolated temporary directory that captured child-process
output is decoded with the system OEM code page and freed from ANSI color
sequences before it is displayed.
It also runs the silent-failure handling of the graphical installer in an
isolated temporary directory and checks that a failure ends the script
unchanged, that the diagnostic log is written only in silent mode, and that a
file linked under the log name is not overwritten.
With mocked package queries it verifies that the machine installer and the package signer
accept a PowerShell app package only when it is provisioned for all users, and that both
accept the protected Windows PowerShell path but reject a host in a temporary directory.
It verifies that the graphical installer reports the configured Windows UAC and built-in
Administrator Admin Approval Mode policies without changing them and exposes contextual
documentation whenever either state is disabled or unavailable.
It also verifies that the graphical installer uses the packaged red approval icon for its
elevated window while retaining the standard xucRun application icon as a visible header logo.
The native and PowerShell installer sources are checked for the noninteractive
/silent path and quiet uninstall registration used by package managers, and
the native source for the help request in both languages. With mocked log and
dialog functions it checks that a failed uninstall writes its diagnostic log
with and without dialogs and ends with the original error. In child processes
it checks that an uninstall started without administrator privileges requests
them and returns that result unless NoElevation is given, and, when the test
itself runs elevated, that the relaunched script receives the switches and its
exit code is returned.
Every project that links with Control Flow Guard must also compile with it.
The installer project must pass the MSVC toolset version to the native
installer, which hands it to the graphical installer as the minimum Visual C++
runtime version instead of a constant.
Finally it checks that the machine
installer embeds the Apache license and notice without additional selling
restrictions, that the translated license-tab introduction matches the
license declaration in each README and fits
above the full license text, and that the GUI connects the
acknowledgment control to the installation gate. It also verifies that both
localized checkbox labels distinguish agreement to the license terms from
confirming that the security information was read and understood. The displayed security
notice is compared with both README languages, and GUI text formatting
is checked with non-default Windows paths and a runtime version. It checks that the machine
Core /info resources identify the project as open source under Apache License
2.0 in both languages. It also checks that the machine
installer and the package signer create their staging directories together
with the restricting access control list, avoid environment-derived and
temporary staging paths, and keep their verification steps in order, that
neither the graphical installer nor the C++ sources locate product or system
directories through environment variables, and that the broker decodes its
diagnostic pipe contracts only in Debug builds.
It also tests Core legal-file destinations and migration in an isolated
temporary directory.

.EXAMPLE
.\Test-InstallerGuiSecurity.ps1

Runs the repository file-documentation and installer staging contract
checks.

.NOTES
Requires Windows PowerShell, Windows Forms, and Git in a working tree of this repository. Commentable
formats without a structural validator and non-PowerShell script extensions
fail explicitly. Generated BuildVersion.h metadata is also checked in its generator. The
existing UTF-16 registry export is treated as a byte-stable format exception
because Git handles it as binary. Raster images, icons, and MPEG-4
documentation videos are validated through FILE_REGISTER.md because their
formats cannot carry the structured metadata head; SVG graphics carry it as an
XML comment. CHANGELOG.md and CHANGELOG.de.md are the
only commentable files exempt from structured metadata heads. The test creates
and removes isolated temporary directories for legal-file migration, child
output, the silent-failure log, the uninstall elevation cases, and the
PowerShell path check; it
performs no installation, signing, network, service, registry, or certificate
operation. Documentation, parser, parameter, and
staging-contract violations are terminating errors and yield a nonzero host
exit code. Success returns exit code 0.
#>
[CmdletBinding()]
param()

$ErrorActionPreference = 'Stop'

function Get-OrderedPaths {
    # Orders paths by character code without regard to case. Culture-aware
    # sorting weights punctuation such as hyphens differently in Windows
    # PowerShell and PowerShell 7, so both would judge the same register
    # differently. Paths that differ only in case follow their exact codes.
    param([string[]]$Paths)

    $ordered = [string[]]@($Paths)
    [Array]::Sort($ordered, [Comparison[string]]{
        param($left, $right)
        $result = [string]::Compare(
            $left, $right, [StringComparison]::OrdinalIgnoreCase)
        if ($result -ne 0) {
            return $result
        }
        return [string]::CompareOrdinal($left, $right)
    })
    return $ordered
}

function Get-RepositoryVisibleFiles {
    $files = @(& git -C $PSScriptRoot ls-files --cached --others `
        --exclude-standard)
    if ($LASTEXITCODE -ne 0) {
        throw "Git file enumeration failed with exit code $LASTEXITCODE."
    }
    if ($files.Count -eq 0) {
        throw 'No tracked or unignored repository files were found.'
    }
    return @(Get-OrderedPaths -Paths $files)
}

function Assert-FileRegister {
    param([string[]]$RepositoryFiles)

    $registerPath = Join-Path $PSScriptRoot 'FILE_REGISTER.md'
    if (-not (Test-Path -LiteralPath $registerPath -PathType Leaf)) {
        throw 'FILE_REGISTER.md is missing.'
    }

    $entries = @(
        foreach ($line in (Get-Content -LiteralPath $registerPath)) {
            if ($line -match
                '^\| `(?<Path>[^`]+)` \| (?<Class>[^|]*) \| (?<Purpose>[^|]*) \|$') {
                [pscustomobject]@{
                    Path = $Matches.Path
                    Class = $Matches.Class.Trim()
                    Purpose = $Matches.Purpose.Trim()
                }
            }
        }
    )
    if ($entries.Count -eq 0) {
        throw 'FILE_REGISTER.md contains no file entries.'
    }

    $duplicates = @($entries | Group-Object Path | Where-Object Count -gt 1)
    if ($duplicates.Count -ne 0) {
        throw 'FILE_REGISTER.md contains duplicate paths: ' +
            (($duplicates.Name | Sort-Object) -join ', ')
    }
    $emptyEntries = @($entries | Where-Object {
        [string]::IsNullOrWhiteSpace($_.Class) -or
        [string]::IsNullOrWhiteSpace($_.Purpose)
    })
    if ($emptyEntries.Count -ne 0) {
        throw 'FILE_REGISTER.md contains empty class or purpose values: ' +
            (($emptyEntries.Path | Sort-Object) -join ', ')
    }

    $registeredPaths = @($entries.Path)
    $missing = @($RepositoryFiles | Where-Object {
        $_ -notin $registeredPaths
    })
    $extra = @($registeredPaths | Where-Object {
        $_ -notin $RepositoryFiles
    })
    if ($missing.Count -ne 0 -or $extra.Count -ne 0) {
        throw 'FILE_REGISTER.md coverage differs from Git-visible files. ' +
            "Missing: $($missing -join ', '); extra: $($extra -join ', ')."
    }

    $sortedPaths = @(Get-OrderedPaths -Paths $registeredPaths)
    if (($registeredPaths -join "`n") -cne ($sortedPaths -join "`n")) {
        $firstDifference = @(0..($registeredPaths.Count - 1) | Where-Object {
            $registeredPaths[$_] -cne $sortedPaths[$_]
        })[0]
        throw 'FILE_REGISTER.md entries must be ordered by character code ' +
            "without regard to case. Expected '$($sortedPaths[$firstDifference])' " +
            "where '$($registeredPaths[$firstDifference])' is listed."
    }
}

function Assert-StructuredFileHeaders {
    param([string[]]$RepositoryFiles)

    $nonCommentableExtensions = @(
        '.ico', '.jpg', '.mp4', '.png', '.sln', '.txt'
    )
    $nonCommentableNames = @('LICENSE', 'NOTICE')
    $headerExceptionPaths = @('CHANGELOG.de.md', 'CHANGELOG.md')
    foreach ($relativePath in $RepositoryFiles) {
        $extension = [IO.Path]::GetExtension($relativePath).ToLowerInvariant()
        $fileName = [IO.Path]::GetFileName($relativePath)
        $path = Join-Path $PSScriptRoot (
            $relativePath.Replace('/', [IO.Path]::DirectorySeparatorChar))
        if ($relativePath -in $headerExceptionPaths) {
            continue
        }
        if ($extension -eq '.ps1') {
            continue
        }
        if ($extension -eq '.reg') {
            $registryBytes = [IO.File]::ReadAllBytes($path)
            if ($registryBytes.Length -lt 2 -or
                $registryBytes[0] -ne 0xFF -or
                $registryBytes[1] -ne 0xFE) {
                throw "Registry format exception must remain UTF-16 LE: " +
                    $relativePath
            }
            continue
        }
        if ($extension -in $nonCommentableExtensions -or
            $fileName -in $nonCommentableNames) {
            continue
        }

        $text = [IO.File]::ReadAllText($path)
        $pattern = switch ($extension) {
            { $_ -in @('.cpp', '.h', '.inl', '.rc') } {
                '\A// Purpose: (?<Purpose>[^\r\n]+)\r?\n' +
                    '// Approach: (?<Approach>[^\r\n]+)'
                break
            }
            '.md' {
                '\A<!--\r?\nPurpose: (?<Purpose>[^\r\n]+)\r?\n' +
                    'Approach: (?<Approach>[^\r\n]+)\r?\n-->'
                break
            }
            { $_ -in @('.gitattributes', '.gitignore', '.yml') } {
                '\A# Purpose: (?<Purpose>[^\r\n]+)\r?\n' +
                    '# Approach: (?<Approach>[^\r\n]+)'
                break
            }
            { $_ -in @('.props', '.svg', '.targets', '.vcxproj') } {
                '\A(?:<\?xml[^\r\n]+\?>\r?\n)?' +
                    '<!--\r?\n' +
                    'Purpose: (?<Purpose>[^\r\n]+)\r?\n' +
                    'Approach: (?<Approach>[^\r\n]+)\r?\n' +
                    '-->'
                break
            }
            default {
                throw "Text or unknown file type has no structural header " +
                    "validator: $relativePath"
            }
        }

        $match = [regex]::Match($text, $pattern)
        if (-not $match.Success -or
            [string]::IsNullOrWhiteSpace($match.Groups['Purpose'].Value) -or
            [string]::IsNullOrWhiteSpace($match.Groups['Approach'].Value)) {
            throw "File head lacks integrated Purpose and Approach metadata: " +
                $relativePath
        }
    }

    $generatorPath = Join-Path $PSScriptRoot `
        'xucRunSharedResources\Increment-BuildNumber.ps1'
    $generatorText = [IO.File]::ReadAllText($generatorPath)
    $generatedHeaderLines = @(
        '// Purpose: Provides the auto-generated product version macros shared by all build targets.',
        '// Approach: Generated by Increment-BuildNumber.ps1 from version.txt and the persisted build counter; do not edit manually.'
    )
    foreach ($line in $generatedHeaderLines) {
        if (-not $generatorText.Contains($line)) {
            throw "BuildVersion.h generator omits metadata: $line"
        }
    }
}

function Assert-ScriptHeaderDocumentation {
    $trackedScripts = @(& git -C $PSScriptRoot ls-files --cached --others `
        --exclude-standard -- `
        '*.ps1' '*.bat' '*.cmd' '*.py')
    if ($LASTEXITCODE -ne 0) {
        throw "git ls-files failed with exit code $LASTEXITCODE."
    }
    if ($trackedScripts.Count -eq 0) {
        throw 'No tracked scripts were found.'
    }

    foreach ($relativePath in $trackedScripts) {
        $extension = [IO.Path]::GetExtension($relativePath)
        if ($extension -ine '.ps1') {
            throw "Tracked script type '$extension' has no structural " +
                "documentation validator: $relativePath"
        }

        $scriptPath = Join-Path $PSScriptRoot (
            $relativePath.Replace('/', [IO.Path]::DirectorySeparatorChar))
        $scriptTokens = $null
        $scriptErrors = $null
        $scriptAst = [Management.Automation.Language.Parser]::ParseFile(
            $scriptPath, [ref]$scriptTokens, [ref]$scriptErrors)
        if ($scriptErrors.Count -ne 0) {
            throw "PowerShell parser error in '$relativePath': " +
                ($scriptErrors.Message -join '; ')
        }

        $help = $scriptAst.GetHelpContent()
        if (-not $help) {
            throw "Script has no PowerShell comment-based help: $relativePath"
        }
        if ([string]::IsNullOrWhiteSpace($help.Synopsis) -or
            [string]::IsNullOrWhiteSpace($help.Description) -or
            [string]::IsNullOrWhiteSpace($help.Notes) -or
            $help.Examples.Count -lt 1) {
            throw "Script help is incomplete: $relativePath"
        }

        $declaredParameters = @(
            if ($scriptAst.ParamBlock) {
                $scriptAst.ParamBlock.Parameters |
                    ForEach-Object { $_.Name.VariablePath.UserPath }
            }
        )
        $documentedParameters = @($help.Parameters.Keys)
        $missingParameters = @($declaredParameters | Where-Object {
            $_ -notin $documentedParameters
        })
        $extraParameters = @($documentedParameters | Where-Object {
            $_ -notin $declaredParameters
        })
        $emptyParameters = @($documentedParameters | Where-Object {
            [string]::IsNullOrWhiteSpace($help.Parameters[$_])
        })
        if ($missingParameters.Count -ne 0 -or
            $extraParameters.Count -ne 0 -or
            $emptyParameters.Count -ne 0) {
            throw "Script help parameters do not match '$relativePath'. " +
                "Missing: $($missingParameters -join ', '); " +
                "extra: $($extraParameters -join ', '); " +
                "empty: $($emptyParameters -join ', ')."
        }
    }
}

$repositoryFiles = @(Get-RepositoryVisibleFiles)
Assert-FileRegister -RepositoryFiles $repositoryFiles
Assert-StructuredFileHeaders -RepositoryFiles $repositoryFiles
Assert-ScriptHeaderDocumentation

$path = Join-Path $PSScriptRoot 'xucRunInstaller\Installer-Gui.ps1'
$tokens = $null
$errors = $null
$guiSource = [IO.File]::ReadAllText($path)
$ast = [Management.Automation.Language.Parser]::ParseInput(
    $guiSource, [ref]$tokens, [ref]$errors)
if ($errors.Count -ne 0) {
    throw "PowerShell parser error: $($errors.Message -join '; ')"
}
$getInstalledProductStateFunction = $ast.Find({
    param($node)
    $node -is [Management.Automation.Language.FunctionDefinitionAst] -and
    $node.Name -eq 'Get-InstalledProductState'
}, $true)
if (-not $getInstalledProductStateFunction) {
    throw 'Installed-product state function was not found.'
}
& {
    $uninstallPath =
        'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\xucRun'
    $legacyKey = [pscustomobject]@{}
    $legacyKey | Add-Member -MemberType ScriptMethod -Name GetValue -Value {
        param($name, $defaultValue)
        if ($name -eq 'DisplayVersion') {
            return '0.9.1.10'
        }
        return $defaultValue
    }
    function Test-Path {
        param([string]$LiteralPath, [string]$PathType)
        if ([string]::IsNullOrWhiteSpace($LiteralPath)) {
            throw 'Legacy installation detection passed an empty path.'
        }
        return $LiteralPath -eq $uninstallPath
    }
    function Get-Item {
        param([string]$LiteralPath)
        if ($LiteralPath -ne $uninstallPath) {
            throw "Unexpected installed-product path: $LiteralPath"
        }
        return $legacyKey
    }

    . ([scriptblock]::Create(
        $getInstalledProductStateFunction.Extent.Text))
    $legacyState = Get-InstalledProductState
    if ($legacyState.Version -ne '0.9.1.10' -or
        $null -ne $legacyState.InstalledAt -or
        -not [string]::IsNullOrWhiteSpace(
            $legacyState.PowerShellDisplayName)) {
        throw 'Legacy installed-product state was not handled safely.'
    }
}
$readChildProcessOutputFunction = $ast.Find({
    param($node)
    $node -is [Management.Automation.Language.FunctionDefinitionAst] -and
    $node.Name -eq 'Read-ChildProcessOutput'
}, $false)
if (-not $readChildProcessOutputFunction) {
    throw 'Installer child-output reader was not found.'
}
$childOutputTestRoot = Join-Path ([IO.Path]::GetTempPath()) (
    'xucRunChildOutputTest-' + [Guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $childOutputTestRoot | Out-Null
try {
    # ESC[31;1m, "A", one non-ASCII byte of the OEM code page, ESC[0m.
    $childOutputPath = Join-Path $childOutputTestRoot 'stderr.log'
    [IO.File]::WriteAllBytes($childOutputPath, [byte[]](
        0x1B, 0x5B, 0x33, 0x31, 0x3B, 0x31, 0x6D, 0x41, 0x81, 0x1B, 0x5B, 0x30, 0x6D))
    $expectedChildOutput = [Text.Encoding]::GetEncoding(
        [int](Get-ItemProperty -LiteralPath `
            'HKLM:\SYSTEM\CurrentControlSet\Control\Nls\CodePage').OEMCP).GetString(
        [byte[]](0x41, 0x81))
    . ([scriptblock]::Create($readChildProcessOutputFunction.Extent.Text))
    if ((Read-ChildProcessOutput -Path $childOutputPath) -cne $expectedChildOutput -or
        (Read-ChildProcessOutput -Path (
            Join-Path $childOutputTestRoot 'missing.log')) -ne '') {
        throw 'Installer does not turn child process output into readable plain text.'
    }
}
finally {
    Remove-Item -LiteralPath $childOutputTestRoot -Recurse -Force
}
$writeSilentDiagnosticLogFunction = $ast.Find({
    param($node)
    $node -is [Management.Automation.Language.FunctionDefinitionAst] -and
    $node.Name -eq 'Write-SilentDiagnosticLog'
}, $false)
$silentFailureTrap = $ast.Find({
    param($node)
    $node -is [Management.Automation.Language.TrapStatementAst]
}, $false)
if (-not $writeSilentDiagnosticLogFunction -or -not $silentFailureTrap) {
    throw 'Installer silent-failure log handling was not found.'
}
$silentLogTestRoot = Join-Path ([IO.Path]::GetTempPath()) (
    'xucRunSilentLogTest-' + [Guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $silentLogTestRoot | Out-Null
try {
    $silentLogPath = Join-Path $silentLogTestRoot 'xucRun-Installer.log'
    $linkedFilePath = Join-Path $silentLogTestRoot 'linked.txt'
    $silentRun = [scriptblock]::Create((@(
        'param($Silent, $silentDiagnosticLogPath)'
        $writeSilentDiagnosticLogFunction.Extent.Text
        $silentFailureTrap.Extent.Text
        "throw 'Simulated installation failure.'"
        "'continued'"
    ) -join "`r`n"))
    foreach ($silent in @($true, $false)) {
        # The log name is taken by a hard link to another file.
        [IO.File]::WriteAllText($linkedFilePath, 'linked content')
        New-Item -ItemType HardLink -Path $silentLogPath -Value $linkedFilePath |
            Out-Null
        $silentResult = $null
        $silentFailure = $null
        try {
            $silentResult = & $silentRun $silent $silentLogPath
        }
        catch {
            $silentFailure = $_
        }
        $silentLog = [IO.File]::ReadAllText($silentLogPath)
        if (-not $silentFailure -or $silentResult -or
            $silentFailure.Exception.Message -cne 'Simulated installation failure.') {
            throw 'Installer silent-failure handling changes how the error ends the script.'
        }
        if ([IO.File]::ReadAllText($linkedFilePath) -cne 'linked content') {
            throw 'Installer silent-failure log overwrote the file its name pointed to.'
        }
        if ($silentLog.Contains('Simulated installation failure.') -ne $silent) {
            throw 'Installer writes its failure log only, and always, in silent mode.'
        }
        Remove-Item -LiteralPath $silentLogPath, $linkedFilePath -Force
    }
}
finally {
    Remove-Item -LiteralPath $silentLogTestRoot -Recurse -Force
}
foreach ($contract in @(
    '$script:initialInstallerLanguage = Get-InitialInstallerLanguage',
    'Set-SelectedLanguage -SelectedLanguage ''auto''',
    '@(''auto'', ''de'', ''en'')[',
    '-Language'', $script:selectedLanguage',
    '[Drawing.Icon]::ExtractAssociatedIcon($packageApprovalPath)',
    '[Drawing.Icon]::ExtractAssociatedIcon($packageClientPath)',
    '$form.Icon = $windowIcon',
    '$logo.Image = $logoIcon.ToBitmap()',
    '''EnableLUA''',
    '''FilterAdministratorToken''',
    '$uacDocumentationLink.Add_LinkClicked({',
    '$sessionUserSid\Control Panel\Desktop',
    '$sessionUserSid\Control Panel\International\User Profile',
    'PreferredUILanguages',
    '$acknowledgment.Checked = $false',
    '$acknowledgment.Add_CheckedChanged({ Update-InstallAvailability })',
    '$script:installInProgress = $true',
    '$script:trayCompatibilityState = Get-TrayCompatibilityState',
    '$script:trayCompatibilityState.Kind -ne ''Incompatible''',
    '$licenseDetails.Text = (($licenseText',
    '$securityTab.Controls.Add($securityDetails)',
    '$licenseTab.Controls.Add($licenseIntroduction)',
    '$licenseTab.Controls.Add($licenseDetails)',
    '$licenseIntroduction.Text = Get-Text -Key LicenseIntroduction',
    '$readmeLink.Add_LinkClicked({',
    'Eine Aktualisierung derselben PowerShell am',
    'Updating the same PowerShell at its unchanged installation location',
    'ein erneuter Installerlauf den Deinstallationseintrag',
    'running the installer again repairs the uninstall entry',
    'Bei der letzten Installation verwendete PowerShell',
    'PowerShell used for the last installation',
    'LicenseTab = ''Lizenzbedingungen''',
    'LicenseTab = ''License terms'''
)) {
    if (-not $guiSource.Contains($contract)) {
        throw "License and security acknowledgment contract is missing: $contract"
    }
}
$textsAssignment = $ast.Find({
    param($node)
    $node -is [Management.Automation.Language.AssignmentStatementAst] -and
    $node.Left.Extent.Text -eq '$texts'
}, $true)
if (-not $textsAssignment) {
    throw 'Installer translations were not found.'
}
. ([scriptblock]::Create($textsAssignment.Extent.Text))
$languageSelectionFunction = $ast.Find({
    param($node)
    $node -is [Management.Automation.Language.FunctionDefinitionAst] -and
    $node.Name -eq 'Set-SelectedLanguage'
}, $true)
if (-not $languageSelectionFunction) {
    throw 'Installer language selection logic was not found.'
}
& {
    . ([scriptblock]::Create($languageSelectionFunction.Extent.Text))
    $script:initialInstallerLanguage = 'de'
    Set-SelectedLanguage -SelectedLanguage 'auto'
    if ($script:selectedLanguage -ne 'auto' -or $script:language -ne 'de') {
        throw 'Automatic language must retain the German effective installer language.'
    }
    Set-SelectedLanguage -SelectedLanguage 'en'
    if ($script:selectedLanguage -ne 'en' -or $script:language -ne 'en') {
        throw 'Explicit English must update the selection and installer UI language.'
    }
    Set-SelectedLanguage -SelectedLanguage 'de'
    if ($script:selectedLanguage -ne 'de' -or $script:language -ne 'de') {
        throw 'Explicit German must update the selection and installer UI language.'
    }
}
$expectedAcknowledgments = @{
    de = 'Ich stimme den Lizenzbedingungen zu und habe die Sicherheitshinweise verstanden.'
    en = 'I agree to the license terms and understand the security information.'
}
foreach ($language in @('de', 'en')) {
    if ($texts[$language].Acknowledgment -cne $expectedAcknowledgments[$language]) {
        throw "The $language installer acknowledgment label is incorrect."
    }
}
$getTextFunction = $ast.Find({
    param($node)
    $node -is [Management.Automation.Language.FunctionDefinitionAst] -and
    $node.Name -eq 'Get-Text'
}, $true)
if (-not $getTextFunction) {
    throw 'Installer translation formatter was not found.'
}
. ([scriptblock]::Create($getTextFunction.Extent.Text))
foreach ($language in @('de', 'en')) {
    $readmeName = if ($language -eq 'de') { 'README.de.md' } else { 'README.md' }
    $heading = if ($language -eq 'de') {
        'Sicherheitshinweise'
    } else {
        'Security information'
    }
    $readme = [IO.File]::ReadAllText((Join-Path $PSScriptRoot $readmeName))
    $changelogName = if ($language -eq 'de') {
        'CHANGELOG.de.md'
    } else {
        'CHANGELOG.md'
    }
    $changelog = [IO.File]::ReadAllText((Join-Path $PSScriptRoot $changelogName))
    $versionStatus = if ($language -eq 'de') {
        'Die Versionskennzeichnung `0.x.x.x` ist keine Qualit'
    } else {
        'The `0.x.x.x` version designation is not a quality'
    }
    if (-not $changelog.Contains($versionStatus)) {
        throw "$changelogName is missing the 0.x.x.x version status explanation."
    }
    $licenseHeading = if ($language -eq 'de') { 'Lizenz' } else { 'License' }
    $licenseSection = [regex]::Match($readme,
        '(?ms)^## ' + $licenseHeading + '\s*\r?\n(?<body>.*?)(?=^## |\z)')
    if (-not $licenseSection.Success -or
        $texts[$language].LicenseIntroduction -notmatch 'Apache License 2\.0' -or
        $licenseSection.Groups['body'].Value -notmatch 'Apache License 2\.0') {
        throw "Installer license introduction differs from $readmeName."
    }
    foreach ($entry in @(
        @{ Heading = $heading; Text = $texts[$language].SecurityNotice; Exact = $true }
    )) {
        $pattern = '(?ms)^> \*\*' + [regex]::Escape($entry.Heading) +
            ':\*\* (?<body>.*?)(?:\r?\n\r?\n|\z)'
        $match = [regex]::Match($readme, $pattern)
        if (-not $match.Success) {
            throw "$readmeName is missing the $($entry.Heading) block."
        }
        $expected = $match.Groups['body'].Value -replace '(?m)^> ?', '' `
            -replace '\[([^\]]+)\]\([^)]+\)', '$1' -replace '\s+', ' '
        $actual = $entry.Text -replace '\s+', ' '
        $expected = $expected.Trim()
        $actual = $actual.Trim()
        if (($entry.Exact -and $expected -cne $actual) -or
            (-not $entry.Exact -and -not $expected.StartsWith($actual))) {
            throw "Installer $($entry.Heading) text differs from $readmeName."
        }
        $script:language = $language
        $customData = 'R:\Custom Data'
        $customInstall = 'S:\Custom Programs\xucRun'
        $customLogs = 'R:\Custom Data\xucRun\InstallerLogs'
        $detailsText = Get-Text -Key Details -Arguments @(
            $customData, $customInstall, $customLogs, '99.2.3.4')
        foreach ($expected in @(
            $customData, $customInstall, $customLogs, '99.2.3.4', '-NoSuccessDialog'
        )) {
            if (-not $detailsText.Contains($expected)) {
                throw "Installer details for '$language' omit '$expected'."
            }
        }
        if ($detailsText -match '\{\d+\}' -or
            -not (Get-Text -Key Description -Arguments @($customInstall)).
                Contains($customInstall) -or
            -not (Get-Text -Key PathCheck -Arguments @($customInstall)).
                Contains($customInstall)) {
            throw "Installer paths are not formatted correctly for '$language'."
        }
        $readmeFile = if ($language -eq 'de') { 'README.de.md' } else { 'README.md' }
        if ($texts[$language].ReadmeUrl -cne
            "https://github.com/HT64/xucRun/blob/main/$readmeFile") {
            throw "Installer documentation link is incorrect for '$language'."
        }
    }
}
$getInstallNoticeFunction = $ast.Find({
    param($node)
    $node -is [Management.Automation.Language.FunctionDefinitionAst] -and
    $node.Name -eq 'Get-InstallNoticeText'
}, $true)
if (-not $getInstallNoticeFunction) {
    throw 'Installer operation notice formatter was not found.'
}
. ([scriptblock]::Create($getInstallNoticeFunction.Extent.Text))
$script:installedProductState = [pscustomobject]@{
    Version = '0.9.1.8'
    InstalledAt = [DateTimeOffset]'2026-11-12T22:59:00+01:00'
}
# The newer package version is derived from the installed one. Written as a
# second literal, a version change applied to this file once made both equal,
# so that the update notice was no longer exercised.
$installedTestVersion = [Version]$script:installedProductState.Version
$newerTestVersion = [Version]::new(
    $installedTestVersion.Major, $installedTestVersion.Minor,
    $installedTestVersion.Build, $installedTestVersion.Revision + 1).ToString()
foreach ($language in @('de', 'en')) {
    $script:language = $language
    $repairSentence = ($texts[$language].RepairNotice -split "`r`n")[-1]
    $updateSentence = ($texts[$language].UpdateNotice -split "`r`n")[-1]
    if ($repairSentence -ceq $updateSentence) {
        throw "Installer repair and update notices do not differ for '$language'."
    }
    $packageProductVersion = $script:installedProductState.Version
    $repairText = Get-InstallNoticeText
    if (-not $repairText.EndsWith($repairSentence, [StringComparison]::Ordinal)) {
        throw "Installer repair notice is incorrect for '$language'."
    }
    $packageProductVersion = $newerTestVersion
    $updateText = Get-InstallNoticeText
    if (-not $updateText.EndsWith($updateSentence, [StringComparison]::Ordinal)) {
        throw "Installer update notice is incorrect for '$language'."
    }
}
$installerResources = [IO.File]::ReadAllText(
    (Join-Path $PSScriptRoot 'xucRunInstaller\Installer.rc'))
$installerMain = [IO.File]::ReadAllText(
    (Join-Path $PSScriptRoot 'xucRunInstaller\main.cpp'))
$infoResources = [IO.File]::ReadAllText(
    (Join-Path $PSScriptRoot 'xucRunSharedResources\ClientResources.rc'))
foreach ($requiredInfoLicense in @(
    'License: Apache License 2.0 (open source)',
    'Lizenz: Apache License 2.0 (Open Source)',
    'Apache License 2.0'
)) {
    if (-not $infoResources.Contains($requiredInfoLicense)) {
        throw "The Core /info resources are missing '$requiredInfoLicense'."
    }
}
foreach ($entry in @(
    @{ Resource = 'IDR_LICENSE RCDATA "..\\LICENSE"'; Payload = '{ IDR_LICENSE, L"LICENSE", false }' },
    @{ Resource = 'IDR_NOTICE RCDATA "..\\NOTICE"'; Payload = '{ IDR_NOTICE, L"NOTICE", false }' }
)) {
    if (-not $installerResources.Contains($entry.Resource) -or
        -not $installerMain.Contains($entry.Payload)) {
        throw "The installer must embed and extract $($entry.Resource)."
    }
}
foreach ($requiredSilentContract in @(
    'L"/silent"',
    'xucrun::powershell_host::Select(L"xucRun Installer", !silent)',
    'arguments.emplace_back(L"-Silent")',
    'if (!cleanupWarning.empty())'
)) {
    if (-not $installerMain.Contains($requiredSilentContract)) {
        throw "Core bootstrap installer is missing silent contract '$requiredSilentContract'."
    }
}
foreach ($requiredHelpContract in @(
    'L"/?", L"/help", L"-?", L"-h", L"--help"',
    'const bool help = oneArgument && IsHelpArgument(arguments[1]);',
    'xucrun::powershell_host::ShowInformation(',
    'Aufrufparameter des xucRun-Installers',
    'Parameters of the xucRun installer',
    'in Windows deinstalliert.',
    'has no parameter for this.'
)) {
    if (-not $installerMain.Contains($requiredHelpContract)) {
        throw "Core bootstrap installer is missing help contract '$requiredHelpContract'."
    }
}
# A guard-instrumented image whose own code was compiled without Control Flow
# Guard can terminate at its first indirect call, depending on the toolset.
foreach ($projectFile in @($repositoryFiles | Where-Object { $_ -like '*.vcxproj' })) {
    $project = [xml][IO.File]::ReadAllText((Join-Path $PSScriptRoot $projectFile))
    foreach ($group in @($project.Project.ItemDefinitionGroup)) {
        if ($group.Link.ControlFlowGuard -eq 'Guard' -and
            $group.ClCompile.ControlFlowGuard -ne 'Guard') {
            throw "Project '$projectFile' links with Control Flow Guard but does not compile with it: $($group.Condition)"
        }
    }
}
$graphicalInstallerSource = [IO.File]::ReadAllText(
    (Join-Path $PSScriptRoot 'xucRunInstaller\Installer-Gui.ps1'))
foreach ($requiredSilentContract in @(
    '[switch]$Silent',
    'function Invoke-SilentInstallation',
    'Confirm-VcRuntime -Silent',
    "'-Language', 'auto'",
    "'-AddToSystemPath'"
)) {
    if (-not $graphicalInstallerSource.Contains($requiredSilentContract)) {
        throw "Core graphical installer is missing silent contract '$requiredSilentContract'."
    }
}
# The packaged programs need a runtime at least as recent as the toolset that
# built them, so the build supplies the minimum instead of a constant.
$installerProject = [IO.File]::ReadAllText(
    (Join-Path $PSScriptRoot 'xucRunInstaller\xucRunInstaller.vcxproj'))
if ([regex]::Matches($installerProject, [regex]::Escape(
        'XUCRUN_VC_TOOLS_VERSION=$(VCToolsVersion);')).Count -ne 2 -or
    -not $installerMain.Contains(
        'L"-MinimumVcRuntimeVersion", MinimumVcRuntimeVersion') -or
    -not $graphicalInstallerSource.Contains(
        '[Parameter(Mandatory)][Version]$MinimumVcRuntimeVersion') -or
    $graphicalInstallerSource -match '\$MinimumVcRuntimeVersion\s*=') {
    throw 'The installer must take its minimum Visual C++ runtime version from the build toolset.'
}
$licenseText = [IO.File]::ReadAllText((Join-Path $PSScriptRoot 'LICENSE'))
$noticeText = [IO.File]::ReadAllText((Join-Path $PSScriptRoot 'NOTICE'))
if ($licenseText -notmatch '^\s*Apache License\r?\n\s*Version 2\.0, January 2004' -or
    $licenseText -match '(?i)commons[\s-]+clause' -or
    $noticeText -match '(?i)commons[\s-]+clause') {
    throw 'The Core license and notice must use Apache 2.0 without Commons Clause.'
}
& {
    Add-Type -AssemblyName System.Windows.Forms
    Add-Type -AssemblyName System.Drawing
    $windowIcon = [Drawing.SystemIcons]::Error
    $logoIcon = [Drawing.SystemIcons]::Application
    $script:initialInstallerLanguage = 'de'
    $script:language = 'de'
    $script:selectedLanguage = 'auto'
    $script:statusKey = 'StatusReady'
    $script:statusArguments = @()
    $script:installInProgress = $false
    $script:certificateState = [pscustomobject]@{ Kind = 'New' }
    $script:uacPolicyState = [pscustomobject]@{
        Uac = 'Disabled'
        UacError = ''
        BuiltInAdministratorApproval = 'Disabled'
        BuiltInAdministratorApprovalError = ''
    }
    $installDirectory = 'C:\Program Files\xucRun'
    $programDataDirectory = 'C:\ProgramData'
    $installerLogDirectory = 'C:\ProgramData\xucRun\InstallerLogs'
    $MinimumVcRuntimeVersion = '14.0.0.0'
    function Get-VcRuntimeStatusText { return 'Runtime' }
    function Get-CertificateStatusText { return 'Certificate' }
    function Get-InstallNoticeText { return 'Installation' }
    function Get-TrayCompatibilityStatusText { return 'Tray' }

    $start = $guiSource.IndexOf('$form = [Windows.Forms.Form]::new()')
    $end = $guiSource.IndexOf('$acknowledgment.Add_CheckedChanged', $start)
    if ($start -lt 0 -or $end -lt 0) {
        throw 'Core installer GUI construction could not be located.'
    }
    . ([scriptblock]::Create($guiSource.Substring($start, $end - $start)))
    try {
        $null = $form.Handle
        $null = $tabs.Handle
        $null = $licenseTab.Handle
        Update-Language
        if (-not $form.Icon -or -not $logo.Image -or $logo.Parent -ne $form) {
            throw 'Core installer must display the xucRun application icon in its header.'
        }
        if ($languageCombo.SelectedIndex -ne 0 -or
            $languageCombo.Items.Count -ne 3 -or
            $script:selectedLanguage -ne 'auto') {
            throw 'Core installer must select automatic application language by default.'
        }
        if (-not [bool]$uacDocumentationLink.Tag) {
            throw 'Disabled UAC must show contextual documentation.'
        }
        if ($uacStatus.ForeColor.ToArgb() -ne
            [Drawing.Color]::Firebrick.ToArgb()) {
            throw 'Disabled UAC must show a colored warning.'
        }
        foreach ($language in @('de', 'en')) {
            $script:language = $language
            Update-Language
            if ($licenseIntroduction.Text -cne $texts[$language].LicenseIntroduction -or
                $licenseIntroduction.Parent -ne $licenseTab -or
                $licenseIntroduction.Bottom -ge $licenseDetails.Top -or
                $licenseDetails.Bottom -gt $licenseTab.ClientSize.Height -or
                $licenseDetails.Height -lt 100) {
                throw "Core installer license introduction is clipped or incorrect in $language."
            }
            $expectedLicense = (($licenseText + "`n`nNOTICE`n`n" + $noticeText) `
                -replace "`r?`n", "`r`n")
            if ($licenseDetails.Text -cne $expectedLicense) {
                throw "Core installer license text changed in $language."
            }
            if ($builtInAdministratorApprovalStatus.Text -cne
                $texts[$language].BuiltInAdministratorApprovalDisabled) {
                throw "Built-in Administrator policy text is incorrect in $language."
            }
            if ($uacGroup.Bottom -gt $certificateGroup.Top) {
                throw "UAC settings overlap certificate details in $language."
            }
        }
        $script:uacPolicyState.Uac = 'Enabled'
        $script:uacPolicyState.BuiltInAdministratorApproval = 'Unavailable'
        $script:uacPolicyState.BuiltInAdministratorApprovalError =
            'FilterAdministratorToken test error'
        Update-Language
        if ($uacStatus.Text -cne $texts[$script:language].UacEnabled -or
            $builtInAdministratorApprovalStatus.Text -cne (
                $texts[$script:language].BuiltInAdministratorApprovalUnavailable -f
                    $script:uacPolicyState.BuiltInAdministratorApprovalError) -or
            -not [bool]$uacDocumentationLink.Tag) {
            throw 'UAC policy states and errors must be displayed independently.'
        }
        $script:uacPolicyState.BuiltInAdministratorApproval = 'Enabled'
        $script:uacPolicyState.BuiltInAdministratorApprovalError = ''
        Update-Language
        if ([bool]$uacDocumentationLink.Tag) {
            throw 'UAC documentation must be hidden when both policy states are enabled.'
        }
    }
    finally {
        $logo.Image.Dispose()
        $form.Dispose()
    }
}
$availabilityFunction = $ast.Find({
    param($node)
    $node -is [Management.Automation.Language.FunctionDefinitionAst] -and
    $node.Name -eq 'Update-InstallAvailability'
}, $true)
if (-not $availabilityFunction) {
    throw 'Update-InstallAvailability was not found.'
}
. ([scriptblock]::Create($availabilityFunction.Extent.Text))
$acknowledgment = [pscustomobject]@{ Checked = $false }
$installButton = [pscustomobject]@{ Enabled = $true }
$script:certificateState = [pscustomobject]@{ Kind = 'New' }
$script:trayCompatibilityState = [pscustomobject]@{ Kind = 'NotInstalled' }
$script:installInProgress = $false
Update-InstallAvailability
if ($installButton.Enabled) {
    throw 'Installation must be disabled before acknowledgment.'
}
$acknowledgment.Checked = $true
Update-InstallAvailability
if (-not $installButton.Enabled) {
    throw 'Acknowledgment must enable installation with an unambiguous certificate.'
}
$script:certificateState.Kind = 'Ambiguous'
Update-InstallAvailability
if ($installButton.Enabled) {
    throw 'Acknowledgment must not bypass an ambiguous certificate.'
}
$script:certificateState.Kind = 'Existing'
$script:trayCompatibilityState.Kind = 'Incompatible'
Update-InstallAvailability
if ($installButton.Enabled) {
    throw 'Acknowledgment must not bypass an incompatible Tray installation.'
}
$script:trayCompatibilityState.Kind = 'Compatible'
$script:installInProgress = $true
Update-InstallAvailability
if ($installButton.Enabled) {
    throw 'Installation must remain disabled while an installation is in progress.'
}
$script:installInProgress = $false
$acknowledgment.Checked = $false
Update-InstallAvailability
if ($installButton.Enabled) {
    throw 'Withdrawing acknowledgment must disable installation.'
}
& {
    $certificateHashFunction = $ast.Find({
        param($node)
        $node -is [Management.Automation.Language.FunctionDefinitionAst] -and
        $node.Name -eq 'Get-CertificateSha256'
    }, $true)
    $trayStateFunction = $ast.Find({
        param($node)
        $node -is [Management.Automation.Language.FunctionDefinitionAst] -and
        $node.Name -eq 'Get-TrayCompatibilityState'
    }, $true)
    if (-not $certificateHashFunction -or -not $trayStateFunction) {
        throw 'Tray compatibility preflight functions were not found.'
    }
    . ([scriptblock]::Create($trayStateFunction.Extent.Text))

    $installDirectory = 'C:\Program Files\xucRun'
    $languageDirectory = 'C:\Program Files\xucRun\Languages'
    $trayPath = 'C:\Program Files\xucRun\xucRunTray.exe'
    $trayUninstallPath =
        'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\xucRun Tray'
    $trayFiles = @(
        $trayPath,
        'C:\Program Files\xucRun\Languages\xucRunTray.de-DE.dll',
        'C:\Program Files\xucRun\Languages\xucRunTray.en-US.dll'
    )
    $script:trayTestFiles = @{}
    $script:registeredTrayVersion = '1.2.3.4'
    $script:trayFileVersion = '1.2.3.4'
    $script:traySignatureStatus =
        [Management.Automation.SignatureStatus]::Valid
    $script:traySignerHash = [byte[]]@(1)

    function Test-Path {
        param(
            [string]$LiteralPath,
            $PathType
        )
        return $script:trayTestFiles.ContainsKey($LiteralPath)
    }
    function Get-Item {
        param([string]$LiteralPath)
        if ($LiteralPath -eq $trayUninstallPath) {
            $item = [pscustomobject]@{}
            $item | Add-Member -MemberType ScriptMethod -Name GetValue -Value {
                param([string]$Name, $DefaultValue)
                return $script:registeredTrayVersion
            }
            return $item
        }
        return [pscustomobject]@{
            VersionInfo = [pscustomobject]@{
                ProductVersion = $script:trayFileVersion
            }
        }
    }
    function Get-AuthenticodeSignature {
        param([string]$LiteralPath)
        return [pscustomobject]@{
            Status = $script:traySignatureStatus
            SignerCertificate = [pscustomobject]@{ Hash = $script:traySignerHash }
        }
    }
    function Get-CertificateSha256 {
        param($Certificate)
        return [byte[]]$Certificate.Hash
    }

    $certificateState = [pscustomobject]@{
        Kind = 'Existing'
        Certificate = [pscustomobject]@{ Hash = [byte[]]@(1) }
    }
    $state = Get-TrayCompatibilityState -CertificateState $certificateState
    if ($state.Kind -ne 'NotInstalled') {
        throw 'Tray preflight must allow installation when Tray is absent.'
    }

    foreach ($path in @($trayUninstallPath) + $trayFiles) {
        $script:trayTestFiles[$path] = $true
    }
    $script:registeredTrayVersion = '1.2.3.3'
    $state = Get-TrayCompatibilityState -CertificateState $certificateState
    if ($state.Kind -ne 'Compatible') {
        throw 'Tray preflight rejected a product-version difference before protocol validation.'
    }

    $script:registeredTrayVersion = '1.2.3.4'
    $script:trayTestFiles.Remove($trayFiles[2])
    $state = Get-TrayCompatibilityState -CertificateState $certificateState
    if ($state.TextKey -ne 'TrayIncomplete') {
        throw 'Tray preflight did not detect an incomplete Tray installation.'
    }

    $script:trayTestFiles[$trayFiles[2]] = $true
    $newCertificateState = [pscustomobject]@{
        Kind = 'New'
        Certificate = $null
    }
    $state = Get-TrayCompatibilityState -CertificateState $newCertificateState
    if ($state.TextKey -ne 'TraySignerUnavailable') {
        throw 'Tray preflight did not reject replacement of the Tray signer.'
    }

    $script:traySignatureStatus =
        [Management.Automation.SignatureStatus]::NotSigned
    $state = Get-TrayCompatibilityState -CertificateState $certificateState
    if ($state.TextKey -ne 'TraySignatureInvalid') {
        throw 'Tray preflight did not reject an invalid Tray signature.'
    }

    $script:traySignatureStatus =
        [Management.Automation.SignatureStatus]::Valid
    $script:traySignerHash = [byte[]]@(2)
    $state = Get-TrayCompatibilityState -CertificateState $certificateState
    if ($state.TextKey -ne 'TraySignerMismatch') {
        throw 'Tray preflight did not detect a signer conflict.'
    }

    $script:traySignerHash = [byte[]]@(1)
    $state = Get-TrayCompatibilityState -CertificateState $certificateState
    if ($state.Kind -ne 'Compatible') {
        throw 'Tray preflight rejected a complete matching Tray installation.'
    }
}
$function = $ast.Find({
    param($node)
    $node -is [Management.Automation.Language.FunctionDefinitionAst] -and
    $node.Name -eq 'Confirm-VcRuntime'
}, $true)
if (-not $function) {
    throw 'Confirm-VcRuntime was not found.'
}
$text = $function.Extent.Text
$contracts = @(
    '$redistributableStaging = Join-Path $PackageDirectory',
    'Copy-Item -LiteralPath $dialog.FileName',
    'Assert-MicrosoftRedistributable -Path $redistributablePath',
    'Start-Process -FilePath $redistributablePath',
    'Remove-Item -LiteralPath $redistributableStaging'
)
foreach ($contract in $contracts) {
    if (-not $text.Contains($contract)) {
        throw "VC runtime staging contract is missing: $contract"
    }
}
if ($text.Contains('$redistributablePath = $dialog.FileName')) {
    throw 'The selected VC runtime must not be validated or executed in place.'
}
$copyIndex = $text.IndexOf('Copy-Item -LiteralPath $dialog.FileName')
$validationIndex =
    $text.IndexOf('Assert-MicrosoftRedistributable -Path $redistributablePath')
$executionIndex = $text.IndexOf('Start-Process -FilePath $redistributablePath')
if ($copyIndex -ge $validationIndex -or $validationIndex -ge $executionIndex) {
    throw 'The staged VC runtime must be copied, validated, then executed in order.'
}

function Assert-StagingContract {
    param(
        [Parameter(Mandatory)][string]$RelativePath,
        [Parameter(Mandatory)][string[]]$Required,
        [Parameter(Mandatory)][string[]]$Forbidden,
        [Parameter(Mandatory)][string[]]$Ordered
    )

    $source = [IO.File]::ReadAllText((Join-Path $PSScriptRoot $RelativePath))
    foreach ($contract in $Required + $Ordered) {
        if (-not $source.Contains($contract)) {
            throw "Staging contract is missing in ${RelativePath}: $contract"
        }
    }
    foreach ($contract in $Forbidden) {
        if ($source.Contains($contract)) {
            throw "Unprotected staging pattern found in ${RelativePath}: $contract"
        }
    }
    $previousIndex = -1
    foreach ($contract in $Ordered) {
        $index = $source.LastIndexOf($contract, [StringComparison]::Ordinal)
        if ($index -le $previousIndex) {
            throw "Staging steps are out of order in ${RelativePath}: $contract"
        }
        $previousIndex = $index
    }
}

# A staging directory must receive its access control list in the creation
# call. Creating it first and restricting it afterwards lets other accounts
# plant entries they continue to own. Windows PowerShell uses the .NET Framework
# overload; the native call covers PowerShell 7, where that overload is missing.
$createdProtected = @(
    '[void][IO.Directory]::CreateDirectory($Path, $directorySecurity)',
    '[XucRun.SecureDirectory]::Create($Path)',
    'if (!CreateDirectory(path, ref attributes))',
    '"O:BAG:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)"')
$unprotectedPatterns = @(
    '$env:ProgramData',
    '$env:SystemRoot',
    '$env:TEMP',
    'GetTempPath',
    'New-Item -ItemType Directory -Path $stagingDirectory',
    'New-Item -ItemType Directory -Path $stagedParent',
    'New-Item -ItemType Directory -Path $installerLogDirectory'
)
Assert-StagingContract -RelativePath 'Install-xucRun.ps1' `
    -Required ($createdProtected + @(
        'Assert-ProtectedDirectory -Path $Path',
        'New-ProtectedDirectory -Path $stagedParent',
        '$verifiedHashes[$file.RelativePath]')) `
    -Forbidden $unprotectedPatterns `
    -Ordered @(
        'New-ProtectedDirectory -Path $stagingDirectory',
        'The staged package is not signed by the package signer.',
        'Copy-Item -LiteralPath $file.Path -Destination $destination -Force',
        'The installed files are not signed by the package signer.',
        "'start=', `$startMode")
Assert-StagingContract -RelativePath 'UserCodeSigning\Sign-xucRunPackage.ps1' `
    -Required ($createdProtected + @(
        'Assert-ProtectedDirectory -Path $Path',
        'New-ProtectedDirectory -Path $stagedParent')) `
    -Forbidden $unprotectedPatterns `
    -Ordered @(
        'New-ProtectedDirectory -Path $stagingDirectory',
        'Staged package file does not match its source',
        'Set-AuthenticodeSignature @signatureArguments')

# An elevated process inherits its environment from the caller. Product and
# system paths must therefore come from Windows known folders.
$guiSource = [IO.File]::ReadAllText($path)
foreach ($variable in @('$env:SystemRoot', '$env:ProgramFiles', '$env:ProgramData')) {
    if ($guiSource.Contains($variable)) {
        throw "Installer-Gui.ps1 locates a path through the environment: $variable"
    }
}
$environmentPathPattern =
    'GetEnvironmentVariableW\(\s*L"(ProgramFiles|ProgramData|SystemRoot|windir)"'
foreach ($relativePath in $repositoryFiles) {
    if ([IO.Path]::GetExtension($relativePath) -notin @('.cpp', '.h', '.inl')) {
        continue
    }
    $source = [IO.File]::ReadAllText((Join-Path $PSScriptRoot (
        $relativePath.Replace('/', [IO.Path]::DirectorySeparatorChar))))
    if ($source -match $environmentPathPattern) {
        throw "Source locates a product or system path through the environment: " +
            $relativePath
    }
}

# Diagnostic broker contracts act without the approval flow and must not be
# decoded by a release broker.
$decoderSource = [IO.File]::ReadAllText((Join-Path $PSScriptRoot `
    'xucRunBroker\BrokerPipeRequestDecoder.inl'))
foreach ($contract in @(
    'Launch', 'CredentialMetadata', 'SessionTest', 'CredentialStoreTest',
    'CredentialSave', 'CredentialUseTest'
)) {
    $gated = 'DiagnosticPipeContractsEnabled\s*&&\s*xucrun::broker::Deserialize' +
        $contract + 'Request\('
    $occurrences = [regex]::Matches($decoderSource,
        'Deserialize' + $contract + 'Request\(').Count
    if ($occurrences -ne 1 -or $decoderSource -notmatch $gated) {
        throw "Diagnostic broker contract is decoded in release builds: $contract"
    }
}
$serverSource = [IO.File]::ReadAllText((Join-Path $PSScriptRoot `
    'xucRunBroker\BrokerPipeServer.cpp'))
if ($serverSource -notmatch
    '#ifdef _DEBUG\s+constexpr bool DiagnosticPipeContractsEnabled = true;\s+' +
    '#else\s+constexpr bool DiagnosticPipeContractsEnabled = false;\s+#endif') {
    throw 'Diagnostic broker contracts must be disabled outside Debug builds.'
}

$machineSource = [IO.File]::ReadAllText((Join-Path $PSScriptRoot 'Install-xucRun.ps1'))
$machineTokens = $null
$machineErrors = $null
$machineAst = [Management.Automation.Language.Parser]::ParseInput(
    $machineSource, [ref]$machineTokens, [ref]$machineErrors)
if ($machineErrors.Count -ne 0) {
    throw 'The Core machine installer could not be parsed.'
}
foreach ($contract in @(
    'function Assert-TrayCompatibleWithCorePackage',
    'Assert-TrayCompatibleWithCorePackage `',
    '-ProductVersion $packageProductVersion `',
    '-PackageBrokerPath $packageBroker.Path `',
    '-SignerSha256 $signerSha256',
    'function Get-BrokerProtocolVersion',
    'BrokerProtocolVersion',
    'XUCRUN_TRAY_PROTOCOL_COMPATIBILITY=',
    '$selectedLanguage = if ($Language) {',
    "else {`r`n    'auto'`r`n}"
)) {
    if (-not $machineSource.Contains($contract)) {
        throw "The manual installer Tray compatibility contract is missing: $contract"
    }
}
foreach ($contract in @(
    '$installationContractVersion = 7',
    'QuietUninstallString',
    '-Uninstall -NoSuccessDialog'
)) {
    if (-not $machineSource.Contains($contract)) {
        throw "Core machine installer is missing quiet uninstall contract '$contract'."
    }
}
$uninstallBranch = $machineAst.Find({
    param($node)
    $node -is [Management.Automation.Language.IfStatementAst] -and
    $node.Clauses[0].Item1.Extent.Text -eq '$Uninstall' -and
    $node.Extent.Text.Contains('Write-UninstallDiagnostic')
}, $false)
if (-not $uninstallBranch) {
    throw 'Core machine installer uninstall failure handling was not found.'
}
foreach ($noSuccessDialog in @($true, $false)) {
    $uninstallCalls = [Collections.Generic.List[string]]::new()
    $uninstallFailure = $null
    try {
        & ([scriptblock]::Create(@"
param(`$NoSuccessDialog, `$uninstallCalls)
`$Uninstall = `$true
function Test-Administrator { `$true }
function Assert-SupportedPowerShell { throw 'Simulated uninstall failure.' }
function Write-UninstallDiagnostic { `$uninstallCalls.Add('log'); return 'log' }
function Show-UninstallFailure { `$uninstallCalls.Add('dialog') }
$($uninstallBranch.Extent.Text)
"@)) $noSuccessDialog $uninstallCalls
    }
    catch {
        $uninstallFailure = $_
    }
    $expectedUninstallCalls = if ($noSuccessDialog) { 'log' } else { 'log dialog' }
    if (-not $uninstallFailure -or
        $uninstallFailure.Exception.Message -cne 'Simulated uninstall failure.' -or
        ($uninstallCalls -join ' ') -cne $expectedUninstallCalls) {
        throw 'A failed Core uninstall must always write its log and keep its error.'
    }
}
$elevatedUninstallFunction = $machineAst.Find({
    param($node)
    $node -is [Management.Automation.Language.FunctionDefinitionAst] -and
    $node.Name -eq 'Invoke-ElevatedUninstall'
}, $false)
if (-not $elevatedUninstallFunction) {
    throw 'Core installer elevation request was not found.'
}
# The directory name contains spaces because the installed script path does.
$elevationTestRoot = Join-Path ([IO.Path]::GetTempPath()) (
    'xucRun Uninstall Elevation Test ' + [Guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $elevationTestRoot | Out-Null
try {
    # The branch ends with exit, so each case runs in its own process.
    $elevationRecord = Join-Path $elevationTestRoot 'record.txt'
    $elevationScript = Join-Path $elevationTestRoot 'case.ps1'
    $elevationTestHost = (Get-Process -Id $PID).Path
    [IO.File]::WriteAllText($elevationScript, @"
param([switch]`$NoElevation)
# The uninstall error would otherwise be written to the error stream.
trap { exit 5 }
`$Uninstall = `$true
`$NoSuccessDialog = `$true
function Test-Administrator { `$false }
function Invoke-ElevatedUninstall {
    [IO.File]::WriteAllText('$elevationRecord', 'requested')
    return 7
}
function Assert-SupportedPowerShell { }
function Assert-Administrator { throw 'Not elevated.' }
function Write-UninstallDiagnostic { return 'log' }
$($uninstallBranch.Extent.Text)
exit 3
"@)
    & $elevationTestHost -NoProfile -ExecutionPolicy Bypass `
        -File $elevationScript | Out-Null
    if ($LASTEXITCODE -ne 7 -or
        -not (Test-Path -LiteralPath $elevationRecord -PathType Leaf)) {
        throw 'A Core uninstall without administrator privileges must request them and return that result.'
    }
    Remove-Item -LiteralPath $elevationRecord -Force
    & $elevationTestHost -NoProfile -ExecutionPolicy Bypass `
        -File $elevationScript -NoElevation | Out-Null
    if ($LASTEXITCODE -ne 5 -or (Test-Path -LiteralPath $elevationRecord)) {
        throw 'NoElevation must keep a Core uninstall from requesting administrator privileges.'
    }
    # A real request shows the Windows elevation prompt unless this test
    # already runs elevated, so the relaunch itself is exercised only then.
    $elevationTestPrincipal = [Security.Principal.WindowsPrincipal]::new(
        [Security.Principal.WindowsIdentity]::GetCurrent())
    if ($elevationTestPrincipal.IsInRole(
            [Security.Principal.WindowsBuiltInRole]::Administrator)) {
        [IO.File]::WriteAllText($elevationScript, @"
param([switch]`$Uninstall, [switch]`$NoSuccessDialog, [switch]`$NoElevation)
if (`$NoElevation) {
    [IO.File]::WriteAllText('$elevationRecord',
        "`$([bool]`$Uninstall) `$([bool]`$NoSuccessDialog)")
    exit 9
}
`$systemDirectory = [Environment]::GetFolderPath(
    [Environment+SpecialFolder]::System)
$($elevatedUninstallFunction.Extent.Text)
exit (Invoke-ElevatedUninstall)
"@)
        & $elevationTestHost -NoProfile -ExecutionPolicy Bypass `
            -File $elevationScript -Uninstall -NoSuccessDialog | Out-Null
        if ($LASTEXITCODE -ne 9 -or
            -not (Test-Path -LiteralPath $elevationRecord -PathType Leaf) -or
            [IO.File]::ReadAllText($elevationRecord) -cne 'True True') {
            throw 'The elevated Core uninstall must receive the switches and return its exit code.'
        }
    }
}
finally {
    Remove-Item -LiteralPath $elevationTestRoot -Recurse -Force
    # The expected nonzero exit codes of these cases must not become the
    # result of a caller that evaluates the last exit code.
    $global:LASTEXITCODE = 0
}
$packageSignatureIndex =
    $machineSource.IndexOf('$signerSha256 = Assert-ConsistentPackageSignatures')
$trayCompatibilityIndex =
    $machineSource.IndexOf('Assert-TrayCompatibleWithCorePackage `')
if ($packageSignatureIndex -lt 0 -or
    $trayCompatibilityIndex -le $packageSignatureIndex) {
    throw 'The manual installer must check Tray compatibility after package signatures.'
}
foreach ($scriptName in @('Install-xucRun.ps1', 'UserCodeSigning\Sign-xucRunPackage.ps1')) {
    $scriptTokens = $null
    $scriptErrors = $null
    $scriptAst = [Management.Automation.Language.Parser]::ParseFile(
        (Join-Path $PSScriptRoot $scriptName), [ref]$scriptTokens, [ref]$scriptErrors)
    $registeredHostPathsFunction = $scriptAst.Find({
        param($node)
        $node -is [Management.Automation.Language.FunctionDefinitionAst] -and
        $node.Name -eq 'Get-RegisteredPowerShellHostPaths'
    }, $true)
    if (-not $registeredHostPathsFunction) {
        throw "Registered PowerShell path function was not found in '$scriptName'."
    }
    & {
        function Get-AppxPackage {
            param([switch]$AllUsers, [string]$Name)
            if ($Name -eq 'Microsoft.PowerShell') {
                [pscustomobject]@{
                    PackageFamilyName = 'Microsoft.PowerShell_8wekyb3d8bbwe'
                    InstallLocation = 'C:\Test\SingleAccount'
                }
            }
            elseif ($Name -eq 'Microsoft.PowerShell-LTS') {
                [pscustomobject]@{
                    PackageFamilyName = 'Microsoft.PowerShell-LTS_8wekyb3d8bbwe'
                    InstallLocation = 'C:\Test\AllUsers'
                }
            }
        }
        function Get-AppxProvisionedPackage {
            param([switch]$Online)
            [pscustomobject]@{
                PackageName = 'Microsoft.PowerShell-LTS_7.4.6.0_neutral_~_8wekyb3d8bbwe'
            }
        }

        . ([scriptblock]::Create($registeredHostPathsFunction.Extent.Text))
        $registeredHostPaths = @(Get-RegisteredPowerShellHostPaths)
        if ($registeredHostPaths -notcontains 'C:\Test\AllUsers\pwsh.exe' -or
            $registeredHostPaths -contains 'C:\Test\SingleAccount\pwsh.exe') {
            throw "'$scriptName' must accept only PowerShell packages provisioned for all users."
        }
    }
    $protectedHostPathFunction = $scriptAst.Find({
        param($node)
        $node -is [Management.Automation.Language.FunctionDefinitionAst] -and
        $node.Name -eq 'Assert-ProtectedPowerShellHostPath'
    }, $true)
    if (-not $protectedHostPathFunction) {
        throw "PowerShell path protection function was not found in '$scriptName'."
    }
    & {
        . ([scriptblock]::Create($protectedHostPathFunction.Extent.Text))
        Assert-ProtectedPowerShellHostPath -Path (Join-Path (
            [Environment]::GetFolderPath([Environment+SpecialFolder]::System)
        ) 'WindowsPowerShell\v1.0\powershell.exe')
        $unprotectedDirectory = Join-Path ([IO.Path]::GetTempPath()) (
            'xucRun-host-path-test-' + [Guid]::NewGuid().ToString('N'))
        New-Item -ItemType Directory -Path $unprotectedDirectory | Out-Null
        try {
            $unprotectedHost = Join-Path $unprotectedDirectory 'pwsh.exe'
            [IO.File]::WriteAllText($unprotectedHost, 'test')
            $rejected = $false
            try {
                Assert-ProtectedPowerShellHostPath -Path $unprotectedHost
            }
            catch {
                $rejected = $true
            }
            if (-not $rejected) {
                throw "'$scriptName' must reject a PowerShell path outside protected directories."
            }
        }
        finally {
            Remove-Item -LiteralPath $unprotectedDirectory -Recurse -Force
        }
    }
}
foreach ($name in @('Assert-NotReparsePoint', 'Get-PackageLegalFiles', 'Remove-LegacyLegalFiles')) {
    $definition = $machineAst.Find({
        param($node)
        $node -is [Management.Automation.Language.FunctionDefinitionAst] -and
            $node.Name -eq $name
    }, $true)
    if (-not $definition) {
        throw "Core machine installer function is missing: $name"
    }
    . ([scriptblock]::Create($definition.Extent.Text))
}
$legalTestRoot = Join-Path ([IO.Path]::GetTempPath()) (
    'xucRun-Core-legal-test-' + [Guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $legalTestRoot | Out-Null
try {
    $package = Join-Path $legalTestRoot 'package'
    $installed = Join-Path $legalTestRoot 'installed'
    $legal = Join-Path $installed 'Licenses'
    New-Item -ItemType Directory -Path $package, $legal -Force | Out-Null
    foreach ($name in @('LICENSE', 'NOTICE')) {
        [IO.File]::WriteAllText((Join-Path $package $name), 'package')
        [IO.File]::WriteAllText((Join-Path $installed "$name-xucRun.txt"), 'legacy')
        [IO.File]::WriteAllText((Join-Path $installed "$name-xucRun-Tray.txt"), 'tray')
        [IO.File]::WriteAllText((Join-Path $legal "$name-xucRun.txt"), 'new')
    }
    $legalFiles = @(Get-PackageLegalFiles -Root $package)
    foreach ($name in @('LICENSE', 'NOTICE')) {
        $file = @($legalFiles | Where-Object RelativePath -eq $name)
        if ($file.Count -ne 1 -or
            $file[0].DestinationRelativePath -cne "Licenses\$name-xucRun.txt") {
            throw "Core legal-file destination is incorrect for $name."
        }
    }
    Remove-LegacyLegalFiles -Root $installed
    foreach ($name in @('LICENSE', 'NOTICE')) {
        if ((Test-Path -LiteralPath (Join-Path $installed "$name-xucRun.txt")) -or
            [IO.File]::ReadAllText((Join-Path $installed "$name-xucRun-Tray.txt")) -ne 'tray' -or
            [IO.File]::ReadAllText((Join-Path $legal "$name-xucRun.txt")) -ne 'new') {
            throw "Core legal-file migration did not preserve the correct files for $name."
        }
    }
}
finally {
    Remove-Item -LiteralPath $legalTestRoot -Recurse -Force
}

Write-Host 'Repository file documentation and installer staging contracts passed'
