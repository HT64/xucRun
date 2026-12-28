<!--
Purpose: Explains how users install xucRun in English.
Approach: Walks through package verification, installer choices, and post-install checks.
-->
# Installing xucRun

**Language:** [Deutsch](../de/INSTALLATION.md) | English

## Prerequisites

- an x64 Windows system,
- 64-bit Windows PowerShell 5.1 or a stable 64-bit PowerShell installation from version 7 onward
  that is available to all users,
- the installer or fully extracted ZIP package from an xucRun release,
- administrator privileges.

For signing and installation, the installer supports 64-bit Windows PowerShell 5.1 and stable
64-bit PowerShell installations from version 7 onward that are available to all users.
PowerShell installations for all users are also recognized in non-default locations. Merely
copied, portable, and preview versions are not offered, nor are installations set up for a single
user account only. This usually also applies to PowerShell installed from the Microsoft Store.
Before selection, the installer checks path protection, Microsoft signature, 64-bit architecture,
and version. It checks the selected installation for the required cmdlets before continuing.

## Release package

xucRun is an open-source project under the [Apache License 2.0](../../LICENSE).
A public Core release contains:

```text
xucRun-Installer-<Version>-x64.exe
xucRun-<Version>-x64.zip
BUILD-TOOLCHAIN.txt
SHA256SUMS.txt
```

`BUILD-TOOLCHAIN.txt` identifies the source commit and the Visual Studio, MSBuild, MSVC, and
Windows SDK versions actually resolved for the build. Its SHA-256 checksum is also included in
`SHA256SUMS.txt`.

Download the required files only from the same
[xucRun GitHub release](https://github.com/HT64/xucRun/releases/latest). The provided installer is
not Authenticode-signed. Windows may therefore report an unknown publisher when it is first
started.

Display the installer's local SHA-256 checksum, for example, with:

```powershell
Get-FileHash .\xucRun-Installer-*-x64.exe -Algorithm SHA256
```

The complete hash must match the entry for that file in `SHA256SUMS.txt`. If the hashes differ, do
not run the file.

The ZIP package contains the executables, language resources, installation scripts, graphical
installer, `LICENSE`, and `NOTICE`. It is intended for the script-based installation described
below and is not a portable application package.

## Graphical installation

The recommended installation method is to double-click:

```text
xucRun-Installer-<Version>-x64.exe
```

Windows User Account Control requests the required administrator privileges. If several PowerShell
installations are available, the installer first asks which one to use; if only one is available,
it is used automatically.

![PowerShell selection when multiple installations are available](images/powershell-selection.png)

The selected PowerShell then starts the installation interface, performs signing and installation,
and is recorded for later uninstallation. The interface lets you select the application language
and machine PATH behavior.

![Graphical xucRun installer](images/installer.png)

Every graphical installation and update requires users to agree to the license terms and confirm
that they understand the security information.

Separate tabs provide offline access to the license, legal notices, and the security information
from the README. A link opens the README.

The interface also shows whether Windows UAC is enabled system-wide and whether Admin Approval
Mode is enabled for the built-in `Administrator` account. If either setting is disabled or cannot
be determined, an additional link opens the corresponding explanation in the security model. The
installer does not change these Windows settings.

For an existing installation, the interface shows its registered version and the time it was
installed or last updated.

If Microsoft Visual C++ Redistributable v14 for x64 is missing or outdated, the installer offers
either the official Microsoft download or selection of an existing `vc_redist.x64.exe`. It verifies the Microsoft signature, original file name, and version before
execution. The required minimum version follows the build tools used for the respective xucRun
release, so updating xucRun can require a newer runtime; the installer displays the version it
requires.

## Unattended installation

Package managers and scripts can run the installer without interactive windows:

```powershell
.\xucRun-Installer-<Version>-x64.exe /silent
```

Silent mode performs the same PowerShell-host, package, signature, runtime, Tray-compatibility, and
installation checks as the graphical workflow. It selects the first supported machine-wide
PowerShell installation using the installer's normal deterministic order, uses automatic
application language, and adds the xucRun directory to the machine PATH. If the required Microsoft
Visual C++ x64 runtime is missing or outdated, it is downloaded from the fixed official Microsoft
URL, signature-checked, and installed without prompts. If installing the runtime requires a
restart, the installer still completes and returns exit code 3010. The installer reports failures
through the process exit code and records them in the diagnostic log `xucRun-Installer.log` in the
temporary directory (`%TEMP%`) of the account it runs under; no message boxes are displayed.
Starting `/silent` constitutes the caller's unattended acknowledgment of the bundled license terms
and security information.

Apart from `/silent`, the installer only knows the help request: with `/?`, `/help`, `-?`, `-h`,
or `--help`, it displays
its parameters in a window without installing anything. Windows first asks for administrator
privileges here as well. The installer rejects any other parameter without a message with exit
code 87.

## Local signing and trust

The graphical installer performs local signing automatically. Manual installation runs the same
process separately before the installation script.

The installer automatically looks for and reuses an existing valid local xucRun code-signing
certificate with its private key. If none exists, it creates a new non-exportable machine-local
certificate. It configures trust only on that computer and consistently signs all installable
xucRun components. The interface shows in advance whether the certificate will be reused or
created. For an existing certificate, it also displays “Valid from”, “Valid until”, and the
thumbprint.

The certificate lets Windows and xucRun verify that the installed program components belong to the
same installation and have not been changed or replaced with differently signed files. The broker
accepts security-sensitive requests only from matching signed xucRun components. A unique
self-signed certificate is created or reused locally during installation and is not included in the
public package. The standard
certificate is stored in `LocalMachine\My` with its non-exportable private key and added to
`LocalMachine\Root` and `LocalMachine\TrustedPublisher` for local trust. It establishes technical
trust only on this computer and does not prove the origin of the downloaded package.

Do not distribute the local certificate to other computers. During uninstallation, xucRun
removes its verified standard machine-local certificate, including its private key, from the
`My`, `Root`, and `TrustedPublisher` certificate stores. Separately created test certificates
with custom names are not removed indiscriminately.

## Not a portable application package

Both installation methods place `LICENSE-xucRun.txt` and `NOTICE-xucRun.txt` in
`%ProgramFiles%\xucRun\Licenses`. These text files are not Authenticode-signed.

Merely copying or directly starting the included EXE and DLL files does not create a complete,
supported xucRun installation. In particular, it omits:

- the local xucRun signing certificate and its trust entries;
- consistently locally signed program files;
- the protected installation and language directories under `%ProgramFiles%\xucRun`;
- the `LocalSystem` broker service, including its service SID and restricted service DACL;
- the event source and broker configuration;
- the binding of sensitive broker requests to the canonical client path and signer;
- `xucRun.ini` and the Windows uninstall registration.

Therefore, either run the graphical installer or use the manual installation below. In this
guide, “manual” means installation through the included PowerShell scripts, not copying the
program files individually.

## Manual installation

The scripts support installation and signing without the graphical interface. In the package
directory, start 64-bit Windows PowerShell 5.1 or a stable 64-bit PowerShell installation from
version 7 onward that is available to all users as an administrator. The following commands
determine the full path of that running PowerShell instead of assuming Windows PowerShell 5.1.

### Local package signing

For manual installation, run local signing separately:

```powershell
$powerShell = (Get-Process -Id $PID).Path
& $powerShell -NoProfile -ExecutionPolicy Bypass `
  -File .\UserCodeSigning\Sign-xucRunPackage.ps1 `
  -PackageDirectory .
```

The script reuses an existing valid local xucRun code-signing certificate with its private key. If
none exists, it creates the certificate described under
[Local signing and trust](#local-signing-and-trust). It signs the installable xucRun components
and the versioned graphical installer when present and updates `SHA256SUMS.json`.

### Install

German with a machine PATH entry:

```powershell
$powerShell = (Get-Process -Id $PID).Path
& $powerShell -NoProfile -ExecutionPolicy Bypass `
  -File .\Install-xucRun.ps1 `
  -PackageDirectory . `
  -Language de `
  -AddToSystemPath
```

Replace `de` with `en` for English. Without `-Language`, German is selected for a German Windows
UI language and English otherwise. Without `-AddToSystemPath`, the machine PATH is unchanged.

The installation script revalidates the package and signer, installs to
`C:\Program Files\xucRun`, configures the demand-start broker service, and binds sensitive client
requests to the installed client path and signer.

## Verify the installation

After graphical or manual installation, verify the runtime information and security-relevant
properties of the installation:

```powershell
& 'C:\Program Files\xucRun\xucRun.exe' /info
& 'C:\Program Files\xucRun\xucRun.exe' /audit
```

`/info` shows, among other details, the version, signing certificate, broker status, and
configuration. `/audit` checks security-relevant files, signatures, permissions, and Windows
protections of the running installation.

## Update and repair

Install a newer package by running its versioned graphical installer. The existing valid local
xucRun certificate is reused. For manual installation, run local package signing first and then
use the same installation command. Reinstalling the same version does not create duplicate PATH
entries.

Updating the same PowerShell at its unchanged installation location normally requires no action.
A PowerShell installed as an MSIX package, however, receives a new installation location with
every update and must then be treated like a moved installation. Before removing the previously
selected PowerShell installation or moving it to another installation location, run the matching
graphical xucRun installer again and select another available PowerShell installation. If it was
already removed or moved, the same installer run repairs the recorded path and uninstall command.
At least one supported PowerShell installation must be available.

When installing or updating xucRun, the separately installed optional
[xucRun Tray add-on](https://github.com/HT64/xucRun-Tray/blob/main/docs/en/INSTALLATION.md) can
remain installed if its files are complete and use the same signer. The installation script
compares its recorded broker protocol with the incoming Core protocol immediately before every
installation, including manual invocation. If they differ, Core is updated; the broker then
rejects requests from the installed Tray, so status queries and Tray actions do not work until a
compatible Tray release is installed by following the linked guide.
For an older Tray installation that has not recorded a broker protocol yet, the script takes the
protocol from the installed xucRun of the same version; if the versions of that Tray and the
installed xucRun differ, it stops and asks you to remove xucRun Tray before updating. The
graphical installer rejects incomplete, unregistered, or differently signed Tray
installations before installation begins.
If the broker service was running before reinstallation, the installer starts it again after
replacing the files, restoring its previous running state. A broker service that was previously
stopped or disabled remains stopped or disabled.

## Uninstall

Uninstalling through **Installed apps** uses the PowerShell installation selected during
installation. If it is no longer available, update the stored selection by running the matching
installer again before uninstalling.
Alternatively, run the installed script directly:

```powershell
$powerShell = (Get-Process -Id $PID).Path
& $powerShell -NoProfile -ExecutionPolicy Bypass `
  -File 'C:\Program Files\xucRun\Install-xucRun.ps1' `
  -Uninstall
```

For unattended removal, add `-NoSuccessDialog`. The registered `QuietUninstallString` uses this
option automatically so that package managers can uninstall xucRun without confirmation or
success and error dialogs. In both cases, uninstallation requests the required administrator
privileges itself through Windows UAC when it is started without them; this prompt also appears
during an unattended removal. If it is declined, the installation remains unchanged and
uninstallation ends with an error.

Use the [manual removal instructions](MANUAL_REMOVAL.md) only if the normal uninstaller is
unavailable or cannot complete. They document the xucRun-owned artifacts covered by the procedure
and preserve the required order for purging broker-managed secrets before deleting the service and
files.

> **Warning:** Uninstall permanently deletes all credentials and approvals stored by xucRun for
> every Windows user, together with all local xucRun backups, security markers, and associated
> metadata.

Uninstall also removes the service, installed files, uninstall registration, a PATH entry added by
the installer, and the verified standard machine-local xucRun certificate, including its private
key and trust entries. Normal uninstallation requires explicit confirmation before its first
change. Cancelling leaves the installation and data unchanged. Separately created test
certificates with custom names are not removed.

An error during normal uninstallation remains visible in a dialog even when it was started through
**Installed apps**, and the dialog shows the full path of the technical diagnostic log. That log is
written when possible under `%ProgramData%\xucRun\InstallerLogs`, including during an unattended
removal, which displays no dialog. It contains error, script, and system information, but no stored
passwords. A later successful Core uninstall also removes these logs.

If the optional Tray add-on is installed, uninstalling xucRun removes it first: its program files,
its autostart tasks, and its entry under **Installed apps**. The confirmation names xucRun Tray in
that case; an unattended removal uninstalls it without asking. If xucRun Tray cannot be removed,
uninstallation stops before it removes any xucRun component or stored data. The same applies
when the installed Tray cannot be uninstalled automatically, for example because it comes from a
release without unattended removal; uninstall **xucRun Tray** through **Installed apps** first in
that case. xucRun Tray can still be uninstalled on its own at any time.
