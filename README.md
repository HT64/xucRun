<!--
Purpose: Introduces xucRun and guides users through installation, first use, and further documentation.
Approach: Presents the shortest safe path to a first launch, then links to canonical task-specific guides.
-->
# xucRun

**Language:** English | [Deutsch](README.de.md)

**Download:** [Latest release](https://github.com/HT64/xucRun/releases/latest)

**Documentation:** [Installation](docs/en/INSTALLATION.md) |
[Using xucRun](docs/en/USAGE.md) | [Reference](docs/en/REFERENCE.md) |
[Security model](docs/en/SECURITY_MODEL.md) | [Comparison](docs/en/COMPARISON.md) |
[Build instructions](docs/en/BUILDING.md)

**xucRun** stands for **eXecute Under User Context**.

**Project status:** xucRun is actively maintained.<br>
**License:** [Apache License 2.0](LICENSE)

## Overview

xucRun runs a program, command, or script under the user account selected for that purpose while
the user remains in the current Windows session. The target account can be a standard account or
belong to the local Administrators group; in the latter case, the launch can optionally use
elevated privileges. Its central use case is an experienced Windows user who normally works from
a standard account and wants to perform a specific administrative action without switching to a
separate administrator session or entering the account name and password again for every matching
invocation.

![Program launched with xucRun under the target account within the signed-in standard user's Windows session](docs/en/images/overview.svg)

xucRun keeps the signed-in account and the selected target account separate. It does not
temporarily turn a standard user into an administrator. Programs use the identity, permissions,
and user profile of the selected target account. Account selection and elevation remain separate
decisions.

No separate initial setup is required. xucRun requests a target account, credentials, UAC
confirmation, and an approval when they are first needed. Once suitable approvals exist, normal
use usually requires only the program and its arguments. The
[security model](docs/en/SECURITY_MODEL.md) explains the account separation, authorization model,
safeguards, and remaining risks.

## When to use xucRun

A user who already works from an account in the local Administrators group and only wants to
elevate programs under that same account can normally use Windows UAC or Sudo for Windows. xucRun
is primarily useful when the signed-in standard account and the account used for administrative
actions remain separate and recurring launches should work without entering the password again
each time, while the user can still decide whether only the exact same invocation or, for example,
different arguments are allowed. Account selection and elevation remain separate decisions.

xucRun is intended for experienced Windows users who understand Windows accounts, UAC, and
permissions. The
[comparison and decision guidance](docs/en/COMPARISON.md)
explains how it differs from Fast User Switching, UAC, Sudo for Windows, `runas.exe /savecred`,
and other approaches.

## Install xucRun

1. Download the current x64 package or graphical installer from
   [Releases](https://github.com/HT64/xucRun/releases/latest).
2. Optionally compare the downloaded file's SHA-256 hash with `SHA256SUMS.txt` from the release.
   If the hashes differ, do not run the file.
3. Run `xucRun-Installer-<Version>-x64.exe` and approve the Windows UAC request.
4. Optionally let the installer add xucRun to the machine-wide PATH so that `xucrun` works
   without an absolute path in interactive commands.

Windows may report an unknown publisher on first launch because the public installer is
not Authenticode-signed. The installer creates or reuses a protected
machine-local certificate and uses it to establish trust between the installed xucRun components.
xucRun is not portable: Installation sets up a Windows service, protected access permissions, and
a machine-local certificate that establishes trust between the components.

The [installation guide](docs/en/INSTALLATION.md) describes the recommended graphical installer,
the unattended installation, the supported script-based alternative, suitable PowerShell
installations and their selection,
package verification, prerequisites, updates, Tray compatibility, and uninstallation.

## First launch

After installation, open PowerShell or Command Prompt. The shortest typical invocation is:

```powershell
xucrun
```

Without arguments, xucRun replaces a supported parent shell with the same shell in the
automatically selected account and privilege context while preserving the working directory. The
primary use case is to switch quickly from the current shell to the same shell type running with
elevated privileges under an administrator account. This works with Command Prompt (`cmd.exe`),
Windows PowerShell (`powershell.exe`), and PowerShell 7 (`pwsh.exe`). The invocation contains
neither a target-account name nor a password.

The [short demonstration video](docs/media/xucRun-simple-elevation.mp4) shows this shell switch and
the elevated launch of an individual program.

Programs and their arguments can be started directly:

```powershell
xucrun powershell.exe -NoExit
xucrun sc.exe stop ExampleService
```

The second invocation stops a running service with administrator privileges. Replace
`ExampleService` with the actual service name.

When required information or confirmations are missing, xucRun requests them as needed:

1. select an enabled local target account;
2. enter that account's credentials on the separate protected xucRun desktop;
3. confirm Windows UAC when elevated privileges are requested;
4. choose the duration and scope of the xucRun approval.

On later matching invocations, stored credentials may be used without asking for the password
again when the applicable approval permits it.

| Select target account | Enter credentials | Confirm storage |
|:---:|:---:|:---:|
| ![Local target-user selection](docs/en/images/target-user-selection.png) | ![Credential entry](docs/en/images/credential-entry.png) | ![Stored credential confirmation](docs/en/images/credential-stored.png) |

Account markers identify Administrators-group members (`[A]`), standard accounts (`[S]`), and
accounts whose membership could not be determined (`[?]`). The detailed first-use flow and all
account-selection switches are documented in
[Using xucRun](docs/en/USAGE.md#account-selection-and-privilege-mode).

## More examples

The following examples show how xucRun combines account selection, optional elevation, stored
credentials, approvals, and argument forwarding in one invocation. Many of the single-line `cmd`
examples are also well suited as targets for desktop shortcuts when absolute program paths are
specified.

Open Windows administrative tools with elevated privileges from a standard-user session:

```cmd
xucrun /user-elevated "C:\Windows\System32\mmc.exe" "C:\Windows\System32\devmgmt.msc"
xucrun /user-elevated "C:\Windows\System32\mmc.exe" "C:\Windows\System32\diskmgmt.msc"
```

xucRun treats the respective `.msc` file as an argument to the explicitly identified `mmc.exe`.

The first invocation opens Device Manager, and the second opens Windows Disk Management. Neither
invocation contains the administrator account or its password. The examples use `/user-elevated`
to explicitly request an elevated launch under a suitable account in the local Administrators
group. **If automatic account selection already unambiguously results in such a launch, the switch
can be omitted. This also applies to the examples below that use `/user-elevated`.**

Open PowerShell under an account selected for this launch:

```cmd
"C:\Program Files\xucRun\xucRun.exe" /user:* "C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe" -NoExit
```

`/user:*` always opens the selection of enabled local accounts and starts PowerShell under the
selected account without requesting additional elevation through xucRun. Missing credentials are
requested before the launch.

Run [Thunderbird](https://www.thunderbird.net/en-US/) from PowerShell with the profile and identity
of the `MailUser` Windows account without requesting elevation:

```powershell
& 'C:\Program Files\xucRun\xucRun.exe' `
    /user:MailUser `
    'C:\Program Files\Mozilla Thunderbird\thunderbird.exe'
```

This example specifically changes the Windows account without requesting elevation. Thunderbird
uses the target account's profile, settings, and stored application sign-ins.

Pass several structured arguments, including values and a path with spaces, directly to
`netsh.exe`:

```cmd
xucrun /user-elevated "C:\Windows\System32\netsh.exe" advfirewall firewall add rule name="Local example server" dir=in action=allow program="C:\Program Files\ExampleServer\server.exe" enable=yes profile=private
```

xucRun keeps the target program and its arguments separate across the required process boundaries;
the invocation does not need a nested command line for a separate account-switching and elevation
tool chain.

Graphical applications with multiple structured arguments can also be launched directly, for
example [Total Commander](https://www.ghisler.com/) with predefined panel paths:

```cmd
xucrun /user-elevated "C:\totalcmd\TOTALCMD64.EXE" /L="C:\Windows\System32\config" /R="C:\Program Files" /P=L
```

The same application can instead be opened without requested elevation under the `Robert` Windows
account with that account's `%LOCALAPPDATA%` directory:

```cmd
xucrun /user:Robert "C:\totalcmd\TOTALCMD64.EXE" /L=^%LOCALAPPDATA^% /R="C:\Program Files" /P=L
```

The carets prevent `cmd.exe` from expanding `%LOCALAPPDATA%` in the calling account's context; the
variable passes through xucRun unchanged, and the launched application expands it only after the
account switch.

For specialized maintenance tasks, programs can also be launched as LocalSystem (`/system`) or
with the TrustedInstaller identity (`/trustedinstaller`), so that no additional tools are needed
for these special cases. For example, Registry Editor can be launched with the TrustedInstaller
identity:

```cmd
xucrun /trustedinstaller regedit.exe
```

Both modes require administrator privileges and a separate confirmation for every invocation.
[Guidance and examples](docs/en/REFERENCE.md#localsystem-and-trustedinstaller)

Interactive commands may use executable short names. Scripts, shortcuts, scheduled tasks, and
other fixed invocations should use the actual absolute paths of both `xucRun.exe` and the target
program to reduce executable-search redirection risks. More examples, shell replacement, batch
files, Explorer, desktop shortcuts, and one possible integration using custom commands in Total
Commander are covered in [Using xucRun](docs/en/USAGE.md).

## Credentials and approvals

xucRun stores credentials through Windows APIs and uses them only when a matching approval permits
the requested launch. Approvals can bind the target account, program, file hash, arguments,
working directory, and other characteristics with different scopes and durations. Windows UAC
remains a separate interactive step where required.

Use `/showcred` and `/showapprovals` to inspect stored target accounts and active approvals.
[Using xucRun](docs/en/USAGE.md#managing-credentials-and-approvals) describes how to view and
manage stored credentials and approvals. The
[security model](docs/en/SECURITY_MODEL.md#approvals-and-windows-uac) explains the underlying
authorization model.

## Important commands

| Command | Purpose |
|---|---|
| `xucrun [<program> [arguments...]]` | launch a program or replace a supported parent shell |
| `xucrun /addcred [<account>]` | optionally store credentials before the first program launch |
| `xucrun /showcred` | show accounts with stored xucRun credentials |
| `xucrun /showapprovals` | show active approvals |
| `xucrun /backup` | manage local backups |
| `xucrun /info` | show version, signing, broker, and configuration information |
| `xucrun /audit` | run the security diagnostics |
| `xucrun /help` | show the complete built-in help |

The [command and configuration reference](docs/en/REFERENCE.md) documents all switches, advanced
LocalSystem and TrustedInstaller launches, exit codes, backups, configuration, and diagnostics.

## Requirements and security information

xucRun supports x64 editions of Windows 10 and Windows 11 and requires the Microsoft Visual C++
Redistributable v14 for x64.

On standard installations of the Windows 10 and Windows 11 versions currently supported by xucRun,
Windows UAC is enabled system-wide and must remain enabled for xucRun's intended confirmation and
elevation workflows. Elevated cross-account launches additionally require Windows Admin Approval
Mode to be enabled for the selected administrator account. For the built-in `Administrator`
account, this mode is currently disabled by default and must be enabled before using that account
for elevated cross-account launches, unless it has already been enabled for other reasons. For
further details, see
[Requirements and intended use](docs/en/SECURITY_MODEL.md#requirements-and-intended-use).

> **Security information:** xucRun uses Windows APIs to store credentials
> and must process them temporarily to start a program under another user account. It cannot provide
> complete protection against reading or misuse by sufficiently privileged malware or a
> compromised system.
>
> Although this applies to almost any software, privilege-elevation tools require an additional
> consideration: malware running with limited privileges could try to use such a tool as a
> stepping stone to higher privileges. For xucRun, it could initiate a launch that matches an
> active approval. Alternatively,
> it could manipulate an intended invocation if it could influence its parameters, or affect its behavior
> through modifiable scripts, configuration files, or other data used by the launched application.
> Whether xucRun displays deviations from a stored approval and requires a new approval for a
> tampered invocation depends, among other things, on the scope the user chose for the existing
> approval.
> Any Windows UAC confirmation required before execution remains independent of that decision, but
> does not by itself establish that the invocation is unchanged.
>
> Like any service running with system privileges, the xucRun broker operating in the background
> represents a local attack surface.
> Its restricted interfaces, extensive multi-stage validation, and additional hardening measures
> limit this attack surface but cannot completely rule out implementation defects or unknown
> vulnerabilities.
>
> Use xucRun only on trusted, self-managed systems that do not require an elevated level of
> protection. Use only trusted applications, scripts, shortcuts, and configuration files for xucRun
> invocations. Protect them against unauthorized changes. If you use xucRun only occasionally, you
> can disable the broker outside those periods. Re-enabling it requires Windows UAC and, when using
> a standard account, the credentials of an administrator account. Choose the scope and duration
> of reusable approvals to suit your use case: Longer-lasting and more broadly scoped approvals can
> improve convenience, while shorter and more narrowly scoped approvals more tightly limit the
> opportunities for unwanted or malicious reuse and therefore require a new approval decision more
> often. The choice of target account follows from the user identity and privileges required for the
> launch. Make sure you understand the implications of the selected user identity and privileges,
> especially when choosing a more highly privileged target account.

The [command reference](docs/en/REFERENCE.md) describes how to disable and re-enable the broker.
The complete [security model](docs/en/SECURITY_MODEL.md) explains the validation, protections, and
remaining limitations.

## Optional Tray

The separately installed [xucRun Tray add-on](https://github.com/HT64/xucRun-Tray) provides status
information and convenient access to common management functions. xucRun and its broker remain
fully usable without an installed or running Tray. Core and Tray are compatible when they use the
same broker protocol version, which `xucrun /info` and `xucRunTray /info` show for the installed
programs.

## Project background

[Background and origins](docs/en/BACKGROUND.md) explains the practical need that led to xucRun
and the factors that shaped its development.

## Support the project

Development can be supported voluntarily through [Patreon](https://www.patreon.com/xucRun).
Support is not required to download or use xucRun and does not provide exclusive software,
features, releases, downloads, personal support, or response times.

## Reporting vulnerabilities

Do not report unpatched or suspected vulnerabilities publicly. [SECURITY.md](SECURITY.md) describes
the confidential reporting path and supported versions.

## Build and install

The [build instructions](docs/en/BUILDING.md) describe how to create an xucRun package from source.
The [installation guide](docs/en/INSTALLATION.md) covers installation of that package. If normal
uninstallation is unavailable, follow the [manual removal guide](docs/en/MANUAL_REMOVAL.md).

## License

xucRun is open source under the [Apache License 2.0](LICENSE). [NOTICE](NOTICE) contains attribution
notices.

External code contributions are not currently accepted; see [CONTRIBUTING.md](CONTRIBUTING.md).
