# Changelog

**Language:** English | [Deutsch](CHANGELOG.de.md)

This changelog covers only changes relevant to users of xucRun. Internal development and
publication processes are not listed.

The `0.x.x.x` version designation is not a quality rating.

## [0.9.2.2] - 2026-12-28

### Added

- `/showapprovals` and `/admin-status` identify approvals that are not bound to exactly one
  invocation in the **Invocation binding** column. Approvals for universal interpreters such as
  `cmd.exe` or PowerShell and approvals for all programs are marked as broad. The details state
  which parts of an invocation are not covered by the approval.
- `/showapprovals` and `/admin-status` show when each approval was stored in the **Stored** column.
  Clicking the column heading sorts by this time.

### Changed

- The approval dialog now preselects **This exact invocation** for reusable approvals for every
  program, rather than only for shells and interpreters. An approval for **This target program
  only** also covers later invocations with different arguments and remains available as a
  deliberate choice. Existing stored approvals are unchanged.
- The approval dialog now also treats `mshta.exe`, `bash.exe`, `sh.exe`, and `wsl.exe` as
  universal interpreters. It warns about their broader capabilities and requires the second
  explicit confirmation before storing a reusable approval without exact invocation binding.
  `/showapprovals` and `/admin-status` mark such approvals as broad interpreter approvals.
  Existing stored approvals remain valid.
- `/admin-status` now uses separate **Stored** and **Lifetime** columns instead of the combined
  **Last updated / Lifetime** column. For credentials, **Stored** shows the last update.
- Uninstalling xucRun now removes an installed xucRun Tray first instead of stopping with an
  instruction to uninstall xucRun Tray beforehand. The confirmation and success message also
  mention xucRun Tray in this case; unattended removal, such as through a package manager,
  removes it without prompting. If xucRun Tray cannot be removed, uninstallation stops before
  removing xucRun components or stored data. An xucRun Tray version earlier than 0.9.2.1 does not
  support the required unattended removal and must still be uninstalled separately first.

### Fixed

- If uninstallation stops because xucRun Tray files exist without their own uninstall entry, the
  German message once again displays its umlauts correctly under Windows PowerShell 5.1.

## [0.9.2.1] - 2026-12-06

### Added

- With `/silent`, the installer supports an unattended installation without windows, as required
  by package managers and scripts. It uses the documented default options, reports failures
  through the exit code, and records them in a diagnostic log. It additionally registers an
  uninstallation without dialogs, which also logs failures. With `/?`, `/help`, `-?`, `-h`, or
  `--help`, it displays its parameters.
- `xucrun /info` displays the broker protocol version, which determines compatibility with xucRun
  Tray.

### Changed

- Runtime compatibility between xucRun and xucRun Tray now depends on the broker protocol version
  instead of an exactly matching product version. Compatible versions of xucRun and xucRun Tray
  can therefore be updated independently. If an xucRun update changes the protocol, the installed
  Tray is retained. However, the broker rejects its requests until a compatible Tray version is
  installed, so the status query and Tray actions do not work during that time.
- The installer now requires the Microsoft Visual C++ x64 runtime at least in the version of the
  build tools used to create the respective xucRun version instead of a fixed version. Updating
  xucRun can therefore require a newer runtime; the installer offers it as before.
- Uninstallation now requests the required administrator privileges itself through Windows UAC
  when it is started without them.
### Fixed

- The installer displays error messages of a failed installation step with correct umlauts and
  without control characters.
- `xucrun /audit` no longer reports it as a finding when no autostart is configured for xucRun
  Tray. The diagnostics continue to check existing autostart tasks.

## [0.9.2.0] - 2026-12-04

### Added

- `xucrun /disable-service` disables and stops the broker service for all users after
  confirmation. The command does not require administrator rights. xucRun cannot start
  applications while the service is disabled.
- In addition to 64-bit Windows PowerShell 5.1, the installer now supports stable 64-bit
  PowerShell installations version 7 or later that are installed for all users. If several
  PowerShell installations are available, it asks which one to use. If only one is available,
  it uses it automatically.
- The installer indicates whether Windows UAC is enabled system-wide and whether Admin Approval
  Mode is enabled for the built-in `Administrator` account. If necessary, a link opens the
  corresponding explanation in the security model. The installer does not change these Windows
  settings.
- **Automatic** can now be selected as the program language in the installer. This default follows
  the Windows display language of each user.

### Changed

- The PowerShell installation used during installation is stored and used for later removal.
  Before removing it or moving it to another location, rerun the installer and select another
  PowerShell installation. If it has already been removed or moved, rerunning the installer
  repairs the stored selection.
- The `/enable-broker` parameter was replaced by `/enable-service`. The previous parameter is no
  longer supported. The command now requests the required Windows UAC confirmation itself and no
  longer needs to be called from an elevated console. The help lists `/disable-service` and
  `/enable-service`.
- For an existing installation, the installer additionally displays the PowerShell installation
  used for the previous installation. The **Process and removal** tab explains how to change the
  PowerShell installation.
- Script-based installation, local package signing, and manual removal can also be performed with
  PowerShell version 7 or later. The command examples in the installation guide no longer
  specifically require Windows PowerShell 5.1.
- The security guidance in the README, security model, and installer was refined. It now explains,
  among other things, that the service can be disabled when it is not being used and how the scope
  and duration of reusable approvals affect convenience and containment.

### Fixed

- Approvals with very long paths could previously be accepted even though they could not
  subsequently be stored. xucRun now consistently rejects entries that would exceed the Windows
  Credential Manager size limit before storing them. Existing approvals above this limit are
  removed and must be granted again if required.

### Security

- Before using a PowerShell installation, the installer and installation scripts verify its path
  protection, Microsoft signature, 64-bit architecture, and version. Merely copied, portable, and
  preview versions are not offered, nor are installations set up for only one user account. This
  generally also applies to PowerShell installed from the Microsoft Store.
- Removal through Windows Settings starts the stored PowerShell installation by its full path
  instead of searching for the program name.
- The installer loads system libraries exclusively from the Windows system directory and not from
  the folder from which it was started.
- The installation scripts running with administrator rights now load PowerShell modules only
  from the directories of the PowerShell installation being used and from system directories.
- `xucRun.exe` is now built with the same additional compiler protection options as the other
  program files.

## [0.9.1.10] - 2026-11-29

This maintenance release only expands and clarifies security guidance that was already documented.
xucRun's security behavior and functionality remain unchanged.

## [0.9.1.9] - 2026-11-28

This maintenance release focuses on hardening existing features and clarifying the related
security guidance. It introduces no new features.

### Changed

- Direct backup restoration (`/backup-restore:<Backup-ID>`) and deletion of all backups
  (`/backup-delete-all`) now require confirmation. Declining or leaving the dialog unanswered
  for two minutes leaves the data unchanged.
- Clarified the installer’s security guidance and documented that programs started without
  elevation under a different account do not have a separate desktop for input.
- The installation guide now states that installation and removal require Windows PowerShell 5.1.
  Other PowerShell versions are not a substitute.

### Fixed

- Replacing a PowerShell session now treats the working directory as a literal path,
  including when it contains apostrophes.
- With `Language=auto`, the approval dialog on the protected desktop now also follows the
  calling user's Windows display language, regardless of the target or confirmation account
  used.

### Security

- The broker requires local target programs and working directories, even when the target
  itself is local but xucRun is invoked from a network share.
- Approval dialogs display invisible control characters explicitly, and client-started
  approval helpers are bound to their private desktop.
- Starting a program without elevation under a different account no longer grants access to its process
  through the shared logon session by default. The program can still use the interactive desktop.
- Hardened the handling of stored credentials and backups by validating file ownership and
  the Windows protection applied to encrypted data.
- Uninstalling from Windows settings uses Windows PowerShell directly from the system
  directory rather than looking it up by name.
- Elevated helper processes can return results without letting the receiving process impersonate them.
- Temporary files and subdirectories extracted by the installer inherit permissions from the
  protected extraction directory.

## [0.9.1.8] - 2026-11-14

### Changed

- The official Core and Tray release files are now built and verified automatically from the
  tagged source on GitHub Actions runners and published with provenance attestations and a report
  of the build toolchain used.

## [0.9.1.7] - 2026-11-13

### Changed

- The installer places the license and attribution notices in the `Licenses` subdirectory.
- The graphical installer displays the license text, attribution notices, and status and security
  notices offline on separate tabs and requires their acknowledgment for every installation or
  update.
- Before installation or update, the Core installer checks an existing Tray installation. It
  blocks installation and asks users to uninstall Tray first if its version is incompatible, its
  installation is incomplete, or its signer binding cannot be reused.

### Fixed

- The installer's initial language now follows the Windows language preferences of the
  interactively signed-in user.

## [0.9.1.6] - 2026-11-10

This version contains security-relevant fixes that affect all earlier versions. The corrected
weaknesses were found during an internal security review; no attacks are known. They can only
be exploited by malicious code that is already running on the same computer. Updating is
recommended; installers of earlier versions should no longer be used.

### Security

- The temporary working copies of the installer and the package signing script are now
  accessible only to administrators and SYSTEM.
- Closed a way for malicious code running in the user's account to open a console under a
  stored target account without an approval.
- Additionally hardened the broker, the client, and the installer against manipulated local
  environments.

## [0.9.1.5] - 2026-11-09

### Added

- Added the `/trustedinstaller` launch mode. It starts a local application, or replaces the
  invoking parent shell, with `LocalSystem` privileges and the effective
  `NT SERVICE\TrustedInstaller` service identity. Like `/system`, it is available only to members
  of the local Administrators group, uses no stored credentials or approvals, and requires a
  separate non-storable confirmation on the protected private desktop for every invocation. The
  confirmation dialog shows a specific warning about changes to protected Windows files and
  registry entries. If the TrustedInstaller identity cannot be established, the launch fails
  without falling back to a normal `/system` launch.
- The broker now reports the validated effective identity of tracked elevated processes
  (elevated administrator account, `LocalSystem`, or TrustedInstaller) so that xucRun Tray can
  display it.

### Changed

- When an elevated cross-account launch is blocked because Admin Approval Mode is disabled for
  the target account, the error dialog and the notice in the local account selection now explain
  how to enable the mode and no longer show a misleading Windows error code.
- The README now describes the `LocalSystem` and TrustedInstaller launch modes in one section
  with screenshots of both confirmation dialogs and explains why these modes use neither stored
  credentials nor approvals.

## [0.9.1.4] - 2026-11-07

### Added

- Added and updated demonstration videos in the README.

### Fixed

- When Windows rejects entered credentials, xucRun now shows the reason reported by Windows and
  reopens the protected credential dialog instead of ending the current operation.
- The protected credential prompt now separates the authenticity marker from the credential-entry
  instruction correctly.

### Security

- xucRun now rejects target arguments containing non-printing, invisible, or bidirectional control
  characters before they can be displayed in approval or LocalSystem confirmation dialogs. This
  prevents those characters from visually altering the displayed launch details.

## [0.9.1.3] - 2026-11-04

### Added

- Account displays in credential, approval, administrative-status, and local-account-selection
  views now mark membership in the local Administrators group as `[A]`, standard accounts as
  `[S]`, and undetermined membership as `[?]`. The affected dialogs explain these markers.
- Local account selection now warns when Windows UAC is disabled or when Admin Approval Mode is
  unavailable for the built-in `Administrator` account and would prevent cross-account elevation.

### Changed

- Credential capture for opening the protected approval dialog now uses role-specific wording and
  distinguishes this helper account from the target account. The dialog explains that the
  credentials are stored in xucRun while, for the current launch, they are used to open the
  protected approval dialog.
- Information, security-diagnostics, administrative-status, local-account-selection, and
  approval-dialog titles now include the computer name. Local accounts are displayed without a
  redundant local-computer prefix.
- Credential-management notes now adapt their height to the localized text and current window
  width.
- The documentation has been reorganized and expanded to clarify account selection, elevation,
  deliberately restricted target accounts, profile and resource behavior, approvals, Windows
  UAC, Sudo for Windows, and `runas.exe`.

## [0.9.1.1] - 2026-11-01

### Added

- In `/showcred`, double-clicking a target account with approvals now opens the approvals that
  apply to that account. The context menu provides the same filtered view and a copyable credential
  detail view. The filtered list includes approvals bound to the selected account and profile-wide
  approvals that apply to all target accounts.
- `/showapprovals` and `/admin-status` now provide copyable row details through double-click and
  **Show details...** in the context menu. Credential details and approvals tied to a specific
  target account include its SID. Approval details include the complete target hash when present.

### Changed

- Target hashes are no longer shown in the approval and administrative-status tables. They remain
  available in the corresponding details. Detail views omit fields that are empty or do not apply
  to the selected entry.

## [0.9.1.0] - 2026-11-01

### Added

- Added `/user:*` and `/user-elevated:*` to always show the local account selection. The dialog
  identifies the current account and accounts with stored xucRun credentials; selecting another
  account without stored credentials continues through password entry on a separate Windows
  desktop.
- The approval dialog now summarizes relevant existing approvals for the same target and names
  differing bindings such as the program file, target account, elevation mode, arguments, working
  directory, visibility, or direct script. The effect of the current selection explains whether
  it adds, broadens, replaces, or remains overlaid by an existing approval.

### Changed

- `/user-elevated` now reuses the current account when it is already an administrator and requests
  UAC elevation only when necessary. Otherwise, xucRun selects an administrator account with
  stored credentials or offers credential capture on a separate Windows desktop.
- The approval dialog now presents the client and account context determined by the broker
  separately from the scrollable launch details. It shows detailed Authenticode information for
  the target program and a directly recognized script, including signature type, signer, issuer,
  certificate fingerprint and validity, and available timestamp information.
- Confirming a changed executable transfers both target-program and exact-invocation approvals to
  the new program hash. Exact-invocation argument, working-directory, visibility, and direct-script
  bindings remain unchanged.
- `/info` and the Tray information view now share a consistent runtime-information format covering
  program identity, architecture, language resources, signer certificate, account and elevation,
  configuration, maintenance scripts, and client logging.

### Security

- Authenticode diagnostics now distinguish a missing signature association from embedded-signature,
  catalog, certificate-chain, validity, revocation, and policy failures. Signature information
  supplements the existing final-path and SHA-256 checks. These diagnostics do not establish that
  a signed or unsigned target is free of harmful behavior.
- `/audit` now reports the results of checks for the configured Windows protections of the running
  broker process and for ACL protection, Authenticode trust, and the expected signer of the fixed
  Core and Tray maintenance scripts. A successful report describes the state observed during the
  check and is not a guarantee against defects or later changes.
- Reusable exact-invocation approvals for directly recognized scripts now require the broker's ACL
  check to find no prohibited client write or delete access in the script path. They bind the final
  script path and SHA-256 hash; the broker revalidates and locks the bound executable and script
  through process creation. The binding does not cover programs, scripts, modules, or other files
  loaded later by the approved process.

## [0.9.0.3] - 2026-10-29

### Added

- Added `/system [<Application> [Arguments...]]` for starting a local application as
  `LocalSystem` in the caller's interactive session.
- Added parameterless `/system` shell replacement. The replacement preserves the working
  directory and closes the previous shell only after the new shell started successfully.

### Security

- Every `/system` launch requires a separate, non-storable confirmation in the signed xucRun
  approval helper on the protected private desktop. The confirmation shows the exact executable,
  arguments, and working directory and is bound to a short-lived single-use challenge.
- The broker locks and revalidates the resolved executable and its path and holds the locks until
  the `LocalSystem` process has been created.

## [0.9.0.2] - 2026-10-23

### Note

- This is the initial public release of xucRun.
- Microsoft Visual C++ Redistributable v14 for x64 version `14.51.36247.0` or later is required.
  The graphical installer checks this requirement and offers the official Microsoft download if
  necessary.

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
