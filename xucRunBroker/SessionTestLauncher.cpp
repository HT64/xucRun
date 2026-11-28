// Purpose: Launches controlled processes and secure-desktop hosts in the authenticated client session.
// Approach: Implements the behavior with focused helpers built on shared xucRun interfaces and Windows APIs.
// Prepares tokens and interactive object access for diagnostics and sensitive helper UI.
#include "SessionTestLauncher.h"

#include "BrokerTemporaryBatch.h"
#include "BrokerContracts.h"
#include "CredentialValidator.h"
#include "TrustedInstallerToken.h"

#include <aclapi.h>
#include <sddl.h>
#include <userenv.h>

#include <cstdint>
#include <filesystem>
#include <mutex>
#include <vector>

namespace
{
	constexpr ACCESS_MASK WindowStationAccess =
		WINSTA_ENUMDESKTOPS | WINSTA_READATTRIBUTES | WINSTA_ACCESSCLIPBOARD |
		WINSTA_CREATEDESKTOP | WINSTA_WRITEATTRIBUTES | WINSTA_ACCESSGLOBALATOMS |
		WINSTA_EXITWINDOWS | WINSTA_ENUMERATE | WINSTA_READSCREEN |
		STANDARD_RIGHTS_REQUIRED;
	constexpr ACCESS_MASK DesktopAccess =
		DESKTOP_READOBJECTS | DESKTOP_CREATEWINDOW | DESKTOP_CREATEMENU |
		DESKTOP_HOOKCONTROL | DESKTOP_JOURNALRECORD | DESKTOP_JOURNALPLAYBACK |
		DESKTOP_ENUMERATE | DESKTOP_WRITEOBJECTS | DESKTOP_SWITCHDESKTOP |
		STANDARD_RIGHTS_REQUIRED;
	constexpr ACCESS_MASK DirectoryQuery = 0x0001;
	constexpr ACCESS_MASK DirectoryTraverse = 0x0002;
	constexpr ACCESS_MASK DirectoryCreateObject = 0x0004;
	constexpr ACCESS_MASK DirectoryCreateSubdirectory = 0x0008;
	constexpr ACCESS_MASK BaseNamedObjectsAccess =
		DirectoryQuery | DirectoryTraverse | DirectoryCreateObject |
		DirectoryCreateSubdirectory | READ_CONTROL;

	struct NativeUnicodeString
	{
		USHORT length;
		USHORT maximumLength;
		PWSTR buffer;
	};

	struct NativeObjectAttributes
	{
		ULONG length;
		HANDLE rootDirectory;
		NativeUnicodeString* objectName;
		ULONG attributes;
		PVOID securityDescriptor;
		PVOID securityQualityOfService;
	};

	using NtOpenDirectoryObjectFunction = LONG(NTAPI*)(
		PHANDLE, ACCESS_MASK, NativeObjectAttributes*);
	using RtlNtStatusToDosErrorFunction = ULONG(NTAPI*)(LONG);
	bool LaunchFixedTestConsole(HANDLE token, DWORD& processId,
		DWORD& error, std::wstring& failedStage);


	// Preparation validates tokens and grants only the required interactive-object access.
#include "SessionLaunchPreparation.inl"

	// Execution owns process creation plus post-start result and lifetime validation.
#include "SessionLaunchExecution.inl"
}

// Public operations retain the established API while orchestrating the private phases.
#include "SessionLaunchOperations.inl"

#ifdef _DEBUG
bool RunCrossAccountObjectPermissionsSelfTest(DWORD& error)
{
	HANDLE currentToken = nullptr;
	HANDLE token = nullptr;
	if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY | TOKEN_DUPLICATE, &currentToken))
	{
		error = GetLastError();
		return false;
	}
	const bool duplicated = DuplicatePrimaryLaunchToken(currentToken, token, error);
	CloseHandle(currentToken);
	if (!duplicated)
		return false;
	std::vector<std::uint8_t> logonSid;
	alignas(TOKEN_USER) BYTE userBuffer[sizeof(TOKEN_USER) + SECURITY_MAX_SID_SIZE] = {};
	alignas(ACL) BYTE aclBuffer[sizeof(ACL) + 2 * (sizeof(ACCESS_ALLOWED_ACE) + SECURITY_MAX_SID_SIZE)] = {};
	auto* acl = reinterpret_cast<PACL>(aclBuffer);
	DWORD size = 0;
	TOKEN_DEFAULT_DACL defaults = { acl };
	if (!ReadLogonSid(token, logonSid, error))
	{
		CloseHandle(token);
		return false;
	}
	const auto userSid = reinterpret_cast<const TOKEN_USER*>(userBuffer);
	if (!GetTokenInformation(token, TokenUser, userBuffer, sizeof(userBuffer), &size) ||
		!InitializeAcl(acl, sizeof(aclBuffer), ACL_REVISION) ||
		!AddAccessAllowedAce(acl, ACL_REVISION, GENERIC_ALL, userSid->User.Sid) ||
		!AddAccessAllowedAce(acl, ACL_REVISION, PROCESS_VM_READ | PROCESS_TERMINATE,
			logonSid.data()) ||
		!SetTokenInformation(token, TokenDefaultDacl, &defaults, sizeof(defaults)))
	{
		error = GetLastError();
		CloseHandle(token);
		return false;
	}
	if (!RemoveLogonSidFromDefaultObjectGrants(token, logonSid.data(), error))
	{
		CloseHandle(token);
		return false;
	}
	wchar_t systemDirectory[MAX_PATH] = {};
	const UINT length = GetSystemDirectoryW(systemDirectory, MAX_PATH);
	if (length == 0 || length >= MAX_PATH)
	{
		error = length == 0 ? GetLastError() : ERROR_INSUFFICIENT_BUFFER;
		CloseHandle(token);
		return false;
	}
	const std::wstring image = std::wstring(systemDirectory) + L"\\cmd.exe";
	wchar_t command[] = L"cmd.exe /d /c exit 0";
	STARTUPINFOW startup = {};
	startup.cb = sizeof(startup);
	PROCESS_INFORMATION process = {};
	const BOOL started = CreateProcessAsUserW(token, image.c_str(), command,
		nullptr, nullptr, FALSE, CREATE_NO_WINDOW | CREATE_SUSPENDED,
		nullptr, nullptr, &startup, &process);
	error = started ? NO_ERROR : GetLastError();
	CloseHandle(token);
	if (!started)
		return false;

	for (const HANDLE object : { process.hProcess, process.hThread })
	{
		PACL actualAcl = nullptr;
		PSECURITY_DESCRIPTOR descriptor = nullptr;
		const DWORD result = GetSecurityInfo(object, SE_KERNEL_OBJECT, DACL_SECURITY_INFORMATION,
			nullptr, nullptr, &actualAcl, nullptr, &descriptor);
		if (result != NO_ERROR)
			error = result;
		else if (!actualAcl || actualAcl->AceCount != 1)
			error = ERROR_INVALID_ACL;
		else
		{
			void* entry = nullptr;
			if (!GetAce(actualAcl, 0, &entry) ||
				static_cast<ACE_HEADER*>(entry)->AceType != ACCESS_ALLOWED_ACE_TYPE ||
				!EqualSid(&static_cast<ACCESS_ALLOWED_ACE*>(entry)->SidStart, userSid->User.Sid))
				error = ERROR_INVALID_ACL;
		}
		if (descriptor) LocalFree(descriptor);
	}
	if (ResumeThread(process.hThread) == static_cast<DWORD>(-1) && error == NO_ERROR)
		error = GetLastError();
	if (WaitForSingleObject(process.hProcess, 5000) != WAIT_OBJECT_0 && error == NO_ERROR)
		error = ERROR_TIMEOUT;
	CloseHandle(process.hThread);
	CloseHandle(process.hProcess);
	return error == NO_ERROR;
}
#endif
