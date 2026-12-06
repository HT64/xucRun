// Purpose: Lets the user select a trusted registered 64-bit PowerShell for xucRun installer scripts.
// Approach: Reads machine-wide PowerShell registrations, includes stable MSIX packages and
//           Windows PowerShell, validates path protection and the Microsoft signature, presents
//           one native selection dialog, then starts the script with the selected absolute path.
#include "PowerShellHostSelector.h"

#include "AuthenticodeTrust.h"
#include "FileIdentity.h"

#include <commctrl.h>
#include <roapi.h>
#include <sddl.h>
#include <wtsapi32.h>
#include <winrt/Windows.ApplicationModel.h>
#include <winrt/Windows.Foundation.Collections.h>
#include <winrt/Windows.Management.Deployment.h>
#include <winrt/Windows.Storage.h>

#include <algorithm>
#include <array>
#include <filesystem>
#include <stdexcept>
#include <string>
#include <system_error>
#include <utility>
#include <vector>
#include <winver.h>

#pragma comment(lib, "Comctl32.lib")
#pragma comment(lib, "RuntimeObject.lib")
#pragma comment(lib, "Version.lib")
#pragma comment(lib, "WindowsApp.lib")
#pragma comment(lib, "Wtsapi32.lib")
#pragma comment(linker, \
	"\"/manifestdependency:type='win32' name='Microsoft.Windows.Common-Controls' " \
	"version='6.0.0.0' processorArchitecture='amd64' " \
	"publicKeyToken='6595b64144ccf1df' language='*'\"")

namespace
{
	using Path = std::filesystem::path;

	struct Candidate
	{
		Path path;
		std::wstring displayName;
	};

	constexpr wchar_t InstalledVersionsKey[] =
		L"SOFTWARE\\Microsoft\\PowerShellCore\\InstalledVersions";

	class Handle
	{
	public:
		Handle() = default;
		explicit Handle(HANDLE value) : value_(value) {}
		~Handle()
		{
			if (value_ != INVALID_HANDLE_VALUE)
				CloseHandle(value_);
		}

		Handle(const Handle&) = delete;
		Handle& operator=(const Handle&) = delete;
		Handle(Handle&& other) noexcept : value_(other.value_)
		{
			other.value_ = INVALID_HANDLE_VALUE;
		}
		Handle& operator=(Handle&& other) noexcept
		{
			if (this != &other)
			{
				if (value_ != INVALID_HANDLE_VALUE)
					CloseHandle(value_);
				value_ = other.value_;
				other.value_ = INVALID_HANDLE_VALUE;
			}
			return *this;
		}

		HANDLE get() const { return value_; }
		HANDLE release() noexcept
		{
			return std::exchange(value_, INVALID_HANDLE_VALUE);
		}
		explicit operator bool() const { return value_ != INVALID_HANDLE_VALUE; }

	private:
		HANDLE value_ = INVALID_HANDLE_VALUE;
	};

	bool EqualPath(const Path& left, const Path& right)
	{
		return _wcsicmp(
			std::filesystem::absolute(left).c_str(),
			std::filesystem::absolute(right).c_str()) == 0;
	}

	void AddUnique(std::vector<Path>& paths, const Path& path)
	{
		if (!path.empty() && std::none_of(paths.begin(), paths.end(),
			[&](const Path& existing) { return EqualPath(existing, path); }))
		{
			paths.push_back(path);
		}
	}

	std::wstring ReadRegistryString(HKEY key, const wchar_t* name)
	{
		DWORD type = 0;
		DWORD bytes = 0;
		if (RegQueryValueExW(key, name, nullptr, &type, nullptr, &bytes) !=
				ERROR_SUCCESS ||
			(type != REG_SZ && type != REG_EXPAND_SZ) ||
			bytes < sizeof(wchar_t))
		{
			return {};
		}
		// The value can change between both queries; an odd byte count must not
		// exceed the buffer, and the extra element guarantees termination.
		std::vector<wchar_t> value(
			(bytes + sizeof(wchar_t) - 1) / sizeof(wchar_t) + 1);
		DWORD capacity =
			static_cast<DWORD>((value.size() - 1) * sizeof(wchar_t));
		DWORD storedType = 0;
		if (RegQueryValueExW(key, name, nullptr, &storedType,
				reinterpret_cast<BYTE*>(value.data()), &capacity) != ERROR_SUCCESS ||
			storedType != type)
		{
			return {};
		}
		return value.data();
	}

	void AddRegisteredPowerShell(std::vector<Path>& paths)
	{
		HKEY versions = nullptr;
		if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, InstalledVersionsKey, 0,
			KEY_READ | KEY_WOW64_64KEY, &versions) != ERROR_SUCCESS)
		{
			return;
		}
		for (DWORD index = 0;; ++index)
		{
			wchar_t name[256] = {};
			DWORD nameLength = static_cast<DWORD>(std::size(name));
			const LONG result = RegEnumKeyExW(
				versions, index, name, &nameLength, nullptr, nullptr, nullptr, nullptr);
			if (result == ERROR_NO_MORE_ITEMS)
				break;
			if (result != ERROR_SUCCESS)
				continue;

			HKEY version = nullptr;
			if (RegOpenKeyExW(versions, name, 0, KEY_READ, &version) !=
				ERROR_SUCCESS)
			{
				continue;
			}
			const std::wstring location =
				ReadRegistryString(version, L"InstallLocation");
			const std::wstring semanticVersion =
				ReadRegistryString(version, L"SemanticVersion");
			RegCloseKey(version);
			if (!location.empty() &&
				(semanticVersion.empty() ||
					semanticVersion.find(L'-') == std::wstring::npos))
				AddUnique(paths, Path(location) / L"pwsh.exe");
		}
		RegCloseKey(versions);
	}

	bool IsStablePowerShellPackage(const winrt::hstring& name)
	{
		return _wcsicmp(name.c_str(), L"Microsoft.PowerShell") == 0 ||
			_wcsicmp(name.c_str(), L"Microsoft.PowerShell-LTS") == 0;
	}

	std::wstring GetInteractiveUserSid()
	{
		DWORD sessionId = 0;
		if (!ProcessIdToSessionId(GetCurrentProcessId(), &sessionId))
			return {};

		auto query = [sessionId](WTS_INFO_CLASS informationClass)
		{
			wchar_t* value = nullptr;
			DWORD bytes = 0;
			std::wstring result;
			if (WTSQuerySessionInformationW(
				WTS_CURRENT_SERVER_HANDLE, sessionId, informationClass,
				&value, &bytes) && value && bytes > sizeof(wchar_t))
			{
				result.assign(value, (bytes / sizeof(wchar_t)) - 1);
			}
			if (value)
				WTSFreeMemory(value);
			return result;
		};

		const std::wstring user = query(WTSUserName);
		const std::wstring domain = query(WTSDomainName);
		if (user.empty())
			return {};
		const std::wstring account =
			domain.empty() ? user : domain + L"\\" + user;

		DWORD sidBytes = 0;
		DWORD domainCharacters = 0;
		SID_NAME_USE sidType = SidTypeUnknown;
		LookupAccountNameW(nullptr, account.c_str(), nullptr, &sidBytes,
			nullptr, &domainCharacters, &sidType);
		if (GetLastError() != ERROR_INSUFFICIENT_BUFFER || sidBytes == 0)
			return {};
		std::vector<BYTE> sid(sidBytes);
		std::vector<wchar_t> resolvedDomain(domainCharacters);
		if (!LookupAccountNameW(nullptr, account.c_str(), sid.data(), &sidBytes,
			resolvedDomain.data(), &domainCharacters, &sidType))
		{
			return {};
		}

		wchar_t* sidText = nullptr;
		if (!ConvertSidToStringSidW(sid.data(), &sidText))
			return {};
		const std::wstring result(sidText);
		LocalFree(sidText);
		return result;
	}

	std::wstring ReadFirstLanguage(HKEY key, const wchar_t* name)
	{
		DWORD type = 0;
		DWORD bytes = 0;
		if (RegQueryValueExW(key, name, nullptr, &type, nullptr, &bytes) !=
				ERROR_SUCCESS ||
			(type != REG_SZ && type != REG_EXPAND_SZ && type != REG_MULTI_SZ) ||
			bytes < sizeof(wchar_t))
		{
			return {};
		}
		// The value can change between both queries; an odd byte count must not
		// exceed the buffer, and the extra element guarantees termination.
		std::vector<wchar_t> value(
			(bytes + sizeof(wchar_t) - 1) / sizeof(wchar_t) + 1);
		DWORD capacity =
			static_cast<DWORD>((value.size() - 1) * sizeof(wchar_t));
		DWORD storedType = 0;
		if (RegQueryValueExW(key, name, nullptr, &storedType,
				reinterpret_cast<BYTE*>(value.data()), &capacity) != ERROR_SUCCESS ||
			storedType != type)
		{
			return {};
		}
		return value.data();
	}

	template<typename Packages>
	void AddPackages(std::vector<Path>& paths, const Packages& packages)
	{
		for (const auto& package : packages)
		{
			try
			{
				if (IsStablePowerShellPackage(package.Id().Name()))
				{
					const auto location = package.InstalledLocation();
					if (location)
						AddUnique(paths, Path(location.Path().c_str()) / L"pwsh.exe");
				}
			}
			catch (const winrt::hresult_error&)
			{
			}
		}
	}

	void AddProvisionedPowerShellPackages(std::vector<Path>& paths)
	{
		const HRESULT initialized = RoInitialize(RO_INIT_MULTITHREADED);
		const bool uninitialize = SUCCEEDED(initialized);
		if (FAILED(initialized) && initialized != RPC_E_CHANGED_MODE)
			return;
		try
		{
			winrt::Windows::Management::Deployment::PackageManager manager;
			AddPackages(paths, manager.FindProvisionedPackages());
		}
		catch (const winrt::hresult_error&)
		{
		}
		if (uninitialize)
			RoUninitialize();
	}

	void AddWindowsPowerShell(std::vector<Path>& paths)
	{
		std::vector<wchar_t> directory(MAX_PATH);
		UINT length = GetSystemDirectoryW(
			directory.data(), static_cast<UINT>(directory.size()));
		if (length >= directory.size())
		{
			directory.resize(length + 1);
			length = GetSystemDirectoryW(
				directory.data(), static_cast<UINT>(directory.size()));
		}
		if (length != 0 && length < directory.size())
		{
			AddUnique(paths, Path(directory.data()) /
				L"WindowsPowerShell\\v1.0\\powershell.exe");
		}
	}

	bool IsProtectedPathObject(const Path& path, bool directory, DWORD writeMask,
		Handle* retainedHandle = nullptr)
	{
		const DWORD flags = FILE_FLAG_OPEN_REPARSE_POINT |
			(directory ? FILE_FLAG_BACKUP_SEMANTICS : 0);
		Handle object(CreateFileW(path.c_str(),
			READ_CONTROL | FILE_READ_ATTRIBUTES | (directory ? 0 : GENERIC_READ),
			FILE_SHARE_READ, nullptr, OPEN_EXISTING, flags, nullptr));
		if (!object)
			return false;

		DWORD error = NO_ERROR;
		if (!xucrun::files::IsFileSystemObjectProtectedForPrivilegedWriters(
			object.get(), writeMask, error))
		{
			return false;
		}
		if (retainedHandle)
			*retainedHandle = std::move(object);
		return true;
	}

	std::wstring GetVersionText(const Path& path);

	Handle OpenTrustedPowerShell(const Path& path)
	{
		const Path absolutePath = std::filesystem::absolute(path);
		const DWORD fileWriteMask = FILE_WRITE_DATA | FILE_APPEND_DATA |
			FILE_WRITE_EA | FILE_WRITE_ATTRIBUTES | DELETE | WRITE_DAC | WRITE_OWNER;
		const DWORD directoryWriteMask =
			fileWriteMask | FILE_DELETE_CHILD;
		// DELETE also covers renaming an ancestor away from under the host.
		const DWORD ancestorWriteMask =
			FILE_DELETE_CHILD | DELETE | WRITE_DAC | WRITE_OWNER;

		Handle executable;
		if (!IsProtectedPathObject(
			absolutePath, false, fileWriteMask, &executable))
		{
			return {};
		}

		Path current = absolutePath.parent_path();
		bool installationDirectory = true;
		while (!current.empty())
		{
			if (!IsProtectedPathObject(current, true,
				installationDirectory ? directoryWriteMask : ancestorWriteMask))
			{
				return {};
			}
			installationDirectory = false;
			const Path parent = current.parent_path();
			if (parent == current)
				break;
			current = parent;
		}

		xucrun::authenticode::VerificationResult signature;
		if (!xucrun::authenticode::Verify(
				absolutePath.wstring(), executable.get(), signature) ||
			!signature.trusted || !signature.microsoftPublisher)
		{
			return {};
		}
		DWORD binaryType = 0;
		if (!GetBinaryTypeW(absolutePath.c_str(), &binaryType) ||
			binaryType != SCS_64BIT_BINARY)
		{
			return {};
		}
		if (_wcsicmp(absolutePath.filename().c_str(), L"pwsh.exe") == 0)
		{
			const std::wstring version = GetVersionText(absolutePath);
			wchar_t* end = nullptr;
			const unsigned long major = wcstoul(version.c_str(), &end, 10);
			if (end == version.c_str() || major < 7)
				return {};
		}
		return executable;
	}

	std::wstring GetVersionText(const Path& path)
	{
		DWORD ignored = 0;
		const DWORD size = GetFileVersionInfoSizeW(path.c_str(), &ignored);
		if (size == 0)
			return {};
		std::vector<BYTE> data(size);
		if (!GetFileVersionInfoW(path.c_str(), 0, size, data.data()))
			return {};
		VS_FIXEDFILEINFO* info = nullptr;
		UINT length = 0;
		if (!VerQueryValueW(data.data(), L"\\",
			reinterpret_cast<void**>(&info), &length) ||
			!info || length < sizeof(VS_FIXEDFILEINFO))
		{
			return {};
		}
		return std::to_wstring(HIWORD(info->dwProductVersionMS)) + L"." +
			std::to_wstring(LOWORD(info->dwProductVersionMS)) + L"." +
			std::to_wstring(HIWORD(info->dwProductVersionLS));
	}

	std::wstring GetDisplayName(const Path& path)
	{
		const bool windowsPowerShell =
			_wcsicmp(path.filename().c_str(), L"powershell.exe") == 0;
		const std::wstring version =
			windowsPowerShell ? L"5.1" : GetVersionText(path);
		const std::wstring name =
			windowsPowerShell ? L"Windows PowerShell" : L"PowerShell";
		return name + (version.empty() ? L"" : L" " + version) +
			L"\n" + std::filesystem::absolute(path).wstring();
	}

	std::vector<Candidate> Discover()
	{
		std::vector<Path> paths;
		AddRegisteredPowerShell(paths);
		AddProvisionedPowerShellPackages(paths);
		AddWindowsPowerShell(paths);
		paths.erase(std::remove_if(paths.begin(), paths.end(),
			[](const Path& path)
			{
				return !OpenTrustedPowerShell(path);
			}), paths.end());
		std::vector<Candidate> candidates;
		candidates.reserve(paths.size());
		for (const Path& path : paths)
			candidates.push_back({
				std::filesystem::absolute(path), GetDisplayName(path) });
		return candidates;
	}

	bool UseGerman()
	{
		const std::wstring sid = GetInteractiveUserSid();
		if (!sid.empty())
		{
			const struct
			{
				const wchar_t* subKey;
				const wchar_t* value;
			} preferences[] = {
				{ L"Control Panel\\Desktop", L"PreferredUILanguages" },
				{ L"Control Panel\\International\\User Profile", L"Languages" }
			};
			for (const auto& preference : preferences)
			{
				const std::wstring path =
					sid + L"\\" + preference.subKey;
				HKEY key = nullptr;
				if (RegOpenKeyExW(HKEY_USERS, path.c_str(), 0, KEY_READ, &key) !=
					ERROR_SUCCESS)
				{
					continue;
				}
				const std::wstring language =
					ReadFirstLanguage(key, preference.value);
				RegCloseKey(key);
				if (!language.empty())
					return _wcsnicmp(language.c_str(), L"de", 2) == 0;
			}
		}
		return PRIMARYLANGID(GetUserDefaultUILanguage()) == LANG_GERMAN;
	}

	Path PromptForCandidate(
		const std::vector<Candidate>& candidates, const std::wstring& dialogTitle)
	{
		const bool german = UseGerman();
		std::vector<TASKDIALOG_BUTTON> choices;
		choices.reserve(candidates.size());
		for (std::size_t index = 0; index < candidates.size(); ++index)
		{
			choices.push_back({
				static_cast<int>(1000 + index),
				candidates[index].displayName.c_str()
			});
		}

		TASKDIALOGCONFIG dialog = {};
		dialog.cbSize = sizeof(dialog);
		dialog.dwFlags = TDF_ALLOW_DIALOG_CANCELLATION |
			TDF_POSITION_RELATIVE_TO_WINDOW | TDF_SIZE_TO_CONTENT;
		dialog.dwCommonButtons = TDCBF_OK_BUTTON | TDCBF_CANCEL_BUTTON;
		dialog.pszWindowTitle = dialogTitle.c_str();
		dialog.pszMainInstruction = german
			? L"PowerShell auswählen"
			: L"Select PowerShell";
		dialog.pszContent = german
			? L"Wählen Sie die PowerShell-Installation, mit der der Installer "
			  L"ausgeführt werden soll. Es werden nur systemweit installierte "
			  L"PowerShell-Versionen angezeigt."
			: L"Select the PowerShell installation that will run the installer. "
			  L"Only system-wide PowerShell installations are shown.";
		dialog.cRadioButtons = static_cast<UINT>(choices.size());
		dialog.pRadioButtons = choices.data();
		dialog.nDefaultRadioButton = choices.front().nButtonID;
		dialog.pszMainIcon = TD_INFORMATION_ICON;

		int button = 0;
		int selected = choices.front().nButtonID;
		const HRESULT result =
			TaskDialogIndirect(&dialog, &button, &selected, nullptr);
		if (FAILED(result))
			throw std::system_error(result, std::system_category());
		if (button != IDOK)
			return {};
		const std::size_t index = static_cast<std::size_t>(selected - 1000);
		if (index >= candidates.size())
			throw std::runtime_error("The PowerShell selection is invalid.");
		return candidates[index].path;
	}

	std::wstring Quote(const std::wstring& value)
	{
		return L"\"" + value + L"\"";
	}

	DWORD Run(const Path& executable, const std::wstring& parameters,
		const Path& workingDirectory)
	{
		const Path trustedPath = std::filesystem::absolute(executable);
		Handle trustedExecutable = OpenTrustedPowerShell(trustedPath);
		if (!trustedExecutable)
			throw std::runtime_error(
				"PowerShell failed the native path or signature validation.");

		std::wstring commandLine = Quote(trustedPath.wstring()) + L" " + parameters;
		std::vector<wchar_t> writable(commandLine.begin(), commandLine.end());
		writable.push_back(L'\0');
		STARTUPINFOW startup = {};
		startup.cb = sizeof(startup);
		PROCESS_INFORMATION process = {};
		if (!CreateProcessW(trustedPath.c_str(), writable.data(), nullptr, nullptr,
			FALSE, CREATE_NO_WINDOW, nullptr,
			workingDirectory.empty() ? nullptr : workingDirectory.c_str(),
			&startup, &process))
		{
			throw std::system_error(GetLastError(), std::system_category());
		}
		CloseHandle(process.hThread);
		WaitForSingleObject(process.hProcess, INFINITE);
		DWORD exitCode = ERROR_INSTALL_FAILURE;
		if (!GetExitCodeProcess(process.hProcess, &exitCode))
		{
			const DWORD error = GetLastError();
			CloseHandle(process.hProcess);
			throw std::system_error(error, std::system_category());
		}
		CloseHandle(process.hProcess);
		return exitCode;
	}
}

std::filesystem::path xucrun::powershell_host::Select(
	const std::wstring& dialogTitle, bool prompt)
{
	const std::vector<Candidate> candidates = Discover();
	if (candidates.empty())
		throw std::runtime_error(
			"No trusted registered 64-bit PowerShell installation is available.");
	if (!prompt || candidates.size() == 1)
		return candidates.front().path;
	return PromptForCandidate(candidates, dialogTitle);
}

HANDLE xucrun::powershell_host::OpenValidated(
	const std::filesystem::path& host) noexcept
{
	try
	{
		return OpenTrustedPowerShell(host).release();
	}
	catch (const std::exception&)
	{
		return INVALID_HANDLE_VALUE;
	}
}

DWORD xucrun::powershell_host::RunScript(
	const std::filesystem::path& host,
	const std::filesystem::path& script,
	const std::vector<std::wstring>& arguments,
	const std::filesystem::path& workingDirectory)
{
	std::wstring parameters =
		L"-NoLogo -NoProfile -NonInteractive -ExecutionPolicy Bypass -File " +
		Quote(std::filesystem::absolute(script).wstring());
	for (const std::wstring& argument : arguments)
		parameters += L" " + Quote(argument);
	return Run(host, parameters, workingDirectory);
}

void xucrun::powershell_host::ShowInformation(
	const std::wstring& dialogTitle,
	const DialogText& german, const DialogText& english)
{
	const DialogText& text = UseGerman() ? german : english;
	TASKDIALOGCONFIG dialog = {};
	dialog.cbSize = sizeof(dialog);
	dialog.dwFlags = TDF_ALLOW_DIALOG_CANCELLATION |
		TDF_POSITION_RELATIVE_TO_WINDOW;
	dialog.dwCommonButtons = TDCBF_OK_BUTTON;
	dialog.pszWindowTitle = dialogTitle.c_str();
	dialog.pszMainInstruction = text.instruction;
	dialog.pszContent = text.content;
	dialog.pszMainIcon = TD_INFORMATION_ICON;
	const HRESULT result =
		TaskDialogIndirect(&dialog, nullptr, nullptr, nullptr);
	if (FAILED(result))
		throw std::system_error(result, std::system_category());
}
