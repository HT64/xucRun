// Purpose: Implements the secure-desktop approval helper that displays and answers broker challenges.
// Approach: Implements the behavior with focused helpers built on shared xucRun interfaces and Windows APIs.
#include <Windows.h>
#include <CommCtrl.h>
#include <shellapi.h>
#include <wincred.h>
#include <wintrust.h>

#include <atomic>
#include <algorithm>
#include <array>
#include <cstdint>
#include <sstream>
#include <string>
#include <vector>

#include "../xucRunSharedResources/BuildVersion.h"
#include "ApplicationIcon.h"
#include "BrokerContracts.h"
#include "BrokerPipeClient.h"
#include "DocumentationNameMapping.h"
#include "SecureDesktopHost.h"
#include "SensitiveString.h"
#include "resource.h"

namespace
{
	using xucrun::broker::EscapeApprovalDisplayText;

	constexpr int UpdateCurrentButton = 130;
	constexpr int UpdateAllButton = 131;
	constexpr int WritableTargetApproveButton = 132;
	constexpr int BroadInterpreterApprovalButton = 133;
	constexpr int SystemLaunchApproveButton = 134;
	constexpr int TrustedInstallerLaunchApproveButton = 135;
	constexpr UINT_PTR ApprovalCountdownTimer = 1;
	constexpr int ApprovalDetailsControl = 1250;
	constexpr int ApprovalDurationFirst = 1300;
	constexpr int ApprovalTargetProgram = 1400;
	constexpr int ApprovalProgramGeneral = 1401;
	constexpr int ApprovalExactInvocation = 1402;
	constexpr int ApprovalAccountCurrent = 1450;
	constexpr int ApprovalAccountAll = 1451;
	constexpr int ApprovalCountdownControl = 1500;
	constexpr int ApprovalExplanationControl = 1501;
	constexpr int ApprovalInterpreterWarningY = 167;
	constexpr int ApprovalShortInterpreterWarningHeight = 20;
	constexpr int ApprovalShortInterpreterLayoutOffset = 22;
	constexpr int ApprovalLongInterpreterWarningHeight = 52;
	constexpr int ApprovalLongInterpreterLayoutOffset = 56;
	constexpr int ApprovalUacMessageLayoutOffset = 22;
	constexpr int ApprovalFixedDetailsLayoutOffset = 0;
	constexpr int ApprovalContentLayoutOffset =
		ApprovalUacMessageLayoutOffset + ApprovalFixedDetailsLayoutOffset;
	constexpr int ApprovalExistingContentBottom = 337;
	constexpr int ApprovalMarkerY = 342;
	constexpr int ApprovalMarkerHeight = 24;

	struct CredentialDialogTimeoutState
	{
		HANDLE stopEvent = nullptr;
		DWORD timeoutMilliseconds = 0;
		std::atomic_bool timedOut = false;
		std::atomic<HWND> window = nullptr;
	};

	CredentialDialogTimeoutState* activeCredentialDialogTimeout = nullptr;

	DWORD WINAPI CredentialDialogTimeoutThread(void* parameter)
	{
		auto& state = *static_cast<CredentialDialogTimeoutState*>(parameter);
		if (WaitForSingleObject(state.stopEvent, state.timeoutMilliseconds) == WAIT_TIMEOUT)
		{
			state.timedOut.store(true);
			if (HWND window = state.window.load())
				PostMessageW(window, WM_CLOSE, 0, 0);
		}
		return 0;
	}

#ifdef _DEBUG
	bool RunCredentialDialogTimeoutSelfTest()
	{
		CredentialDialogTimeoutState expired;
		expired.stopEvent = CreateEventW(nullptr, TRUE, FALSE, nullptr);
		expired.timeoutMilliseconds = 1;
		HANDLE expiredThread = expired.stopEvent
			? CreateThread(nullptr, 0, CredentialDialogTimeoutThread,
				&expired, 0, nullptr)
			: nullptr;
		if (!expired.stopEvent || !expiredThread ||
			WaitForSingleObject(expiredThread, 5000) != WAIT_OBJECT_0 ||
			!expired.timedOut.load())
		{
			if (expiredThread) CloseHandle(expiredThread);
			if (expired.stopEvent) CloseHandle(expired.stopEvent);
			return false;
		}
		CloseHandle(expiredThread);
		CloseHandle(expired.stopEvent);

		CredentialDialogTimeoutState cancelled;
		cancelled.stopEvent = CreateEventW(nullptr, TRUE, FALSE, nullptr);
		cancelled.timeoutMilliseconds = 5000;
		HANDLE cancelledThread = cancelled.stopEvent
			? CreateThread(nullptr, 0, CredentialDialogTimeoutThread,
				&cancelled, 0, nullptr)
			: nullptr;
		if (!cancelled.stopEvent || !cancelledThread)
		{
			if (cancelledThread) CloseHandle(cancelledThread);
			if (cancelled.stopEvent) CloseHandle(cancelled.stopEvent);
			return false;
		}
		SetEvent(cancelled.stopEvent);
		const bool stopped = WaitForSingleObject(
			cancelledThread, 5000) == WAIT_OBJECT_0;
		CloseHandle(cancelledThread);
		CloseHandle(cancelled.stopEvent);
		return stopped && !cancelled.timedOut.load();
	}
#endif
	constexpr int ApprovalButtonY = 370;
	constexpr int ApprovalButtonHeight = 14;
	constexpr int ApprovalDialogHeight = 385;
	static_assert(ApprovalExistingContentBottom < ApprovalMarkerY);
	static_assert(ApprovalMarkerY + ApprovalMarkerHeight < ApprovalButtonY);
	static_assert(ApprovalButtonY + ApprovalButtonHeight <= ApprovalDialogHeight);
	bool g_useGerman = false;

	enum class InterpreterWarningType
	{
		None,
		General,
		PowerShell
	};

	InterpreterWarningType GetInterpreterWarningType(
		const std::wstring& executablePath)
	{
		const std::size_t separator = executablePath.find_last_of(L"\\/");
		const std::wstring fileName = separator == std::wstring::npos
			? executablePath : executablePath.substr(separator + 1);
		const auto equals = [&fileName](const wchar_t* candidate)
		{
			return CompareStringOrdinal(fileName.c_str(), -1,
				candidate, -1, TRUE) == CSTR_EQUAL;
		};
		if (!xucrun::broker::IsUniversalInterpreter(executablePath))
			return InterpreterWarningType::None;
		return equals(L"powershell.exe") || equals(L"pwsh.exe")
			? InterpreterWarningType::PowerShell
			: InterpreterWarningType::General;
	}

	bool ApplyEarlyProcessHardening()
	{
		if (!SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32))
			return false;

		PROCESS_MITIGATION_DYNAMIC_CODE_POLICY dynamicCodePolicy = {};
		dynamicCodePolicy.ProhibitDynamicCode = 1;
		if (!SetProcessMitigationPolicy(ProcessDynamicCodePolicy,
			&dynamicCodePolicy, sizeof(dynamicCodePolicy)))
		{
			return false;
		}

		PROCESS_MITIGATION_EXTENSION_POINT_DISABLE_POLICY extensionPointPolicy = {};
		extensionPointPolicy.DisableExtensionPoints = 1;
		if (!SetProcessMitigationPolicy(ProcessExtensionPointDisablePolicy,
			&extensionPointPolicy, sizeof(extensionPointPolicy)))
		{
			return false;
		}

		PROCESS_MITIGATION_IMAGE_LOAD_POLICY imageLoadPolicy = {};
		imageLoadPolicy.NoRemoteImages = 1;
		imageLoadPolicy.NoLowMandatoryLabelImages = 1;
		imageLoadPolicy.PreferSystem32Images = 1;
		if (!SetProcessMitigationPolicy(ProcessImageLoadPolicy,
			&imageLoadPolicy, sizeof(imageLoadPolicy)))
		{
			return false;
		}

		PROCESS_MITIGATION_DYNAMIC_CODE_POLICY effectiveDynamicCodePolicy = {};
		PROCESS_MITIGATION_EXTENSION_POINT_DISABLE_POLICY effectiveExtensionPointPolicy = {};
		PROCESS_MITIGATION_IMAGE_LOAD_POLICY effectiveImageLoadPolicy = {};
		return GetProcessMitigationPolicy(GetCurrentProcess(), ProcessDynamicCodePolicy,
			&effectiveDynamicCodePolicy, sizeof(effectiveDynamicCodePolicy)) &&
			GetProcessMitigationPolicy(GetCurrentProcess(), ProcessExtensionPointDisablePolicy,
				&effectiveExtensionPointPolicy, sizeof(effectiveExtensionPointPolicy)) &&
			GetProcessMitigationPolicy(GetCurrentProcess(), ProcessImageLoadPolicy,
				&effectiveImageLoadPolicy, sizeof(effectiveImageLoadPolicy)) &&
			effectiveDynamicCodePolicy.ProhibitDynamicCode &&
			effectiveExtensionPointPolicy.DisableExtensionPoints &&
			effectiveImageLoadPolicy.NoRemoteImages &&
			effectiveImageLoadPolicy.NoLowMandatoryLabelImages &&
			effectiveImageLoadPolicy.PreferSystem32Images;
	}

	bool TryGetArgumentLanguage(const wchar_t* argument, bool& useGerman)
	{
		if (!argument)
			return false;
		const std::size_t length = wcslen(argument);
		if (length < 3 || argument[length - 3] != L':')
			return false;
		if (_wcsicmp(argument + length - 2, L"de") == 0)
			useGerman = true;
		else if (_wcsicmp(argument + length - 2, L"en") == 0)
			useGerman = false;
		else
			return false;
		return true;
	}

	bool InitializeLanguage(const wchar_t* helperArgument)
	{
		std::array<wchar_t, 32768> modulePath = {};
		const DWORD pathLength = GetModuleFileNameW(
			nullptr, modulePath.data(), static_cast<DWORD>(modulePath.size()));
		if (pathLength == 0 || pathLength >= modulePath.size())
			return false;

		const std::wstring helperPath(modulePath.data(), pathLength);
		const std::size_t separator = helperPath.find_last_of(L"\\/");
		if (separator == std::wstring::npos)
			return false;
		const std::wstring configPath =
			helperPath.substr(0, separator + 1) + L"xucRun.ini";
		wchar_t language[16] = {};
		GetPrivateProfileStringW(L"xucRun", L"Language", L"",
			language, ARRAYSIZE(language), configPath.c_str());
		if (_wcsicmp(language, L"de") == 0)
			g_useGerman = true;
		else if (_wcsicmp(language, L"auto") == 0)
		{
			if (!TryGetArgumentLanguage(helperArgument, g_useGerman))
			{
				g_useGerman =
					PRIMARYLANGID(GetUserDefaultUILanguage()) == LANG_GERMAN;
			}
		}
		else if (_wcsicmp(language, L"en") != 0)
			return false;
		return true;
	}

	const wchar_t* Text(const wchar_t* german, const wchar_t* english)
	{
		return g_useGerman ? german : english;
	}

	std::wstring WindowTitle()
	{
		std::wstringstream title;
		title << L"xucRun " << VERSION_MAJOR << L"." << VERSION_MINOR << L"."
			<< VERSION_PATCH << L"." << BUILD_NUMBER << L" - "
			<< Text(L"Freigabe", L"Approval");
		wchar_t computerName[MAX_COMPUTERNAME_LENGTH + 1] = {};
		DWORD length = ARRAYSIZE(computerName);
		if (GetComputerNameW(computerName, &length) && length != 0)
		{
			title << L" - " << xucrun::documentation_names::DisplayComputer(
				std::wstring(computerName, length));
		}
		return title.str();
	}

	void ApplyApplicationIcon(HWND window)
	{
		static HICON largeIcon = static_cast<HICON>(LoadImageW(
			GetModuleHandleW(nullptr), MAKEINTRESOURCEW(IDI_XUCRUN_APPROVAL), IMAGE_ICON,
			GetSystemMetrics(SM_CXICON), GetSystemMetrics(SM_CYICON), LR_DEFAULTCOLOR));
		static HICON smallIcon = static_cast<HICON>(LoadImageW(
			GetModuleHandleW(nullptr), MAKEINTRESOURCEW(IDI_XUCRUN_APPROVAL), IMAGE_ICON,
			GetSystemMetrics(SM_CXSMICON), GetSystemMetrics(SM_CYSMICON), LR_DEFAULTCOLOR));
		static HICON redLargeIcon = xucrun::application_icon::CreateColorized(
			largeIcon, xucrun::application_icon::Color::Red);
		static HICON redSmallIcon = xucrun::application_icon::CreateColorized(
			smallIcon, xucrun::application_icon::Color::Red);
		HICON selectedLargeIcon = redLargeIcon ? redLargeIcon : largeIcon;
		HICON selectedSmallIcon = redSmallIcon ? redSmallIcon : smallIcon;

		if (selectedLargeIcon)
			SendMessageW(window, WM_SETICON, ICON_BIG,
				reinterpret_cast<LPARAM>(selectedLargeIcon));
		if (selectedSmallIcon)
			SendMessageW(window, WM_SETICON, ICON_SMALL,
				reinterpret_cast<LPARAM>(selectedSmallIcon));
	}

	LRESULT CALLBACK ApplyDialogIcon(int code, WPARAM wParam, LPARAM lParam)
	{
		if (code == HCBT_ACTIVATE)
		{
			HWND window = reinterpret_cast<HWND>(wParam);
			wchar_t className[16] = {};
			if (GetClassNameW(window, className, ARRAYSIZE(className)) &&
				wcscmp(className, L"#32770") == 0)
			{
				ApplyApplicationIcon(window);
				if (activeCredentialDialogTimeout)
				{
					activeCredentialDialogTimeout->window.store(window);
					if (activeCredentialDialogTimeout->timedOut.load())
						PostMessageW(window, WM_CLOSE, 0, 0);
				}
			}
		}
		return CallNextHookEx(nullptr, code, wParam, lParam);
	}

	int ShowMessageBox(const std::wstring& message, const std::wstring& title, UINT type)
	{
		HHOOK iconHook = SetWindowsHookExW(
			WH_CBT, ApplyDialogIcon, nullptr, GetCurrentThreadId());
		const int result = MessageBoxW(nullptr, message.c_str(), title.c_str(), type);
		if (iconHook)
			UnhookWindowsHookEx(iconHook);
		return result;
	}

	std::wstring FormatWindowsError(DWORD error)
	{
		wchar_t* buffer = nullptr;
		const DWORD length = FormatMessageW(
			FORMAT_MESSAGE_ALLOCATE_BUFFER | FORMAT_MESSAGE_FROM_SYSTEM |
			FORMAT_MESSAGE_IGNORE_INSERTS,
			nullptr, error, 0, reinterpret_cast<wchar_t*>(&buffer), 0, nullptr);
		std::wstring message = length != 0 && buffer
			? std::wstring(buffer, length)
			: Text(L"Windows-Fehler ", L"Windows error ") + std::to_wstring(error);
		if (buffer)
			LocalFree(buffer);
		while (!message.empty() &&
			(message.back() == L'\r' || message.back() == L'\n'))
		{
			message.pop_back();
		}
		return message;
	}

	bool ShouldRetryCredentialCapture(
		xucrun::broker::CredentialSaveStatus status) noexcept
	{
		return status == xucrun::broker::CredentialSaveStatus::InvalidCredentials;
	}

	void WriteDefaultDialogFont(WORD* destination, std::size_t faceCapacity)
	{
		LOGFONTW font = {};
		GetObjectW(GetStockObject(DEFAULT_GUI_FONT), sizeof(font), &font);
		UINT dpi = 96;
		HDC screen = GetDC(nullptr);
		if (screen)
		{
			dpi = static_cast<UINT>(GetDeviceCaps(screen, LOGPIXELSY));
			ReleaseDC(nullptr, screen);
		}
		const LONG fontHeight = font.lfHeight < 0 ? -font.lfHeight : font.lfHeight;
		const WORD pointSize = static_cast<WORD>(MulDiv(fontHeight, 72, dpi));
		*destination++ = pointSize ? pointSize : 8;
		*destination++ = static_cast<WORD>(font.lfWeight ? font.lfWeight : FW_NORMAL);
		BYTE* attributes = reinterpret_cast<BYTE*>(destination);
		*attributes++ = font.lfItalic;
		*attributes++ = font.lfCharSet;
		wcscpy_s(reinterpret_cast<wchar_t*>(attributes), faceCapacity,
			font.lfFaceName[0] ? font.lfFaceName : L"MS Shell Dlg");
	}

	std::wstring ToWindowsLineEndings(const std::wstring& text)
	{
		std::wstring result;
		result.reserve(text.size() + 16);
		for (std::size_t index = 0; index < text.size(); index++)
		{
			if (text[index] == L'\n' && (index == 0 || text[index - 1] != L'\r'))
				result.push_back(L'\r');
			result.push_back(text[index]);
		}
		return result;
	}

	std::wstring AuthenticityMarkerText(const std::wstring& marker,
		const std::wstring& clientName)
	{
		return std::wstring(Text(
			L"xucRun-Sicherheitsmerkmal für ",
			L"xucRun security marker for ")) + clientName + L": " + marker;
	}

	bool ParseChallenge(const wchar_t* value, xucrun::broker::RequestNonce& challenge)
	{
		constexpr wchar_t Prefix[] = L"/challenge:";
		if (!value || _wcsnicmp(value, Prefix, std::size(Prefix) - 1) != 0)
			return false;
		const wchar_t* hex = value + std::size(Prefix) - 1;
		const std::size_t hexLength = challenge.size() * 2;
		if (wcslen(hex) != hexLength + 3 || hex[hexLength] != L':' ||
			(_wcsicmp(hex + hexLength + 1, L"de") != 0 &&
			 _wcsicmp(hex + hexLength + 1, L"en") != 0))
			return false;
		for (std::size_t index = 0; index < challenge.size(); index++)
		{
			wchar_t digits[3] = { hex[index * 2], hex[index * 2 + 1], L'\0' };
			wchar_t* end = nullptr;
			const unsigned long byte = wcstoul(digits, &end, 16);
			if (end != digits + 2 || byte > 0xFF)
				return false;
			challenge[index] = static_cast<std::uint8_t>(byte);
		}
		return true;
	}

	bool ParseCredentialChallenge(
		const wchar_t* value, xucrun::broker::RequestNonce& challenge)
	{
		constexpr wchar_t Prefix[] = L"/credentialchallenge:";
		if (!value || _wcsnicmp(value, Prefix, std::size(Prefix) - 1) != 0)
			return false;
		const wchar_t* hex = value + std::size(Prefix) - 1;
		if (wcslen(hex) != challenge.size() * 2)
			return false;
		for (std::size_t index = 0; index < challenge.size(); index++)
		{
			wchar_t digits[3] = { hex[index * 2], hex[index * 2 + 1], L'\0' };
			wchar_t* end = nullptr;
			const unsigned long byte = wcstoul(digits, &end, 16);
			if (end != digits + 2 || byte > 0xFF)
				return false;
			challenge[index] = static_cast<std::uint8_t>(byte);
		}
		return true;
	}

	DWORD SubmitCredentialCaptureCancellation(
		const xucrun::broker::RequestNonce& challengeId,
		const std::wstring& accountName)
	{
		xucrun::broker::CredentialCaptureSubmitRequest submit;
		submit.requestId = xucrun::broker::GenerateBrokerRequestId();
		submit.challengeId = challengeId;
		submit.cancelled = true;
		submit.enteredAccountName = accountName;
		const auto response =
			xucrun::broker::SubmitCredentialCaptureSubmitRequest(submit);
		return response.status == xucrun::broker::PipeCredentialSaveStatus::Succeeded
			? ERROR_CANCELLED
			: response.windowsError != NO_ERROR
				? response.windowsError : ERROR_BROKEN_PIPE;
	}

	DWORD RunCredentialCapture(const xucrun::broker::RequestNonce& challengeId)
	{
		xucrun::broker::CredentialCaptureHelperRequest helperRequest;
		helperRequest.requestId = xucrun::broker::GenerateBrokerRequestId();
		helperRequest.challengeId = challengeId;
		const auto helperResponse =
			xucrun::broker::SubmitCredentialCaptureHelperRequest(helperRequest);
		if (helperResponse.status != xucrun::broker::PipeCredentialSaveStatus::Succeeded ||
			helperResponse.result.status != xucrun::broker::ApprovalChallengeStatus::Issued)
		{
			return helperResponse.windowsError != NO_ERROR
				? helperResponse.windowsError : ERROR_ACCESS_DENIED;
		}
		const auto consumeChallenge = [&challengeId, &helperResponse]() {
			SubmitCredentialCaptureCancellation(
				challengeId, helperResponse.result.canonicalAccountName);
		};

		const std::wstring caption = WindowTitle();
		const std::wstring displayedClientName =
			xucrun::documentation_names::DisplayAccount(
				helperResponse.result.canonicalClientName);
		const std::wstring displayedAccountName =
			xucrun::documentation_names::DisplayAccount(
				helperResponse.result.canonicalAccountName);
		const bool documentationMappingActive =
			xucrun::documentation_names::IsActive();
		const std::wstring credentialPromptAccount =
			xucrun::documentation_names::SelectCredentialPromptAccount(
				helperResponse.result.canonicalAccountName,
				displayedAccountName, documentationMappingActive);
		const std::wstring message = ToWindowsLineEndings(
			AuthenticityMarkerText(
				helperResponse.result.authenticityMarker,
				EscapeApprovalDisplayText(displayedClientName)) + L"\n\n" +
				std::wstring(Text(
				L"Zugangsdaten auf dem geschützten privaten Desktop eingeben für ",
				L"Enter credentials on the protected private desktop for ")) +
				EscapeApprovalDisplayText(displayedAccountName));
		CREDUI_INFOW ui = {};
		ui.cbSize = sizeof(ui);
		ui.pszCaptionText = caption.c_str();
		ui.pszMessageText = message.c_str();
		std::vector<wchar_t> userName(CREDUI_MAX_USERNAME_LENGTH + 1);
		std::vector<wchar_t> password(CREDUI_MAX_PASSWORD_LENGTH + 1);
		wcscpy_s(userName.data(), userName.size(),
			credentialPromptAccount.c_str());
		for (;;)
		{
			BOOL save = FALSE;
			CredentialDialogTimeoutState timeoutState;
			timeoutState.stopEvent = CreateEventW(nullptr, TRUE, FALSE, nullptr);
			timeoutState.timeoutMilliseconds =
				xucrun::broker::CredentialCaptureDialogTimeoutMilliseconds;
			HANDLE timeoutThread = timeoutState.stopEvent
				? CreateThread(nullptr, 0, CredentialDialogTimeoutThread,
					&timeoutState, 0, nullptr)
				: nullptr;
			if (!timeoutState.stopEvent || !timeoutThread)
			{
				const DWORD timeoutError = GetLastError();
				if (timeoutState.stopEvent) CloseHandle(timeoutState.stopEvent);
				consumeChallenge();
				return timeoutError == NO_ERROR ? ERROR_NOT_ENOUGH_MEMORY : timeoutError;
			}
			activeCredentialDialogTimeout = &timeoutState;
			HHOOK iconHook = SetWindowsHookExW(
				WH_CBT, ApplyDialogIcon, nullptr, GetCurrentThreadId());
			if (!iconHook)
			{
				const DWORD hookError = GetLastError();
				activeCredentialDialogTimeout = nullptr;
				SetEvent(timeoutState.stopEvent);
				WaitForSingleObject(timeoutThread, INFINITE);
				CloseHandle(timeoutThread);
				CloseHandle(timeoutState.stopEvent);
				consumeChallenge();
				return hookError == NO_ERROR ? ERROR_GEN_FAILURE : hookError;
			}
			const DWORD promptResult = CredUIPromptForCredentialsW(&ui,
				L"xucRun/CredentialCapture", nullptr, 0,
				userName.data(), static_cast<ULONG>(userName.size()),
				password.data(), static_cast<ULONG>(password.size()), &save,
				CREDUI_FLAGS_ALWAYS_SHOW_UI | CREDUI_FLAGS_DO_NOT_PERSIST |
				CREDUI_FLAGS_GENERIC_CREDENTIALS | CREDUI_FLAGS_KEEP_USERNAME |
				(documentationMappingActive
					? 0 : CREDUI_FLAGS_VALIDATE_USERNAME));
			if (iconHook)
				UnhookWindowsHookEx(iconHook);
			activeCredentialDialogTimeout = nullptr;
			SetEvent(timeoutState.stopEvent);
			WaitForSingleObject(timeoutThread, INFINITE);
			CloseHandle(timeoutThread);
			CloseHandle(timeoutState.stopEvent);
			const bool timedOut = timeoutState.timedOut.load();
			if (timedOut)
			{
				SecureZeroMemory(password.data(), password.size() * sizeof(wchar_t));
				SubmitCredentialCaptureCancellation(
					challengeId, helperResponse.result.canonicalAccountName);
				return ERROR_TIMEOUT;
			}
			if (promptResult == ERROR_CANCELLED)
			{
				SecureZeroMemory(password.data(), password.size() * sizeof(wchar_t));
				return SubmitCredentialCaptureCancellation(
					challengeId, helperResponse.result.canonicalAccountName);
			}
			if (promptResult != ERROR_SUCCESS)
			{
				SecureZeroMemory(password.data(), password.size() * sizeof(wchar_t));
				consumeChallenge();
				return promptResult;
			}

			xucrun::broker::CredentialCaptureSubmitRequest submit;
			submit.requestId = xucrun::broker::GenerateBrokerRequestId();
			submit.challengeId = challengeId;
			submit.enteredAccountName =
				xucrun::documentation_names::OperationalAccount(userName.data());
			const std::size_t passwordCharacters =
				wcsnlen_s(password.data(), password.size());
			if (!submit.password.assign(password.data(), passwordCharacters))
			{
				SecureZeroMemory(password.data(), password.size() * sizeof(wchar_t));
				consumeChallenge();
				return ERROR_NOT_ENOUGH_MEMORY;
			}
			SecureZeroMemory(password.data(), password.size() * sizeof(wchar_t));
			const auto submitResponse =
				xucrun::broker::SubmitCredentialCaptureSubmitRequest(submit);
			submit.password.clear();
			if (submitResponse.status !=
				xucrun::broker::PipeCredentialSaveStatus::Succeeded)
			{
				return submitResponse.windowsError != NO_ERROR
					? submitResponse.windowsError : ERROR_BROKEN_PIPE;
			}
			if (submitResponse.result.status ==
				xucrun::broker::CredentialSaveStatus::Succeeded)
			{
				return ERROR_SUCCESS;
			}
			const DWORD submitError = submitResponse.result.windowsError != NO_ERROR
				? submitResponse.result.windowsError : ERROR_GEN_FAILURE;
			if (!ShouldRetryCredentialCapture(submitResponse.result.status))
				return submitError;
			ShowMessageBox(
				std::wstring(Text(L"Die Anmeldedaten wurden nicht akzeptiert.",
					L"The credentials were not accepted.")) +
				L"\r\n\r\n" + FormatWindowsError(submitError),
				caption, MB_OK | MB_ICONERROR | MB_SETFOREGROUND);
		}
	}

	std::wstring Hex(const std::array<std::uint8_t, 32>& value)
	{
		constexpr wchar_t Digits[] = L"0123456789ABCDEF";
		std::wstring text;
		text.reserve(value.size() * 2);
		for (const std::uint8_t byte : value)
		{
			text.push_back(Digits[byte >> 4]);
			text.push_back(Digits[byte & 0x0F]);
		}
		return text;
	}

	std::wstring TrustStatus(std::int32_t status, bool trusted)
	{
		wchar_t statusCode[11] = {};
		swprintf_s(statusCode, L"0x%08X", static_cast<std::uint32_t>(status));
		const wchar_t* description = nullptr;
		if (trusted)
		{
			description = Text(L"Vertrauenswürdig", L"Trusted");
		}
		else
		{
			switch (static_cast<LONG>(status))
			{
			case TRUST_E_NOSIGNATURE:
				description = Text(
					L"Keine Signaturzuordnung",
					L"No signature association");
				break;
			case TRUST_E_BAD_DIGEST:
				description = Text(L"Signatur ungültig", L"Invalid signature");
				break;
			case CERT_E_EXPIRED:
				description = Text(
					L"Zertifikat abgelaufen oder noch nicht gültig",
					L"Certificate expired or not yet valid");
				break;
			case CERT_E_REVOKED:
				description = Text(L"Zertifikat widerrufen", L"Certificate revoked");
				break;
			case CERT_E_UNTRUSTEDROOT:
			case CERT_E_CHAINING:
				description = Text(
					L"Zertifikatskette nicht vertrauenswürdig",
					L"Certificate chain not trusted");
				break;
			case CERT_E_WRONG_USAGE:
				description = Text(
					L"Zertifikat nicht für Codesignatur gültig",
					L"Certificate not valid for code signing");
				break;
			case CERT_E_REVOCATION_FAILURE:
				description = Text(
					L"Zertifikatswiderruf nicht überprüfbar",
					L"Certificate revocation could not be checked");
				break;
			case TRUST_E_EXPLICIT_DISTRUST:
				description = Text(
					L"Zertifikat ausdrücklich nicht vertrauenswürdig",
					L"Certificate explicitly distrusted");
				break;
			case CRYPT_E_SECURITY_SETTINGS:
				description = Text(
					L"Signatur durch Sicherheitsrichtlinie abgelehnt",
					L"Signature rejected by security policy");
				break;
			default:
				description = Text(L"Nicht vertrauenswürdig", L"Not trusted");
				break;
			}
		}
		return std::wstring(description) + L" (" + statusCode + L")";
	}

	std::wstring SignatureStatusDetails(std::int32_t status)
	{
		return static_cast<LONG>(status) == TRUST_E_NOSIGNATURE
			? Text(
				L"\nSignaturprüfung: Keine auswertbare eingebettete Signatur und keine "
					L"zum aktuellen Dateiinhalt passende Windows-Katalogsignatur gefunden.",
				L"\nSignature check: No usable embedded signature or Windows catalog "
					L"signature matching the current file contents was found.")
			: std::wstring();
	}

	std::wstring FormatFileTime(std::uint64_t value, bool includeTime)
	{
		if (value == 0)
			return {};
		ULARGE_INTEGER combined = {};
		combined.QuadPart = value;
		FILETIME fileTime = { combined.LowPart, combined.HighPart };
		SYSTEMTIME systemTime = {};
		if (!FileTimeToSystemTime(&fileTime, &systemTime))
			return {};
		wchar_t text[21] = {};
		if (includeTime)
		{
			swprintf_s(text, L"%04u-%02u-%02u %02u:%02u:%02uZ",
				systemTime.wYear, systemTime.wMonth, systemTime.wDay,
				systemTime.wHour, systemTime.wMinute, systemTime.wSecond);
		}
		else
		{
			swprintf_s(text, L"%04u-%02u-%02u",
				systemTime.wYear, systemTime.wMonth, systemTime.wDay);
		}
		return text;
	}

	std::wstring SignatureDetails(
		const xucrun::broker::ApprovalSignatureDetails& details)
	{
		std::wstring text;
		switch (details.kind)
		{
		case xucrun::broker::AuthenticodeSignatureKind::Embedded:
			text += Text(L"\nSignaturart: Eingebettet",
				L"\nSignature type: Embedded");
			break;
		case xucrun::broker::AuthenticodeSignatureKind::Catalog:
			text += Text(L"\nSignaturart: Windows-Katalog",
				L"\nSignature type: Windows catalog");
			break;
		default:
			break;
		}
		if (!details.signerSubject.empty())
		{
			text += Text(L"\nSignierer: ", L"\nSigner: ") +
				EscapeApprovalDisplayText(details.signerSubject);
		}
		const bool fingerprintPresent = std::any_of(
			details.certificateSha256.begin(),
			details.certificateSha256.end(),
			[](std::uint8_t value) { return value != 0; });
		if (fingerprintPresent)
		{
			text += Text(L"\nZertifikat SHA-256: ",
				L"\nCertificate SHA-256: ") +
				Hex(details.certificateSha256);
		}
		if (!details.issuerSubject.empty())
		{
			text += Text(L"\nAussteller: ", L"\nIssuer: ") +
				EscapeApprovalDisplayText(details.issuerSubject);
		}
		const std::wstring validFrom =
			FormatFileTime(details.certificateValidFrom, false);
		const std::wstring validUntil =
			FormatFileTime(details.certificateValidUntil, false);
		if (!validFrom.empty() && !validUntil.empty())
		{
			text += Text(L"\nZertifikatsgültigkeit: ",
				L"\nCertificate validity: ") +
				validFrom + Text(L" bis ", L" to ") + validUntil;
		}
		const std::wstring timestamp =
			FormatFileTime(details.timestamp, true);
		if (!timestamp.empty())
		{
			text += Text(L"\nSignaturzeitstempel: ",
				L"\nSignature timestamp: ") + timestamp;
			if (!details.timestampSignerSubject.empty())
			{
				text += Text(L"\nZeitstempelaussteller: ",
					L"\nTimestamp authority: ") +
					EscapeApprovalDisplayText(details.timestampSignerSubject);
			}
		}
		return text;
	}

	bool ActivateApprovalWindow(HWND window)
	{
		SetWindowPos(window, HWND_TOPMOST, 0, 0, 0, 0,
			SWP_NOMOVE | SWP_NOSIZE | SWP_SHOWWINDOW);
		BringWindowToTop(window);
		bool activated = SetForegroundWindow(window) == TRUE;
		if (!activated)
		{
			const DWORD currentThreadId = GetCurrentThreadId();
			const HWND foregroundWindow = GetForegroundWindow();
			const DWORD foregroundThreadId = foregroundWindow
				? GetWindowThreadProcessId(foregroundWindow, nullptr)
				: 0;
			const bool attached = foregroundThreadId != 0 &&
				foregroundThreadId != currentThreadId &&
				AttachThreadInput(currentThreadId, foregroundThreadId, TRUE) == TRUE;
			BringWindowToTop(window);
			activated = SetForegroundWindow(window) == TRUE;
			if (attached)
				AttachThreadInput(currentThreadId, foregroundThreadId, FALSE);
		}
		if (activated)
		{
			SetActiveWindow(window);
			return true;
		}
		FLASHWINFO flash = { sizeof(flash), window,
			FLASHW_TRAY | FLASHW_TIMERNOFG, 3, 0 };
		FlashWindowEx(&flash);
		return false;
	}

	struct ChoiceDialogContext
	{
		const std::wstring* authenticityMarker;
		const std::wstring* clientName;
		bool* timedOut;
	};

	std::wstring ChoiceFooter(const std::wstring& authenticityMarker,
		const std::wstring& clientName, std::uint32_t remainingSeconds)
	{
		return AuthenticityMarkerText(authenticityMarker, clientName) + L"  |  " +
			Text(L"Verbleibende Zeit: ", L"Time remaining: ") +
			std::to_wstring(remainingSeconds) + Text(L" Sekunden", L" seconds");
	}

	HRESULT CALLBACK CountdownCallback(HWND window, UINT notification,
		WPARAM value, LPARAM, LONG_PTR referenceData)
	{
		if (notification == TDN_CREATED)
		{
			ApplyApplicationIcon(window);
			ActivateApprovalWindow(window);
			return S_OK;
		}
		if (notification != TDN_TIMER)
			return S_OK;
		if (value <= 3000 && GetForegroundWindow() != window)
			ActivateApprovalWindow(window);
		const std::uint32_t elapsedSeconds = static_cast<std::uint32_t>(value) / 1000;
		const std::uint32_t lifetimeSeconds =
			xucrun::broker::ApprovalDialogTimeoutMilliseconds / 1000;
		const std::uint32_t remainingSeconds = elapsedSeconds < lifetimeSeconds
			? lifetimeSeconds - elapsedSeconds : 0;
		auto* context = reinterpret_cast<ChoiceDialogContext*>(referenceData);
		if (!context || !context->authenticityMarker || !context->clientName ||
			!context->timedOut)
			return E_INVALIDARG;
		const std::wstring countdown = ChoiceFooter(
			*context->authenticityMarker, *context->clientName, remainingSeconds);
		SendMessageW(window, TDM_SET_ELEMENT_TEXT, TDE_FOOTER,
			reinterpret_cast<LPARAM>(countdown.c_str()));
		if (remainingSeconds == 0)
		{
			*context->timedOut = true;
			SendMessageW(window, TDM_CLICK_BUTTON, IDCANCEL, 0);
		}
		return S_OK;
	}

	bool RefreshLease(const xucrun::broker::RequestNonce& challengeId)
	{
		xucrun::broker::ApprovalHelperRequest request;
		request.requestId = xucrun::broker::GenerateBrokerRequestId();
		request.challengeId = challengeId;
		const auto response = xucrun::broker::SubmitApprovalHelperLeaseRequest(request);
		return response.status == xucrun::broker::PipeApprovalHelperStatus::Succeeded &&
			response.result.status ==
				xucrun::broker::ApprovalConfirmationStatus::Confirmed;
	}

	int ShowChoice(const xucrun::broker::RequestNonce& challengeId,
		const std::wstring& authenticityMarker,
		const std::wstring& clientName,
		const std::wstring& instruction, const std::wstring& content,
		const TASKDIALOG_BUTTON* buttons, UINT buttonCount, bool& timedOut,
		const std::wstring& cancelText = L"")
	{
		if (!RefreshLease(challengeId))
			return IDCANCEL;
		TASKDIALOGCONFIG config = {};
		config.cbSize = sizeof(config);
		config.dwFlags = TDF_ALLOW_DIALOG_CANCELLATION | TDF_SIZE_TO_CONTENT |
			TDF_CALLBACK_TIMER;
		const std::wstring title = WindowTitle();
		config.pszWindowTitle = title.c_str();
		config.pszMainIcon = TD_SHIELD_ICON;
		config.pszMainInstruction = instruction.c_str();
		config.pszContent = content.c_str();
		std::vector<TASKDIALOG_BUTTON> localizedButtons;
		localizedButtons.reserve(static_cast<std::size_t>(buttonCount) + 1);
		for (UINT index = 0; index < buttonCount; index++)
			localizedButtons.push_back(buttons[index]);
		const std::wstring effectiveCancelText = cancelText.empty()
			? Text(L"Abbrechen", L"Cancel") : cancelText;
		localizedButtons.push_back(
			{ IDCANCEL, effectiveCancelText.c_str() });
		config.cButtons = static_cast<UINT>(localizedButtons.size());
		config.pButtons = localizedButtons.data();
		config.nDefaultButton = IDCANCEL;
		const std::wstring footer = ChoiceFooter(authenticityMarker, clientName,
			xucrun::broker::ApprovalDialogTimeoutMilliseconds / 1000);
		config.pszFooter = footer.c_str();
		config.pfCallback = CountdownCallback;
		ChoiceDialogContext context = { &authenticityMarker, &clientName, &timedOut };
		config.lpCallbackData = reinterpret_cast<LONG_PTR>(&context);
		int selected = IDCANCEL;
		return SUCCEEDED(TaskDialogIndirect(&config, &selected, nullptr, nullptr))
			? selected : IDCANCEL;
	}

	struct ApprovalDialogContext
	{
		xucrun::broker::ApprovalHelperDecisionRequest* decision;
		const xucrun::broker::ApprovalChallengeResult* challenge;
		const std::wstring* fixedDetails;
		const std::wstring* details;
		const std::wstring* authenticityMarker;
		const std::wstring* clientName;
		InterpreterWarningType interpreterWarningType;
		bool exactInvocationReusableAllowed;
		bool directScriptBound;
		bool restoreSelection;
		std::uint32_t elapsedSeconds;
		bool foregroundActivated;
		bool* timedOut;
	};

	std::wstring RelatedApprovalMismatchText(std::uint8_t flags)
	{
		std::vector<std::wstring> reasons;
		const auto has = [flags](xucrun::broker::RelatedApprovalMismatch mismatch) {
			return (flags & static_cast<std::uint8_t>(mismatch)) != 0;
		};
		if (has(xucrun::broker::RelatedApprovalMismatch::TargetHash))
			reasons.push_back(Text(L"andere Programmdatei", L"different program file"));
		if (has(xucrun::broker::RelatedApprovalMismatch::TargetAccount))
			reasons.push_back(Text(L"anderes Zielkonto", L"different target account"));
		if (has(xucrun::broker::RelatedApprovalMismatch::ElevationMode))
			reasons.push_back(Text(L"anderer Startmodus", L"different launch mode"));
		if (has(xucrun::broker::RelatedApprovalMismatch::Arguments))
			reasons.push_back(Text(L"andere Argumente", L"different arguments"));
		if (has(xucrun::broker::RelatedApprovalMismatch::WorkingDirectory))
			reasons.push_back(Text(L"anderes Arbeitsverzeichnis", L"different working directory"));
		if (has(xucrun::broker::RelatedApprovalMismatch::Visibility))
			reasons.push_back(Text(L"andere Sichtbarkeit", L"different visibility"));
		if (has(xucrun::broker::RelatedApprovalMismatch::Script))
			reasons.push_back(Text(L"anderes direktes Skript", L"different direct script"));
		std::wstring text;
		for (const auto& reason : reasons)
		{
			if (!text.empty())
				text += L", ";
			text += reason;
		}
		return text;
	}

	std::wstring RelatedApprovalsText(
		const xucrun::broker::ApprovalChallengeResult& challenge)
	{
		if (challenge.totalRelatedApprovalCount == 0)
			return {};
		std::wstring text = Text(
			L"\n\nBereits gespeicherte verwandte Freigaben:",
			L"\n\nExisting related approvals:");
		for (const auto& approval : challenge.relatedApprovals)
		{
			const wchar_t* scope =
				approval.programScope ==
					xucrun::approval::BrokerApprovalProgramScope::General
				? Text(L"alle Programme", L"all programs")
				: approval.programScope ==
					xucrun::approval::BrokerApprovalProgramScope::TargetProgram
					? Text(L"Zielprogramm", L"target program")
					: Text(L"genauer Aufruf", L"exact invocation");
			const wchar_t* accounts =
				approval.accountScope ==
					xucrun::approval::BrokerApprovalAccountScope::AllAccounts
				? Text(L"alle Zielkonten", L"all target accounts")
				: Text(L"dieses Zielkonto", L"this target account");
			const wchar_t* lifetime =
				approval.lifetime ==
					xucrun::approval::BrokerApprovalLifetime::Forever
				? Text(L"dauerhaft", L"permanent")
				: approval.lifetime ==
					xucrun::approval::BrokerApprovalLifetime::LogonSession
					? Text(L"für diese Anmeldung", L"for this logon session")
					: Text(L"befristet", L"temporary");
			const wchar_t* elevation =
				approval.elevationMode ==
					xucrun::broker::ElevationMode::RequireElevated
				? Text(L"erhöht", L"elevated")
				: Text(L"Token beibehalten", L"preserve token");
			text += L"\n- ";
			text += scope;
			text += L", ";
			text += accounts;
			text += L", ";
			text += lifetime;
			if (approval.lifetime ==
				xucrun::approval::BrokerApprovalLifetime::Until)
			{
				text += Text(L" bis ", L" until ");
				text += FormatFileTime(approval.expiresAt, true);
			}
			text += L", ";
			text += elevation;
			if (approval.programScope ==
				xucrun::approval::BrokerApprovalProgramScope::ExactInvocation)
			{
				text += approval.visibility ==
					xucrun::broker::LaunchVisibility::Normal
					? Text(L", sichtbar", L", visible")
					: Text(L", verborgen", L", hidden");
			}
			text += L": ";
			text += RelatedApprovalMismatchText(approval.mismatchFlags);
			if ((approval.mismatchFlags & static_cast<std::uint8_t>(
				xucrun::broker::RelatedApprovalMismatch::TargetHash)) != 0)
			{
				text += L"\n  SHA-256: ";
				text += Hex(approval.targetSha256);
			}
		}
		if (challenge.totalRelatedApprovalCount > challenge.relatedApprovals.size())
		{
			text += Text(L"\n- Weitere verwandte Freigaben sind gespeichert.",
				L"\n- Additional related approvals are stored.");
		}
		return text;
	}

	void AppendRelatedApprovalEffect(HWND dialog,
		const ApprovalDialogContext* context, bool once, std::wstring& explanation)
	{
		if (!context || !context->challenge ||
			context->challenge->totalRelatedApprovalCount == 0)
		{
			return;
		}
		if (once)
		{
			explanation += Text(
				L"\r\n\r\nBereits gespeicherte verwandte Freigaben bleiben unverändert.",
				L"\r\n\r\nExisting related approvals remain unchanged.");
			return;
		}
		const auto selectedScope =
			SendMessageW(GetDlgItem(dialog, ApprovalProgramGeneral),
				BM_GETCHECK, 0, 0) == BST_CHECKED
			? xucrun::approval::BrokerApprovalProgramScope::General
			: SendMessageW(GetDlgItem(dialog, ApprovalExactInvocation),
				BM_GETCHECK, 0, 0) == BST_CHECKED
				? xucrun::approval::BrokerApprovalProgramScope::ExactInvocation
				: xucrun::approval::BrokerApprovalProgramScope::TargetProgram;
		const auto selectedAccountScope =
			SendMessageW(GetDlgItem(dialog, ApprovalAccountAll),
				BM_GETCHECK, 0, 0) == BST_CHECKED
			? xucrun::approval::BrokerApprovalAccountScope::AllAccounts
			: xucrun::approval::BrokerApprovalAccountScope::CurrentAccount;
		bool broaderExisting = false;
		bool broadensExisting = false;
		bool replacesExisting = false;
		const auto scopeRank = [](auto scope) {
			return scope ==
				xucrun::approval::BrokerApprovalProgramScope::General ? 3 :
				scope == xucrun::approval::BrokerApprovalProgramScope::TargetProgram
					? 2 : 1;
		};
		for (const auto& approval : context->challenge->relatedApprovals)
		{
			const bool targetAccountDiffers =
				(approval.mismatchFlags & static_cast<std::uint8_t>(
					xucrun::broker::RelatedApprovalMismatch::TargetAccount)) != 0;
			const int storedScopeRank = scopeRank(approval.programScope);
			const int selectedScopeRank = scopeRank(selectedScope);
			const int storedAccountRank = approval.accountScope ==
				xucrun::approval::BrokerApprovalAccountScope::AllAccounts ? 2 : 1;
			const int selectedAccountRank = selectedAccountScope ==
				xucrun::approval::BrokerApprovalAccountScope::AllAccounts ? 2 : 1;
			const bool comparableAccount = !targetAccountDiffers ||
				approval.accountScope ==
					xucrun::approval::BrokerApprovalAccountScope::AllAccounts ||
				selectedAccountScope ==
					xucrun::approval::BrokerApprovalAccountScope::AllAccounts;
			broaderExisting = broaderExisting || (comparableAccount &&
				storedScopeRank >= selectedScopeRank &&
				storedAccountRank >= selectedAccountRank &&
				(storedScopeRank > selectedScopeRank ||
				 storedAccountRank > selectedAccountRank));
			broadensExisting = broadensExisting || (comparableAccount &&
				selectedScopeRank >= storedScopeRank &&
				selectedAccountRank >= storedAccountRank &&
				(selectedScopeRank > storedScopeRank ||
				 selectedAccountRank > storedAccountRank));
			replacesExisting = replacesExisting ||
				approval.programScope == selectedScope &&
				approval.accountScope == selectedAccountScope &&
				approval.mismatchFlags ==
					static_cast<std::uint8_t>(
						xucrun::broker::RelatedApprovalMismatch::ElevationMode);
		}
		if (replacesExisting)
		{
			explanation += Text(
				L"\r\n\r\nEine Freigabe mit gleichem Umfang und Zielkonto, aber anderem "
					L"Startmodus, wird durch diese Auswahl ersetzt.",
				L"\r\n\r\nAn approval with the same scope and target account but a different "
					L"launch mode is replaced by this selection.");
		}
		else if (broaderExisting)
		{
			explanation += Text(
				L"\r\n\r\nEine bereits gespeicherte weiterreichende Freigabe kann diesen "
					L"Aufruf weiterhin abdecken. Die neue engere Freigabe schränkt sie nicht ein.",
				L"\r\n\r\nAn existing broader approval can continue to cover this invocation. "
					L"The new narrower approval does not restrict it.");
		}
		else if (broadensExisting)
		{
			explanation += Text(
				L"\r\n\r\nDiese Auswahl speichert zusätzlich eine weiterreichende Freigabe; "
					L"bestehende engere Freigaben bleiben gespeichert.",
				L"\r\n\r\nThis selection additionally stores a broader approval; existing "
					L"narrower approvals remain stored.");
		}
		else
		{
			explanation += Text(
				L"\r\n\r\nDiese Auswahl speichert eine zusätzliche Freigabe mit anderen "
					L"Bindungen. Bestehende verwandte Freigaben bleiben gespeichert.",
				L"\r\n\r\nThis selection stores an additional approval with different bindings. "
					L"Existing related approvals remain stored.");
		}
	}

	void SetControlFont(HWND control, HFONT font)
	{
		SendMessageW(control, WM_SETFONT, reinterpret_cast<WPARAM>(font), TRUE);
	}

	HWND AddControl(HWND dialog, const wchar_t* className, const std::wstring& text,
		DWORD style, int x, int y, int width, int height, int id, HFONT font,
		DWORD extendedStyle = 0)
	{
		RECT bounds = { x, y, x + width, y + height };
		MapDialogRect(dialog, &bounds);
		HWND control = CreateWindowExW(extendedStyle, className, text.c_str(),
			WS_CHILD | WS_VISIBLE | style, bounds.left, bounds.top,
			bounds.right - bounds.left, bounds.bottom - bounds.top, dialog,
			reinterpret_cast<HMENU>(static_cast<INT_PTR>(id)), GetModuleHandleW(nullptr),
			nullptr);
		SetControlFont(control, font);
		return control;
	}

	void UpdateCountdown(HWND dialog, std::uint32_t elapsedSeconds)
	{
		const std::uint32_t lifetimeSeconds =
			xucrun::broker::ApprovalDialogTimeoutMilliseconds / 1000;
		const std::uint32_t remainingSeconds = elapsedSeconds < lifetimeSeconds
			? lifetimeSeconds - elapsedSeconds : 0;
		const std::wstring countdown = std::wstring(Text(
			L"Verbleibende Zeit: ", L"Time remaining: ")) +
			std::to_wstring(remainingSeconds) + Text(L" Sekunden", L" seconds");
		SetWindowTextW(GetDlgItem(dialog, ApprovalCountdownControl), countdown.c_str());
	}

	void UpdateApprovalExplanation(HWND dialog)
	{
		const auto* context = reinterpret_cast<const ApprovalDialogContext*>(
			GetWindowLongPtrW(dialog, DWLP_USER));
		const bool once = SendMessageW(GetDlgItem(dialog, ApprovalDurationFirst),
			BM_GETCHECK, 0, 0) == BST_CHECKED;
		if (once)
		{
			std::wstring explanation = Text(
				L"Freigabedauer: Nur dieses eine Mal.\r\nFür diesen einzelnen, vollständig "
				L"gebundenen Start wird keine wiederverwendbare Freigabe gespeichert."
				L"\r\n\r\nFreigabeumfang: Nicht anwendbar.\r\nDer aktuelle Start ist bereits "
				L"auf das angezeigte Programm, seine Argumente, das Arbeitsverzeichnis und die "
				L"Sichtbarkeit begrenzt."
				L"\r\n\r\nZielkonten: Nicht anwendbar.\r\nDer aktuelle Start gilt nur für das "
				L"angezeigte Zielkonto.",
				L"Approval duration: This time only.\r\nNo reusable approval is stored for this "
				L"single, fully bound launch."
				L"\r\n\r\nApproval scope: Not applicable.\r\nThe current launch is already limited to "
				L"the displayed program, its arguments, working directory, and visibility."
				L"\r\n\r\nTarget accounts: Not applicable.\r\nThe current launch applies only to "
				L"the displayed target account.");
			if (context && !context->exactInvocationReusableAllowed)
			{
				explanation += Text(
					L"\r\n\r\nDer ausgeführte Inhalt konnte nicht sicher an Pfad und Inhalt "
						L"gebunden werden. Eine wiederverwendbare Freigabe für genau diesen Aufruf ist "
						L"deshalb nicht möglich. Sie können den Start einmalig freigeben oder "
						L"bewusst eine weiterreichende Interpreterfreigabe wählen.",
					L"\r\n\r\nThe executed content could not be bound safely to its path and "
						L"contents. A reusable approval for exactly this invocation is therefore "
						L"not available. You can approve this launch once or deliberately choose "
						L"a broader interpreter approval.");
			}
			AppendRelatedApprovalEffect(dialog, context, true, explanation);
			SetWindowTextW(GetDlgItem(dialog, ApprovalExplanationControl),
				explanation.c_str());
			return;
		}

		std::wstring explanation;
		if (SendMessageW(GetDlgItem(dialog, ApprovalDurationFirst + 1),
			BM_GETCHECK, 0, 0) == BST_CHECKED)
		{
			explanation = Text(
				L"Freigabedauer: Für 10 Minuten.\r\nPassende spätere Aufrufe benötigen in "
					L"diesem Zeitraum keine erneute xucRun-Freigabeentscheidung.",
				L"Approval duration: For 10 minutes.\r\nMatching later invocations do not "
					L"require another xucRun approval decision during this period.");
		}
		else if (SendMessageW(GetDlgItem(dialog, ApprovalDurationFirst + 2),
			BM_GETCHECK, 0, 0) == BST_CHECKED)
		{
			explanation = Text(
				L"Freigabedauer: Für einen Tag.\r\nPassende spätere Aufrufe benötigen in "
					L"diesem Zeitraum keine erneute xucRun-Freigabeentscheidung.",
				L"Approval duration: For one day.\r\nMatching later invocations do not "
					L"require another xucRun approval decision during this period.");
		}
		else if (SendMessageW(GetDlgItem(dialog, ApprovalDurationFirst + 3),
			BM_GETCHECK, 0, 0) == BST_CHECKED)
		{
			explanation = Text(
				L"Freigabedauer: Für diese Anmeldung.\r\nPassende spätere Aufrufe benötigen "
					L"bis zur Abmeldung keine erneute xucRun-Freigabeentscheidung.",
				L"Approval duration: For this logon session.\r\nMatching later invocations do "
					L"not require another xucRun approval decision until sign-out.");
		}
		else
		{
			explanation = Text(
				L"Freigabedauer: Dauerhaft.\r\nGespeichert, bis die Freigabe zurückgesetzt wird "
				L"oder ihre gebundene Identität nicht mehr passt. Passende spätere Aufrufe "
				L"benötigen bis dahin keine erneute xucRun-Freigabeentscheidung.",
				L"Approval duration: Permanently.\r\nStored until the approval is reset or its "
				L"bound identity no longer matches. Matching later invocations do not require "
				L"another xucRun approval decision until then.");
		}

		if (SendMessageW(GetDlgItem(dialog, ApprovalExactInvocation),
			BM_GETCHECK, 0, 0) == BST_CHECKED)
		{
			explanation += Text(
				L"\r\n\r\nFreigabeumfang: Genau dieser Aufruf.\r\nGilt nur für dieselbe "
				L"unveränderte Programmdatei mit exakt denselben Argumenten, demselben "
				L"Arbeitsverzeichnis und derselben Einstellung für einen sichtbaren oder "
				L"verborgenen Start.",
				L"\r\n\r\nApproval scope: Exactly this invocation.\r\nApplies only to the same "
				L"unchanged program file with exactly the same arguments, working directory, "
				L"and setting for a visible or hidden launch.");
			if (context && context->directScriptBound)
			{
				explanation += Text(
					L" Das oben im Fenster angezeigte direkte Skript wird zusätzlich über "
					L"seinen finalen Pfad und SHA-256-Hash gebunden. Weitere gestartete oder "
					L"nachgeladene Programme, Skripte und andere Dateien sind nicht gebunden. "
					L"Sie können ersetzt oder inhaltlich verändert werden, ohne diese Freigabe "
					L"ungültig zu machen.",
					L" The direct script shown in the details is additionally bound by its final "
					L"path and SHA-256 hash. Other started or loaded programs, scripts, and files "
					L"are not bound. They can be replaced or modified without invalidating this "
					L"approval.");
			}
			else if (context &&
				context->interpreterWarningType != InterpreterWarningType::None)
			{
				explanation += Text(
					L" Weitere Programme, Skripte und Dateien, die im Befehl genannt oder von "
					L"ihm direkt oder indirekt aufgerufen werden, sind nicht gebunden. Sie können "
					L"ersetzt oder inhaltlich verändert werden, ohne diese Freigabe ungültig zu "
					L"machen. Ein direktes Skript ist nur dann zusätzlich gebunden, wenn oben im "
					L"Fenster sein Pfad und SHA-256-Hash angezeigt werden.",
					L" Other programs, scripts, and files named in the command or invoked by it "
					L"directly or indirectly are not bound. They can be replaced or modified "
					L"without invalidating this approval. A direct script is additionally bound "
					L"only when its path and SHA-256 hash are shown at the top of the window.");
			}
			else
			{
				explanation += Text(
					L" Vom Zielprogramm gestartete oder nachgeladene Programme, Skripte und "
					L"andere Dateien sind nicht gebunden. Sie können ersetzt oder inhaltlich "
					L"verändert werden, ohne diese Freigabe ungültig zu machen.",
					L" Programs, scripts, and other files started or loaded by the target program "
					L"are not bound. They can be replaced or modified without invalidating this "
					L"approval.");
			}
		}
		else if (SendMessageW(GetDlgItem(dialog, ApprovalProgramGeneral),
			BM_GETCHECK, 0, 0) == BST_CHECKED)
		{
			explanation += context &&
				context->interpreterWarningType != InterpreterWarningType::None
				? Text(
					L"\r\n\r\nFreigabeumfang: Für alle Programme.\r\nKeine Bindung an ein "
					L"bestimmtes Programm. Die Freigabe umfasst damit auch beliebige Befehle und "
					L"Skripte universeller Interpreter.",
					L"\r\n\r\nApproval scope: For all programs.\r\nNot bound to a specific "
					L"program. The approval therefore also covers arbitrary commands and scripts "
					L"run by universal interpreters.")
				: Text(
					L"\r\n\r\nFreigabeumfang: Für alle Programme.\r\nKeine Bindung an ein "
					L"bestimmtes Programm. Die Freigabe kann für jedes Programm verwendet werden.",
					L"\r\n\r\nApproval scope: For all programs.\r\nNot bound to a specific "
					L"program. The approval can be used for any program.");
		}
		else
		{
			explanation += context &&
				context->interpreterWarningType != InterpreterWarningType::None
				? Text(
					L"\r\n\r\nFreigabeumfang: Nur für dieses Zielprogramm.\r\nGilt für dieselbe "
					L"unveränderte Interpreterdatei, auch mit anderen Argumenten, Befehlen und "
					L"Skripten. Argumente, Skriptpfade und Skriptinhalte sind nicht Teil dieser "
					L"Freigabe.",
					L"\r\n\r\nApproval scope: Only for this target program.\r\nApplies to the same "
					L"unchanged interpreter file, including with other arguments, commands, and "
					L"scripts. Arguments, script paths, and script contents are not part of this "
					L"approval.")
				: Text(
					L"\r\n\r\nFreigabeumfang: Nur für dieses Zielprogramm.\r\nGilt für dieselbe "
					L"unveränderte Programmdatei. Argumente, Arbeitsverzeichnis sowie aufrufende "
					L"oder nachgeladene Dateien sind nicht gebunden.",
					L"\r\n\r\nApproval scope: Only for this target program.\r\nApplies to the same "
					L"unchanged program file. Arguments, working directory, and invoking or "
					L"subsequently loaded files are not bound.");
		}

		explanation += SendMessageW(GetDlgItem(dialog, ApprovalAccountAll),
			BM_GETCHECK, 0, 0) == BST_CHECKED
			? Text(
				L"\r\n\r\nZielkonten: Für alle gespeicherten Zielkonten.\r\nGilt für alle "
				L"gespeicherten Zielkonten dieses Windows-Benutzers, auch später hinzugefügte.",
				L"\r\n\r\nTarget accounts: For all stored target accounts.\r\nApplies to all stored "
				L"target accounts of this Windows user, including accounts added later.")
			: Text(
				L"\r\n\r\nZielkonten: Nur für dieses Zielkonto.\r\nGilt nur für das "
				L"angezeigte Zielkonto.",
				L"\r\n\r\nTarget accounts: Only for this target account.\r\nApplies only to the "
				L"displayed target account.");
		AppendRelatedApprovalEffect(dialog, context, false, explanation);
		SetWindowTextW(GetDlgItem(dialog, ApprovalExplanationControl),
			explanation.c_str());
	}

	void SetReusableApprovalControlsEnabled(
		HWND dialog, bool enabled, bool exactInvocationReusableAllowed)
	{
		for (const int control : {
			ApprovalTargetProgram, ApprovalProgramGeneral, ApprovalAccountCurrent,
			ApprovalAccountAll })
		{
			EnableWindow(GetDlgItem(dialog, control), enabled);
		}
		EnableWindow(GetDlgItem(dialog, ApprovalExactInvocation),
			enabled && exactInvocationReusableAllowed);
		if (enabled && !exactInvocationReusableAllowed &&
			SendMessageW(GetDlgItem(dialog, ApprovalExactInvocation),
				BM_GETCHECK, 0, 0) == BST_CHECKED)
		{
			SendMessageW(GetDlgItem(dialog, ApprovalExactInvocation),
				BM_SETCHECK, BST_UNCHECKED, 0);
			SendMessageW(GetDlgItem(dialog, ApprovalTargetProgram),
				BM_SETCHECK, BST_CHECKED, 0);
		}
	}

	void SynchronizeReusableApprovalControls(HWND dialog)
	{
		const auto* context = reinterpret_cast<const ApprovalDialogContext*>(
			GetWindowLongPtrW(dialog, DWLP_USER));
		if (!context)
			return;
		const bool once = SendMessageW(GetDlgItem(dialog, ApprovalDurationFirst),
			BM_GETCHECK, 0, 0) == BST_CHECKED;
		SetReusableApprovalControlsEnabled(
			dialog, !once, context->exactInvocationReusableAllowed);
	}

	INT_PTR CALLBACK ApprovalDialogProc(HWND dialog, UINT message, WPARAM wParam,
		LPARAM lParam)
	{
		switch (message)
		{
		case WM_INITDIALOG:
		{
			auto* context = reinterpret_cast<ApprovalDialogContext*>(lParam);
			SetWindowLongPtrW(dialog, DWLP_USER, reinterpret_cast<LONG_PTR>(context));
			SetWindowTextW(dialog, WindowTitle().c_str());
			ApplyApplicationIcon(dialog);
			HFONT font = static_cast<HFONT>(GetStockObject(DEFAULT_GUI_FONT));

			AddControl(dialog, L"STATIC", Text(
				L"Diesen Start freigeben?",
				L"Approve this launch?"),
				SS_LEFT, 8, 8, 374, 12, 0, font);
			const std::wstring formattedFixedDetails =
				ToWindowsLineEndings(*context->fixedDetails);
			AddControl(dialog, L"STATIC", formattedFixedDetails,
				SS_LEFT, 8, 24, 374,
				43 + ApprovalFixedDetailsLayoutOffset, 0, font);
			AddControl(dialog, L"STATIC", Text(
				L"Die xucRun-Freigabe bestimmt den unten ausgewählten Freigabeumfang. "
					L"Eine gegebenenfalls erforderliche Windows-UAC-Bestätigung bleibt "
					L"zusätzlich erforderlich.",
				L"The xucRun approval determines the approval scope selected below. "
					L"Any Windows UAC confirmation that may be required remains "
					L"additionally necessary."),
				SS_LEFT, 8, 69 + ApprovalFixedDetailsLayoutOffset, 374, 18, 0, font);
			const std::wstring formattedDetails = ToWindowsLineEndings(*context->details);
			HWND detailsControl = AddControl(dialog, L"EDIT", formattedDetails,
				ES_LEFT | ES_MULTILINE | ES_AUTOVSCROLL | ES_READONLY | WS_VSCROLL,
				8, 69 + ApprovalContentLayoutOffset, 374, 92,
				ApprovalDetailsControl, font, WS_EX_CLIENTEDGE);
			SendMessageW(detailsControl, EM_SETMARGINS, EC_LEFTMARGIN | EC_RIGHTMARGIN,
				MAKELPARAM(6, 6));

			const bool showInterpreterWarning =
				context->interpreterWarningType != InterpreterWarningType::None;
			const bool showLongInterpreterWarning =
				showInterpreterWarning && !context->exactInvocationReusableAllowed;
			const int warningHeight = showLongInterpreterWarning
				? ApprovalLongInterpreterWarningHeight
				: ApprovalShortInterpreterWarningHeight;
			const int layoutOffset = !showInterpreterWarning
				? 0
				: showLongInterpreterWarning
					? ApprovalLongInterpreterLayoutOffset
					: ApprovalShortInterpreterLayoutOffset;
			if (showInterpreterWarning)
			{
				const std::wstring warning = !context->exactInvocationReusableAllowed
					? Text(
						L"Dieser Interpreter kann beliebige Befehle und Skripte "
						L"ausführen. Der ausgeführte Inhalt kann nicht sicher in „Genau dieser "
						L"Aufruf“ einbezogen werden, weil er nicht als direkt bindbares Skript "
						L"erkannt wurde oder Pfad beziehungsweise Inhalt nicht sicher geprüft "
						L"werden konnten. Für eine "
						L"wiederverwendbare Freigabe stehen deshalb nur die weiterreichenden "
						L"Freigabeumfänge zur Verfügung; sie müssen zusätzlich bestätigt werden.",
						L"This interpreter can run arbitrary commands and scripts. "
						L"The executed content cannot be included safely in \"Exactly this "
						L"invocation\" because it was not recognized as a directly bindable script "
						L"or because its path or contents could not be verified safely. Only "
						L"broader approval scopes are therefore available "
						L"for a reusable approval; they require an additional confirmation.")
					: Text(
						L"Dieser Interpreter kann beliebige Befehle und Skripte "
						L"ausführen. Für wiederverwendbare Freigaben ist deshalb „Genau dieser "
						L"Aufruf“ vorausgewählt. Nur dieser Umfang bindet die angezeigten "
						L"Argumente und das Arbeitsverzeichnis.",
						L"This interpreter can run arbitrary commands and scripts. "
						L"\"Exactly this invocation\" is therefore preselected for reusable "
						L"approvals. Only this scope binds the displayed arguments and working "
						L"directory.");
				HICON warningIcon = LoadIconW(nullptr, IDI_WARNING);
				const int warningTextX = warningIcon ? 34 : 8;
				if (warningIcon)
				{
					HWND warningIconControl = AddControl(
						dialog, L"STATIC", L"", SS_ICON,
						8, ApprovalInterpreterWarningY + ApprovalContentLayoutOffset,
						20, 20, 0, font);
					SendMessageW(warningIconControl, STM_SETICON,
						reinterpret_cast<WPARAM>(warningIcon), 0);
				}
				AddControl(dialog, L"STATIC", warning, SS_LEFT,
					warningTextX,
					ApprovalInterpreterWarningY + ApprovalContentLayoutOffset,
					382 - warningTextX, warningHeight, 0, font);
			}

			AddControl(dialog, L"STATIC", Text(L"Freigabedauer:", L"Approval duration:"),
				SS_LEFT, 8, 167 + ApprovalContentLayoutOffset + layoutOffset,
				180, 10, 0, font);
			const wchar_t* choices[] = {
				Text(L"Nur dieses eine Mal", L"This time only"),
				Text(L"Für 10 Minuten", L"For 10 minutes"),
				Text(L"Für einen Tag", L"For one day"),
				Text(L"Für diese Anmeldung", L"For this logon session"),
				Text(L"Dauerhaft", L"Permanently")
			};
			for (int index = 0; index < static_cast<int>(std::size(choices)); index++)
			{
				AddControl(dialog, L"BUTTON", choices[index], BS_AUTORADIOBUTTON |
					WS_TABSTOP | (index == 0 ? WS_GROUP : 0),
					11, 179 + ApprovalContentLayoutOffset + layoutOffset + index * 13,
					180, 11, ApprovalDurationFirst + index, font);
			}
			AddControl(dialog, L"STATIC", Text(L"Freigabeumfang:", L"Approval scope:"),
				SS_LEFT, 8, 247 + ApprovalContentLayoutOffset + layoutOffset,
				180, 10, 0, font);
			AddControl(dialog, L"BUTTON", Text(L"Nur für dieses Zielprogramm",
				L"Only for this target program"),
				BS_AUTORADIOBUTTON | WS_TABSTOP | WS_GROUP,
				11, 259 + ApprovalContentLayoutOffset + layoutOffset, 210, 11,
				ApprovalTargetProgram, font);
			AddControl(dialog, L"BUTTON", Text(L"Genau dieser Aufruf",
				L"Exactly this invocation"),
				BS_AUTORADIOBUTTON | WS_TABSTOP,
				11, 272 + ApprovalContentLayoutOffset + layoutOffset, 210, 11,
				ApprovalExactInvocation, font);
			AddControl(dialog, L"BUTTON", Text(L"Für alle Programme",
				L"For all programs"), BS_AUTORADIOBUTTON | WS_TABSTOP,
				11, 285 + ApprovalContentLayoutOffset + layoutOffset,
				210, 11, ApprovalProgramGeneral, font);
			AddControl(dialog, L"STATIC", Text(L"Zielkonten:", L"Target accounts:"),
				SS_LEFT, 8, 301 + ApprovalContentLayoutOffset + layoutOffset,
				180, 10, 0, font);
			AddControl(dialog, L"BUTTON", Text(L"Nur für dieses Zielkonto",
				L"Only for this target account"),
				BS_AUTORADIOBUTTON | WS_TABSTOP | WS_GROUP,
				11, 313 + ApprovalContentLayoutOffset + layoutOffset, 210, 11,
				ApprovalAccountCurrent, font);
			AddControl(dialog, L"BUTTON", Text(L"Für alle gespeicherten Zielkonten",
				L"For all stored target accounts"), BS_AUTORADIOBUTTON | WS_TABSTOP,
				11, 326 + ApprovalContentLayoutOffset + layoutOffset,
				210, 11, ApprovalAccountAll, font);
			const xucrun::broker::ApprovalPersistence initialPersistence =
				context->restoreSelection
				? context->decision->persistence
				: xucrun::broker::ApprovalPersistence::Once;
			SendMessageW(GetDlgItem(dialog, ApprovalDurationFirst +
				static_cast<int>(initialPersistence)), BM_SETCHECK, BST_CHECKED, 0);
			const int initialProgramControl = context->restoreSelection
				? context->decision->programScope ==
						xucrun::broker::ApprovalProgramScope::General
					? ApprovalProgramGeneral
					: context->decision->programScope ==
						xucrun::broker::ApprovalProgramScope::ExactInvocation
						? ApprovalExactInvocation : ApprovalTargetProgram
				// A target-program approval also covers later invocations with other
				// arguments, even when it was stored for an invocation without any.
				: ApprovalExactInvocation;
			SendMessageW(GetDlgItem(dialog, initialProgramControl),
				BM_SETCHECK, BST_CHECKED, 0);
			const int initialAccountControl = context->restoreSelection &&
				context->decision->accountScope ==
					xucrun::broker::ApprovalAccountScope::AllAccounts
				? ApprovalAccountAll : ApprovalAccountCurrent;
			SendMessageW(GetDlgItem(dialog, initialAccountControl),
				BM_SETCHECK, BST_CHECKED, 0);
			SynchronizeReusableApprovalControls(dialog);

			AddControl(dialog, L"STATIC",
				Text(L"Wirkung der Auswahl:", L"Effect of this selection:"),
				SS_LEFT, 228, 167 + ApprovalContentLayoutOffset + layoutOffset,
				154, 10, 0, font);
			HWND explanationControl = AddControl(dialog, L"EDIT", L"",
				ES_LEFT | ES_MULTILINE | ES_AUTOVSCROLL | ES_READONLY | WS_VSCROLL,
				228, 179 + ApprovalContentLayoutOffset + layoutOffset, 154, 158,
				ApprovalExplanationControl, font, WS_EX_CLIENTEDGE);
			SendMessageW(explanationControl, EM_SETMARGINS,
				EC_LEFTMARGIN | EC_RIGHTMARGIN, MAKELPARAM(5, 5));
			UpdateApprovalExplanation(dialog);

			AddControl(dialog, L"STATIC", AuthenticityMarkerText(
				*context->authenticityMarker, *context->clientName), SS_CENTER,
				8, ApprovalMarkerY + ApprovalContentLayoutOffset + layoutOffset, 374,
				ApprovalMarkerHeight, 0, font);
			AddControl(dialog, L"STATIC", L"", SS_LEFT,
				11, 361 + ApprovalContentLayoutOffset + layoutOffset, 130, 10,
				ApprovalCountdownControl, font);
			AddControl(dialog, L"BUTTON", Text(L"Freigeben", L"Approve"),
				BS_DEFPUSHBUTTON | WS_TABSTOP,
				278, ApprovalButtonY + ApprovalContentLayoutOffset + layoutOffset, 50,
				ApprovalButtonHeight, IDOK, font);
			AddControl(dialog, L"BUTTON", Text(L"Abbrechen", L"Cancel"),
				BS_PUSHBUTTON | WS_TABSTOP,
				332, ApprovalButtonY + ApprovalContentLayoutOffset + layoutOffset, 50,
				ApprovalButtonHeight, IDCANCEL, font);

			UpdateCountdown(dialog, 0);
			SetTimer(dialog, ApprovalCountdownTimer, 1000, nullptr);
			context->foregroundActivated = ActivateApprovalWindow(dialog);
			SetFocus(GetDlgItem(dialog, ApprovalDurationFirst +
				static_cast<int>(initialPersistence)));
			MessageBeep(MB_ICONQUESTION);
			return FALSE;
		}

		case WM_SHOWWINDOW:
			if (wParam)
			{
				SynchronizeReusableApprovalControls(dialog);
				UpdateApprovalExplanation(dialog);
			}
			return FALSE;

		case WM_TIMER:
		{
			auto* context = reinterpret_cast<ApprovalDialogContext*>(
				GetWindowLongPtrW(dialog, DWLP_USER));
			if (!context || wParam != ApprovalCountdownTimer)
				return FALSE;
			context->elapsedSeconds++;
			if (!context->foregroundActivated && context->elapsedSeconds <= 3)
				context->foregroundActivated = ActivateApprovalWindow(dialog);
			UpdateCountdown(dialog, context->elapsedSeconds);
			if (context->elapsedSeconds >=
				xucrun::broker::ApprovalDialogTimeoutMilliseconds / 1000)
			{
				if (context->timedOut)
					*context->timedOut = true;
				SendMessageW(dialog, WM_COMMAND,
					MAKEWPARAM(IDCANCEL, BN_CLICKED), 0);
			}
			return TRUE;
		}

		case WM_COMMAND:
		{
			auto* context = reinterpret_cast<ApprovalDialogContext*>(
				GetWindowLongPtrW(dialog, DWLP_USER));
			if (!context || !context->decision)
				return FALSE;
			if (LOWORD(wParam) >= ApprovalDurationFirst &&
				LOWORD(wParam) <= ApprovalDurationFirst + 4 && HIWORD(wParam) == BN_CLICKED)
			{
				const bool once = LOWORD(wParam) == ApprovalDurationFirst;
				SynchronizeReusableApprovalControls(dialog);
				if (once)
				{
					SendMessageW(GetDlgItem(dialog, ApprovalAccountCurrent), BM_SETCHECK,
						BST_CHECKED, 0);
					SendMessageW(GetDlgItem(dialog, ApprovalAccountAll), BM_SETCHECK,
						BST_UNCHECKED, 0);
				}
				UpdateApprovalExplanation(dialog);
				return TRUE;
			}
			if ((LOWORD(wParam) == ApprovalTargetProgram ||
				 LOWORD(wParam) == ApprovalExactInvocation ||
				 LOWORD(wParam) == ApprovalProgramGeneral ||
				 LOWORD(wParam) == ApprovalAccountCurrent ||
				 LOWORD(wParam) == ApprovalAccountAll) &&
				HIWORD(wParam) == BN_CLICKED)
			{
				UpdateApprovalExplanation(dialog);
				return TRUE;
			}
			if (LOWORD(wParam) == IDOK)
			{
				for (int index = 0; index < 5; index++)
				{
					if (SendMessageW(GetDlgItem(dialog, ApprovalDurationFirst + index),
						BM_GETCHECK, 0, 0) == BST_CHECKED)
					{
						context->decision->persistence =
							static_cast<xucrun::broker::ApprovalPersistence>(index);
						break;
					}
				}
				if (SendMessageW(GetDlgItem(dialog, ApprovalProgramGeneral),
					BM_GETCHECK, 0, 0) == BST_CHECKED)
				{
					context->decision->programScope =
						xucrun::broker::ApprovalProgramScope::General;
				}
				else if (SendMessageW(GetDlgItem(dialog, ApprovalExactInvocation),
					BM_GETCHECK, 0, 0) == BST_CHECKED)
				{
					context->decision->programScope =
						xucrun::broker::ApprovalProgramScope::ExactInvocation;
				}
				else
				{
					context->decision->programScope =
						xucrun::broker::ApprovalProgramScope::TargetProgram;
				}
				context->decision->accountScope = SendMessageW(GetDlgItem(dialog,
					ApprovalAccountAll), BM_GETCHECK, 0, 0) == BST_CHECKED
					? xucrun::broker::ApprovalAccountScope::AllAccounts
					: xucrun::broker::ApprovalAccountScope::CurrentAccount;
				KillTimer(dialog, ApprovalCountdownTimer);
				EndDialog(dialog, IDOK);
				return TRUE;
			}
			if (LOWORD(wParam) == IDCANCEL)
			{
				KillTimer(dialog, ApprovalCountdownTimer);
				EndDialog(dialog, IDCANCEL);
				return TRUE;
			}
			break;
		}

		case WM_CLOSE:
			KillTimer(dialog, ApprovalCountdownTimer);
			EndDialog(dialog, IDCANCEL);
			return TRUE;
		}
		return FALSE;
	}

	bool ShowApprovalDialog(const xucrun::broker::ApprovalChallengeResult& challenge,
		xucrun::broker::ApprovalHelperDecisionRequest& decision,
		const std::wstring& fixedDetails, const std::wstring& details,
		bool restoreSelection, bool& timedOut)
	{
		if (!RefreshLease(challenge.challengeId))
			return false;
		struct DialogTemplateHeader
		{
			WORD dlgVer;
			WORD signature;
			DWORD helpId;
			DWORD extendedStyle;
			DWORD style;
			WORD itemCount;
			short x;
			short y;
			short width;
			short height;
		};
		alignas(DWORD) BYTE buffer[1024] = {};
		auto* dialogTemplate = reinterpret_cast<DialogTemplateHeader*>(buffer);
		dialogTemplate->dlgVer = 1;
		dialogTemplate->signature = 0xFFFF;
		dialogTemplate->style = DS_SETFONT | DS_CENTER | WS_POPUP | WS_CAPTION |
			WS_SYSMENU | WS_BORDER;
		dialogTemplate->width = 390;
		const InterpreterWarningType interpreterWarningType =
			GetInterpreterWarningType(challenge.finalExecutablePath);
		const bool directScriptBound =
			!challenge.directScriptPath.empty() &&
			std::any_of(challenge.directScriptSha256.begin(),
				challenge.directScriptSha256.end(),
				[](std::uint8_t value) { return value != 0; });
		const bool exactInvocationReusableAllowed =
			directScriptBound ||
			(challenge.directScriptPath.empty() &&
				interpreterWarningType != InterpreterWarningType::PowerShell);
		const bool showInterpreterWarning =
			interpreterWarningType != InterpreterWarningType::None;
		const int interpreterLayoutOffset = !showInterpreterWarning
			? 0
			: exactInvocationReusableAllowed
				? ApprovalShortInterpreterLayoutOffset
				: ApprovalLongInterpreterLayoutOffset;
		dialogTemplate->height = ApprovalDialogHeight +
			ApprovalContentLayoutOffset +
			interpreterLayoutOffset;
		WORD* data = reinterpret_cast<WORD*>(buffer + sizeof(DialogTemplateHeader));
		*data++ = 0;
		*data++ = 0;
		const std::wstring title = WindowTitle();
		wcscpy_s(reinterpret_cast<wchar_t*>(data), 256, title.c_str());
		data += title.size() + 1;
		WriteDefaultDialogFont(data, 50);

		const std::wstring displayedClientName = EscapeApprovalDisplayText(
			xucrun::documentation_names::DisplayAccount(
				challenge.canonicalClientName));
		ApprovalDialogContext context = {
			&decision, &challenge, &fixedDetails, &details, &challenge.authenticityMarker,
			&displayedClientName, interpreterWarningType,
			exactInvocationReusableAllowed, directScriptBound,
			restoreSelection, 0, false, &timedOut
		};
		return DialogBoxIndirectParamW(GetModuleHandleW(nullptr),
			reinterpret_cast<DLGTEMPLATE*>(buffer), nullptr, ApprovalDialogProc,
			reinterpret_cast<LPARAM>(&context)) == IDOK;
	}

	bool ConfirmBroadInterpreterApproval(
		const xucrun::broker::ApprovalChallengeResult& challenge,
		xucrun::broker::ApprovalHelperDecisionRequest& decision,
		const std::wstring& displayedClientName, bool& timedOut)
	{
		const bool allPrograms = decision.programScope ==
			xucrun::broker::ApprovalProgramScope::General;
		const std::wstring content = allPrograms
			? Text(
				L"Diese wiederverwendbare Freigabe gilt für alle Programme.\n\n"
				L"Sie umfasst damit auch andere Befehle und Skripte universeller Interpreter. "
				L"Argumente, Skriptpfade und Skriptinhalte sind nicht Teil der gespeicherten "
				L"Freigabe. Spätere Aufrufe anderer Programme sowie andere Befehle oder neue "
				L"beziehungsweise veränderte Skripte können deshalb ohne erneuten "
				L"xucRun-Freigabedialog gestartet werden.\n\n"
				L"Speichern Sie diese Freigabe nur, wenn Sie diesem Umfang ausdrücklich "
				L"zustimmen.",
				L"This reusable approval applies to all programs.\n\n"
				L"It therefore also covers other commands and scripts run by universal "
				L"interpreters. Arguments, script paths, and script contents are not part of "
				L"the stored approval. Later invocations of other programs, as well as "
				L"different commands or new or modified scripts, can therefore be started "
				L"without another xucRun approval dialog.\n\n"
				L"Store this approval only if you explicitly accept this scope.")
			: Text(
				L"Diese wiederverwendbare Freigabe ist nicht an den angezeigten Aufruf "
				L"gebunden.\n\n"
				L"Sie gilt auch für andere Befehle und Skripte, die mit diesem Interpreter "
				L"gestartet werden. Argumente, Skriptpfade und Skriptinhalte sind nicht Teil "
				L"der gespeicherten Freigabe. Spätere Aufrufe mit anderen Befehlen oder neuen "
				L"beziehungsweise veränderten Skripten können deshalb ohne erneuten "
				L"xucRun-Freigabedialog gestartet werden.\n\n"
				L"Speichern Sie diese Freigabe nur, wenn Sie diesem Umfang ausdrücklich "
				L"zustimmen.",
				L"This reusable approval is not bound to the displayed invocation.\n\n"
				L"It also applies to other commands and scripts started with this interpreter. "
				L"Arguments, script paths, and script contents are not part of the stored "
				L"approval. Later invocations with different commands or new or modified "
				L"scripts can therefore be started without another xucRun approval dialog.\n\n"
				L"Store this approval only if you explicitly accept this scope.");
		const TASKDIALOG_BUTTON buttons[] = {
			{ BroadInterpreterApprovalButton, Text(
				L"Weitreichende Freigabe speichern",
				L"Store broad approval") }
		};
		const int selected = ShowChoice(
			challenge.challengeId, challenge.authenticityMarker,
			displayedClientName,
			Text(L"Weitreichende Interpreterfreigabe bestätigen",
				L"Confirm broad interpreter approval"),
			content, buttons, static_cast<UINT>(std::size(buttons)), timedOut,
			Text(L"Zurück zur Auswahl", L"Return to selection"));
		if (selected != BroadInterpreterApprovalButton)
			return false;
		decision.broadInterpreterApprovalConfirmed = true;
		return true;
	}

	bool SelectDecision(const xucrun::broker::ApprovalChallengeResult& challenge,
		xucrun::broker::ApprovalHelperDecisionRequest& decision, bool& timedOut)
	{
		timedOut = false;
		if (!challenge.approvalHelperView)
			return false;
		const std::wstring displayedClientName = EscapeApprovalDisplayText(
			xucrun::documentation_names::DisplayAccount(
				challenge.canonicalClientName));
		if (challenge.systemLaunchConfirmation ||
			challenge.trustedInstallerLaunchConfirmation)
		{
			std::wstring command = L"\"" +
				EscapeApprovalDisplayText(challenge.finalExecutablePath) + L"\"";
			const std::wstring displayedWorkingDirectory =
				EscapeApprovalDisplayText(challenge.workingDirectory);
			if (!challenge.argumentTail.empty())
				command += L" " + EscapeApprovalDisplayText(challenge.argumentTail);
			const bool trustedInstaller =
				challenge.trustedInstallerLaunchConfirmation;
			const std::wstring content = trustedInstaller
				? std::wstring(Text(
					L"Der folgende Befehl erhält vollständige LocalSystem-Rechte und "
					L"zusätzlich die wirksame Dienstidentität "
					L"NT SERVICE\\TrustedInstaller:\n\n",
					L"The following command will receive full LocalSystem privileges "
					L"and the effective NT SERVICE\\TrustedInstaller service identity:\n\n")) +
					command + Text(L"\n\nArbeitsverzeichnis:\n",
						L"\n\nWorking directory:\n") +
					displayedWorkingDirectory + Text(
						L"\n\nDas gestartete Programm kann geschützte Windows-Dateien und "
						L"Registrierungseinträge verändern. Änderungen können Windows Update, "
						L"Komponentenreparatur oder den Systemstart beschädigen. Diese "
						L"Bestätigung gilt für die gesamte Programmlaufzeit einschließlich "
						L"gestarteter Kindprozesse.",
						L"\n\nThe started program can modify protected Windows files and "
						L"registry entries. Changes can damage Windows Update, component "
						L"repair, or system startup. This confirmation covers the entire "
						L"program lifetime, including child processes.")
				: std::wstring(Text(
					L"Der folgende Befehl erhält vollständige LocalSystem-Rechte:\n\n",
					L"The following command will receive full LocalSystem privileges:\n\n")) +
					command + Text(L"\n\nArbeitsverzeichnis:\n",
						L"\n\nWorking directory:\n") +
					displayedWorkingDirectory;
			const TASKDIALOG_BUTTON buttons[] = {
				{ trustedInstaller
					? TrustedInstallerLaunchApproveButton
					: SystemLaunchApproveButton,
				  trustedInstaller
					? Text(L"Einmal mit TrustedInstaller-Rechten starten",
						L"Start once with TrustedInstaller privileges")
					: Text(L"Einmal als LocalSystem starten",
						L"Start once as LocalSystem") }
			};
			const int selected = ShowChoice(challenge.challengeId,
				challenge.authenticityMarker, displayedClientName,
				trustedInstaller
					? Text(L"TrustedInstaller-Start bestätigen",
						L"Confirm TrustedInstaller launch")
					: Text(L"LocalSystem-Start bestätigen",
						L"Confirm LocalSystem launch"),
				content, buttons, static_cast<UINT>(std::size(buttons)),
				timedOut, trustedInstaller
					? Text(L"Abbrechen", L"Cancel")
					: Text(L"Ablehnen", L"Deny"));
			decision.persistence =
				xucrun::broker::ApprovalPersistence::Once;
			decision.programScope =
				xucrun::broker::ApprovalProgramScope::TargetProgram;
			decision.accountScope =
				xucrun::broker::ApprovalAccountScope::CurrentAccount;
			decision.updateScope =
				xucrun::broker::ApprovalUpdateScope::None;
			const int approveButton = trustedInstaller
				? TrustedInstallerLaunchApproveButton
				: SystemLaunchApproveButton;
			decision.decision = selected == approveButton
				? xucrun::broker::ApprovalDecision::ApproveOnce
				: xucrun::broker::ApprovalDecision::Deny;
			return selected == approveButton;
		}
		const std::wstring displayedAccountName = EscapeApprovalDisplayText(
			xucrun::documentation_names::DisplayAccount(
				challenge.canonicalAccountName));
		std::wstring launchDetails;
		switch (challenge.helperStartMode)
		{
		case xucrun::broker::ApprovalHelperStartMode::BrokerStarted:
			launchDetails = Text(
				L"Der xucRun-Dienst hat diesen Freigabeassistenten mit hoher Integrität auf "
				L"einem geschützten privaten Desktop gestartet.",
				L"The xucRun service started this approval helper with high integrity on a "
				L"protected private desktop.");
			break;
		case xucrun::broker::ApprovalHelperStartMode::ClientRunAsRequired:
			launchDetails = Text(
				L"Der xucRun-Client hat diesen Freigabeassistenten über Windows-UAC mit hoher "
				L"Integrität auf einem geschützten privaten Desktop gestartet.",
				L"The xucRun client started this approval helper with high integrity through "
				L"Windows UAC on a protected private desktop.");
			break;
		default:
			return false;
		}
		const std::wstring accountDetails = std::wstring(Text(
			L"Aufrufendes Konto: ", L"Calling account: ")) + displayedClientName +
			Text(L"\nZielkonto: ", L"\nTarget account: ") + displayedAccountName;
		const std::wstring verifiedClient = std::wstring(Text(
			L"Brokergeprüfter xucRun-Client: ",
			L"Broker-verified xucRun client: ")) +
			EscapeApprovalDisplayText(challenge.clientPath);
		std::wstring details = std::wstring(Text(
			L"Ziel: ", L"Target: ")) +
			EscapeApprovalDisplayText(challenge.finalExecutablePath) +
			L"\nSHA-256: " + Hex(challenge.executableSha256) +
			Text(L"\nAuthenticode: ", L"\nAuthenticode: ") +
			TrustStatus(challenge.executableTrustStatus,
				challenge.executableSignatureTrusted) +
			SignatureStatusDetails(challenge.executableTrustStatus) +
			SignatureDetails(challenge.executableSignatureDetails);
		details +=
			Text(L"\n\nArgumente: ", L"\n\nArguments: ") +
			EscapeApprovalDisplayText(challenge.argumentTail) +
			Text(L"\nArbeitsverzeichnis: ", L"\nWorking directory: ") +
			EscapeApprovalDisplayText(challenge.workingDirectory);
		if (!challenge.directScriptPath.empty())
		{
			const bool scriptContentBound = std::any_of(
				challenge.directScriptSha256.begin(),
				challenge.directScriptSha256.end(),
				[](std::uint8_t value) { return value != 0; });
			details += Text(L"\nDirektes Skript: ", L"\nDirect script: ") +
				EscapeApprovalDisplayText(challenge.directScriptPath) +
				Text(L"\nAuthenticode: ", L"\nAuthenticode: ") +
				TrustStatus(challenge.directScriptTrustStatus,
					challenge.directScriptSignatureTrusted) +
				SignatureStatusDetails(challenge.directScriptTrustStatus) +
				SignatureDetails(challenge.directScriptSignatureDetails);
			if (scriptContentBound)
			{
				details += L"\nSHA-256: " + Hex(challenge.directScriptSha256) +
					Text(
						L"\nBei „Genau dieser Aufruf“ werden Skriptpfad und Skripthash "
						L"zusätzlich gebunden.",
						L"\n\"Exactly this invocation\" additionally binds the script path "
						L"and script hash.");
			}
			else
			{
				details += Text(
					L"\nSkriptbindung: nicht verfügbar (kein sicher verwendbarer Skript-Hash).",
					L"\nScript binding: unavailable (no safely usable script hash).");
			}
		}
		details += RelatedApprovalsText(challenge);
		const std::wstring fixedDetails =
			accountDetails + L"\n\n" + verifiedClient + L"\n\n" + launchDetails;
		const std::wstring firstStepDetails = fixedDetails + L"\n\n" + details;
		if (challenge.writableElevatedTargetReason !=
			xucrun::broker::ApprovalFailureReason::None)
		{
			const TASKDIALOG_BUTTON buttons[] = {
				{ WritableTargetApproveButton, Text(
					L"Trotzdem einmalig erhöht ausführen",
					L"Run elevated once anyway") }
			};
			const std::wstring risk = Text(
				L"Der aufrufende Benutzer besitzt Schreibrechte für die Startdatei. "
				L"Sie könnte vor dem erhöhten Start verändert werden. xucRun prüft "
				L"Pfad und Dateiinhalt unmittelbar vor dem Start erneut und blockiert "
				L"eine veränderte Datei.",
				L"The calling user has write permissions for the launch file. "
				L"It could be modified before the elevated launch. xucRun checks "
				L"the path and file contents again immediately before launch and blocks "
				L"a changed file.");
			if (ShowChoice(challenge.challengeId, challenge.authenticityMarker,
				displayedClientName,
				Text(L"Unsicheres erhöhtes Ziel einmalig starten?",
					L"Run unsafe elevated target once?"),
				risk + L"\n\n" + firstStepDetails,
				buttons, static_cast<UINT>(std::size(buttons)), timedOut) !=
				WritableTargetApproveButton)
			{
				return false;
			}
			decision.decision = xucrun::broker::ApprovalDecision::ApproveOnce;
			decision.persistence = xucrun::broker::ApprovalPersistence::Once;
			decision.programScope =
				xucrun::broker::ApprovalProgramScope::TargetProgram;
			decision.accountScope =
				xucrun::broker::ApprovalAccountScope::CurrentAccount;
			decision.updateScope = xucrun::broker::ApprovalUpdateScope::None;
			return true;
		}
		if (challenge.storedApprovalPresenceConfirmation)
		{
			decision.decision = xucrun::broker::ApprovalDecision::ApproveOnce;
			decision.persistence = xucrun::broker::ApprovalPersistence::Once;
			decision.programScope =
				xucrun::broker::ApprovalProgramScope::TargetProgram;
			decision.accountScope =
				xucrun::broker::ApprovalAccountScope::CurrentAccount;
			decision.updateScope = xucrun::broker::ApprovalUpdateScope::None;
			return true;
		}

		if (challenge.programUpdateAvailable)
		{
			const TASKDIALOG_BUTTON buttons[] = {
				{ UpdateCurrentButton, Text(L"Änderung für dieses Zielkonto übernehmen",
					L"Accept change for this target account") },
				{ UpdateAllButton, Text(L"Änderung für alle Zielkonten übernehmen",
					L"Accept change for all target accounts") }
			};
			const int selected = ShowChoice(challenge.challengeId,
				challenge.authenticityMarker, displayedClientName,
				Text(L"Geänderten Programmhash freigeben?",
				L"Approve the changed program hash?"),
				firstStepDetails + Text(L"\n\nGeändertes Programm: ", L"\n\nChanged program: ") +
				EscapeApprovalDisplayText(challenge.changedProgramPath) +
				Text(L"\nAlter SHA-256: ", L"\nOld SHA-256: ") +
				Hex(challenge.oldProgramSha256) + Text(L"\nNeuer SHA-256: ", L"\nNew SHA-256: ") +
				Hex(challenge.newProgramSha256),
				buttons, static_cast<UINT>(std::size(buttons)), timedOut);
			if (selected != UpdateCurrentButton && selected != UpdateAllButton)
				return false;
			decision.updateScope = selected == UpdateAllButton
				? xucrun::broker::ApprovalUpdateScope::AllAccounts
				: xucrun::broker::ApprovalUpdateScope::CurrentAccount;
			return true;
		}

		bool restoreSelection = false;
		for (;;)
		{
			decision.broadInterpreterApprovalConfirmed = false;
			if (!ShowApprovalDialog(challenge, decision, fixedDetails, details,
				restoreSelection, timedOut))
				return false;
			const bool broadInterpreterApproval =
				decision.persistence != xucrun::broker::ApprovalPersistence::Once &&
				decision.programScope !=
					xucrun::broker::ApprovalProgramScope::ExactInvocation &&
				GetInterpreterWarningType(challenge.finalExecutablePath) !=
					InterpreterWarningType::None;
			if (!broadInterpreterApproval)
				return true;
			if (ConfirmBroadInterpreterApproval(
				challenge, decision, displayedClientName, timedOut))
			{
				return true;
			}
			if (timedOut)
				return false;
			restoreSelection = true;
		}
	}
}

int WINAPI wWinMain(HINSTANCE, HINSTANCE, PWSTR, int)
{
	if (!ApplyEarlyProcessHardening())
		return ERROR_ACCESS_DENIED;

	int argc = 0;
	wchar_t** argv = CommandLineToArgvW(GetCommandLineW(), &argc);
	const wchar_t* helperArgument = argv && argc >= 2 ? argv[argc - 1] : nullptr;
	if (!InitializeLanguage(helperArgument))
	{
		if (argv)
			LocalFree(argv);
		return ERROR_INVALID_DATA;
	}
	std::wstring documentationNameError;
	if (!xucrun::documentation_names::Initialize(documentationNameError))
	{
		ShowMessageBox(documentationNameError,
			L"xucRun - Documentation name mapping error", MB_OK | MB_ICONERROR);
		if (argv)
			LocalFree(argv);
		return ERROR_INVALID_DATA;
	}
#ifdef _DEBUG
	if (argv && argc == 2 &&
		_wcsicmp(argv[1], L"/credential-dialog-timeout-test") == 0)
	{
		LocalFree(argv);
		return RunCredentialDialogTimeoutSelfTest() ? ERROR_SUCCESS : ERROR_GEN_FAILURE;
	}
#endif
	if (argv && (argc == 3 || argc == 4) &&
		_wcsicmp(argv[1], L"/secure-desktop-bootstrap") == 0)
	{
		wchar_t helperPath[32768] = {};
		const DWORD pathLength = GetModuleFileNameW(
			nullptr, helperPath, static_cast<DWORD>(std::size(helperPath)));
		HANDLE processToken = nullptr;
		HANDLE helperToken = nullptr;
		constexpr wchar_t CancelEventPrefix[] = L"/cancel-event:";
		const bool brokerStarted = argc == 4;
		const wchar_t* cancellationEventName = brokerStarted &&
			_wcsnicmp(argv[2], CancelEventPrefix, std::size(CancelEventPrefix) - 1) == 0
				? argv[2] + std::size(CancelEventPrefix) - 1 : nullptr;
		HANDLE cancellationEvent = cancellationEventName && *cancellationEventName
			? OpenEventW(SYNCHRONIZE, FALSE, cancellationEventName) : nullptr;
		const bool tokenReady = (!brokerStarted || cancellationEvent) &&
			pathLength != 0 &&
			pathLength < std::size(helperPath) &&
			OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY | TOKEN_DUPLICATE,
				&processToken) == TRUE &&
			DuplicateTokenEx(processToken,
				TOKEN_ASSIGN_PRIMARY | TOKEN_DUPLICATE | TOKEN_QUERY |
				TOKEN_ADJUST_DEFAULT | TOKEN_ADJUST_SESSIONID,
				nullptr, SecurityImpersonation, TokenPrimary, &helperToken) == TRUE;
		const DWORD tokenError = tokenReady ? NO_ERROR : GetLastError();
		if (processToken)
			CloseHandle(processToken);
		const std::wstring helperArgument = argv[brokerStarted ? 3 : 2];
		LocalFree(argv);
		if (!tokenReady)
		{
			if (helperToken) CloseHandle(helperToken);
			if (cancellationEvent) CloseHandle(cancellationEvent);
			return static_cast<int>(tokenError == NO_ERROR
				? ERROR_ACCESS_DENIED : tokenError);
		}
		std::wstring workingDirectory(helperPath, pathLength);
		const std::size_t separator = workingDirectory.find_last_of(L"\\/");
		workingDirectory = separator == std::wstring::npos
			? std::wstring() : workingDirectory.substr(0, separator);
		int result = xucrun::secure_desktop::RunHost(helperToken,
			helperPath, helperArgument.c_str(), workingDirectory.c_str(), nullptr,
			cancellationEvent, false);
		CloseHandle(helperToken);
		if (cancellationEvent) CloseHandle(cancellationEvent);
		xucrun::broker::RequestNonce credentialChallengeId = {};
		if (result == ERROR_SUCCESS && ParseCredentialChallenge(
			helperArgument.c_str(), credentialChallengeId))
		{
			xucrun::broker::CredentialCaptureCommitRequest request;
			request.requestId = xucrun::broker::GenerateBrokerRequestId();
			request.challengeId = credentialChallengeId;
			const auto response =
				xucrun::broker::SubmitCredentialCaptureCommitRequest(request);
			if (response.status != xucrun::broker::PipeCredentialSaveStatus::Succeeded ||
				response.result.status != xucrun::broker::CredentialSaveStatus::Succeeded)
			{
				result = static_cast<int>(response.status ==
					xucrun::broker::PipeCredentialSaveStatus::Succeeded
					? response.result.windowsError : response.windowsError);
				if (result == ERROR_SUCCESS)
					result = ERROR_GEN_FAILURE;
			}
		}
		return result;
	}
	xucrun::broker::RequestNonce challengeId = {};
	const bool credentialCapture = argc == 2 &&
		ParseCredentialChallenge(argv[1], challengeId);
	const bool approval = !credentialCapture && argc == 2 &&
		ParseChallenge(argv[1], challengeId);
	if (argv)
		LocalFree(argv);
	if (!credentialCapture && !approval)
		return ERROR_INVALID_PARAMETER;
	// Only the bootstrap host places this process on the private desktop. Without it the
	// dialogs would appear on the normal user desktop, so nothing is requested or shown.
	if (!xucrun::secure_desktop::IsCurrentThreadOnPrivateDesktop())
		return ERROR_ACCESS_DENIED;
	if (credentialCapture)
		return RunCredentialCapture(challengeId);

	xucrun::broker::ApprovalHelperRequest request;
	request.requestId = xucrun::broker::GenerateBrokerRequestId();
	request.challengeId = challengeId;
	const auto response = xucrun::broker::SubmitApprovalHelperRequest(request);
	if (response.status != xucrun::broker::PipeApprovalHelperStatus::Succeeded ||
		response.result.status != xucrun::broker::ApprovalChallengeStatus::Issued)
	{
		ShowMessageBox(Text(L"Die Freigabe konnte nicht geladen werden.",
			L"The approval could not be loaded."),
			WindowTitle(),
			MB_OK | MB_ICONERROR | MB_SETFOREGROUND);
		return ERROR_ACCESS_DENIED;
	}

	xucrun::broker::ApprovalHelperDecisionRequest decision;
	decision.requestId = xucrun::broker::GenerateBrokerRequestId();
	decision.challengeId = challengeId;
	decision.decision = xucrun::broker::ApprovalDecision::ApproveOnce;
	bool timedOut = false;
	if (!SelectDecision(response.result, decision, timedOut))
	{
		decision.persistence = xucrun::broker::ApprovalPersistence::Once;
		decision.programScope = xucrun::broker::ApprovalProgramScope::TargetProgram;
		decision.accountScope = xucrun::broker::ApprovalAccountScope::CurrentAccount;
		decision.updateScope = xucrun::broker::ApprovalUpdateScope::None;
		decision.decision = xucrun::broker::ApprovalDecision::Deny;
	}
	const auto decisionResponse =
		xucrun::broker::SubmitApprovalHelperDecisionRequest(decision);
	if (decisionResponse.status != xucrun::broker::PipeApprovalHelperStatus::Succeeded)
		return decisionResponse.windowsError != NO_ERROR
			? decisionResponse.windowsError : ERROR_BROKEN_PIPE;
	if (timedOut)
		return ERROR_TIMEOUT;
	return decisionResponse.result.status ==
		xucrun::broker::ApprovalConfirmationStatus::Confirmed
		? ERROR_SUCCESS
		: decisionResponse.result.windowsError != NO_ERROR
			? decisionResponse.result.windowsError : ERROR_CANCELLED;
}