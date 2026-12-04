// Purpose: Queries and formats broker service health for client status surfaces.
// Approach: Implements the behavior with focused helpers built on shared xucRun interfaces and Windows APIs.
#include "ClientBrokerStatus.h"

#include <Windows.h>
#include <shellapi.h>
#include <winsvc.h>

#include <cstdint>
#include <string>
#include <vector>

#include "BrokerPipeClient.h"
#include "ClientAccountIdentity.h"
#include "ClientUiCommon.h"
#include "ClientWindowsError.h"
#include "Localization.h"

namespace xucrun::broker_status
{
	namespace
	{
		constexpr DWORD PurgeBrokerStoreControl = 128;

		bool GetExecutablePath(std::wstring& path)
		{
			std::vector<wchar_t> buffer(512);
			for (;;)
			{
				const DWORD length = GetModuleFileNameW(
					nullptr, buffer.data(), static_cast<DWORD>(buffer.size()));
				if (length == 0)
					return false;
				if (length < buffer.size() - 1)
				{
					path.assign(buffer.data(), length);
					return true;
				}
				buffer.resize(buffer.size() * 2);
			}
		}

		void ReportServiceCommandFailure(
			localization::TextId messageId, DWORD error, const std::wstring& logMessage)
		{
			const std::wstring details = error == NO_ERROR
				? localization::GetText(localization::TextId::CauseUnknown)
				: localization::Format(localization::TextId::ErrorCode,
					{ windows_error::FormatWindowsError(error) });
			ui::ReportError(localization::Format(messageId, { details }),
				logMessage + L" Windows error: " + std::to_wstring(error));
		}
	}

	BrokerServiceState QueryBrokerServiceState()
	{
		BrokerServiceState result;
		SC_HANDLE manager = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT);
		if (!manager)
		{
			result.error = GetLastError();
			return result;
		}
		SC_HANDLE service = OpenServiceW(manager, broker::BrokerServiceName,
			SERVICE_QUERY_STATUS | SERVICE_QUERY_CONFIG);
		if (!service)
		{
			result.error = GetLastError();
			if (result.error == ERROR_SERVICE_DOES_NOT_EXIST)
				result.status = BrokerServiceStatus::NotInstalled;
			CloseServiceHandle(manager);
			return result;
		}
		SERVICE_STATUS_PROCESS status = {};
		DWORD bytesNeeded = 0;
		if (!QueryServiceStatusEx(service, SC_STATUS_PROCESS_INFO,
			reinterpret_cast<LPBYTE>(&status), sizeof(status), &bytesNeeded))
		{
			result.error = GetLastError();
			CloseServiceHandle(service);
			CloseServiceHandle(manager);
			return result;
		}
		DWORD configurationSize = 0;
		QueryServiceConfigW(service, nullptr, 0, &configurationSize);
		std::vector<std::uint8_t> configurationBuffer(configurationSize);
		auto* configuration = configurationSize == 0
			? nullptr
			: reinterpret_cast<QUERY_SERVICE_CONFIGW*>(configurationBuffer.data());
		if (!configuration || !QueryServiceConfigW(service, configuration,
			configurationSize, &configurationSize))
		{
			result.error = GetLastError();
			CloseServiceHandle(service);
			CloseServiceHandle(manager);
			return result;
		}
		CloseServiceHandle(service);
		CloseServiceHandle(manager);
		result.serviceExitCode = status.dwWin32ExitCode;
		if (status.dwCurrentState == SERVICE_RUNNING)
			result.status = BrokerServiceStatus::Running;
		else if (status.dwCurrentState == SERVICE_START_PENDING ||
			status.dwCurrentState == SERVICE_CONTINUE_PENDING)
			result.status = BrokerServiceStatus::Starting;
		else if (status.dwCurrentState == SERVICE_STOP_PENDING)
			result.status = BrokerServiceStatus::Stopping;
		else if (status.dwCurrentState == SERVICE_STOPPED &&
			configuration->dwStartType == SERVICE_DISABLED)
			result.status = BrokerServiceStatus::Disabled;
		else
			result.status = BrokerServiceStatus::Stopped;
		return result;
	}

	bool EnableBrokerService(DWORD& windowsError)
	{
		windowsError = NO_ERROR;
		SC_HANDLE manager = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT);
		if (!manager)
		{
			windowsError = GetLastError();
			return false;
		}
		SC_HANDLE service = OpenServiceW(manager, broker::BrokerServiceName,
			SERVICE_CHANGE_CONFIG);
		if (!service)
		{
			windowsError = GetLastError();
			CloseServiceHandle(manager);
			return false;
		}
		const bool configured = ChangeServiceConfigW(service, SERVICE_NO_CHANGE,
			SERVICE_DEMAND_START, SERVICE_NO_CHANGE, nullptr, nullptr, nullptr,
			nullptr, nullptr, nullptr, nullptr) == TRUE;
		if (!configured)
			windowsError = GetLastError();
		CloseServiceHandle(service);
		CloseServiceHandle(manager);
		if (!configured)
			return false;
		std::uint32_t serviceError = NO_ERROR;
		const bool started = broker::StartBrokerService(5000, &serviceError);
		windowsError = serviceError;
		return started;
	}

	int RunEnableBrokerServiceCommand()
	{
		if (!account_identity::IsRunningAsAdministrator())
		{
			std::wstring executablePath;
			if (!GetExecutablePath(executablePath))
			{
				ReportServiceCommandFailure(localization::TextId::BrokerStartFailed,
					GetLastError(), L"Resolving the xucRun executable for broker enable failed.");
				return 1;
			}

			SHELLEXECUTEINFOW executeInfo = { sizeof(executeInfo) };
			executeInfo.fMask = SEE_MASK_NOCLOSEPROCESS;
			executeInfo.hwnd = ui::GetDialogOwnerWindow();
			executeInfo.lpVerb = L"runas";
			executeInfo.lpFile = executablePath.c_str();
			executeInfo.lpParameters = L"/enable-service";
			executeInfo.nShow = SW_SHOWNORMAL;
			if (!ShellExecuteExW(&executeInfo))
			{
				ReportServiceCommandFailure(localization::TextId::BrokerStartFailed,
					GetLastError(), L"Requesting elevation for broker enable failed.");
				return 1;
			}

			const DWORD waitResult = WaitForSingleObject(executeInfo.hProcess, INFINITE);
			DWORD exitCode = ERROR_GEN_FAILURE;
			const bool exitCodeAvailable = waitResult == WAIT_OBJECT_0 &&
				GetExitCodeProcess(executeInfo.hProcess, &exitCode);
			const DWORD waitError = waitResult == WAIT_FAILED
				? GetLastError()
				: ERROR_GEN_FAILURE;
			CloseHandle(executeInfo.hProcess);
			if (!exitCodeAvailable)
			{
				ReportServiceCommandFailure(localization::TextId::BrokerStartFailed,
					waitError, L"Waiting for the elevated broker enable command failed.");
				return 1;
			}
			return exitCode == ERROR_SUCCESS ? 0 : 1;
		}

		DWORD error = NO_ERROR;
		if (EnableBrokerService(error))
			return 0;
		ReportServiceCommandFailure(localization::TextId::BrokerStartFailed, error,
			L"Enabling the broker service failed.");
		return 1;
	}

	int RunDisableBrokerServiceCommand()
	{
		const BrokerServiceState initialState = QueryBrokerServiceState();
		if (initialState.status == BrokerServiceStatus::Disabled)
			return 0;
		if (initialState.status == BrokerServiceStatus::NotInstalled ||
			initialState.status == BrokerServiceStatus::Unknown)
		{
			ReportServiceCommandFailure(localization::TextId::BrokerDisableFailed,
				initialState.error, L"Querying the broker service before disabling it failed.");
			return 1;
		}

		const int confirmation = ui::ShowMessageBox(ui::GetDialogOwnerWindow(),
			localization::GetText(localization::TextId::BrokerDisableConfirmation),
			ui::GetWindowTitle(localization::GetText(
				localization::TextId::BrokerDisableTitle)),
			MB_YESNO | MB_ICONWARNING | MB_DEFBUTTON2 |
				MB_SETFOREGROUND | MB_TOPMOST);
		if (confirmation != IDYES)
			return 1;

		broker::BrokerStopRequest request;
		request.requestId = broker::GenerateBrokerRequestId();
		request.action = broker::BrokerServiceControlAction::Disable;
		if (request.requestId == 0)
		{
			ReportServiceCommandFailure(localization::TextId::BrokerDisableFailed,
				ERROR_GEN_FAILURE,
				L"Generating the broker disable request identifier failed.");
			return 1;
		}

		const broker::PipeBrokerStopResponse response =
			broker::SubmitBrokerStopRequest(request);
		DWORD error = response.windowsError;
		bool accepted = response.status == broker::PipeBrokerStopStatus::Succeeded;
		if (accepted)
		{
			error = response.result.windowsError;
			accepted = response.result.status == broker::BrokerStopStatus::Accepted;
		}
		if (!accepted)
		{
			if (error == NO_ERROR)
				error = response.status == broker::PipeBrokerStopStatus::InvalidResponse
					? ERROR_INVALID_DATA
					: ERROR_GEN_FAILURE;
			ReportServiceCommandFailure(localization::TextId::BrokerDisableFailed, error,
				L"Submitting the broker disable request failed.");
			return 1;
		}

		BrokerServiceState finalState;
		if (!WaitForBrokerServiceState(
			BrokerServiceStatus::Disabled, 5000, finalState))
		{
			error = finalState.error == NO_ERROR
				? ERROR_SERVICE_REQUEST_TIMEOUT
				: finalState.error;
			ReportServiceCommandFailure(localization::TextId::BrokerDisableFailed, error,
				L"Waiting for the broker service to become disabled failed.");
			return 1;
		}
		return 0;
	}

	bool WaitForBrokerServiceState(BrokerServiceStatus expectedStatus,
		DWORD timeoutMilliseconds, BrokerServiceState& finalState)
	{
		const ULONGLONG deadline = GetTickCount64() + timeoutMilliseconds;
		do
		{
			finalState = QueryBrokerServiceState();
			if (finalState.status == expectedStatus)
				return true;
			if (finalState.status == BrokerServiceStatus::Unknown ||
				finalState.status == BrokerServiceStatus::NotInstalled)
			{
				return false;
			}
			Sleep(100);
		} while (GetTickCount64() < deadline);

		finalState.error = ERROR_TIMEOUT;
		return false;
	}

	BrokerStorePurgeResult PurgeBrokerStore()
	{
		HANDLE token = nullptr;
		TOKEN_ELEVATION elevation = {};
		DWORD returnLength = 0;
		const bool elevationKnown =
			OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token) &&
			GetTokenInformation(token, TokenElevation, &elevation,
				sizeof(elevation), &returnLength);
		const DWORD elevationError = elevationKnown ? NO_ERROR : GetLastError();
		if (token)
			CloseHandle(token);
		if (!elevationKnown)
		{
			ui::ReportError(localization::Format(
				localization::TextId::PurgeElevationUnknown,
				{ std::to_wstring(elevationError) }),
				L"Determining elevation for broker store cleanup failed. Windows error: " +
					std::to_wstring(elevationError));
			return BrokerStorePurgeResult::Failed;
		}
		if (!elevation.TokenIsElevated)
		{
			ui::ReportError(localization::GetText(
				localization::TextId::PurgeAdminRequired),
				L"Broker store cleanup was rejected because the process is not elevated.");
			return BrokerStorePurgeResult::Failed;
		}

		const int confirmation = ui::ShowMessageBox(ui::GetDialogOwnerWindow(),
			localization::GetText(localization::TextId::PurgeConfirmation),
			ui::GetWindowTitle(localization::GetText(
				localization::TextId::PurgeTitle)),
			MB_YESNO | MB_ICONWARNING | MB_DEFBUTTON2 |
				MB_SETFOREGROUND | MB_TOPMOST);
		if (confirmation != IDYES)
			return BrokerStorePurgeResult::Cancelled;

		SC_HANDLE manager = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT);
		if (!manager)
		{
			const DWORD error = GetLastError();
			ui::ReportError(localization::Format(
				localization::TextId::PurgeScmOpenFailed,
				{ std::to_wstring(error) }),
				L"Opening the Service Control Manager for broker store cleanup failed. "
				L"Windows error: " + std::to_wstring(error));
			return BrokerStorePurgeResult::Failed;
		}
		SC_HANDLE service = OpenServiceW(manager, broker::BrokerServiceName,
			SERVICE_START | SERVICE_QUERY_STATUS | SERVICE_USER_DEFINED_CONTROL);
		if (!service)
		{
			const DWORD error = GetLastError();
			CloseServiceHandle(manager);
			ui::ReportError(localization::Format(
				localization::TextId::PurgeServiceOpenFailed,
				{ std::to_wstring(error) }),
				L"Opening the broker service for store cleanup failed. Windows error: " +
					std::to_wstring(error));
			return BrokerStorePurgeResult::Failed;
		}

		BrokerServiceState state = QueryBrokerServiceState();
		if (state.status == BrokerServiceStatus::Stopped)
		{
			if (!StartServiceW(service, 0, nullptr) &&
				GetLastError() != ERROR_SERVICE_ALREADY_RUNNING)
			{
				const DWORD error = GetLastError();
				CloseServiceHandle(service);
				CloseServiceHandle(manager);
				ui::ReportError(localization::Format(
					localization::TextId::PurgeServiceStartFailed,
					{ std::to_wstring(error) }),
					L"Starting the broker service for store cleanup failed. Windows error: " +
						std::to_wstring(error));
				return BrokerStorePurgeResult::Failed;
			}
			if (!WaitForBrokerServiceState(
				BrokerServiceStatus::Running, 10000, state))
			{
				CloseServiceHandle(service);
				CloseServiceHandle(manager);
				ui::ReportError(localization::Format(
					localization::TextId::PurgeServiceStartTimeout,
					{ std::to_wstring(state.error) }),
					L"Waiting for the broker service to start for store cleanup failed. "
					L"Windows error: " + std::to_wstring(state.error));
				return BrokerStorePurgeResult::Failed;
			}
		}
		else if (state.status != BrokerServiceStatus::Running)
		{
			CloseServiceHandle(service);
			CloseServiceHandle(manager);
			ui::ReportError(localization::GetText(
				localization::TextId::PurgeServiceInvalidState),
				L"Broker store cleanup encountered an invalid broker service state.");
			return BrokerStorePurgeResult::Failed;
		}

		SERVICE_STATUS controlStatus = {};
		if (!ControlService(service, PurgeBrokerStoreControl, &controlStatus))
		{
			const DWORD error = GetLastError();
			CloseServiceHandle(service);
			CloseServiceHandle(manager);
			ui::ReportError(localization::Format(
				localization::TextId::PurgeRequestRejected,
				{ std::to_wstring(error) }),
				L"The broker service rejected the store cleanup request. Windows error: " +
					std::to_wstring(error));
			return BrokerStorePurgeResult::Failed;
		}
		CloseServiceHandle(service);
		CloseServiceHandle(manager);

		if (!WaitForBrokerServiceState(
			BrokerServiceStatus::Stopped, 30000, state))
		{
			ui::ReportError(localization::Format(
				localization::TextId::PurgeStopTimeout,
				{ std::to_wstring(state.error) }),
				L"Waiting for broker store cleanup to stop the service failed. Windows error: " +
					std::to_wstring(state.error));
			return BrokerStorePurgeResult::Failed;
		}
		if (state.serviceExitCode != NO_ERROR)
		{
			ui::ReportError(localization::Format(
				localization::TextId::PurgeIncomplete,
				{ std::to_wstring(state.serviceExitCode) }),
				L"Broker store cleanup completed with a service error: " +
					std::to_wstring(state.serviceExitCode));
			return BrokerStorePurgeResult::Failed;
		}

		ui::ReportInfo(localization::GetText(
			localization::TextId::PurgeSucceeded),
			L"Broker store cleanup completed successfully.");
		return BrokerStorePurgeResult::Succeeded;
	}
}
