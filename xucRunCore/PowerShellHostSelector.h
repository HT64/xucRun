// Purpose: Lets the user select and launches a trusted machine-wide PowerShell without using PATH.
// Approach: Exposes native discovery, validation, selection UI, and script startup used before
//           the PowerShell-based installer workflow.
#pragma once

#include <filesystem>
#include <string>
#include <vector>

#include <Windows.h>

namespace xucrun::powershell_host
{
	std::filesystem::path Select(
		const std::wstring& dialogTitle, bool prompt);

	// Revalidates a stored host before it is started again. The returned handle
	// denies write and delete sharing and must be closed by the caller;
	// INVALID_HANDLE_VALUE means the host no longer passes validation.
	HANDLE OpenValidated(const std::filesystem::path& host) noexcept;

	DWORD RunScript(
		const std::filesystem::path& host,
		const std::filesystem::path& script,
		const std::vector<std::wstring>& arguments,
		const std::filesystem::path& workingDirectory = {});

	// Texts of an informational bootstrap dialog in one language.
	struct DialogText
	{
		const wchar_t* instruction;
		const wchar_t* content;
	};

	// Shows a native information dialog in German or English, following the
	// display language of the interactive user like the selection dialog.
	void ShowInformation(
		const std::wstring& dialogTitle,
		const DialogText& german, const DialogText& english);
}
