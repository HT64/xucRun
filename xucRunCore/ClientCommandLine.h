// Purpose: Defines the UI-independent rules for parsing and generating client command lines.
// Approach: Exposes the declarations, constants, and types consumed by the components that provide this behavior.
// Operation: Encapsulates escaping, path validation, user switches, and unchanged cmd/TCC raw arguments.
#pragma once

#include <string>

namespace xucrun::command_line
{
	using LogCallback = void (*)(const std::wstring& level, const std::wstring& message);

	enum class UserSwitchKind
	{
		None,
		SelectCredential,
		SelectElevatedCredential,
		SelectLocalAccount,
		SelectElevatedLocalAccount,
		NamedUser,
		NamedElevatedUser,
		Invalid
	};

	struct UserSwitch
	{
		UserSwitchKind kind = UserSwitchKind::None;
		std::wstring username;
	};

	struct RawShellArguments
	{
		bool isShell = false;
		bool extracted = false;
		std::wstring shellType;
		std::wstring arguments;
	};

	std::wstring EscapeArgument(const std::wstring& argument,
		LogCallback log = nullptr);
	std::wstring Build(int argumentCount, wchar_t* arguments[], int startIndex,
		LogCallback log = nullptr);
	std::wstring InjectShellWorkingDirectory(
		const std::wstring& shellPath,
		const std::wstring& arguments,
		const std::wstring& workingDirectory);
	bool IsAbsolutePath(const std::wstring& path);
	// Renders text as one PowerShell single-quoted literal. PowerShell accepts several
	// characters as a single quote; all of them are doubled so none can end the literal.
	std::wstring QuotePowerShellLiteral(const std::wstring& value);
	// Builds the statement that moves a replacement PowerShell into the given directory.
	std::wstring BuildPowerShellSetLocationCommand(const std::wstring& directory);
	RawShellArguments ExtractRawShellArguments(
		const std::wstring& programPath,
		const std::wstring& rawCommandLine);
	UserSwitch ParseUserSwitch(const std::wstring& argument);
	std::wstring ExtractUserParameter(int argumentCount, wchar_t* arguments[],
		LogCallback log = nullptr);
	int RemoveFirstUserParameter(int argumentCount, wchar_t* arguments[]);
}