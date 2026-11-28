// Purpose: Declares secure filesystem operations used by broker backup, restore, and purge workflows.
// Approach: Exposes the declarations, constants, and types consumed by the components that provide this behavior.
#pragma once

#include <Windows.h>

#include <string>
#include <vector>

namespace xucrun::broker_directory
{
	enum class OpenMode
	{
		OpenExisting,
		CreateNew
	};

	struct Entry
	{
		std::wstring name;
		DWORD attributes = 0;
	};

	// Opens a store file relative to its directory handle without following reparse points.
	// Opening an existing file for reading fails with ERROR_INVALID_OWNER unless the file is
	// owned by SYSTEM, the local administrators, or the broker process user; opening it only
	// for deletion is not restricted so foreign files can still be removed.
	bool OpenFile(HANDLE directory, const std::wstring& name,
		DWORD desiredAccess, DWORD shareAccess, OpenMode mode,
		HANDLE& file, DWORD& error);
	bool RenameFile(HANDLE file, HANDLE directory,
		const std::wstring& newName, DWORD& error);
	bool MarkFileForDeletion(HANDLE file, DWORD& error);
	bool Flush(HANDLE directory, DWORD& error);
	bool DeleteFile(HANDLE directory, const std::wstring& name,
		bool missingIsSuccess, DWORD& error);
	bool Enumerate(HANDLE directory, std::vector<Entry>& entries, DWORD& error);
	bool RunStoreOwnerPolicySelfTest();
}
