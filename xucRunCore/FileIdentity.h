// Purpose: Declares handle-based resolution and hashing for file identities.
// Approach: Exposes the declarations, constants, and types consumed by the components that provide this behavior.
// Provides final paths and SHA-256 values without trusting the input path.
#pragma once

#include <Windows.h>

#include <cstdint>
#include <string>
#include <vector>

namespace xucrun::files
{
	bool ResolveExecutablePath(const std::wstring& input, std::wstring& resolvedPath);
	bool ResolveFinalFilePath(const std::wstring& input, std::wstring& resolvedPath);
	bool ResolveFinalFilePathFromHandle(HANDLE file, std::wstring& resolvedPath);
	bool ComputeFileSHA256(const std::wstring& path, std::vector<std::uint8_t>& hash);
	bool ComputeFileSHA256FromHandle(HANDLE file, std::vector<std::uint8_t>& hash);
	bool IsFileSystemObjectProtectedForPrivilegedWriters(
		HANDLE object, DWORD unexpectedWriteMask, DWORD& error);
	// Resolves Program Files through the Windows known folder. The process
	// environment is inherited from the caller and must not locate product files.
	bool GetProgramFilesDirectory(std::wstring& directory, DWORD& error);

	enum class AbsolutePathForm
	{
		DriveLetter,
		VolumeGuid,
		Network,
		Unsupported
	};

	// Classifies an absolute path by its text alone. Drive-letter paths, also in their
	// \\?\ long-path form, and \\?\Volume{GUID}\ paths name local volumes and return the
	// volume root. \\server\share and \\?\UNC\ paths are network locations. Device and
	// object forms such as \\.\ and \\?\GLOBALROOT\ and relative paths are unsupported.
	AbsolutePathForm GetAbsolutePathForm(const std::wstring& absolutePath,
		std::wstring& volumeRoot);
	// Decides whether an absolute path names an object on a local volume. Only the volume
	// root is queried; nothing on the path itself is opened. Returns ERROR_SUCCESS,
	// ERROR_NETWORK_ACCESS_DENIED for network locations, ERROR_BAD_PATHNAME for unsupported
	// forms, or ERROR_PATH_NOT_FOUND for a volume that does not exist.
	DWORD ClassifyLocalVolumePath(const std::wstring& absolutePath);
	// Applies ClassifyLocalVolumePath to a caller-supplied path after making it absolute
	// without opening it. A bare file name is accepted unless Windows maps it to a device,
	// because it is resolved through the search path; the final path of the opened object
	// must then be classified as well.
	DWORD ClassifyRequestedPath(const std::wstring& requestedPath);
}