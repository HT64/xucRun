// Purpose: Extracts the embedded xucRun package securely and launches its graphical installer.
// Approach: Implements the behavior with focused helpers built on shared xucRun interfaces and Windows APIs.
#include <Windows.h>
#include <ShlObj.h>
#include <shellapi.h>
#include <sddl.h>

#include <filesystem>
#include <fstream>
#include <stdexcept>
#include <string>
#include <system_error>
#include <vector>

#include "PowerShellHostSelector.h"
#include "resource.h"

namespace
{
    struct PayloadFile
    {
        int resourceId;
        const wchar_t* relativePath;
        bool addUtf8Bom;
    };

    std::wstring GetLastErrorMessage(DWORD error)
    {
        wchar_t* message = nullptr;
        const DWORD length = FormatMessageW(
            FORMAT_MESSAGE_ALLOCATE_BUFFER | FORMAT_MESSAGE_FROM_SYSTEM |
                FORMAT_MESSAGE_IGNORE_INSERTS,
            nullptr, error, 0, reinterpret_cast<wchar_t*>(&message), 0, nullptr);
        std::wstring result = length && message ? message : L"Unknown error";
        if (message)
            LocalFree(message);
        return result;
    }

    std::wstring RemoveTemporaryDirectory(const std::filesystem::path& directory)
    {
        if (directory.empty())
            return L"";
        std::error_code cleanupError;
        std::filesystem::remove_all(directory, cleanupError);
        if (!cleanupError)
            return L"";
        return L"Temporary installer files could not be removed:\n" +
            directory.native() + L"\n\n" +
            GetLastErrorMessage(static_cast<DWORD>(cleanupError.value()));
    }

    std::filesystem::path CreateTemporaryDirectory()
    {
        wchar_t* programData = nullptr;
        const HRESULT folderResult = SHGetKnownFolderPath(
            FOLDERID_ProgramData, KF_FLAG_DEFAULT, nullptr, &programData);
        if (FAILED(folderResult))
            throw std::system_error(folderResult, std::system_category());
        const std::filesystem::path programDataPath(programData);
        CoTaskMemFree(programData);

        GUID identifier = {};
        if (FAILED(CoCreateGuid(&identifier)))
            throw std::runtime_error("A secure temporary directory name could not be created.");
        wchar_t identifierText[40] = {};
        if (StringFromGUID2(identifier, identifierText, ARRAYSIZE(identifierText)) == 0)
            throw std::runtime_error("A secure temporary directory name could not be formatted.");

        PSECURITY_DESCRIPTOR descriptor = nullptr;
        if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(
            L"D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)", SDDL_REVISION_1, &descriptor, nullptr))
        {
            throw std::system_error(GetLastError(), std::system_category());
        }
        SECURITY_ATTRIBUTES security = {};
        security.nLength = sizeof(security);
        security.lpSecurityDescriptor = descriptor;
        const std::filesystem::path directory =
            programDataPath / (L"xucRun-Installer-" + std::wstring(identifierText));
        const BOOL created = CreateDirectoryW(directory.c_str(), &security);
        const DWORD createError = created ? ERROR_SUCCESS : GetLastError();
        LocalFree(descriptor);
        if (!created)
            throw std::system_error(createError, std::system_category());
        return directory;
    }

    void ExtractResource(const std::filesystem::path& root, const PayloadFile& payload)
    {
        HRSRC resource = FindResourceW(
            nullptr, MAKEINTRESOURCEW(payload.resourceId), RT_RCDATA);
        if (!resource)
            throw std::system_error(GetLastError(), std::system_category());
        HGLOBAL loaded = LoadResource(nullptr, resource);
        const DWORD size = SizeofResource(nullptr, resource);
        const auto* data = static_cast<const unsigned char*>(LockResource(loaded));
        if (!loaded || !data || size == 0)
            throw std::runtime_error("An embedded installer resource is unavailable.");

        const std::filesystem::path destination = root / payload.relativePath;
        std::filesystem::create_directories(destination.parent_path());
        std::ofstream output(destination, std::ios::binary | std::ios::trunc);
        if (!output)
            throw std::runtime_error("An extracted installer file could not be created.");
        if (payload.addUtf8Bom &&
            !(size >= 3 && data[0] == 0xef && data[1] == 0xbb && data[2] == 0xbf))
        {
            constexpr unsigned char bom[] = { 0xef, 0xbb, 0xbf };
            output.write(reinterpret_cast<const char*>(bom), sizeof(bom));
        }
        output.write(reinterpret_cast<const char*>(data), size);
        if (!output)
            throw std::runtime_error("An embedded installer file could not be extracted.");
    }

    DWORD RunInstallerGui(const std::filesystem::path& packageDirectory)
    {
        const std::filesystem::path guiScript = packageDirectory / L"Installer-Gui.ps1";
        const std::filesystem::path powershell =
            xucrun::powershell_host::Select(L"xucRun Installer", true);
        if (powershell.empty())
            return ERROR_INSTALL_USEREXIT;
        return xucrun::powershell_host::RunScript(
            powershell, guiScript,
            {
                L"-PackageDirectory", packageDirectory.wstring(),
                L"-PowerShellPath", powershell.wstring()
            },
            packageDirectory);
    }

}

int WINAPI wWinMain(HINSTANCE, HINSTANCE, PWSTR commandLine, int)
{
    // /DEPENDENTLOADFLAG covers the import table; this covers later run-time loads.
    if (!SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32))
        return ERROR_INSTALL_FAILURE;
    std::filesystem::path temporaryDirectory;
    try
    {
        if (commandLine && *commandLine)
        {
            int argumentCount = 0;
            wchar_t** arguments =
                CommandLineToArgvW(GetCommandLineW(), &argumentCount);
            if (!arguments)
                throw std::system_error(GetLastError(), std::system_category());
            const bool probe = argumentCount == 2 &&
                _wcsicmp(arguments[1], L"--probe") == 0;
            LocalFree(arguments);
            if (!probe)
                return ERROR_INVALID_PARAMETER;
            xucrun::powershell_host::Select(L"", false);
            return ERROR_SUCCESS;
        }

        temporaryDirectory = CreateTemporaryDirectory();
        const PayloadFile payloadFiles[] = {
            { IDR_GUI_SCRIPT, L"Installer-Gui.ps1", true },
            { IDR_MACHINE_INSTALLER, L"Install-xucRun.ps1", false },
            { IDR_SIGN_PACKAGE, L"UserCodeSigning\\Sign-xucRunPackage.ps1", false },
            { IDR_CLIENT, L"xucRun.exe", false },
            { IDR_BROKER, L"xucRunBroker.exe", false },
            { IDR_APPROVAL_HELPER, L"xucRunApproval.exe", false },
            { IDR_LANGUAGE_DE, L"Languages\\xucRun.de-DE.dll", false },
            { IDR_LANGUAGE_EN, L"Languages\\xucRun.en-US.dll", false },
            { IDR_LICENSE, L"LICENSE", false },
            { IDR_NOTICE, L"NOTICE", false }
        };
        for (const PayloadFile& payload : payloadFiles)
            ExtractResource(temporaryDirectory, payload);
        const DWORD exitCode = RunInstallerGui(temporaryDirectory);
        const std::wstring cleanupWarning = RemoveTemporaryDirectory(temporaryDirectory);
        if (!cleanupWarning.empty())
        {
            MessageBoxW(nullptr, cleanupWarning.c_str(), L"xucRun Installer",
                MB_OK | MB_ICONWARNING);
        }
        return static_cast<int>(exitCode);
    }
    catch (const std::exception& exception)
    {
        std::wstring message = L"Installer.exe could not start.\n\n";
        for (const char* character = exception.what(); *character; ++character)
            message.push_back(static_cast<unsigned char>(*character));
        const std::wstring cleanupWarning = RemoveTemporaryDirectory(temporaryDirectory);
        if (!cleanupWarning.empty())
            message += L"\n\n" + cleanupWarning;
        MessageBoxW(nullptr, message.c_str(), L"xucRun Installer",
            MB_OK | MB_ICONERROR);
        return ERROR_INSTALL_FAILURE;
    }
}
