// Purpose: Extracts the embedded xucRun package securely and launches its graphical installer.
// Approach: Implements the behavior with focused helpers built on shared xucRun interfaces and Windows APIs.
#include <Windows.h>
#include <ShlObj.h>
#include <shellapi.h>
#include <sddl.h>

#include <filesystem>
#include <fstream>
#include <initializer_list>
#include <stdexcept>
#include <string>
#include <system_error>
#include <vector>

#include "PowerShellHostSelector.h"
#include "resource.h"

namespace
{
#ifndef XUCRUN_VC_TOOLS_VERSION
#error The project must define XUCRUN_VC_TOOLS_VERSION as the MSVC toolset version.
#endif
#define XUCRUN_WIDE_TEXT(value) L"" #value
#define XUCRUN_EXPANDED_WIDE_TEXT(value) XUCRUN_WIDE_TEXT(value)
    // The packaged programs need a Visual C++ runtime at least as recent as
    // the toolset that built them, so the build supplies that version.
    constexpr wchar_t MinimumVcRuntimeVersion[] =
        XUCRUN_EXPANDED_WIDE_TEXT(XUCRUN_VC_TOOLS_VERSION) L".0";
#undef XUCRUN_EXPANDED_WIDE_TEXT
#undef XUCRUN_WIDE_TEXT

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

    DWORD RunInstaller(
        const std::filesystem::path& packageDirectory, bool silent)
    {
        const std::filesystem::path guiScript = packageDirectory / L"Installer-Gui.ps1";
        const std::filesystem::path powershell =
            xucrun::powershell_host::Select(L"xucRun Installer", !silent);
        if (powershell.empty())
            return ERROR_INSTALL_USEREXIT;
        std::vector<std::wstring> arguments = {
            L"-PackageDirectory", packageDirectory.wstring(),
            L"-PowerShellPath", powershell.wstring(),
            L"-MinimumVcRuntimeVersion", MinimumVcRuntimeVersion
        };
        if (silent)
            arguments.emplace_back(L"-Silent");
        return xucrun::powershell_host::RunScript(
            powershell, guiScript, arguments, packageDirectory);
    }

    bool IsHelpArgument(const wchar_t* argument)
    {
        for (const wchar_t* name : { L"/?", L"/help", L"-?", L"-h", L"--help" })
        {
            if (_wcsicmp(argument, name) == 0)
                return true;
        }
        return false;
    }

    void ShowHelp()
    {
        xucrun::powershell_host::ShowInformation(
            L"xucRun Installer",
            {
                L"Aufrufparameter des xucRun-Installers",
                L"Ohne Parameter\n"
                L"Startet die grafische Installation.\n\n"
                L"/silent\n"
                L"Installiert oder aktualisiert xucRun ohne Fenster. Der Installer "
                L"verwendet die automatische Programmsprache, fügt das "
                L"xucRun-Verzeichnis zum Maschinen-PATH hinzu und installiert bei "
                L"Bedarf die Microsoft Visual C++ Runtime x64. Der Aufruf bestätigt "
                L"die mitgelieferten Lizenzbedingungen und Sicherheitsinformationen.\n\n"
                L"/?, /help, -?, -h oder --help\n"
                L"Zeigt diese Hilfe an.\n\n"
                L"Deinstallation\n"
                L"xucRun wird über „Installierte Apps“ in Windows deinstalliert. Der "
                L"Installer hat dafür keinen Parameter.\n\n"
                L"Exitcode 0 bedeutet Erfolg, 3010 Erfolg mit erforderlichem Neustart. "
                L"Jeder andere Wert bedeutet einen Fehler oder Abbruch."
            },
            {
                L"Parameters of the xucRun installer",
                L"No parameter\n"
                L"Starts the graphical installation.\n\n"
                L"/silent\n"
                L"Installs or updates xucRun without windows. The installer uses the "
                L"automatic application language, adds the xucRun directory to the "
                L"machine PATH, and installs the Microsoft Visual C++ x64 runtime if "
                L"required. Using this parameter acknowledges the bundled license "
                L"terms and security information.\n\n"
                L"/?, /help, -?, -h, or --help\n"
                L"Shows this help.\n\n"
                L"Uninstalling\n"
                L"xucRun is uninstalled through \"Installed apps\" in Windows. The "
                L"installer has no parameter for this.\n\n"
                L"Exit code 0 means success, 3010 success with a required restart. "
                L"Any other value means a failure or cancellation."
            });
    }

}

int WINAPI wWinMain(HINSTANCE, HINSTANCE, PWSTR commandLine, int)
{
    // /DEPENDENTLOADFLAG covers the import table; this covers later run-time loads.
    if (!SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32))
        return ERROR_INSTALL_FAILURE;
    std::filesystem::path temporaryDirectory;
    bool silent = false;
    try
    {
        if (commandLine && *commandLine)
        {
            int argumentCount = 0;
            wchar_t** arguments =
                CommandLineToArgvW(GetCommandLineW(), &argumentCount);
            if (!arguments)
                throw std::system_error(GetLastError(), std::system_category());
            const bool oneArgument = argumentCount == 2;
            const bool probe = oneArgument &&
                _wcsicmp(arguments[1], L"--probe") == 0;
            const bool help = oneArgument && IsHelpArgument(arguments[1]);
            silent = oneArgument && _wcsicmp(arguments[1], L"/silent") == 0;
            LocalFree(arguments);
            if (help)
            {
                ShowHelp();
                return ERROR_SUCCESS;
            }
            if (!probe && !silent)
                return ERROR_INVALID_PARAMETER;
            if (probe)
            {
                xucrun::powershell_host::Select(L"", false);
                return ERROR_SUCCESS;
            }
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
        const DWORD exitCode = RunInstaller(temporaryDirectory, silent);
        const std::wstring cleanupWarning = RemoveTemporaryDirectory(temporaryDirectory);
        if (!cleanupWarning.empty())
        {
            if (silent)
                return ERROR_INSTALL_FAILURE;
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
        if (!silent)
        {
            MessageBoxW(nullptr, message.c_str(), L"xucRun Installer",
                MB_OK | MB_ICONERROR);
        }
        return ERROR_INSTALL_FAILURE;
    }
}
