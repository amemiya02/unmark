// A small, deterministic "installer" for end-to-end runs (elevated, ideally in a Hyper-V VM):
//
//   unmark_sample_installer install [--path]   install into %ProgramFiles%\Unmark E2E Sample
//   <installdir>\sample_app.exe uninstall      the vendor uninstaller (deliberately incomplete)
//   sample_app.exe child <dir>                 delayed child: writes late.txt after 2 s
//   sample_app.exe run                         simulates the app running: runtime leftovers
//
// The install touches the classic places: Program Files, HKLM\SOFTWARE, an Uninstall entry,
// a delayed child process (process-tree tracking), optionally a machine PATH token. The
// vendor uninstaller removes only the Uninstall entry and the data folder, leaving work for
// Unmark's manifest cleanup (stage 3) and runtime leftovers for the heuristic scan (stage 5).

#include <windows.h>
#include <shlobj.h>

#include <cstdio>
#include <filesystem>
#include <string>

namespace {

constexpr wchar_t k_product[] = L"Unmark E2E Sample";
constexpr wchar_t k_vendor_key[] = L"SOFTWARE\\Unmark E2E Sample";
constexpr wchar_t k_uninstall_key[] = L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\UnmarkE2ESample";
constexpr wchar_t k_path_token[] = L"C:\\Program Files\\Unmark E2E Sample\\bin";

std::filesystem::path known_folder(REFKNOWNFOLDERID id) {
    PWSTR p = nullptr;
    std::filesystem::path out;
    if (SUCCEEDED(::SHGetKnownFolderPath(id, KF_FLAG_DEFAULT, nullptr, &p))) out = p;
    ::CoTaskMemFree(p);
    return out;
}

std::filesystem::path install_dir() { return known_folder(FOLDERID_ProgramFiles) / k_product; }

bool write_file(const std::filesystem::path& p, const std::string& content) {
    std::error_code ec;
    std::filesystem::create_directories(p.parent_path(), ec);
    HANDLE h = ::CreateFileW(p.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) return false;
    DWORD n = 0;
    const BOOL ok = ::WriteFile(h, content.data(), static_cast<DWORD>(content.size()), &n, nullptr);
    ::CloseHandle(h);
    return ok && n == content.size();
}

bool set_sz(HKEY root, const wchar_t* key, const wchar_t* name, const std::wstring& value, DWORD type = REG_SZ) {
    HKEY k = nullptr;
    if (::RegCreateKeyExW(root, key, 0, nullptr, 0, KEY_SET_VALUE | KEY_WOW64_64KEY, nullptr, &k, nullptr) != ERROR_SUCCESS) {
        return false;
    }
    const LSTATUS rc = ::RegSetValueExW(k, name, 0, type, reinterpret_cast<const BYTE*>(value.c_str()),
                                        static_cast<DWORD>((value.size() + 1) * sizeof(wchar_t)));
    ::RegCloseKey(k);
    return rc == ERROR_SUCCESS;
}

bool set_dword(HKEY root, const wchar_t* key, const wchar_t* name, DWORD value) {
    HKEY k = nullptr;
    if (::RegCreateKeyExW(root, key, 0, nullptr, 0, KEY_SET_VALUE | KEY_WOW64_64KEY, nullptr, &k, nullptr) != ERROR_SUCCESS) {
        return false;
    }
    const LSTATUS rc = ::RegSetValueExW(k, name, 0, REG_DWORD, reinterpret_cast<const BYTE*>(&value), sizeof(value));
    ::RegCloseKey(k);
    return rc == ERROR_SUCCESS;
}

bool add_path_token() {
    constexpr wchar_t env[] = L"SYSTEM\\CurrentControlSet\\Control\\Session Manager\\Environment";
    wchar_t buf[32767]{};
    DWORD size = sizeof(buf);
    DWORD type = REG_EXPAND_SZ;
    if (::RegGetValueW(HKEY_LOCAL_MACHINE, env, L"Path", RRF_RT_REG_SZ | RRF_RT_REG_EXPAND_SZ | RRF_NOEXPAND, &type, buf,
                       &size) != ERROR_SUCCESS) {
        return false;
    }
    std::wstring path = buf;
    if (path.find(k_path_token) != std::wstring::npos) return true;
    if (!path.empty() && path.back() != L';') path += L';';
    path += k_path_token;
    return set_sz(HKEY_LOCAL_MACHINE, env, L"Path", path, type);
}

int install(bool path_token) {
    const auto dir = install_dir();
    std::error_code ec;
    std::filesystem::create_directories(dir / L"bin", ec);
    wchar_t self[MAX_PATH]{};
    ::GetModuleFileNameW(nullptr, self, MAX_PATH);
    const auto app = dir / L"sample_app.exe";
    if (!::CopyFileW(self, app.c_str(), FALSE)) {
        std::fprintf(stderr, "copy failed: %lu\n", ::GetLastError());
        return 2;
    }
    bool ok = write_file(dir / L"readme.txt", "Unmark end-to-end sample\r\n") &&
              write_file(dir / L"data" / L"catalog.db", std::string(64 * 1024, 'c')) &&
              write_file(dir / L"config" / L"settings.json", "{\"theme\":\"dark\"}\n") &&
              write_file(dir / L"bin" / L"tool.dll", "MZ sample dll");
    ok = ok && set_sz(HKEY_LOCAL_MACHINE, k_vendor_key, L"InstallDir", dir.wstring()) &&
         set_sz(HKEY_LOCAL_MACHINE, k_vendor_key, L"Version", L"1.2.3");
    const std::wstring uninstall = L"\"" + app.wstring() + L"\" uninstall";
    ok = ok && set_sz(HKEY_LOCAL_MACHINE, k_uninstall_key, L"DisplayName", k_product) &&
         set_sz(HKEY_LOCAL_MACHINE, k_uninstall_key, L"DisplayVersion", L"1.2.3") &&
         set_sz(HKEY_LOCAL_MACHINE, k_uninstall_key, L"Publisher", L"Unmark Test Publisher") &&
         set_sz(HKEY_LOCAL_MACHINE, k_uninstall_key, L"InstallLocation", dir.wstring()) &&
         set_sz(HKEY_LOCAL_MACHINE, k_uninstall_key, L"UninstallString", uninstall) &&
         set_sz(HKEY_LOCAL_MACHINE, k_uninstall_key, L"QuietUninstallString", uninstall + L" /quiet") &&
         set_dword(HKEY_LOCAL_MACHINE, k_uninstall_key, L"NoModify", 1);
    if (path_token) ok = ok && add_path_token();
    // A delayed child that outlives the installer: only process-tree tracking (ETW)
    // attributes its write to this install.
    std::wstring cmd = L"\"" + app.wstring() + L"\" child \"" + dir.wstring() + L"\"";
    STARTUPINFOW si{sizeof(si)};
    PROCESS_INFORMATION pi{};
    if (::CreateProcessW(app.c_str(), cmd.data(), nullptr, nullptr, FALSE, DETACHED_PROCESS, nullptr, nullptr, &si, &pi)) {
        ::CloseHandle(pi.hThread);
        ::CloseHandle(pi.hProcess);
    } else {
        ok = false;
    }
    std::fprintf(stdout, "installed into %ls (%s)\n", dir.c_str(), ok ? "ok" : "with errors");
    return ok ? 0 : 3;
}

int child(const std::wstring& dir) {
    ::Sleep(2000);
    return write_file(std::filesystem::path(dir) / L"late.txt", "written by a delayed child\r\n") ? 0 : 1;
}

int run_app() {
    // Runtime data the install manifest cannot contain.
    const auto local = known_folder(FOLDERID_LocalAppData) / L"Unmark Test Publisher" / k_product;
    const auto program_data = known_folder(FOLDERID_ProgramData) / k_product;
    const bool ok = write_file(local / L"cache" / L"thumbs.bin", std::string(4096, 't')) &&
                    write_file(local / L"app.log", "started\r\n") && write_file(program_data / L"license.dat", "trial");
    return ok ? 0 : 1;
}

int vendor_uninstall() {
    // Deliberately incomplete, like many real uninstallers.
    ::RegDeleteKeyExW(HKEY_LOCAL_MACHINE, k_uninstall_key, KEY_WOW64_64KEY, 0);
    std::error_code ec;
    std::filesystem::remove_all(install_dir() / L"data", ec);
    return 0;
}

}  // namespace

int wmain(int argc, wchar_t** argv) {
    const std::wstring verb = argc > 1 ? argv[1] : L"";
    if (verb == L"install") return install(argc > 2 && std::wstring(argv[2]) == L"--path");
    if (verb == L"uninstall") return vendor_uninstall();
    if (verb == L"child" && argc > 2) return child(argv[2]);
    if (verb == L"run") return run_app();
    std::fprintf(stderr, "usage: unmark_sample_installer install [--path] | uninstall | run\n");
    return 1;
}
