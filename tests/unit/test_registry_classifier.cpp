#include <catch2/catch_test_macros.hpp>

#include <windows.h>

#include <algorithm>

#include "unmark/snapshot/registry_classifier.hpp"
#include "unmark/snapshot/system_collectors.hpp"

using namespace unmark;
using namespace unmark::snapshot;

namespace {

RegistryChange key(std::wstring path, OpType op = OpType::created) {
    RegistryChange c;
    c.key_path = std::move(path);
    c.kind = RegistryArtifactKind::key;
    c.op = op;
    return c;
}

RegistryChange val(std::wstring path, std::wstring name, std::optional<std::wstring> before,
                   std::optional<std::wstring> after, std::uint32_t type = REG_SZ) {
    RegistryChange c;
    c.key_path = std::move(path);
    c.kind = RegistryArtifactKind::value;
    c.value_name = std::move(name);
    if (before) c.before = make_string_value(*before, type);
    if (after) c.after = make_string_value(*after, type);
    c.op = before && after ? OpType::modified : (after ? OpType::created : OpType::deleted);
    return c;
}

RegistryChange dword(std::wstring path, std::wstring name, std::uint32_t v) {
    RegistryChange c;
    c.key_path = std::move(path);
    c.kind = RegistryArtifactKind::value;
    c.value_name = std::move(name);
    c.after = RegistryValueData{REG_DWORD, {}};
    c.after->data.resize(4);
    std::memcpy(c.after->data.data(), &v, 4);
    c.op = OpType::created;
    return c;
}

const ClassifiedArtifact* find(const std::vector<ClassifiedArtifact>& v, SystemArtifactType t, std::wstring_view id) {
    const auto it = std::find_if(v.begin(), v.end(), [&](const ClassifiedArtifact& a) {
        return a.type == t && a.identifier == id;
    });
    return it == v.end() ? nullptr : &*it;
}

}  // namespace

TEST_CASE("registry changes are classified into system artifacts", "[classifier]") {
    const std::wstring uninstall = L"HKLM\\SOFTWARE\\WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\"
                                   L"{11111111-2222-3333-4444-555555555555}";
    const std::vector<RegistryChange> changes{
        key(uninstall),
        val(uninstall, L"DisplayName", std::nullopt, L"Contoso Photo"),
        val(uninstall, L"UninstallString", std::nullopt, L"MsiExec.exe /X{11111111-2222-3333-4444-555555555555}"),
        dword(uninstall, L"WindowsInstaller", 1),
        val(L"HKLM\\SYSTEM\\CurrentControlSet\\Control\\Session Manager\\Environment", L"Path", L"C:\\Windows",
            L"C:\\Windows;C:\\Program Files\\Contoso", REG_EXPAND_SZ),
        val(L"HKU\\S-1-5-21-9\\Environment", L"CONTOSO_HOME", std::nullopt, L"C:\\Contoso"),
        key(L"HKLM\\SOFTWARE\\Classes\\CLSID\\{AAAAAAAA-0000-0000-0000-000000000001}"),
        key(L"HKLM\\SOFTWARE\\Classes\\CLSID\\{AAAAAAAA-0000-0000-0000-000000000001}\\InprocServer32"),
        val(L"HKLM\\SOFTWARE\\Classes\\CLSID\\{AAAAAAAA-0000-0000-0000-000000000001}\\InprocServer32", L"",
            std::nullopt, L"C:\\Program Files\\Contoso\\ext.dll"),
        key(L"HKLM\\SOFTWARE\\Classes\\Contoso.Document"),
        key(L"HKLM\\SOFTWARE\\Classes\\.cpho"),
        val(L"HKLM\\SOFTWARE\\Classes\\.txt", L"", L"txtfile", L"Contoso.Document"),
        key(L"HKLM\\SOFTWARE\\Classes\\*\\shellex\\ContextMenuHandlers\\ContosoMenu"),
        key(L"HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Explorer\\ShellIconOverlayIdentifiers\\ ContosoSync"),
        val(L"HKU\\S-1-5-21-9\\Software\\Microsoft\\Windows\\CurrentVersion\\Run", L"ContosoTray", std::nullopt,
            L"\"C:\\Program Files\\Contoso\\tray.exe\""),
        val(L"HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Fonts", L"Contoso Sans (TrueType)", std::nullopt,
            L"ContosoSans.ttf"),
        key(L"HKLM\\SOFTWARE\\Contoso"),  // plain vendor key: not classified
    };
    const auto out = classify_registry_changes(changes);

    const auto* u = find(out, SystemArtifactType::uninstall_entry, uninstall);
    REQUIRE(u);
    CHECK(u->op == OpType::created);
    CHECK((*u->after)["values"]["DisplayName"]["display"] == "Contoso Photo");

    const auto* path = find(out, SystemArtifactType::environment_variable, L"Machine\\Path");
    REQUIRE(path);
    CHECK(path->op == OpType::modified);
    CHECK((*path->after)["addedTokens"] == nlohmann::json::array({"C:\\Program Files\\Contoso"}));
    CHECK((*path->before)["value"] == "C:\\Windows");
    CHECK(find(out, SystemArtifactType::environment_variable, L"User(S-1-5-21-9)\\CONTOSO_HOME"));

    const auto* com = find(out, SystemArtifactType::com_class,
                           L"HKLM\\SOFTWARE\\Classes\\CLSID\\{AAAAAAAA-0000-0000-0000-000000000001}");
    REQUIRE(com);
    CHECK(com->op == OpType::created);
    CHECK((*com->after)["values"]["InprocServer32"]["display"] == "C:\\Program Files\\Contoso\\ext.dll");

    CHECK(find(out, SystemArtifactType::prog_id, L"HKLM\\SOFTWARE\\Classes\\Contoso.Document"));
    CHECK(find(out, SystemArtifactType::file_association, L"HKLM\\SOFTWARE\\Classes\\.cpho")->op == OpType::created);
    const auto* txt = find(out, SystemArtifactType::file_association, L"HKLM\\SOFTWARE\\Classes\\.txt");
    REQUIRE(txt);
    CHECK(txt->op == OpType::modified);
    CHECK((*txt->before)["values"]["(default)"]["display"] == "txtfile");
    CHECK(find(out, SystemArtifactType::shell_extension,
               L"HKLM\\SOFTWARE\\Classes\\*\\shellex\\ContextMenuHandlers\\ContosoMenu"));
    CHECK(find(out, SystemArtifactType::shell_extension,
               L"HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Explorer\\ShellIconOverlayIdentifiers\\ ContosoSync"));
    CHECK(find(out, SystemArtifactType::startup_entry,
               L"HKU\\S-1-5-21-9\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\\ContosoTray"));
    CHECK(find(out, SystemArtifactType::font,
               L"HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Fonts\\Contoso Sans (TrueType)"));
    CHECK_FALSE(find(out, SystemArtifactType::prog_id, L"HKLM\\SOFTWARE\\Contoso"));
    CHECK_FALSE(find(out, SystemArtifactType::prog_id, L"HKLM\\SOFTWARE\\Classes\\CLSID"));

    const auto entries = extract_uninstall_entries(changes);
    REQUIRE(entries.size() == 1);
    CHECK(entries[0].display_name == L"Contoso Photo");
    CHECK(entries[0].windows_installer);
    CHECK(entries[0].msi_product_code == L"{11111111-2222-3333-4444-555555555555}");
}

TEST_CASE("string value helpers", "[classifier]") {
    const auto v = make_string_value(L"abc", REG_SZ);
    CHECK(v.data.size() == 8);
    CHECK(value_as_string(v) == L"abc");
    CHECK_FALSE(value_as_string(RegistryValueData{REG_DWORD, {}}).has_value());
    RegistryValueData d{REG_DWORD, {std::byte{2}, std::byte{0}, std::byte{0}, std::byte{0}}};
    CHECK(value_as_dword(d) == 2u);
}

TEST_CASE("system snapshots diff by type and identifier", "[system]") {
    SystemSnapshot before, after;
    before.objects.push_back({SystemArtifactType::service, L"KeepSvc", {{"startType", "auto"}}});
    before.objects.push_back({SystemArtifactType::service, L"OldSvc", {{"startType", "demand"}}});
    before.objects.push_back({SystemArtifactType::scheduled_task, L"\\T", {{"enabled", true}}});
    after.objects.push_back({SystemArtifactType::service, L"keepsvc", {{"startType", "disabled"}}});
    after.objects.push_back({SystemArtifactType::service, L"ContosoSvc", {{"startType", "auto"}}});
    after.failed_types.push_back(SystemArtifactType::scheduled_task);  // collector failed after install

    const auto d = diff_system(before, after);
    REQUIRE(d.size() == 3);
    auto has = [&](std::wstring_view id, OpType op) {
        return std::any_of(d.begin(), d.end(), [&](const SystemChange& c) { return c.identifier == id && c.op == op; });
    };
    CHECK(has(L"keepsvc", OpType::modified));
    CHECK(has(L"ContosoSvc", OpType::created));
    CHECK(has(L"OldSvc", OpType::deleted));
    // Tasks are not reported as deleted just because the collector failed.
    CHECK_FALSE(has(L"\\T", OpType::deleted));
}

TEST_CASE("firewall identifiers are stable and distinguish same-named rules", "[system]") {
    nlohmann::json a = {{"name", "Contoso"}, {"direction", "in"}, {"localPorts", "8080"}, {"protocol", 6}};
    nlohmann::json b = a;
    b["localPorts"] = "8081";
    CHECK(firewall_rule_identifier(a) == firewall_rule_identifier(a));
    CHECK(firewall_rule_identifier(a) != firewall_rule_identifier(b));
    CHECK(firewall_rule_identifier(a).starts_with(L"Contoso {"));
}
