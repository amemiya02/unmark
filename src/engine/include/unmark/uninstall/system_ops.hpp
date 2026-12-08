#pragma once
// Removal (and restore) of system objects: services, scheduled tasks, firewall rules,
// certificates, WMI permanent event subscriptions and fonts. Every remover has a matching
// exporter whose output is archived in the vault before removal.

#include <chrono>
#include <cstddef>
#include <span>
#include <string>
#include <vector>

#include <nlohmann/json.hpp>

#include "unmark/core/error.hpp"

namespace unmark::uninstall {

// ---- services ------------------------------------------------------------------------------
// Configuration plus the service's DACL (SDDL), required privileges, SID type and failure
// actions.
[[nodiscard]] Result<nlohmann::json> export_service(const std::wstring& name);
// Stops dependents first, then the service. Missing or already stopped services succeed.
[[nodiscard]] Status stop_service(const std::wstring& name, std::chrono::milliseconds timeout);
[[nodiscard]] Status delete_service(const std::wstring& name);
// Recreates an exported service under its ARCHIVED account (never broadened to LocalSystem).
// An account that needs a password (which is not archived) is restored disabled; when the
// account no longer exists the restore fails.
[[nodiscard]] Status recreate_service(const std::wstring& name, const nlohmann::json& config);
[[nodiscard]] bool service_exists(const std::wstring& name);

// ---- scheduled tasks ----------------------------------------------------------------------
[[nodiscard]] Result<std::wstring> export_task_xml(const std::wstring& task_path);
[[nodiscard]] Status delete_task(const std::wstring& task_path);
[[nodiscard]] Status register_task_xml(const std::wstring& task_path, const std::wstring& xml);

// ---- firewall ------------------------------------------------------------------------------
// `identifier` as produced by the firewall collector ("name {hash}" with optional " #n").
[[nodiscard]] Status delete_firewall_rule(const std::wstring& identifier);
// Live state of the rule `identifier` names, including every scoping field
// add_firewall_rule() restores (profiles, interfaces, addresses, ports, protocol, ICMP,
// application, service, edge traversal, grouping, description, enabled). not_found if gone.
[[nodiscard]] Result<nlohmann::json> export_firewall_rule(const std::wstring& identifier);
// Fails without adding anything when a scoping field cannot be applied (a rule broader than
// the archived one is never created).
[[nodiscard]] Status add_firewall_rule(const nlohmann::json& state);

// ---- certificates --------------------------------------------------------------------------
// `identifier`: "LocalMachine\<store>\<sha1>" or "User(<sid>)\<store>\<sha1>".
// Exports a serialized store element: the certificate WITH its properties (EKU restrictions,
// friendly name, ...), so a restore does not widen what the certificate is trusted for.
[[nodiscard]] Result<std::vector<std::byte>> export_certificate(const std::wstring& identifier);
[[nodiscard]] Status delete_certificate(const std::wstring& identifier);
// Accepts a serialized element (or a plain DER certificate from older archives); refuses
// data whose SHA-1 thumbprint is not the identifier's.
[[nodiscard]] Status add_certificate(const std::wstring& identifier, std::span<const std::byte> data);

// ---- WMI (root\subscription) ----------------------------------------------------------------
[[nodiscard]] Result<std::wstring> export_wmi_object(const std::wstring& relpath);
[[nodiscard]] Status delete_wmi_object(const std::wstring& relpath);
[[nodiscard]] Status compile_wmi_mof(const std::wstring& mof);

// ---- fonts ----------------------------------------------------------------------------------
// Unloads the font resource from the session and notifies applications (WM_FONTCHANGE).
[[nodiscard]] Status unregister_font(const std::wstring& font_file);

}  // namespace unmark::uninstall
