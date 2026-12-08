#include <catch2/catch_test_macros.hpp>

#include "unmark/track/token_list.hpp"

using namespace unmark::track;

namespace {
std::vector<std::wstring> toks(std::wstring_view v) { return split_path_list(v); }
}  // namespace

TEST_CASE("diff_tokens reports additions and removals with multiplicity", "[token_list]") {
    auto d = diff_tokens(toks(L"A;B"), toks(L"A;B;C"));
    CHECK(d.added == std::vector<std::wstring>{L"C"});
    CHECK(d.removed.empty());

    d = diff_tokens(toks(L"C;A"), toks(L"C;A;C"));
    CHECK(d.added == std::vector<std::wstring>{L"C"});

    d = diff_tokens(toks(L"A;B;C"), toks(L"A;C"));
    CHECK(d.added.empty());
    CHECK(d.removed == std::vector<std::wstring>{L"B"});

    d = diff_tokens(toks(L"A;;B"), toks(L"A;B;"));
    CHECK(d.empty());
}

TEST_CASE("token comparison ignores case, quotes, whitespace and trailing separators", "[token_list]") {
    CHECK(token_compare_key(L" \"C:\\Tools\\\" ") == L"C:\\TOOLS");
    CHECK(token_compare_key(L"c:/tools/") == L"C:\\TOOLS");
    CHECK(token_compare_key(L"C:\\") == L"C:\\");
    const auto d = diff_tokens(toks(L"C:\\Tools\\"), toks(L"c:\\tools;D:\\X"));
    CHECK(d.added == std::vector<std::wstring>{L"D:\\X"});
}

TEST_CASE("remove_tokens removes the most recent occurrence only", "[token_list]") {
    std::vector<std::wstring> not_found;
    const auto r = remove_tokens(toks(L"C;A;C"), {L"C", L"Z"}, {}, &not_found);
    CHECK(join_path_list(r) == L"C;A");
    CHECK(not_found == std::vector<std::wstring>{L"Z"});
}

TEST_CASE("revert_path_list keeps tokens the user added after the install", "[token_list]") {
    const auto r = revert_path_list(L"C:\\Windows\\system32;C:\\Windows",
                                    L"C:\\Windows\\system32;C:\\Windows;C:\\Program Files\\App\\bin",
                                    L"C:\\Windows\\system32;C:\\Windows;C:\\Program Files\\App\\bin;D:\\mytools");
    CHECK(r.changed);
    CHECK(r.value == L"C:\\Windows\\system32;C:\\Windows;D:\\mytools");
    CHECK(r.removed == std::vector<std::wstring>{L"C:\\Program Files\\App\\bin"});
    CHECK(r.not_found.empty());
}

TEST_CASE("revert_path_list never rewrites a value it does not need to change", "[token_list]") {
    const std::wstring current = L"C:\\Windows;;D:\\x;";  // odd formatting must be preserved byte-for-byte
    const auto r = revert_path_list(L"C:\\Windows", L"C:\\Windows;C:\\App", current);
    CHECK_FALSE(r.changed);
    CHECK(r.value == current);
    CHECK(r.not_found == std::vector<std::wstring>{L"C:\\App"});
}

TEST_CASE("empty fields and formatting of untouched tokens survive removal", "[token_list]") {
    const auto r = revert_path_list(L"A;;B", L"A;;B;C", L"A;;B;C;");
    CHECK(r.value == L"A;;B;");
}

TEST_CASE("environment expansion makes equivalent spellings match", "[token_list]") {
    const TokenExpander expand = [](std::wstring_view s) {
        std::wstring out(s);
        const std::wstring var = L"%SystemRoot%";
        if (const auto pos = out.find(var); pos != std::wstring::npos) {
            out.replace(pos, var.size(), L"C:\\Windows");
        }
        return out;
    };
    const auto r = revert_path_list(L"%SystemRoot%\\system32", L"%SystemRoot%\\system32;C:\\App",
                                    L"C:\\Windows\\system32;C:\\App", L';', expand);
    CHECK(r.value == L"C:\\Windows\\system32");
}

TEST_CASE("restore_tokens re-adds removed entries once", "[token_list]") {
    const auto r = restore_tokens(toks(L"A;B;"), {L"C", L"a"});
    CHECK(join_path_list(r) == L"A;B;C;");
}

TEST_CASE("PATH-like variables are an explicit allow-list", "[token_list]") {
    CHECK(is_path_list_variable(L"Path"));
    CHECK(is_path_list_variable(L"PSModulePath"));
    CHECK_FALSE(is_path_list_variable(L"CUDA_PATH"));  // single directory: restored as a scalar
    CHECK_FALSE(is_path_list_variable(L"MY_TOOL_PATH"));
    CHECK_FALSE(is_path_list_variable(L"JAVA_HOME"));
    CHECK_FALSE(is_path_list_variable(L"TEMP"));
}

TEST_CASE("an untouched value reverts to the exact Before-State", "[token_list][safety]") {
    // Installer prepended C:\Tools although it was already present further down.
    const auto r = revert_path_list(L"C:\\Windows;C:\\Tools", L"C:\\Tools;C:\\Windows;C:\\Tools",
                                    L"C:\\Tools;C:\\Windows;C:\\Tools");
    CHECK(r.changed);
    CHECK(r.value == L"C:\\Windows;C:\\Tools");
    CHECK(r.removed.size() == 1);
}

TEST_CASE("positional alignment removes the duplicate the installer added", "[token_list][safety]") {
    // Same prepend, but the user has since appended D:\x: search order must be preserved.
    const auto r = revert_path_list(L"C:\\Windows;C:\\Tools", L"C:\\Tools;C:\\Windows;C:\\Tools",
                                    L"C:\\Tools;C:\\Windows;C:\\Tools;D:\\x");
    CHECK(r.value == L"C:\\Windows;C:\\Tools;D:\\x");
}

TEST_CASE("an installer that only reorders tokens has nothing to remove", "[token_list][safety]") {
    const auto d = diff_tokens(toks(L"A;B;C"), toks(L"C;A;B"));
    CHECK(d.empty());
    const auto r = revert_path_list(L"A;B;C", L"C;A;B", L"C;A;B;D");
    CHECK_FALSE(r.changed);
    CHECK(r.value == L"C;A;B;D");
}

TEST_CASE("tokens the user re-added after the install are never removed twice", "[token_list][safety]") {
    // Installer added X; user later removed it and added it again elsewhere plus Y.
    const auto r = revert_path_list(L"A;B", L"A;B;X", L"X;A;B;Y");
    CHECK(r.value == L"A;B;Y");
    CHECK(r.removed == std::vector<std::wstring>{L"X"});
}
