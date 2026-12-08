#include <catch2/catch_test_macros.hpp>

#include <fstream>
#include <sstream>

#include <spdlog/sinks/ostream_sink.h>

#include "test_support.hpp"
#include "unmark/diag/logging.hpp"

using namespace unmark;

namespace {
std::vector<nlohmann::json> lines_of(const std::string& text) {
    std::vector<nlohmann::json> out;
    std::istringstream in(text);
    std::string line;
    while (std::getline(in, line)) {
        auto j = nlohmann::json::parse(line, nullptr, false);
        REQUIRE_FALSE(j.is_discarded());
        out.push_back(std::move(j));
    }
    return out;
}
}  // namespace

TEST_CASE("the JSON formatter emits one valid object per line", "[logging]") {
    std::ostringstream os;
    auto sink = std::make_shared<spdlog::sinks::ostream_sink_mt>(os);
    sink->set_formatter(diag::make_json_formatter());
    spdlog::logger log("test", sink);
    log.set_level(spdlog::level::trace);

    log.info("quote \" backslash \\ newline \n tab \t ctrl \x01 bad \xFF ok");
    diag::log_event(log, spdlog::level::warn, "session.begin", {{"sessionId", 5}, {"path", "C:\\x"}});
    log.debug("plain");
    log.flush();

    const auto lines = lines_of(os.str());
    REQUIRE(lines.size() == 3);
    CHECK(lines[0]["level"] == "info");
    CHECK(lines[0]["logger"] == "test");
    CHECK(lines[0]["msg"] == "quote \" backslash \\ newline \n tab \t ctrl \x01 bad \xEF\xBF\xBD ok");
    CHECK(lines[0]["pid"].is_number_integer());
    CHECK(lines[0]["ts"].get<std::string>().ends_with("Z"));

    CHECK(lines[1]["level"] == "warning");
    CHECK(lines[1]["event"] == "session.begin");
    CHECK(lines[1]["data"]["sessionId"] == 5);
    CHECK_FALSE(lines[1].contains("msg"));
    CHECK(lines[2]["msg"] == "plain");
}

TEST_CASE("init_logging writes rotating JSON files", "[logging]") {
    test::TempDir dir;
    diag::LogConfig cfg;
    cfg.directory = dir.path() / L"logs";
    cfg.file_stem = "unit";
    REQUIRE(diag::init_logging(cfg));
    auto log = diag::logger("ipc");
    log->info("hello from {}", "test");
    diag::log_event(*log, spdlog::level::info, "x.y", {{"k", 1}});
    log->flush();
    spdlog::default_logger()->flush();
    diag::shutdown_logging();

    std::ifstream in(cfg.directory / L"unit.log");
    REQUIRE(in.good());
    std::stringstream ss;
    ss << in.rdbuf();
    const auto lines = lines_of(ss.str());
    REQUIRE(lines.size() == 2);
    CHECK(lines[0]["logger"] == "ipc");
    CHECK(lines[0]["msg"] == "hello from test");
    CHECK(lines[1]["data"]["k"] == 1);
}
