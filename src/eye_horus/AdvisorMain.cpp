#include "AiAssistant.h"
#include "StorageService.h"
#include "eye_horus/AdvisorReport.h"

#include <iostream>

using namespace eyehorus;
namespace {
void help() {
    std::cout << "Eye Horus 2.0.0 RC15 - trợ lý công cụ bảo mật / security tool assistant\n"
                 "  --advisor [suggest] [data]     Gợi ý theo những gì Eye Horus đã thấy\n"
                 "  --advisor tools                Công cụ đã cài và chưa cài trên máy này\n"
                 "  --advisor explain <tool>       Công cụ dùng để làm gì, bắt đầu thế nào\n"
                 "  --advisor ask \"<câu hỏi>\" [data] Hỏi AI (tắt cho đến khi bạn đặt khóa)\n"
                 "  Thêm --en để đọc tiếng Anh / add --en for English.\n"
                 "  Không lệnh nào ở đây tự chạy công cụ / nothing here starts a tool.\n";
}
} // namespace

int eyeHorusAdvisorMain(int argc, char** argv) {
    std::vector<std::string> args(argv + 1, argv + argc);
    bool vi = true;
    if (!args.empty() && args.back() == "--en") {
        vi = false;
        args.pop_back();
    }
    const std::string mode = args.empty() ? "suggest" : args[0];
    const auto count = args.empty() ? std::size_t{1} : args.size();
    const auto observed = [&](std::size_t index) {
        const StorageService storage(count > index ? args[index] : "data");
        return advisorContext(storage.loadProbes(), storage.loadEvents());
    };
    if (mode == "suggest" && count <= 2) {
        const ToolAdvisor advisor;
        printLines(std::cout, suggestionLines(advisor, observed(1), vi));
        return 0;
    }
    if (mode == "tools" && count == 1) {
        printLines(std::cout, toolLines(ToolAdvisor(), vi));
        return 0;
    }
    if (mode == "explain" && count == 2) {
        const auto* tool = ToolAdvisor::find(args[1]);
        if (!tool) {
            std::cerr << (vi ? "Không có trong danh mục; xem --advisor tools\n"
                             : "Not in the catalogue; see --advisor tools\n");
            return 2;
        }
        printLines(std::cout, explainLines(ToolAdvisor(), *tool, vi));
        return 0;
    }
    if (mode == "ask" && (count == 2 || count == 3)) {
        std::cout << netops::AiAssistant::ask(args[1], aiContext(ToolAdvisor(), observed(2)))
                  << '\n';
        return 0;
    }
    help();
    return mode == "--help" ? 0 : 2;
}
