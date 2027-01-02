// eye_horus --ransom: which computers of the local network show signs of ransomware.
#include "JsonReader.h"
#include "NetworkOperations.h"
#include "eye_horus/AuditLog.h"
#include "eye_horus/EvidencePackage.h"
#include "eye_horus/RansomPlan.h"
#include "eye_horus/RansomTrace.h"
#include "eye_horus/RemoteHelp.h"
#include "eye_horus/ToolAdvisor.h"

#include <csignal>
#include <cstdlib>
#include <ctime>
#include <filesystem>
#include <fstream>
#include <iostream>

#if !defined(_WIN32)
#include <termios.h>
#include <unistd.h>
#endif

using namespace eyehorus;
namespace {
std::atomic<bool> interrupted{false};
void onInterrupt(int) {
    interrupted = true;
}
class Options {
public:
    std::vector<std::string> words;
    std::string dataDir = "data", user, by, allow, memory, drive;
    unsigned seconds = 60;
    bool vi = true, good = true, yes = false;

    Options(int argc, char** argv) {
        for (int i = 1; i < argc; ++i) {
            const std::string arg = argv[i];
            if (arg == "--en") {
                vi = false;
            } else if (arg == "--data-dir" && i + 1 < argc) {
                dataDir = argv[++i];
            } else if (arg == "--user" && i + 1 < argc) {
                user = argv[++i];
            } else if (arg == "--yes") {
                yes = true;
            } else if (arg == "--allow" && i + 1 < argc) {
                allow = argv[++i];
            } else if (arg == "--memory" && i + 1 < argc) {
                memory = argv[++i];
            } else if (arg == "--memory-drive" && i + 1 < argc) {
                drive = argv[++i];
            } else if (arg == "--by" && i + 1 < argc) {
                by = argv[++i];
            } else if (arg == "--seconds" && i + 1 < argc) {
                const std::string text = argv[++i];
                good = good && !text.empty() && text.size() < 5 &&
                       text.find_first_not_of("0123456789") == std::string::npos;
                seconds = good ? static_cast<unsigned>(std::stoul(text)) : seconds;
            } else if (arg.rfind("--", 0) == 0 && arg != "--help") {
                good = false;
            } else {
                words.push_back(arg);
            }
        }
        if (words.empty())
            words.emplace_back("--help");
    }
    const char* say(const char* vietnamese, const char* english) const {
        return vi ? vietnamese : english;
    }
};
int help(const Options& o, int code) {
    (code == 0 ? std::cout : std::cerr) << o.say(
        "Truy vết ransomware (LockBit và loại khác) trong mạng nội bộ. Chỉ đọc tên file, "
        "không sửa, không chặn, không giải mã.\n"
        "Chạy từ MỘT MÁY SẠCH, sau khi đã cô lập máy bị nhiễm. Không chạy trên máy bị nhiễm: "
        "sẽ mất dấu vết.\n"
        "  --ransom scan [mạng | IP]          Tìm trên các máy, ví dụ 192.168.12.0/24. Bỏ "
        "trống: mạng đang nối\n"
        "       --user MIEN\\ten               Tài khoản đọc được thư mục chia sẻ; mật khẩu "
        "được hỏi riêng\n"
        "       --seconds <giây>              Thời gian tối đa cho mỗi máy (mặc định 60)\n"
        "  --ransom folder <thư mục | ổ đĩa>  Tìm trong bản sao ổ đĩa đã gắn chỉ đọc vào máy này\n"
        "  --ransom list                      Kết quả đã lưu\n"
        "  --ransom export <file.csv>         Xuất kết quả\n"
        "  --ransom mark <IP> [ghi chú]       Đánh dấu máy đã cô lập; truy vết sẽ không chạm vào "
        "nó\n"
        "  --ransom clear <IP>                Bỏ đánh dấu sau khi đã cài lại máy\n"
        "  --ransom signs                     Các dấu hiệu đang dùng\n"
        "  --ransom add <note|ext|file|hash|ip> <giá trị> [họ mã độc]   Thêm dấu hiệu\n"
        "  --ransom guide                     Quy trình ứng cứu: cô lập, thu chứng cứ, xác định, "
        "xử "
        "lý\n"
        "  --ransom plan <IP>                 Quy trình cho một máy, việc nào đã xong\n"
        "  --ransom done|undo <IP> <bước> [ghi chú]   Đánh dấu một bước đã làm, hoặc chưa\n"
        "  --ransom seal <IP> <bước> <file>   Niêm phong file thu được vào gói bằng chứng\n"
        "       --by <tên>                    Người làm (mặc định: tài khoản máy tính)\n"
        "Can thiệp từ xa vào một máy Windows bị nhiễm, khi không có ai tại chỗ:\n"
        "  --ransom isolate <IP> --user <quản trị>   Tường lửa máy đó chỉ còn cho máy này kết "
        "nối\n"
        "       --allow <IP,IP>               Các máy được phép thay cho máy này\n"
        "  --ransom collect <IP> --user <quản trị>   Lấy kết nối, tiến trình, registry, nhật ký "
        "và niêm phong\n"
        "       --memory <winpmem.exe> --memory-drive <D>   Chụp RAM trước, ghi vào ổ D của máy "
        "đó\n"
        "  --ransom release <IP> --user <quản trị>   Trả lại tường lửa cũ\n"
        "  --ransom identify <file | tên>     Nhận ra dòng mã độc từ ghi chú, file hay đuôi file\n"
        "  --ransom decrypt [dòng mã độc]     Công cụ giải mã miễn phí và các cách lấy lại dữ "
        "liệu\n"
        "  Thêm --data-dir <thư mục> nếu dữ liệu không nằm ở data/; --en: tiếng Anh\n"
        "  Mã thoát: 0 không thấy dấu hiệu, 1 có máy bị đánh dấu, 2 sai cú pháp, 3 lỗi\n",
        "Traces ransomware (LockBit and others) in the local network. It only reads file "
        "names; it changes, blocks and decrypts nothing.\n"
        "Run it on a CLEAN computer after the infected ones are isolated, never on an infected "
        "one: that destroys traces.\n"
        "  --ransom scan [network | address]  For example 192.168.12.0/24. Without: the "
        "connected networks\n"
        "       --user DOMAIN\\name            An account that may read the shares; the "
        "password is asked for\n"
        "       --seconds <seconds>           At most for each computer (60)\n"
        "  --ransom folder <folder | drive>   Search a copy of a disk, mounted read-only "
        "here\n"
        "  --ransom list                      The stored result\n"
        "  --ransom export <file.csv>         Write the result to a file\n"
        "  --ransom mark <address> [note]     Mark an isolated computer; a trace leaves it alone\n"
        "  --ransom clear <address>           Remove the mark after it was reinstalled\n"
        "  --ransom signs                     The signs in use\n"
        "  --ransom add <note|ext|file|hash|ip> <value> [family]   Add a sign\n"
        "  --ransom guide                     The response: isolate, collect, identify, respond\n"
        "  --ransom plan <address>            The response for one computer, and what is done\n"
        "  --ransom done|undo <address> <step> [note]   Mark a step as done, or not\n"
        "  --ransom seal <address> <step> <file>   Seal a collected file as evidence\n"
        "       --by <name>                   Who did it (default: this account)\n"
        "Help an infected Windows computer from afar, when nobody can go there:\n"
        "  --ransom isolate <address> --user <administrator>   Its firewall lets only this "
        "computer through\n"
        "       --allow <address,address>     These computers instead of this one\n"
        "  --ransom collect <address> --user <administrator>   Take connections, processes, "
        "registry and logs, and seal them\n"
        "       --memory <winpmem.exe> --memory-drive <D>   Memory first, written to drive D "
        "there\n"
        "  --ransom release <address> --user <administrator>   Put the old firewall back\n"
        "  --ransom identify <file | name>    Recognise the family from a note, file or "
        "extension\n"
        "  --ransom decrypt [family]          Free decryptors and the ways to get data back\n"
        "  Add --data-dir <folder> when the data is not in data/\n"
        "  Exit code: 0 no sign, 1 a computer is marked, 2 usage, 3 failed\n");
    return code;
}
std::string safe(const std::string& text) {
    return netops::printableText(text);
}
std::string clock(std::uint64_t seconds) {
    const auto time = static_cast<std::time_t>(seconds);
    char text[32] = "";
    if (const auto* parts = std::localtime(&time))
        std::strftime(text, sizeof text, "%d/%m/%Y %H:%M", parts);
    return text;
}
void print(const RansomHost& host, bool vi, bool details) {
    static constexpr const char* labels[][2] = {{"[CHƯA RÕ]  ", "[UNKNOWN] "},
                                                {"[KHÔNG THẤY]", "[NOT SEEN]"},
                                                {"[NGHI NGỜ] ", "[SUSPECT] "},
                                                {"[CÓ DẤU VẾT]", "[HIT]     "}};
    std::cout << labels[static_cast<std::size_t>(host.verdict)][vi ? 0 : 1] << ' '
              << (host.address.empty() ? std::string() : host.address + "  ")
              << safe(host.summary(vi)) << '\n';
    if (!details || !host.marked())
        return;
    std::size_t shown = 0;
    for (const auto& find : host.finds) {
        if (++shown > 8)
            break;
        std::cout << "      - " << safe(vi ? find.vi : find.en)
                  << (find.where.empty() ? "" : ": " + safe(find.where))
                  << (find.time ? "  (" + clock(find.time) + ")" : "") << '\n';
    }
    if (!host.complete)
        std::cout
            << (vi ? "      Chưa đọc hết trong thời gian cho phép; số liệu là tối thiểu.\n"
                   : "      Time was up before everything was read; the numbers are minimums.\n");
}
// The whole response, or the state of it for one computer.
void plan(const Options& o, const std::string& address) {
    const auto state = address.empty() ? RansomPlan::Case() : RansomPlan(o.dataDir).of(address);
    std::string phase;
    for (const auto& step : RansomPlan::steps()) {
        if (step.phase != phase) {
            phase = step.phase;
            std::cout << "\n== " << RansomPlan::phaseName(phase, o.vi) << " ==\n";
            if (phase == "respond" && !address.empty() && !RansomPlan::collected(state))
                std::cout << o.say("   Chưa thu đủ chứng cứ: chưa dọn, chưa cài lại máy này.\n",
                                   "   The evidence is not complete: do not clean or reinstall "
                                   "this computer yet.\n");
        }
        const auto done = state.done.find(step.id);
        std::cout << (address.empty()            ? " - "
                      : done == state.done.end() ? "[ ] "
                                                 : "[x] ")
                  << step.id << ": " << (o.vi ? step.vi : step.en) << ".\n";
        if (done != state.done.end()) {
            std::cout << "      " << clock(done->second.time) << "  " << safe(done->second.person)
                      << (done->second.note.empty() ? "" : ": " + safe(done->second.note)) << '\n';
            continue;
        }
        for (const auto& command : step.commands) {
            std::cout << "      " << (o.vi ? command.vi : command.en)
                      << (command.text.empty() ? "\n" : ":\n");
            if (!command.text.empty())
                std::cout << "        " << RansomPlan::fill(command.text, address) << '\n';
        }
        if (step.evidence)
            std::cout << o.say("      Niêm phong, trên máy sạch:\n", "      Seal it, on a clean "
                                                                     "computer:\n")
                      << "        eye_horus --ransom seal " << (address.empty() ? "<IP>" : address)
                      << ' ' << step.id << " <file>\n";
    }
    if (!state.package.empty())
        std::cout << o.say("\nGói bằng chứng: ", "\nEvidence package: ") << safe(state.package)
                  << '\n';
}
void printCures(const std::vector<RansomCure>& cures, bool vi, bool notes) {
    for (const auto& cure : cures) {
        std::cout << "  " << cure.family << ": " << cure.publisher << '\n';
        if (notes && !cure.vi.empty())
            std::cout << "      " << (vi ? cure.vi : cure.en) << ".\n";
        if (notes)
            std::cout << "      " << cure.source << '\n';
    }
}
int decrypt(const Options& o) {
    const bool one = o.words.size() > 1;
    std::string family;
    for (std::size_t i = 1; i < o.words.size(); ++i)
        family += (i > 1 ? " " : "") + o.words[i];
    const auto cures = one ? RansomCures::find(family) : RansomCures::all();
    if (one && cures.empty())
        std::cout << o.say("Chưa có công cụ giải mã miễn phí nào trong danh sách cho: ",
                           "No free decryptor in the list for: ")
                  << safe(family) << ".\n";
    else
        std::cout << o.say("Công cụ giải mã miễn phí:\n", "Free decryptors:\n");
    printCures(cures, o.vi, one);
    std::cout << o.say("Danh sách tính đến ", "The list is of ") << RansomCures::kAsOf
              << o.say(". Xem bản mới: ", ". Newer ones: ") << "https://www.nomoreransom.org\n";
    const auto list = [&](const char* title, const std::vector<RansomCures::Text>& texts) {
        std::cout << '\n' << title << '\n';
        int number = 0;
        for (const auto& text : texts)
            std::cout << "  " << ++number << ". " << (o.vi ? text.vi : text.en) << ".\n";
    };
    list(o.say("CÁC CÁCH LẤY LẠI DỮ LIỆU", "WAYS TO GET DATA BACK"), RansomCures::ways());
    list(o.say("TRƯỚC KHI CHẠY CÔNG CỤ GIẢI MÃ", "BEFORE RUNNING A DECRYPTOR"),
         RansomCures::care());
    return one && cures.empty() ? 1 : 0;
}
std::string password(const Options& o) {
    if (const char* given = std::getenv("EYE_HORUS_SMB_PASSWORD"))
        return given;
    std::cerr << o.say("Mật khẩu của ", "Password of ") << o.user << ": " << std::flush;
    std::string text;
#if !defined(_WIN32)
    termios before{};
    const bool terminal = isatty(STDIN_FILENO) != 0 && tcgetattr(STDIN_FILENO, &before) == 0;
    if (terminal) {
        auto hidden = before;
        hidden.c_lflag &= ~static_cast<tcflag_t>(ECHO);
        tcsetattr(STDIN_FILENO, TCSAFLUSH, &hidden);
    }
#endif
    std::getline(std::cin, text);
#if !defined(_WIN32)
    if (terminal)
        tcsetattr(STDIN_FILENO, TCSAFLUSH, &before);
#endif
    std::cerr << '\n';
    return text;
}
// The networks this computer is in, as far as they are small enough.
std::string ownNetworks() {
    std::string out;
    const auto env = netops::NetworkEnvironment::collect();
    for (const auto& item : env.interfaces()) {
        const auto& name = item.name();
        if (!ToolAdvisor::localAddress(item.ip()) || item.ip().rfind("127.", 0) == 0 ||
            item.ip().rfind("169.254.", 0) == 0 || name.rfind("docker", 0) == 0 ||
            name.rfind("br-", 0) == 0 || name.rfind("virbr", 0) == 0)
            continue;
        const auto network = item.cidr().hostCount() <= 254
                                 ? item.cidr().text()
                                 : item.ip().substr(0, item.ip().rfind('.')) + ".0/24";
        if (("," + out + ",").find("," + network + ",") == std::string::npos)
            out += (out.empty() ? "" : ",") + network;
    }
    return out;
}
int scan(const Options& o) {
    RansomHunt::Order order;
    for (std::size_t i = 1; i < o.words.size(); ++i)
        order.targets += (i > 1 ? "," : "") + o.words[i];
    if (order.targets.empty())
        order.targets = ownNetworks();
    order.seconds = o.seconds;
    if (!ShareReader::available())
        std::cerr << o.say("Chưa cài smbclient nên không đọc được thư mục chia sẻ. Trên Kali: sudo "
                           "apt install smbclient\n",
                           "smbclient is not installed, so no share can be read. On Kali: sudo apt "
                           "install smbclient\n");
    if (!o.user.empty()) {
        if (!ShareReader::takesLogin()) {
            std::cerr << o.say("Trên Windows, hãy đăng nhập trước bằng: net use \\\\<IP>\\IPC$ "
                               "/user:MIEN\\ten * rồi chạy lại không có --user.\n",
                               "On Windows, sign in first with: net use \\\\<address>\\IPC$ "
                               "/user:DOMAIN\\name * and run this again without --user.\n");
            return 2;
        }
        order.login = {o.user, password(o)};
    }
    std::cout << o.say("Truy vết ransomware trên ", "Tracing ransomware on ") << safe(order.targets)
              << o.say(". Ctrl+C để dừng.\n\n", ". Ctrl+C stops it.\n\n") << std::flush;
    RansomHunt hunt(o.dataDir);
    std::signal(SIGINT, onInterrupt);
    hunt.start(order, [&](const RansomHost& host) {
        print(host, o.vi, true);
        std::cout << std::flush;
    });
    for (const auto& address : hunt.progress().spared)
        std::cout << o.say("[BỎ QUA]    ", "[SKIPPED] ") << ' ' << address
                  << o.say("  bạn đã đánh dấu bị nhiễm, không chạm vào để giữ chứng cứ\n",
                           "  you marked it as infected; left alone to keep the evidence\n");
    while (hunt.progress().running) {
        if (interrupted)
            hunt.stop();
        std::this_thread::sleep_for(std::chrono::milliseconds(100));
    }
    hunt.wait();
    std::signal(SIGINT, SIG_DFL);
    const auto end = hunt.progress();
    if (!end.error.empty()) {
        std::cerr << o.say("Lỗi: ", "Failed: ") << end.error << '\n';
        return 3;
    }
    std::cout << '\n'
              << o.say("Có dấu vết: ", "Hit: ") << end.hit << o.say(", nghi ngờ: ", ", suspect: ")
              << end.suspect << o.say(", chưa kiểm tra được: ", ", not checked: ") << end.unchecked
              << o.say(", đã hỏi ", ", asked ") << end.done << "/" << end.total
              << o.say(" địa chỉ.\n", " addresses.\n");
    if (end.stopped)
        std::cout << o.say("Đã dừng giữa chừng.\n", "Stopped before the end.\n");
    std::cout << o.say(
        "\"Không thấy\" chỉ nói về file đã đọc được, không có nghĩa là máy sạch. Máy "
        "có file bị mã hóa trên thư mục chia sẻ có thể chỉ là nạn nhân: mã độc có "
        "thể chạy ở máy khác.\n",
        "\"Not seen\" only speaks for what was read; it does not mean clean. A "
        "computer with encrypted files on a share may only be a victim: the malware "
        "may run elsewhere.\n");
    if (end.hit || end.suspect) {
        std::cout << o.say("Việc cần làm theo thứ tự: eye_horus --ransom plan <IP>\n",
                           "What to do, in order: eye_horus --ransom plan <address>\n");
    }
    return end.hit || end.suspect ? 1 : 0;
}
int remote(const Options& o, const std::string& person) {
    RemoteHelp::Order order;
    order.action = o.words[0];
    order.address = o.words[1];
    order.person = person;
    order.allow = o.allow;
    order.memoryTool = o.memory;
    order.memoryDrive = o.drive.empty() ? '\0' : o.drive[0];
    if (order.action == "isolate" && order.allow.empty())
        order.allow = RemoteHelp::ownAddress(order.address);
    if (!o.yes) {
        if (order.action == "isolate")
            std::cerr << o.say("Máy này sẽ mất mọi kết nối mạng, trừ với: ",
                               "This computer will lose every connection except with: ")
                      << safe(order.allow) << '\n';
        std::cerr << o.say("Việc này đăng nhập và để lại dấu vết trên máy đó. Gõ lại địa chỉ IP để "
                           "đồng ý: ",
                           "This signs in and leaves traces on that computer. Type its address to "
                           "agree: ")
                  << std::flush;
        std::string answer;
        std::getline(std::cin, answer);
        if (answer != order.address) {
            std::cerr << o.say("Không làm gì.\n", "Nothing was done.\n");
            return 2;
        }
    }
    if (ShareReader::takesLogin() && !o.user.empty())
        order.login = {o.user, password(o)};
    RemoteHelp help(o.dataDir);
    help.start(order);
    std::size_t shown = 0;
    for (bool running = true; running;) {
        std::this_thread::sleep_for(std::chrono::milliseconds(100));
        const auto now = help.progress();
        running = now.running;
        for (; shown < now.lines.size(); ++shown)
            std::cout << safe(o.vi ? now.lines[shown].vi : now.lines[shown].en) << ".\n"
                      << std::flush;
    }
    return help.progress().done ? 0 : 3;
}
} // namespace

int eyeHorusRansomMain(int argc, char** argv) {
    const Options o(argc, argv);
    const auto& words = o.words;
    const auto& mode = words[0];
    const auto count = words.size();
    try {
        if (!o.good)
            return help(o, 2);
        if (mode == "--help" || mode == "help")
            return help(o, 0);
        if (mode == "scan")
            return scan(o);
        if (mode == "decrypt")
            return decrypt(o);
        const RansomStore store(o.dataDir);
        if (mode == "folder" && count == 2) {
            const auto reader = ShareReader::system();
            RansomTrace trace(RansomSigns(o.dataDir), *reader);
            AuditLog(o.dataDir).write("ransom", words[1], "started");
            std::signal(SIGINT, onInterrupt);
            const auto host = trace.folder(words[1], interrupted);
            std::signal(SIGINT, SIG_DFL);
            AuditLog(o.dataDir).write("ransom", words[1], "done",
                                      RansomStore::verdictName(host.verdict));
            print(host, o.vi, true);
            return host.marked() ? 1 : 0;
        }
        if (mode == "list" && count == 1) {
            const auto hosts = store.hosts();
            bool marked = false;
            for (const auto& host : hosts) {
                print(host, o.vi, true);
                marked = marked || host.marked();
            }
            if (hosts.empty())
                std::cout << o.say("Chưa truy vết lần nào.\n", "Nothing was traced yet.\n");
            return marked ? 1 : 0;
        }
        if (mode == "export" && count == 2) {
            const auto to = std::filesystem::u8path(words[1]);
            if (std::filesystem::exists(to)) {
                std::cerr << o.say("File này đã có: ", "This file exists: ") << words[1] << '\n';
                return 3;
            }
            std::ofstream out(to, std::ios::binary);
            out << RansomStore::csv(store.hosts());
            out.flush();
            if (!out)
                throw std::runtime_error("Cannot write " + words[1]);
            return 0;
        }
        if (mode == "mark" && (count == 2 || count == 3)) {
            store.mark(words[1], count == 3 ? words[2] : "",
                       static_cast<std::uint64_t>(std::time(nullptr)));
            AuditLog(o.dataDir).write("ransom-mark", words[1], "done", count == 3 ? words[2] : "");
            std::cout << o.say("Đã đánh dấu bị nhiễm: ", "Marked as infected: ") << words[1]
                      << '\n';
            return 0;
        }
        if (mode == "clear" && count == 2) {
            if (!store.clear(words[1])) {
                std::cerr << o.say("Máy này không có trong kết quả.\n", "Not in the result.\n");
                return 3;
            }
            AuditLog(o.dataDir).write("ransom-clear", words[1], "done");
            std::cout << o.say("Đã bỏ đánh dấu: ", "Mark removed: ") << words[1] << '\n';
            return 0;
        }
        if (mode == "signs" && count == 1) {
            const RansomSigns signs(o.dataDir);
            for (const auto& sign : signs.all())
                std::cout << sign.kind << '\t' << safe(sign.value) << '\t' << safe(sign.family)
                          << (sign.sure ? "" : o.say("\t(chỉ nghi ngờ)", "\t(suspicion only)"))
                          << (sign.own ? o.say("\t(bạn thêm)", "\t(yours)") : "") << '\n';
            return 0;
        }
        if (mode == "add" && (count == 3 || count == 4)) {
            const auto sign =
                RansomSigns::add(o.dataDir, words[1], words[2], count == 4 ? words[3] : "");
            std::cout << o.say("Đã thêm: ", "Added: ") << sign.kind << ' ' << safe(sign.value)
                      << '\n';
            return 0;
        }
        if (mode == "guide" && count == 1) {
            plan(o, {});
            return 0;
        }
        if (mode == "plan" && count == 2) {
            if (!ToolAdvisor::localAddress(words[1]))
                throw std::invalid_argument("Use a private IPv4 address");
            plan(o, words[1]);
            return 0;
        }
        const auto person = o.by.empty() ? EvidencePackage::defaultPerson() : o.by;
        if ((mode == "isolate" || mode == "release" || mode == "collect") && count == 2)
            return remote(o, person);
        if (mode == "done" && (count == 3 || count == 4)) {
            RansomPlan(o.dataDir).done(words[1], words[2], person, count == 4 ? words[3] : "");
            plan(o, words[1]);
            return 0;
        }
        if (mode == "undo" && count == 3) {
            RansomPlan(o.dataDir).undo(words[1], words[2]);
            plan(o, words[1]);
            return 0;
        }
        if (mode == "seal" && count == 4) {
            const auto sealed = RansomPlan(o.dataDir).seal(words[1], words[2], words[3], person);
            std::cout << (sealed.copied ? o.say("Đã chép vào gói: ", "Copied into the package: ")
                                        : o.say("File quá lớn nên không chép; mã băm đã ghi vào "
                                                "gói, hãy tự giữ file gốc: ",
                                                "Too large to copy; its hash is on record, keep "
                                                "the file yourself: "))
                      << safe(sealed.folder) << "\nSHA-256: " << sealed.sha256 << '\n'
                      << o.say("Dấu vân tay, hãy ghi ra nơi khác: ",
                               "Fingerprint, write it down elsewhere: ")
                      << sealed.fingerprint << '\n';
            return 0;
        }
        if (mode == "identify" && count == 2) {
            const auto found = RansomPlan::identify(RansomSigns(o.dataDir), words[1]);
            std::cout << o.say("Dòng mã độc: ", "Family: ")
                      << (found.family.empty() ? o.say("chưa rõ", "unknown") : safe(found.family))
                      << (found.family.empty() || found.sure
                              ? ""
                              : o.say(" (chưa chắc chắn)", " (not certain)"))
                      << '\n'
                      << safe(o.vi ? found.vi : found.en) << ".\n";
            for (const auto& item : found.advice)
                std::cout << " - " << (o.vi ? item.vi : item.en) << ".\n";
            if (!found.cures.empty()) {
                std::cout << o.say("Công cụ giải mã miễn phí, chỉ thử trên bản sao:\n",
                                   "Free decryptors, to be tried on copies only:\n");
                printCures(found.cures, o.vi, true);
            } else if (!found.family.empty()) {
                std::cout << o.say("Chưa có công cụ giải mã miễn phí trong danh sách.\n",
                                   "No free decryptor in the list.\n");
            }
            std::cout << o.say("Các cách khác: eye_horus --ransom decrypt\n",
                               "Other ways: eye_horus --ransom decrypt\n");
            return found.family.empty() ? 0 : 1;
        }
        return help(o, 2);
    } catch (const std::exception& e) {
        std::cerr << o.say("Không thực hiện được: ", "Failed: ") << safe(e.what()) << '\n';
        return 3;
    }
}
