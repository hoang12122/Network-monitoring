// eye_horus --gui: the graphical interface, served to the browser of this computer.
#include "DataDirectory.h"
#include "eye_horus/AuditLog.h"
#include "eye_horus/LocalPrograms.h"
#include "eye_horus/WebConsole.h"

#include <chrono>
#include <csignal>
#include <cstddef>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <stdexcept>
#include <string>
#include <system_error>
#include <thread>

#if defined(__linux__)
#include <cstring>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>
#endif

using namespace eyehorus;
namespace {
constexpr std::uint16_t kPort = 8765;
volatile std::sig_atomic_t interrupted = 0;
extern "C" void onSignal(int) {
    interrupted = 1;
}
void help() {
    std::cout << "Eye Horus 2.0.0 RC15 - giao diện đồ họa / graphical interface\n"
                 "  eye_horus --gui [--data-dir PATH] [--port N] [--browser | --no-open]\n"
                 "  Mở một cửa sổ riêng; đóng cửa sổ là dừng, trừ khi đang chia sẻ online.\n"
                 "  Opens a window of its own; closing it stops, unless shared online.\n"
                 "  --browser   mở trong trình duyệt / open in the usual browser\n"
                 "  --no-open   chỉ in địa chỉ / print the address only\n"
                 "  --service   chạy nền dưới systemd, không in khóa / in the background, prints "
                 "no key\n"
                 "  --attach    chỉ mở phiên đang chạy / only open the one that already runs\n"
                 "  Only this computer can connect; other users need the key in the address.\n";
}
enum class Show { Window, Browser, Nothing };
// The window is a child of Eye Horus when window is given; otherwise it lives on its own.
bool openPage(const std::string& url, Show& show, ChildProcess* window) {
    if (show == Show::Window) {
        const auto command = LocalPrograms::windowCommand(url);
        if (!command.empty() && (window ? window->start(command) : LocalPrograms::launch(command)))
            return true;
        show = Show::Browser; // none of the browsers that can show a plain window
    }
    return show == Show::Browser && LocalPrograms::openBrowser(url);
}
// Address of the running interface, so that opening the program twice shows the same one.
class SessionFile {
public:
    explicit SessionFile(const std::string& dataDir)
        : path_(std::filesystem::path(dataDir) / "gui-session") {}
    ~SessionFile() {
        if (!written_)
            return;
        std::error_code ignored;
        std::filesystem::remove(path_, ignored);
    }
    SessionFile(const SessionFile&) = delete;
    SessionFile& operator=(const SessionFile&) = delete;

    // Address that opens the interface that already runs, or empty.
    std::string runningUrl() const {
        std::ifstream in(path_);
        unsigned port = 0;
        std::string key;
        if (!(in >> port >> key) || port == 0 || port > 65535 || key.size() != 32 ||
            key.find_first_not_of("0123456789abcdef") != std::string::npos)
            return {};
        const auto answer =
            HttpServer::localGet(static_cast<std::uint16_t>(port), "/api/ticket?key=" + key);
        const std::string front = "{\"ticket\":\"";
        return answer.size() == front.size() + 34 && answer.rfind(front, 0) == 0
                   ? url(port, "open", answer.substr(front.size(), 32))
                   : std::string();
    }
    void write(unsigned port, const std::string& key) {
        PrivateFile::write(path_, std::to_string(port) + ' ' + key + '\n');
        written_ = true;
    }
    static std::string url(unsigned port, const char* name, const std::string& secret) {
        return "http://127.0.0.1:" + std::to_string(port) + "/?" + name + "=" + secret;
    }

private:
    std::filesystem::path path_;
    bool written_ = false;
};
// Tells systemd that the service is ready, and later that it still answers. Without systemd
// nothing happens.
class ServiceNotice {
public:
    ServiceNotice() {
#if defined(__linux__)
        const char* path = std::getenv("NOTIFY_SOCKET");
        if (!path || (path[0] != '/' && path[0] != '@') ||
            std::strlen(path) >= sizeof(address_.sun_path))
            return;
        address_.sun_family = AF_UNIX;
        const auto length = std::strlen(path);
        std::memcpy(address_.sun_path, path, length);
        size_ = static_cast<socklen_t>(offsetof(sockaddr_un, sun_path) + length);
        if (path[0] == '@')
            address_.sun_path[0] = '\0'; // abstract socket
        socket_ = socket(AF_UNIX, SOCK_DGRAM | SOCK_CLOEXEC, 0);
        unsetenv("NOTIFY_SOCKET"); // not for the programs Eye Horus starts
#endif
    }
    ~ServiceNotice() {
#if defined(__linux__)
        if (socket_ >= 0)
            close(socket_);
#endif
    }
    ServiceNotice(const ServiceNotice&) = delete;
    ServiceNotice& operator=(const ServiceNotice&) = delete;

    void send(const std::string& state) const {
#if defined(__linux__)
        if (socket_ >= 0)
            sendto(socket_, state.data(), state.size(), MSG_NOSIGNAL,
                   reinterpret_cast<const sockaddr*>(&address_), size_);
#else
        (void)state;
#endif
    }

private:
#if defined(__linux__)
    sockaddr_un address_{};
    socklen_t size_ = 0;
    int socket_ = -1;
#endif
};
} // namespace

int eyeHorusWebMain(int argc, char** argv) {
    std::string dataDir;
    unsigned port = 0;
    Show show = Show::Window;
    bool service = false, attach = false;
    for (int i = 1; i < argc; ++i) {
        const std::string arg = argv[i];
        if (arg == "--help" || arg == "-h") {
            help();
            return 0;
        }
        if (arg == "--version" || arg == "-v") {
            std::cout << "Eye Horus 2.0.0 RC15\n";
            return 0;
        }
        if (arg == "--no-open") {
            show = Show::Nothing;
        } else if (arg == "--service") {
            service = true;
            show = Show::Nothing;
        } else if (arg == "--attach") {
            attach = true;
        } else if (arg == "--browser") {
            show = Show::Browser;
        } else if (arg == "--data-dir" && i + 1 < argc) {
            dataDir = argv[++i];
        } else if (arg == "--port" && i + 1 < argc) {
            const std::string text = argv[++i];
            if (text.empty() || text.size() > 5 ||
                text.find_first_not_of("0123456789") != std::string::npos ||
                (port = static_cast<unsigned>(std::stoul(text))) == 0 || port > 65535) {
                std::cerr << "--port needs a number from 1 to 65535\n";
                return 2;
            }
        } else {
            help();
            return 2;
        }
    }
    if (dataDir.empty())
        dataDir = DataDirectory::find(argc > 0 ? argv[0] : nullptr);
    if (!attach)
        std::filesystem::create_directories(dataDir);

    SessionFile session(dataDir);
    if (const auto running = session.runningUrl(); !running.empty()) {
        if (service) {
            std::cerr << "Another Eye Horus uses " << dataDir << std::endl;
            return 1;
        }
        std::cout << "Eye Horus đang chạy / already running:\n  " << running << std::endl;
        openPage(running, show, nullptr);
        return 0;
    }
    if (attach) {
        std::cerr << "Không có Eye Horus nào đang chạy với / no Eye Horus runs with " << dataDir
                  << "\nDịch vụ / service: sudo systemctl start eye-horus; cần sudo để mở / "
                     "opening it needs sudo\n";
        return 1;
    }
    const ServiceNotice notice;
    AuditLog::setVia("gui");
    AppController controller(dataDir);
    if (!controller.loadInitialData())
        std::cerr << "Warning: " << controller.getSnapshot().getStatusMessage() << '\n';
    TrafficRecorder traffic(dataDir);
    const auto key = WebConsole::makeKey();
    WebConsole console(controller, traffic, key);
    HttpServer server([&](const HttpRequest& request) { return console.handle(request); });
    try {
        server.start(static_cast<std::uint16_t>(port ? port : kPort));
    } catch (const std::runtime_error&) {
        if (port)
            throw;
        server.start(0); // another program uses the usual port
    }
    console.setPort(server.port());
    session.write(server.port(), key);
    std::signal(SIGINT, onSignal);
    std::signal(SIGTERM, onSignal);
    traffic.start();
    console.hub().start();
    console.setMonitoring(true, 15);

    // What a service prints is kept in the system journal, which others may read.
    if (service)
        std::cout << "Eye Horus 2.0.0 RC15, 127.0.0.1:" << server.port()
                  << "\nMở giao diện / open the interface: eye-horus --service" << std::endl;
    else
        std::cout << "Eye Horus 2.0.0 RC15\n\n  " << SessionFile::url(server.port(), "key", key)
                  << "\n\n";
    ChildProcess window;
    const auto local = [&] {
        return SessionFile::url(server.port(), "open", console.makeTicket());
    };
    bool followed = true;
    if (!service) {
        if (!openPage(local(), show, &window))
            std::cout << "Mở địa chỉ trên trong trình duyệt của máy này.\n"
                         "Open the address above in the browser of this computer.\n";
        std::cout << "Nhấn Ctrl+C để dừng. / Ctrl+C stops." << std::endl;
    }
    notice.send("READY=1");
    for (unsigned round = 0; !interrupted && !console.quitRequested(); ++round) {
        std::this_thread::sleep_for(std::chrono::milliseconds(200));
        console.saveWhenDue();
        if (round % 10 == 0)
            console.share().tend();
        // Only while pages are really served: systemd restarts a program that hangs.
        if (service && round % 100 == 0 &&
            !HttpServer::localGet(server.port(), "/logo.svg").empty())
            notice.send("WATCHDOG=1");
        if (show != Show::Window || window.running())
            continue;
        if (round < 40) {
            // Ended at once: it failed, or it handed the page to a browser that runs already
            // and that we cannot follow.
            followed = false;
        } else if (!console.opened()) {
            show = Show::Browser; // no window came up
            openPage(local(), show, nullptr);
        } else if (!console.watched(followed) && !console.share().active()) {
            break; // the window was closed
        }
    }
    notice.send("STOPPING=1");
    std::cout << "Đang lưu và dừng... / Saving and stopping..." << std::endl;
    std::this_thread::sleep_for(std::chrono::milliseconds(200)); // lets "quit" be answered
    window.stop();
    server.stop();
    console.hub().stop();
    traffic.stop();
    controller.cancelActiveOperation();
    controller.waitForBackgroundTask();
    console.save();
    return 0;
}
