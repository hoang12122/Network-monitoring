#include "eye_horus/EvidencePackage.h"

#include "JsonReader.h"
#include "NetworkDevice.h"
#include "eye_horus/Json.h"
#include "eye_horus/Sha256.h"

#include <algorithm>
#include <array>
#include <charconv>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <ctime>
#include <fstream>
#include <iterator>
#include <set>
#include <sys/stat.h>
#if defined(__linux__)
#include <sys/timex.h>
#endif
#ifndef _WIN32
#include <pwd.h>
#include <unistd.h>
#endif

namespace fs = std::filesystem;
namespace eyehorus {
namespace {
constexpr const char* kLog = "custody.jsonl";
constexpr const char* kSums = "SHA256SUMS";
constexpr const char* kItems = "items";
constexpr const char* kLock = ".lock";
constexpr const char* kTool = "Eye Horus 2.0.0 RC15";
const std::string kStart(64, '0'); // what the first line names as the line before

std::string utcText(std::time_t seconds, int milliseconds) {
    std::tm utc{};
#ifdef _WIN32
    gmtime_s(&utc, &seconds);
#else
    gmtime_r(&seconds, &utc);
#endif
    std::array<char, 32> text{};
    std::strftime(text.data(), text.size(), "%Y-%m-%dT%H:%M:%S", &utc);
    std::string out(text.data());
    if (milliseconds >= 0)
        out += "." + std::to_string(1000 + milliseconds).substr(1);
    return out + "Z";
}
std::string environment(const char* name) {
#ifdef _WIN32
#pragma warning(suppress : 4996)
#endif
    const char* value = std::getenv(name);
    return value ? value : "";
}
std::string accountName() {
#ifdef _WIN32
    return environment("USERNAME");
#else
    const auto* entry = getpwuid(geteuid());
    return entry ? entry->pw_name : std::to_string(geteuid());
#endif
}
std::string behindSudo() {
#ifdef _WIN32
    return {};
#else
    return geteuid() == 0 ? environment("SUDO_USER") : std::string();
#endif
}
std::string hostName() {
#ifdef _WIN32
    return environment("COMPUTERNAME");
#else
    std::array<char, 256> name{};
    return gethostname(name.data(), name.size() - 1) == 0 ? name.data() : "";
#endif
}
// When the original was last written, as the file system says. Empty when it does not say.
std::string modifiedTime(const fs::path& file) {
#ifdef _WIN32
    struct _stat64 info {};
    if (_wstat64(file.c_str(), &info) != 0)
        return {};
#else
    struct stat info {};
    if (stat(file.c_str(), &info) != 0)
        return {};
#endif
    return utcText(info.st_mtime, -1);
}
std::string trimmed(const std::string& text) {
    const auto first = text.find_first_not_of(" \t\r\n");
    return first == std::string::npos
               ? std::string()
               : text.substr(first, text.find_last_not_of(" \t\r\n") - first + 1);
}
std::string personName(const std::string& text) {
    const auto name = trimmed(text);
    if (name.empty() || name.size() > 120 || netops::printableText(name) != name)
        throw EvidenceError("Hãy ghi tên người thực hiện (tối đa 120 ký tự, một dòng)",
                            "Give the name of the person (one line, at most 120 characters)");
    return name;
}
std::string noteText(const std::string& text, bool needed) {
    const auto note = trimmed(text);
    if ((needed && note.empty()) || note.size() > 2000)
        throw EvidenceError("Hãy viết ghi chú (tối đa 2000 ký tự)",
                            "Write a note (at most 2000 characters)");
    return note;
}
// "001-capture.pcap": safe on every system and in a shell.
bool safeName(const std::string& name) {
    return !name.empty() && name.size() <= 80 && name[0] != '.' && name[0] != '-' &&
           name.find_first_not_of("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
                                  "0123456789._-") == std::string::npos;
}
bool itemPath(const std::string& path) {
    const std::string front = std::string(kItems) + "/";
    return path.compare(0, front.size(), front) == 0 && safeName(path.substr(front.size()));
}
std::string itemName(std::size_t number, const std::string& original) {
    auto digits = std::to_string(number);
    digits.insert(0, digits.size() < 3 ? 3 - digits.size() : 0, '0');
    std::string name;
    for (const char c : original)
        name += safeName(std::string("a") + c) ? c : '_';
    if (name.size() > 60) // the end holds the kind of file
        name.erase(0, name.size() - 60);
    return std::string(kItems) + "/" + digits + "-" + name;
}
class Digest {
public:
    std::string sha256;
    std::uint64_t size = 0;
};
// Hashes a file and, when `copy` is given, writes the same bytes there.
Digest digest(const fs::path& file, std::ofstream* copy = nullptr) {
    std::ifstream in(file, std::ios::binary);
    if (!in)
        throw EvidenceError("Không đọc được file: " + file.u8string(),
                            "Cannot read the file: " + file.u8string());
    Sha256 hash;
    Digest out;
    std::vector<char> buffer(std::size_t{1} << 18U);
    while (in) {
        in.read(buffer.data(), static_cast<std::streamsize>(buffer.size()));
        const auto got = in.gcount();
        hash.update(buffer.data(), static_cast<std::size_t>(got));
        out.size += static_cast<std::uint64_t>(got);
        if (copy)
            copy->write(buffer.data(), got);
    }
    if (in.bad())
        throw EvidenceError("Đọc file bị lỗi giữa chừng: " + file.u8string(),
                            "Reading the file failed half way: " + file.u8string());
    out.sha256 = hash.finish();
    return out;
}
std::string wholeFile(const fs::path& file) {
    std::ifstream in(file, std::ios::binary);
    return {std::istreambuf_iterator<char>(in), std::istreambuf_iterator<char>()};
}
bool plainFile(const fs::path& file) {
    std::error_code ec;
    return fs::is_regular_file(fs::symlink_status(file, ec));
}
bool isHash(const std::string& text) {
    return text.size() == 64 && text.find_first_not_of("0123456789abcdef") == std::string::npos;
}
std::uint64_t number(const netops::JsonValue& line, const std::string& name) {
    std::uint64_t value = 0;
    if (const auto* field = line.field(name))
        std::from_chars(field->text.data(), field->text.data() + field->text.size(), value);
    return value;
}
std::string lineOf(const CustodyStep& step) {
    Json json;
    json.open('{').field("step", step.number).field("time", step.time).field("clock", step.clock);
    json.field("action", step.action).field("person", step.person).field("account", step.account);
    json.field("host", step.host).field("tool", step.tool);
    if (!step.item.empty())
        json.field("item", step.item).field("size", step.size).field("sha256", step.sha256);
    const auto some = [&](const char* name, const std::string& value) {
        if (!value.empty())
            json.field(name, value);
    };
    some("from", step.from);
    some("modified", step.modified);
    some("to", step.to);
    some("note", step.note);
    return json.field("prev", step.previous).close('}').text() + "\n";
}
CustodyStep stepOf(const std::string& line) {
    const auto json = netops::JsonValue::parse(line, kLog);
    CustodyStep step;
    step.number = number(json, "step");
    step.size = number(json, "size");
    step.time = json.string("time");
    step.clock = json.string("clock");
    step.action = json.string("action");
    step.person = json.string("person");
    step.account = json.string("account");
    step.host = json.string("host");
    step.tool = json.string("tool");
    step.item = json.string("item");
    step.sha256 = json.string("sha256");
    step.from = json.string("from");
    step.modified = json.string("modified");
    step.to = json.string("to");
    step.note = json.string("note");
    step.previous = json.string("prev");
    return step;
}
std::string sumsOf(const std::vector<CustodyStep>& steps, const std::string& log) {
    std::string out;
    for (const auto& step : steps)
        if (!step.item.empty())
            out += step.sha256 + "  " + step.item + "\n";
    return out + Sha256::hex(log) + "  " + kLog + "\n";
}
// Two programs that add a line at the same moment would break the chain.
class Lock {
public:
    explicit Lock(const fs::path& folder) : path_(folder / kLock) {
        std::error_code ec;
        if (!fs::create_directory(path_, ec))
            throw EvidenceError(
                "Gói đang được chương trình khác ghi, hoặc không có quyền ghi. Nếu chắc chắn không "
                "còn chương trình nào, hãy xóa thư mục .lock trong gói",
                "Another program is writing to this package, or it cannot be written. If no "
                "program is, remove the .lock folder in it");
    }
    ~Lock() {
        std::error_code ec;
        fs::remove_all(path_, ec);
    }
    Lock(const Lock&) = delete;
    Lock& operator=(const Lock&) = delete;

private:
    fs::path path_;
};
class TarWriter {
public:
    explicit TarWriter(const fs::path& file) : out_(file, std::ios::binary) {}
    void add(const std::string& name, const fs::path& file) {
        std::error_code ec;
        const std::uint64_t size = fs::file_size(file, ec);
        if (ec || size >= (std::uint64_t{1} << 33U) || name.size() >= 100)
            throw EvidenceError("File quá lớn hoặc không đọc được: " + name,
                                "The file is too large or cannot be read: " + name);
        std::string head(512, '\0');
        const auto put = [&](std::size_t at, const std::string& text) {
            head.replace(at, text.size(), text);
        };
        const auto octal = [&](std::size_t at, std::size_t digits, std::uint64_t value) {
            std::string text(digits, '0');
            for (auto i = digits; i > 0 && value > 0; value >>= 3U)
                text[--i] = static_cast<char>('0' + static_cast<char>(value & 7U));
            put(at, text);
        };
        put(0, name);
        octal(100, 7, 0644);
        octal(108, 7, 0);
        octal(116, 7, 0);
        octal(124, 11, size);
        octal(136, 11, static_cast<std::uint64_t>(std::time(nullptr)));
        put(148, std::string(8, ' '));
        put(156, "0");
        put(257, std::string("ustar\0", 6) + "00");
        unsigned sum = 0;
        for (const char c : head)
            sum += static_cast<unsigned char>(c);
        octal(148, 6, sum);
        head[154] = '\0';
        write(head);
        std::ifstream in(file, std::ios::binary);
        std::string part(std::size_t{1} << 18U, '\0');
        std::uint64_t done = 0;
        while (in) {
            in.read(part.data(), static_cast<std::streamsize>(part.size()));
            write(part.substr(0, static_cast<std::size_t>(in.gcount())));
            done += static_cast<std::uint64_t>(in.gcount());
        }
        if (done != size)
            throw EvidenceError("File thay đổi khi đang đóng gói: " + name,
                                "The file changed while it was packed: " + name);
        write(std::string((512 - size % 512) % 512, '\0'));
    }
    std::string finish() {
        write(std::string(1024, '\0'));
        out_.close();
        if (!out_)
            throw EvidenceError("Không ghi được file .tar (hết chỗ trống?)",
                                "Cannot write the .tar file (disk full?)");
        return hash_.finish();
    }

private:
    void write(const std::string& bytes) {
        hash_.update(bytes.data(), bytes.size());
        out_.write(bytes.data(), static_cast<std::streamsize>(bytes.size()));
    }
    std::ofstream out_;
    Sha256 hash_;
};
// Travels with the evidence, so that somebody without Eye Horus can check it.
const char* const kGuide =
    R"(CÁCH KIỂM TRA GÓI BẰNG CHỨNG NÀY / HOW TO CHECK THIS EVIDENCE PACKAGE

Không cần Eye Horus. Mở terminal trong thư mục chứa file custody.jsonl.
Eye Horus is not needed. Open a terminal in the folder that holds custody.jsonl.

1. Từng file còn nguyên không / is every file unchanged
   Linux:   sha256sum -c SHA256SUMS
   macOS:   shasum -a 256 -c SHA256SUMS
   Windows: Get-FileHash items\* ; Get-FileHash custody.jsonl   (so với / compare with SHA256SUMS)

2. Nhật ký bàn giao có đứt quãng không / is the custody log unbroken
   Mỗi dòng của custody.jsonl có "prev" là SHA-256 của nguyên dòng trước (tính cả ký tự xuống dòng).
   Each line has "prev", the SHA-256 of the whole line before it (with its line feed).
   Linux:
     p=$(printf '0%.0s' $(seq 64)); n=0
     while IFS= read -r l; do n=$((n+1))
       case "$l" in *"\"prev\":\"$p\"}") ;; *) echo "SAI / BROKEN: $n";; esac
       p=$(printf '%s\n' "$l" | sha256sum | cut -c1-64); done < custody.jsonl
     echo "$n dong / lines, van tay / fingerprint: $p"

3. So dấu vân tay / compare the fingerprint
   Dấu vân tay của gói là SHA-256 của dòng cuối: tail -n 1 custody.jsonl | sha256sum
   So nó với dấu vân tay đã được ghi lại Ở NƠI KHÁC (biên bản, email, tin nhắn). Nếu chỉ làm bước 1
   và 2, người sửa lại toàn bộ gói rồi tính lại mọi hash sẽ không bị phát hiện.
   Gói được thêm bước sau đó thì dấu vân tay cũ là của dòng N: sed -n Np custody.jsonl | sha256sum
   Compare it with the fingerprint that was written down ELSEWHERE. Steps 1 and 2 alone do not show
   that somebody rewrote the whole package and worked out every hash again.

Với Eye Horus / with Eye Horus:
   eye_horus --evidence verify <thư mục / folder> --fingerprint <dấu vân tay>

Mọi mốc thời gian là UTC (giờ Việt Nam = UTC + 7). "clock" cho biết hệ điều hành có báo đồng hồ đã
đồng bộ hay không. Tên người ("person") do người dùng khai; "account" là tài khoản máy tính.
All times are UTC. "clock" is what the system said about its clock. "person" is what the user
entered; "account" is the computer account.
)";
} // namespace

EvidenceClock EvidenceClock::now() {
    const auto since = std::chrono::system_clock::now().time_since_epoch();
    const auto all = std::chrono::duration_cast<std::chrono::milliseconds>(since).count();
    EvidenceClock out;
    out.utc = utcText(static_cast<std::time_t>(all / 1000), static_cast<int>(all % 1000));
    out.status = "unknown";
#if defined(__linux__)
    timex state{}; // modes = 0 only reads
    const int answer = adjtimex(&state);
    if (answer >= 0)
        out.status = answer == TIME_ERROR || (state.status & STA_UNSYNC) != 0 ? "not synchronised"
                                                                              : "synchronised";
#endif
    return out;
}

EvidencePackage::EvidencePackage(fs::path folder) : folder_(std::move(folder)) {
    if (!folder_.has_filename())
        folder_ = folder_.parent_path();
    if (folder_ == "." || folder_ == "..")
        folder_ = fs::canonical(folder_);
    if (!plainFile(folder_ / kLog))
        throw EvidenceError("Không có gói bằng chứng ở " + folder_.u8string(),
                            "There is no evidence package at " + folder_.u8string());
}
fs::path EvidencePackage::root(const fs::path& dataDir) {
    return dataDir / "evidence";
}
bool EvidencePackage::validId(const std::string& id) {
    return id.compare(0, 3, "EH-") == 0 && safeName(id);
}
std::string EvidencePackage::defaultPerson() {
    for (const auto& name : {environment("EYE_HORUS_OPERATOR"), behindSudo(), accountName()})
        if (!trimmed(name).empty())
            return trimmed(name);
    return "unknown";
}
std::vector<fs::path> EvidencePackage::records(const fs::path& dataDir) {
    std::vector<fs::path> out;
    for (const char* name : {"devices.csv", "probes.csv", "events.csv", "events.jsonl",
                             "baseline.jsonl", "cases.json", "asm.db", "asm.json", "audit.jsonl",
                             "ransomware.json", "ransomware-ioc.txt", "ransomware-plan.json"})
        if (plainFile(dataDir / name))
            out.push_back(dataDir / name);
    return out;
}
std::vector<std::string> EvidencePackage::list(const fs::path& root) {
    std::vector<std::string> out;
    std::error_code ec;
    for (fs::directory_iterator it(root, ec), end; !ec && it != end; it.increment(ec)) {
        const auto name = it->path().filename().u8string();
        if (validId(name) && plainFile(it->path() / kLog))
            out.push_back(name);
    }
    std::sort(out.rbegin(), out.rend());
    return out;
}

// --- Checking ---

EvidenceCheck EvidencePackage::verify(const std::string& fingerprint) const {
    EvidenceCheck out;
    const auto problem = [&](std::string vi, std::string en) {
        out.problems.push_back({std::move(vi), std::move(en)});
    };
    const auto log = wholeFile(folder_ / kLog);
    if (log.empty() || log.back() != '\n')
        problem("Nhật ký bàn giao trống hoặc bị cắt ở dòng cuối",
                "The custody log is empty or its last line is cut off");
    std::set<std::string> known;
    std::string previous = kStart, lastTime;
    unsigned looseClock = 0;
    for (std::size_t at = 0; at < log.size();) {
        const auto end = std::min(log.find('\n', at), log.size() - 1);
        const auto line = log.substr(at, end - at + 1);
        at = end + 1;
        const auto place = std::to_string(out.steps.size() + 1);
        CustodyStep step;
        try {
            step = stepOf(line);
        } catch (const std::exception&) {
            problem("Dòng " + place + " của nhật ký không đọc được",
                    "Line " + place + " of the log cannot be read");
        }
        step.fingerprint = Sha256::hex(line);
        if (step.previous != previous)
            problem("Chuỗi bị đứt trước bước " + place +
                        ": một bước trước đó đã bị sửa, xóa hoặc chèn thêm",
                    "The chain is broken before step " + place +
                        ": an earlier step was changed, removed or added");
        if (step.number != out.steps.size() + 1)
            problem("Bước " + place + " mang số thứ tự sai", "Step " + place + " is misnumbered");
        previous = step.fingerprint;

        // Who holds the evidence.
        static const std::set<std::string> actions{"open",     "collect", "note",
                                                   "handover", "receive", "export"};
        const bool first = out.steps.empty();
        if (!actions.count(step.action) || first != (step.action == "open") || step.time.empty())
            problem("Bước " + place + " không hợp lệ", "Step " + place + " is not valid");
        if (first)
            out.holder = step.person;
        const bool receiving = step.action == "receive";
        if (receiving
                ? out.awaiting.empty() || step.person != out.awaiting
                : step.person != out.holder || (!out.awaiting.empty() && step.action != "export"))
            problem("Bước " + place + " do người không giữ bằng chứng lúc đó thực hiện",
                    "Step " + place + " was done by somebody who did not hold the evidence");
        if (receiving) {
            out.holder = step.person;
            out.awaiting.clear();
        } else if (step.action == "handover") {
            out.awaiting = step.to;
        }

        // When. ISO times of one length compare as text.
        if (step.time < lastTime)
            out.warnings.push_back(
                {"Đồng hồ chạy lùi ở bước " + place, "The clock went backwards at step " + place});
        lastTime = step.time;
        if (step.clock != "synchronised")
            ++looseClock;

        if (!step.item.empty() || step.action == "collect") {
            if (!itemPath(step.item) || !isHash(step.sha256) || !known.insert(step.item).second) {
                problem("Bước " + place + " ghi một file không hợp lệ",
                        "Step " + place + " names a file that is not valid");
            } else if (!plainFile(folder_ / fs::u8path(step.item))) {
                problem("Thiếu file " + step.item, "Missing file " + step.item);
            } else {
                try {
                    const auto found = digest(folder_ / fs::u8path(step.item));
                    if (found.sha256 != step.sha256 || found.size != step.size)
                        problem("File đã bị sửa: " + step.item,
                                "The file was changed: " + step.item);
                } catch (const EvidenceError& e) {
                    problem(e.vi(), e.what());
                }
            }
        }
        if (step.fingerprint == fingerprint)
            out.matchedStep = out.steps.size() + 1;
        out.steps.push_back(std::move(step));
    }

    std::error_code ec;
    for (fs::recursive_directory_iterator it(folder_, ec), end; !ec && it != end;
         it.increment(ec)) {
        const auto name = it->path().lexically_relative(folder_).generic_u8string();
        if (name == kItems || name == kLog || name == kSums || name == kLock ||
            name == std::string(kLock) + "/sums" || known.count(name))
            continue;
        problem("Có file lạ không nằm trong nhật ký: " + name,
                "There is a file that the log does not name: " + name);
    }
    if (ec)
        problem("Không đọc hết được thư mục của gói", "The package folder cannot be read fully");
    if (wholeFile(folder_ / kSums) != sumsOf(out.steps, log))
        problem("SHA256SUMS không khớp với nhật ký bàn giao",
                "SHA256SUMS does not match the custody log");
    if (!fingerprint.empty() && out.matchedStep == 0)
        problem("Dấu vân tay bạn đưa không khớp bước nào: gói đã bị viết lại, hoặc đây là gói khác",
                "The given fingerprint belongs to no step: the package was rewritten, or this is "
                "another package");
    if (looseClock > 0)
        out.warnings.push_back(
            {std::to_string(looseClock) + " trong " + std::to_string(out.steps.size()) +
                 " bước được ghi khi chưa xác nhận được đồng hồ máy đã đồng bộ",
             std::to_string(looseClock) + " of " + std::to_string(out.steps.size()) +
                 " steps were written while the clock was not known to be synchronised"});
    return out;
}

// --- Changing ---

EvidenceCheck EvidencePackage::ready(const std::string& action, const std::string& person) const {
    auto check = verify();
    if (!check.intact())
        throw EvidenceError(
            "Gói không còn nguyên vẹn nên không ghi thêm. " + check.problems.front().vi,
            "The package is not intact, so nothing was added. " + check.problems.front().en);
    const bool receiving = action == "receive";
    if (receiving && check.awaiting.empty())
        throw EvidenceError("Gói này không chờ ai nhận", "This package waits for nobody");
    if (!receiving && !check.awaiting.empty() && action != "export")
        throw EvidenceError("Gói đã bàn giao, đang chờ người này xác nhận nhận: " + check.awaiting,
                            "The package was handed over and waits for: " + check.awaiting);
    const auto& expected = receiving ? check.awaiting : check.holder;
    if (person != expected)
        throw EvidenceError("Người đang giữ hoặc được giao gói là: " + expected +
                                ". Hãy dùng đúng tên đó, hoặc bàn giao trước",
                            "The package belongs to: " + expected +
                                ". Use that name, or hand it over first");
    return check;
}
CustodyStep EvidencePackage::append(CustodyStep step, const EvidenceCheck& before) {
    const auto clock = EvidenceClock::now();
    step.number = before.steps.size() + 1;
    step.time = clock.utc;
    step.clock = clock.status;
    const auto sudo = behindSudo();
    step.account = accountName() + (sudo.empty() ? "" : " (sudo: " + sudo + ")");
    step.host = hostName();
    step.tool = kTool;
    step.previous = before.steps.empty() ? kStart : before.fingerprint();
    const auto line = lineOf(step);
    step = stepOf(line); // as a reader will see it
    step.fingerprint = Sha256::hex(line);
    {
        std::ofstream out(folder_ / kLog, std::ios::binary | std::ios::app);
        out << line;
        out.flush();
        if (!out)
            throw EvidenceError("Không ghi được nhật ký bàn giao",
                                "The custody log cannot be written");
    }
    auto steps = before.steps;
    steps.push_back(step);
    const auto fresh = folder_ / (std::string(kLock) + "/sums");
    std::error_code ec;
    {
        std::ofstream out(fresh, std::ios::binary);
        out << sumsOf(steps, wholeFile(folder_ / kLog));
    }
    fs::rename(fresh, folder_ / kSums, ec);
    if (ec)
        throw EvidenceError("Không ghi được SHA256SUMS", "SHA256SUMS cannot be written");
    return step;
}
CustodyStep EvidencePackage::addFile(const fs::path& source, CustodyStep step,
                                     const EvidenceCheck& before) {
    std::error_code ec;
    if (!fs::is_regular_file(source, ec))
        throw EvidenceError("Không có file này: " + source.u8string(),
                            "There is no such file: " + source.u8string());
    const auto items = std::count_if(before.steps.begin(), before.steps.end(),
                                     [](const CustodyStep& one) { return !one.item.empty(); });
    step.item = itemName(static_cast<std::size_t>(items) + 1, source.filename().u8string());
    step.from = fs::absolute(source, ec).u8string();
    step.modified = modifiedTime(source);
    const auto target = folder_ / fs::u8path(step.item);
    try {
        Digest original;
        {
            std::ofstream copy(target, std::ios::binary);
            original = digest(source, &copy);
            copy.close();
            if (!copy)
                throw EvidenceError("Không chép được file vào gói (hết chỗ trống?)",
                                    "The file cannot be copied into the package (disk full?)");
        }
        // Read both again: the copy is right, and nobody wrote to the original meanwhile.
        if (digest(target).sha256 != original.sha256 || digest(source).sha256 != original.sha256)
            throw EvidenceError("File đang được ghi; hãy dừng chương trình ghi nó rồi thử lại: " +
                                    source.u8string(),
                                "The file is being written; stop that program and try again: " +
                                    source.u8string());
        step.sha256 = original.sha256;
        step.size = original.size;
        fs::permissions(target, fs::perms::owner_read, ec);
        return append(std::move(step), before);
    } catch (...) {
        fs::permissions(target, fs::perms::owner_read | fs::perms::owner_write, ec);
        fs::remove(target, ec);
        throw;
    }
}
CustodyStep EvidencePackage::addText(const Text& text, CustodyStep step,
                                     const EvidenceCheck& before) {
    const auto items = std::count_if(before.steps.begin(), before.steps.end(),
                                     [](const CustodyStep& one) { return !one.item.empty(); });
    step.item = itemName(static_cast<std::size_t>(items) + 1, text.name);
    step.from = kTool;
    step.sha256 = Sha256::hex(text.content);
    step.size = text.content.size();
    const auto target = folder_ / fs::u8path(step.item);
    {
        std::ofstream out(target, std::ios::binary);
        out << text.content;
        out.close();
        if (!out)
            throw EvidenceError("Không ghi được file vào gói", "Cannot write into the package");
    }
    std::error_code ec;
    fs::permissions(target, fs::perms::owner_read, ec);
    return append(std::move(step), before);
}
EvidencePackage EvidencePackage::create(const fs::path& root, const std::string& subject,
                                        const std::string& person, const std::vector<Text>& texts,
                                        const std::vector<fs::path>& files) {
    if (!NetworkDevice::isValidIPv4(subject))
        throw EvidenceError("Hãy nhập một địa chỉ IPv4", "Give an IPv4 address");
    CustodyStep step;
    step.person = personName(person);
    auto stamp = EvidenceClock::now().utc.substr(0, 19);
    stamp.erase(
        std::remove_if(stamp.begin(), stamp.end(), [](char c) { return c == '-' || c == ':'; }),
        stamp.end());
    fs::create_directories(root);
    std::error_code ec;
    fs::path folder;
    for (unsigned i = 1; i < 100 && folder.empty(); ++i) {
        const auto path = root / ("EH-" + stamp + "Z-" + subject +
                                  (i > 1 ? "-" + std::to_string(i) : std::string()));
        if (fs::create_directory(path, ec))
            folder = path;
    }
    if (folder.empty())
        throw EvidenceError("Không tạo được thư mục trong " + root.u8string(),
                            "Cannot create a folder in " + root.u8string());
    try {
        fs::permissions(folder, fs::perms::owner_all, ec);
        fs::create_directory(folder / kItems);
        { const std::ofstream log(folder / kLog, std::ios::binary); }
        EvidencePackage package(folder);
        const Lock lock(folder);
        EvidenceCheck done;
        step.action = "open";
        step.note = "Incident on " + subject;
        done.steps.push_back(package.append(step, done));
        step.action = "collect";
        step.note.clear();
        done.steps.push_back(package.addText({"HUONG_DAN_KIEM_TRA.txt", kGuide}, step, done));
        for (const auto& text : texts)
            done.steps.push_back(package.addText(text, step, done));
        for (const auto& file : files)
            done.steps.push_back(package.addFile(file, step, done));
        return package;
    } catch (...) {
        fs::remove_all(folder, ec); // half a package is no evidence
        throw;
    }
}
CustodyStep EvidencePackage::collect(const fs::path& file, const std::string& person,
                                     const std::string& note) {
    CustodyStep step;
    step.action = "collect";
    step.person = personName(person);
    step.note = noteText(note, false);
    const Lock lock(folder_);
    return addFile(file, step, ready(step.action, step.person));
}
CustodyStep EvidencePackage::note(const std::string& person, const std::string& text) {
    CustodyStep step;
    step.action = "note";
    step.person = personName(person);
    step.note = noteText(text, true);
    const Lock lock(folder_);
    return append(step, ready(step.action, step.person));
}
CustodyStep EvidencePackage::handOver(const std::string& person, const std::string& to,
                                      const std::string& note) {
    CustodyStep step;
    step.action = "handover";
    step.person = personName(person);
    step.to = personName(to);
    step.note = noteText(note, false);
    const Lock lock(folder_);
    return append(step, ready(step.action, step.person));
}
CustodyStep EvidencePackage::receive(const std::string& person, const std::string& note) {
    CustodyStep step;
    step.action = "receive";
    step.person = personName(person);
    step.note = noteText(note, false);
    const Lock lock(folder_);
    return append(step, ready(step.action, step.person));
}
EvidencePackage::Archive EvidencePackage::exportTo(const fs::path& directory,
                                                   const std::string& person) {
    CustodyStep step;
    step.action = "export";
    step.person = personName(person);
    const Lock lock(folder_);
    const auto before = ready(step.action, step.person);
    const auto name = id() + "-" + std::to_string(before.steps.size() + 1) + ".tar";
    Archive out;
    out.file = directory / fs::u8path(name);
    if (fs::exists(out.file))
        throw EvidenceError("Đã có file " + out.file.u8string(),
                            "The file exists already: " + out.file.u8string());
    step.note = name;
    try {
        fs::create_directories(directory);
        if (!std::ofstream(out.file, std::ios::binary))
            throw EvidenceError("Không ghi được vào " + directory.u8string(),
                                "Cannot write to " + directory.u8string());
        out.fingerprint = append(step, before).fingerprint;
        TarWriter tar(out.file);
        for (const auto& one : before.steps)
            if (!one.item.empty())
                tar.add(id() + "/" + one.item, folder_ / fs::u8path(one.item));
        tar.add(id() + "/" + kLog, folder_ / kLog);
        tar.add(id() + "/" + kSums, folder_ / kSums);
        out.sha256 = tar.finish();
    } catch (...) {
        std::error_code ec;
        fs::remove(out.file, ec);
        throw;
    }
    return out;
}
} // namespace eyehorus
