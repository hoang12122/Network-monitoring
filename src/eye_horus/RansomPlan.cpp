#include "eye_horus/RansomPlan.h"
#include "JsonReader.h"
#include "NetworkOperations.h"
#include "eye_horus/AuditLog.h"
#include "eye_horus/EvidencePackage.h"
#include "eye_horus/Json.h"
#include "eye_horus/PrivateFile.h"
#include "eye_horus/RansomTrace.h"
#include "eye_horus/Sha256.h"
#include "eye_horus/ToolAdvisor.h"

#include <algorithm>
#include <ctime>
#include <filesystem>
#include <fstream>
#include <mutex>
#include <stdexcept>

namespace eyehorus {
namespace {
namespace fs = std::filesystem;
std::mutex& planMutex() {
    static std::mutex one;
    return one;
}
bool has(const std::string& text, const char* part) {
    return text.find(part) != std::string::npos;
}
const RansomStep& known(const std::string& id) {
    const auto& all = RansomPlan::steps();
    const auto it =
        std::find_if(all.begin(), all.end(), [&](const auto& step) { return step.id == id; });
    if (it == all.end())
        throw std::invalid_argument("Unknown step: " + id);
    return *it;
}
void computer(const std::string& address) {
    if (!ToolAdvisor::localAddress(address))
        throw std::invalid_argument("Use a private IPv4 address");
}
std::string checked(const std::string& text, std::size_t most) {
    if (text.size() > most || netops::printableText(text) != text)
        throw std::invalid_argument(
            "The name or note is too long or has characters that do not fit");
    return text;
}
std::string hashOf(const fs::path& file, std::uint64_t& size) {
    std::ifstream in(file, std::ios::binary);
    if (!in)
        throw std::runtime_error("This file cannot be read: " + file.u8string());
    Sha256 sum;
    std::vector<char> block(std::size_t{1} << 20U);
    size = 0;
    while (in.read(block.data(), static_cast<std::streamsize>(block.size())) || in.gcount() > 0) {
        sum.update(block.data(), static_cast<std::size_t>(in.gcount()));
        size += static_cast<std::uint64_t>(in.gcount());
    }
    if (in.bad())
        throw std::runtime_error("This file cannot be read to its end: " + file.u8string());
    return sum.finish();
}
std::vector<RansomCommand> adviceFor(const std::string& family) {
    std::vector<RansomCommand> out;
    if (has(family, "InternalTool2M") && has(family, "LockBit /"))
        out.push_back(
            {"Hai dòng dùng chung đuôi này. Để phân biệt, chạy identify với bản sao của một "
             "file bị mã hóa: InternalTool2M để lại chữ LBG1 ở đầu file",
             "Two families share this extension. To tell them apart, run identify on a copy "
             "of an encrypted file: InternalTool2M leaves LBG1 at its start",
             ""});
    if (has(family, "InternalTool2M")) {
        out.push_back({"Chưa thấy công cụ giải mã nào cho InternalTool2M. Giữ file đã mã hóa",
                       "No decryptor is known for InternalTool2M. Keep the encrypted files", ""});
        out.push_back(
            {"Đường vào thường là tài khoản dịch vụ IIS hoặc SQL Server rồi leo quyền bằng "
             "công cụ Potato: xem nhật ký IIS, ERRORLOG của SQL và lệnh xp_cmdshell",
             "The way in is usually a service account of IIS or SQL Server, then a Potato "
             "tool: look at the IIS logs, the SQL ERRORLOG and uses of xp_cmdshell",
             ""});
        out.push_back(
            {"Nó mã hóa cả ổ mạng đang gắn, nên kiểm tra mọi máy chủ file mà máy này từng "
             "nối tới. Bài phân tích công khai không thấy nó tự lây",
             "It also encrypts connected network drives, so check every file server this "
             "computer used. The public analysis saw no spreading by itself",
             ""});
    } else if (has(family, "LockBit")) {
        out.push_back(
            {"Coi như dữ liệu đã bị lấy cắp và tài khoản quản trị đã lộ: xem đăng nhập RDP, "
             "VPN, GPO mới và PsExec",
             "Assume that data was stolen and administrator accounts are known: look at "
             "RDP and VPN sign-ins, new group policies and PsExec",
             ""});
    } else {
        out.push_back(
            {"Tra ghi chú và đuôi file trên nomoreransom.org (mục Crypto Sheriff). Việc này "
             "gửi file ra ngoài, nên chọn một file không có dữ liệu riêng tư",
             "Look the note and extension up on nomoreransom.org (Crypto Sheriff). That "
             "sends a file out, so choose one without private data",
             ""});
        if (family.empty())
            out.push_back({"Chưa biết chắc dòng nào thì chưa dọn, chưa cài lại, chưa phục hồi",
                           "Until you know the family, do not clean, reinstall or restore", ""});
    }
    return out;
}
} // namespace

const std::vector<RansomStep>& RansomPlan::steps() {
    // E: is the USB stick with the tools, F: the external disk for the evidence.
    static const std::vector<RansomStep> all{
        {"offline",
         "isolate",
         "Rút dây mạng hoặc tắt cổng switch của máy, tắt Wi-Fi; ổ mạng cũng ngắt theo. Đừng tắt "
         "nguồn hay khởi động lại: khóa giải mã có thể còn trong RAM",
         "Unplug the network or shut the switch port, and turn Wi-Fi off; network drives go with "
         "it. Do not power off or restart: the key may still be in memory",
         {}},
        {"handsoff",
         "isolate",
         "Không quét virus, không dọn, không cài gì, không chạy Eye Horus trên máy đó. Mỗi thao "
         "tác "
         "làm mất dấu vết. Chỉ một người được đụng vào, và ghi lại từng việc",
         "No virus scan, no cleaning, no installing, and no Eye Horus on that computer. Every "
         "action destroys traces. One person only touches it and writes everything down",
         {}},
        {"backup",
         "isolate",
         "Ngắt các bản sao lưu khỏi mạng, và chưa phục hồi gì",
         "Take the backups off the network, and restore nothing yet",
         {}},
        {"memory",
         "collect",
         "Chụp RAM trước tiên. Chạy công cụ từ USB chỉ đọc, ghi ra ổ ngoài trống, rồi rút ổ ngoài "
         "ngay: mã độc còn chạy có thể mã hóa cả ổ đó",
         "Capture memory first. Run the tool from a read-only USB stick, write to an empty "
         "external "
         "disk, and unplug that disk at once: malware still at work may encrypt it too",
         {{"WinPmem trên USB (E:), ghi ra ổ ngoài (F:), cửa sổ lệnh quyền quản trị",
           "WinPmem on the USB stick (E:), to the external disk (F:), as administrator",
           R"(E:\winpmem_mini_x64.exe F:\ram-<IP>.raw)"},
          {"Hoặc FTK Imager bản portable: File > Capture Memory",
           "Or the portable FTK Imager: File > Capture Memory", ""},
          {"Máy ảo Hyper-V: chạy trên máy chủ ảo hóa, không đụng vào máy ảo",
           "Hyper-V: run on the host and touch nothing inside the virtual machine",
           "Set-VM -Name <VM> -CheckpointType Standard; Checkpoint-VM -Name <VM> -SnapshotName "
           "EH"},
          {"Máy ảo VMware: tạo snapshot, chọn kèm bộ nhớ (memory)",
           "VMware: take a snapshot and include the memory", ""}},
         true},
        {"state",
         "collect",
         "Ghi lại kết nối, tiến trình và người đang đăng nhập",
         "Write down connections, processes and who is signed in",
         {{"Cửa sổ lệnh (cmd) quyền quản trị", "Command prompt (cmd) as administrator",
           R"(mkdir F:\state & netstat -anob > F:\state\netstat.txt & tasklist /v > F:\state\tasklist.txt & quser > F:\state\quser.txt)"},
          {"Trên máy sạch, gộp thành một file", "On a clean computer, pack it into one file",
           "tar -cf state.tar state"}},
         true},
        {"registry",
         "collect",
         "Lưu registry. Nếu sắp chụp nguyên ổ đĩa thì bỏ qua bước này và bước nhật ký, rồi lấy từ "
         "bản "
         "sao: máy gốc ít bị đụng hơn",
         "Save the registry. If the whole disk is imaged soon, skip this and the next step and "
         "take "
         "them from the copy: the original is touched less",
         {{"Cửa sổ lệnh (cmd) quyền quản trị. Các file này chứa mã băm mật khẩu, hãy giữ kín",
           "Command prompt (cmd) as administrator. These files hold password hashes, keep them "
           "safe",
           R"(mkdir F:\registry & for %h in (SYSTEM SOFTWARE SAM SECURITY) do reg save HKLM\%h F:\registry\%h.hiv)"},
          {"Trên máy sạch, gộp thành một file", "On a clean computer, pack it into one file",
           "tar -cf registry.tar registry"}},
         true},
        {"logs",
         "collect",
         "Chép Event Log, Prefetch, Scheduled Tasks, nhật ký diệt virus và dịch vụ. Windows Server "
         "thường không bật Prefetch",
         "Copy the event logs, Prefetch, scheduled tasks and the logs of antivirus and services. "
         "Windows Server usually has Prefetch off",
         {{"Event Log", "Event logs",
           R"(mkdir F:\logs & robocopy C:\Windows\System32\winevt\Logs F:\logs\evtx /B /COPY:DAT /R:0)"},
          {"Prefetch và Scheduled Tasks", "Prefetch and scheduled tasks",
           R"(robocopy C:\Windows\Prefetch F:\logs\prefetch /B /COPY:DAT /R:0 & robocopy C:\Windows\System32\Tasks F:\logs\tasks /E /B /COPY:DAT /R:0)"},
          {"Sophos, HitmanPro.Alert (CryptoGuard)", "Sophos, HitmanPro.Alert (CryptoGuard)",
           R"(robocopy C:\Windows\CryptoGuard F:\logs\cryptoguard /E /B /COPY:DAT /R:0 & robocopy C:\ProgramData\HitmanPro.Alert F:\logs\hitmanpro /E /B /COPY:DAT /R:0 & robocopy C:\ProgramData\Sophos F:\logs\sophos *.log *.txt /S /B /COPY:DAT /R:0)"},
          {"SQL Server và IIS, nếu có", "SQL Server and IIS, if present",
           R"(robocopy "C:\Program Files\Microsoft SQL Server" F:\logs\sql ERRORLOG* /S /B /COPY:DAT /R:0 & robocopy C:\inetpub\logs\LogFiles F:\logs\iis /E /B /COPY:DAT /R:0)"},
          {"Trên máy sạch, gộp thành một file", "On a clean computer, pack it into one file",
           "tar -cf logs.tar logs"}},
         true},
        {"disk",
         "collect",
         "Chụp nguyên ổ đĩa. Nếu có BitLocker, lấy khóa khôi phục trước khi tắt máy",
         "Image the whole disk. With BitLocker, get the recovery key before the power goes off",
         {{"Xem khóa BitLocker", "Show the BitLocker key", "manage-bde -protectors -get C:"},
          {"FTK Imager trên USB: File > Create Disk Image > Physical Drive, dạng E01",
           "FTK Imager on USB: File > Create Disk Image > Physical Drive, type E01", ""},
          {"Hoặc tháo ổ, gắn vào Kali qua bộ chặn ghi",
           "Or take the disk out and connect it to Kali through a write blocker",
           "sudo ewfacquire /dev/sdX"}},
         true},
        {"family",
         "identify",
         "Xác định dòng mã độc từ bản sao: tên ghi chú, một file bị mã hóa, file chạy",
         "Identify the malware from the copies: name of the note, one encrypted file, the program",
         {{"Trên máy sạch", "On a clean computer",
           "eye_horus --ransom identify <file hoặc tên file>"},
          {"Cả ổ đĩa đã gắn chỉ đọc", "A whole disk, mounted read-only",
           "eye_horus --ransom folder /mnt/ban-sao"}}},
        {"decrypt",
         "identify",
         "Tra công cụ giải mã cho đúng dòng mã độc đó. Chỉ thử trên bản sao của file",
         "Look up a decryptor for that family. Try it only on copies of the files",
         {{"Trên máy sạch", "On a clean computer", "eye_horus --ransom decrypt <dòng mã độc>"}}},
        {"trace",
         "identify",
         "Từ một máy sạch, truy vết phần mạng còn lại. Máy có ghi chú sớm nhất và tài khoản tạo "
         "ghi "
         "chú là nơi nên tìm đường vào trước",
         "From a clean computer, trace the rest of the network. Look for the way in at the "
         "computer "
         "with the earliest note and the account that wrote it",
         {{"Máy đã đánh dấu sẽ không bị chạm vào", "Marked computers are left alone",
           "eye_horus --ransom scan <mạng>"}}},
        {"accounts",
         "respond",
         "Từ máy sạch, khóa tài khoản đã tạo ghi chú, đổi mật khẩu quản trị và tài khoản dịch vụ "
         "(SQL, IIS, sao lưu). Nếu có Active Directory, đổi cả mật khẩu krbtgt hai lần",
         "From a clean computer, disable the account that wrote the note and change the passwords "
         "of "
         "administrators and services (SQL, IIS, backup). With Active Directory, change krbtgt "
         "twice",
         {}},
        {"ports",
         "respond",
         "Chặn cổng 445, 3389 và 1433 từ Internet và giữa các máy trạm. Vá lỗ hổng là đường vào",
         "Block ports 445, 3389 and 1433 from the internet and between workstations. Patch the way "
         "in",
         {}},
        {"ransom",
         "respond",
         "Không trả tiền chuộc: không có gì bảo đảm lấy lại được dữ liệu. Giữ file đã mã hóa, vì "
         "có "
         "thể sau này có công cụ giải mã; xem nomoreransom.org",
         "Do not pay: nothing guarantees the data comes back. Keep the encrypted files, since a "
         "decryptor may appear later; see nomoreransom.org",
         {}},
        {"restore",
         "respond",
         "Khi đã đủ chứng cứ mới cài lại từ bộ cài sạch, rồi phục hồi từ bản sao lưu có trước lúc "
         "bị "
         "nhiễm",
         "Only when the evidence is complete, reinstall from clean media and restore a backup from "
         "before the infection",
         {{"Sau đó bỏ đánh dấu và truy vết lại trước khi nối mạng",
           "Then remove the mark and trace again before it goes back on the network",
           "eye_horus --ransom clear <IP>"}}},
        {"report",
         "respond",
         "Báo cho lãnh đạo và công an (địa phương, hoặc Cục An ninh mạng A05 của Bộ Công an)",
         "Tell the management and the authorities, such as the national CERT or the police",
         {}},
    };
    return all;
}
std::string RansomPlan::phaseName(const std::string& phase, bool vi) {
    if (phase == "isolate")
        return vi ? "Cô lập" : "Isolate";
    if (phase == "collect")
        return vi ? "Thu thập chứng cứ" : "Collect evidence";
    if (phase == "identify")
        return vi ? "Xác định dòng mã độc" : "Identify the malware";
    return vi ? "Ứng cứu" : "Respond";
}
std::string RansomPlan::fill(const std::string& command, const std::string& address) {
    auto out = command;
    if (!address.empty())
        for (std::size_t at; (at = out.find("<IP>")) != std::string::npos;)
            out.replace(at, 4, address);
    return out;
}
RansomFamily RansomPlan::identify(const RansomSigns& signs, const std::string& nameOrPath,
                                  bool open) {
    RansomFamily out;
    const auto path = fs::u8path(nameOrPath);
    std::error_code ec;
    if (open && fs::is_regular_file(path, ec)) {
        std::ifstream in(path, std::ios::binary);
        char mark[4] = {};
        if (in.read(mark, 4) && std::string(mark, 4) == "LBG1") {
            out.family = "InternalTool2M (LockBit giả / fake)";
            out.sure = true;
            out.vi = "File bắt đầu bằng LBG1, dấu riêng của InternalTool2M";
            out.en = "The file starts with LBG1, the mark of InternalTool2M";
        } else {
            std::uint64_t size = 0;
            if (const auto sign = signs.hash(hashOf(path, size))) {
                out.family = sign->family;
                out.sure = true;
                out.vi = "SHA-256 trùng với file mã độc đã biết";
                out.en = "The SHA-256 is that of known malware";
            }
        }
    }
    // A bare extension such as ".lockbit" counts as the name of a file.
    const auto name =
        nameOrPath.rfind('.', 0) == 0 && nameOrPath.find_first_of("/\\") == std::string::npos
            ? "x" + nameOrPath
            : nameOrPath;
    if (out.family.empty()) {
        if (const auto sign = signs.file(name)) {
            out.family = sign->family;
            out.vi = "Theo tên: " + sign->value + ". Tên có thể bị bắt chước";
            out.en = "By name: " + sign->value + ". Names can be imitated";
        } else {
            const auto base = name.substr(name.find_last_of("/\\") + 1);
            const auto extra = RansomSigns::addedExtension(base);
            out.vi = extra.empty() ? "Không khớp dấu hiệu nào đã biết"
                                   : "Đuôi lạ ." + extra + ", không có trong danh sách";
            out.en = extra.empty() ? "No known sign matches"
                                   : "Unknown extension ." + extra + ", not in the list";
        }
    }
    out.advice = adviceFor(out.family);
    out.cures = RansomCures::find(out.family);
    return out;
}
std::map<std::string, RansomPlan::Case> RansomPlan::cases() const {
    std::map<std::string, Case> out;
    std::ifstream in(fs::u8path(dataDir_) / kFile, std::ios::binary);
    if (!in)
        return out;
    const std::string text{std::istreambuf_iterator<char>(in), std::istreambuf_iterator<char>()};
    const auto root = netops::JsonValue::parse(text, kFile);
    for (const auto& [address, item] : root.fields) {
        if (!netops::Cidr::address(address))
            continue;
        auto& one = out[address];
        one.package = item.string("package");
        if (const auto* done = item.field("done"))
            for (const auto& [id, entry] : done->fields) {
                Done step;
                const auto* time = entry.field("time");
                if (time && !time->text.empty() && time->text.size() < 19 &&
                    time->text.find_first_not_of("0123456789") == std::string::npos)
                    step.time = std::stoull(time->text);
                step.person = entry.string("person");
                step.note = entry.string("note");
                one.done.emplace(id, step);
            }
    }
    return out;
}
RansomPlan::Case RansomPlan::of(const std::string& address) const {
    const auto all = cases();
    const auto it = all.find(address);
    return it == all.end() ? Case() : it->second;
}
bool RansomPlan::collected(const Case& one) {
    const auto& all = steps();
    return std::all_of(all.begin(), all.end(), [&](const auto& step) {
        return step.phase != "collect" || one.done.count(step.id);
    });
}
void RansomPlan::save(const std::map<std::string, Case>& all) const {
    Json json;
    json.open('{');
    for (const auto& [address, one] : all) {
        json.key(address).open('{').field("package", one.package).key("done").open('{');
        for (const auto& [id, step] : one.done)
            json.key(id)
                .open('{')
                .field("time", step.time)
                .field("person", step.person)
                .field("note", step.note)
                .close('}');
        json.close('}').close('}');
    }
    json.close('}');
    std::error_code ec;
    fs::create_directories(fs::u8path(dataDir_), ec);
    if (!PrivateFile::write(fs::u8path(dataDir_) / kFile, json.text()))
        throw std::runtime_error("Cannot write ransomware-plan.json");
}
void RansomPlan::done(const std::string& address, const std::string& step,
                      const std::string& person, const std::string& note) const {
    computer(address);
    known(step);
    Done entry;
    entry.time = static_cast<std::uint64_t>(std::time(nullptr));
    entry.person = checked(person, 120);
    entry.note = checked(note, 500);
    {
        const std::lock_guard<std::mutex> lock(planMutex());
        auto all = cases();
        all[address].done[step] = entry;
        save(all);
    }
    AuditLog(dataDir_).write("ransom-step", address, "done",
                             step + " by " + person + (note.empty() ? "" : ": " + note));
    // Isolated: it becomes evidence, so traces leave it alone from now on.
    if (step == "offline") {
        const RansomStore store(dataDir_);
        const auto hosts = store.hosts();
        if (std::none_of(hosts.begin(), hosts.end(), [&](const auto& host) {
                return host.address == address && host.byUser();
            }))
            store.mark(address, "đã cô lập / isolated", entry.time);
    }
}
void RansomPlan::undo(const std::string& address, const std::string& step) const {
    computer(address);
    known(step);
    {
        const std::lock_guard<std::mutex> lock(planMutex());
        auto all = cases();
        all[address].done.erase(step);
        save(all);
    }
    AuditLog(dataDir_).write("ransom-step", address, "done", step + " not done");
}
RansomPlan::Sealed RansomPlan::seal(const std::string& address, const std::string& step,
                                    const std::string& file, const std::string& person,
                                    std::uint64_t most) const {
    computer(address);
    if (!known(step).evidence)
        throw std::invalid_argument("This step collects no evidence: " + step);
    const auto source = fs::u8path(file);
    std::error_code ec;
    if (fs::is_directory(source, ec))
        throw std::invalid_argument("Pack the folder into one file first: tar -cf " + step +
                                    ".tar " + file);
    const auto size = fs::file_size(source, ec);
    if (ec)
        throw std::invalid_argument("This file cannot be read: " + file);
    checked(person, 120);
    const auto root = EvidencePackage::root(fs::u8path(dataDir_));
    const auto before = of(address);
    const bool open =
        EvidencePackage::validId(before.package) && fs::is_directory(root / before.package, ec);
    auto package = open ? EvidencePackage(root / before.package)
                        : EvidencePackage::create(root, address, person, {},
                                                  EvidencePackage::records(fs::u8path(dataDir_)));
    if (!open) {
        const std::lock_guard<std::mutex> lock(planMutex());
        auto all = cases();
        all[address].package = package.id();
        save(all);
    }
    Sealed out;
    out.folder = package.folder().u8string();
    out.copied = size < most;
    CustodyStep line;
    if (out.copied) {
        line = package.collect(source, person, "ransomware: " + step);
        out.sha256 = line.sha256;
    } else {
        std::uint64_t read = 0;
        out.sha256 = hashOf(source, read);
        line = package.note(
            person, "ransomware: " + step + ", not copied: " + fs::absolute(source, ec).u8string() +
                        ", " + std::to_string(read) + " byte, SHA-256 " + out.sha256);
    }
    out.fingerprint = line.fingerprint;
    done(address, step, person, source.filename().u8string() + ", SHA-256 " + out.sha256);
    return out;
}
} // namespace eyehorus
