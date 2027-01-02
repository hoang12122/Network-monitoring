#include "eye_horus/RansomSigns.h"
#include "NetworkOperations.h"

#include <algorithm>
#include <filesystem>
#include <fstream>
#include <sstream>
#include <stdexcept>

namespace eyehorus {
namespace {
// InternalTool2M: https://research.openanalysis.net/internaltool2m/ransomware/lockbit/potato/
// 2026/12/29/internaltool2m.html. LockBit: CISA AA23-075A and AA23-165A. The others are the
// names these groups are publicly known for.
constexpr const char* kBuiltIn[] = {
    "note|LOCKBIT-README.md|InternalTool2M (LockBit giả / fake)",
    "ext|.lockbit|LockBit / InternalTool2M",
    "file|Users\\Public\\elst.txt|InternalTool2M",
    "file|Users\\Public\\lbg1_selftest.txt|InternalTool2M",
    "file|InternalTool2M.exe|InternalTool2M",
    "file|InternalTool2M_x86.exe|InternalTool2M",
    "file|pn86_w86.exe|InternalTool2M (PrintNotifyPotato)",
    "file|ef86_w86.exe|InternalTool2M (EfsPotato)",
    "ip|95.214.181.8|InternalTool2M",
    "hash|7dd0b2bce1ed80b1ca1e44859c5f8a8ae37be98f0ae8ae62cda8ff0c0380082d|InternalTool2M",
    "hash|0e05f03b5fdfb7ffd99ebf3a8d251811442777fcfe538f4dda6a80b806955ce2|InternalTool2M",
    "hash|6a4bc517db1e9e12438f5909ef4546a52db2a676d6bb0fe80f8fdc03ab4e01a3|EfsPotato",
    "hash|3cf5a14ee8cce058f11968ada059765de4ac63d65969ef11349ba2672b156da0|EfsPotato",
    "hash|459e853b823557ca0e5034d6407c3481d387d8184dcdec94778c068c20a62cde|EfsPotato",
    "hash|3e65e1e1890f9de6641c22bece5c662b2d6b93410fdbb375eedefeb80df53576|EfsPotato",
    "hash|193e4d4c14d36ea208a78b6c22b9c7e6e01451df7d60bf0211c35d0c503ba9a8|GodPotato",
    "hash|2d8d72b57751110dea7b8f53573a11a54b7e5076287252e19c16935843d157be|PrintNotifyPotato",
    "hash|3019ac4845927007851193d340c107c13daa9d228aec2e1eb1de07e034bad8bc|PrintNotifyPotato",
    "hash|fa5f4c5d6184909d22dcd31fa5cec8e76f3dbc1411c6766844a49f88aee665bb|PrintNotifyPotato",
    "note|Restore-My-Files.txt|LockBit 1/2",
    "note|LockBit_Ransomware.hta|LockBit 2",
    "note|?????????.README.txt|LockBit 3 (Black)|unsure",
    "note|ReadMeForDecrypt.txt|LockBit 5|unsure",
    "ext|.abcd|LockBit 1|unsure",
    "note|akira_readme.txt|Akira",
    "ext|.akira|Akira",
    "note|!!!READ_ME_MEDUSA!!!.txt|Medusa",
    "ext|.medusa|Medusa",
    "note|README.BlackSuit.txt|BlackSuit",
    "note|README-RECOVER-*.txt|Qilin",
    "note|RECOVER-*-FILES.txt|BlackCat",
    "note|ClopReadMe.txt|Clop",
    "note|HOW_TO_DECRYPT.txt|Hive",
    "note|HOW TO RESTORE YOUR FILES.txt|RTM / Babuk|unsure",
    "note|_readme.txt|STOP/Djvu",
    "note|@Please_Read_Me@.txt|WannaCry",
    "ext|.wncry|WannaCry",
    "ext|.phobos|Phobos / 8Base",
    "ext|.powerranges|Akira",
    "note|powerranges.txt|Akira",
    "ext|.play|Play|unsure",
    "ext|.interlock|Interlock",
    "ext|.1nt3rlock|Interlock",
    "note|!__README__!.txt|Interlock",
    "ext|.basta|BlackBasta",
    "note|instructions_read_me.txt|BlackBasta",
    "ext|.rhysida|Rhysida",
    "note|CriticalBreachDetected.pdf|Rhysida",
    "ext|.royal|Royal|unsure",
    "ext|.blacksuit|BlackSuit",
    "ext|.safepay|SafePay",
    "note|readme_safepay.txt|SafePay",
    "ext|.lynx|Lynx|unsure",
    "note|INC-README.txt|INC",
    "note|INC-README.html|INC",
    "ext|.dragonforce_encrypted|DragonForce",
    "ext|.funksec|FunkSec",
    "ext|.bianlian|BianLian",
    "note|Look at this instruction.txt|BianLian",
    "note|cAcTuS.readme.txt|Cactus",
    "ext|.cuba|Cuba|unsure",
    "ext|.conti|Conti",
    "ext|.babyk|Babuk",
    "ext|.avos|AvosLocker",
    "ext|.avos2|AvosLocker",
    "note|GET_YOUR_FILES_BACK.txt|AvosLocker",
    "ext|.snatch|Snatch",
    "ext|.hive|Hive|unsure",
    "ext|.8base|Phobos / 8Base",
    "ext|.eking|Phobos",
    "ext|.elbie|Phobos",
    "ext|.faust|Phobos|unsure",
    "ext|.devos|Phobos",
    "ext|.dharma|Dharma",
    "ext|.cezar|Dharma",
    "ext|.crysis|CrySIS",
    "note|FILES ENCRYPTED.txt|Dharma",
    "ext|.djvus|STOP / Djvu",
    "ext|.udjvu|STOP / Djvu",
    "ext|.gdcb|GandCrab",
    "ext|.krab|GandCrab",
    "note|GDCB-DECRYPT.txt|GandCrab",
    "note|CRAB-DECRYPT.txt|GandCrab",
    "note|KRAB-DECRYPT.txt|GandCrab",
    "ext|.ryk|Ryuk",
    "note|RyukReadMe.txt|Ryuk",
    "note|RyukReadMe.html|Ryuk",
    "note|DECRYPT-FILES.txt|Maze",
    "note|RECOVER-FILES.txt|Egregor / Sekhmet|unsure",
    "ext|.locky|Locky",
    "ext|.zepto|Locky",
    "ext|.osiris|Locky|unsure",
    "ext|.cerber|Cerber V1",
    "ext|.cerber2|Cerber",
    "ext|.cerber3|Cerber",
    "note|# DECRYPT MY FILES #.txt|Cerber",
    "ext|.wcry|WannaCry",
    "ext|.wncryt|WannaCry",
    "ext|.wnry|WannaCry",
    "ext|.mallox|TargetCompany / Mallox",
    "ext|.malox|TargetCompany / Mallox",
    "ext|.mallab|TargetCompany / Mallox",
    "ext|.fargo3|TargetCompany / Mallox",
    "ext|.malloxx|TargetCompany / Mallox",
    "ext|.ma1x0|TargetCompany / Mallox",
    "ext|.bitenc|TargetCompany / Mallox",
    "ext|.xollam|TargetCompany / Mallox",
    "ext|.lizard|Phobos / 8Base|unsure",
    "ext|.atomsilo|AtomSilo",
    "ext|.avdn|Avaddon",
    "ext|.megac0rtx|MegaCortex",
    "note|README_LOCKED.txt|LockerGoga",
    "ext|.xinof|Fonix",
    "ext|.fonix|Fonix",
    "ext|.yanluowang|Yanluowang",
    "ext|.lock64|Diavol",
    "ext|.sz40|Lorenz",
    "ext|.nemty|Nemty",
    "note|RGNR_*.txt|RagnarLocker",
    "ext|.ziggy|Ziggy",
    "ext|.zrb|Zorab",
    "ext|.encryptedjb|HermeticRansom",
    "ext|.homuencrypted|HomuWitch",
    "ext|.midnight|Midnight|unsure",
    "ext|.redrum|RedRum",
    "ext|.makop|Makop",
    "ext|.mkp|Makop|unsure",
    "note|+README-WARNING+.txt|Makop",
    "note|how_to_back_files.html|GlobeImposter / MedusaLocker|unsure",
    "note|HOW_TO_RECOVER_DATA.html|MedusaLocker",
    "ext|.threeamtime|3AM",
    "ext|.abyss|Abyss Locker|unsure",
    "ext|.flocked|Fog",
    "ext|._locked|Trigona",
    "ext|.v-society|Vice Society",
    "ext|.deadbolt|DeadBolt",
    "note|README_FOR_DECRYPT.txt|eCh0raix|unsure",
    "note|RECOVER-*-DATA.txt|Cicada3301",
    "note|*decrypt*.txt|chưa rõ loại / unknown|unsure",
    "note|*decrypt*.hta|chưa rõ loại / unknown|unsure",
    "note|*decrypt*.html|chưa rõ loại / unknown|unsure",
    "note|*restore*files*.txt|chưa rõ loại / unknown|unsure",
    "note|*recover*files*.txt|chưa rõ loại / unknown|unsure",
    "note|*readme*.hta|chưa rõ loại / unknown|unsure",
};
std::string lower(std::string text) {
    std::transform(text.begin(), text.end(), text.begin(), [](unsigned char c) {
        return static_cast<char>(c >= 'A' && c <= 'Z' ? c + 32 : c == '/' ? '\\' : c);
    });
    return text;
}
std::string baseName(const std::string& path) {
    const auto at = path.find_last_of('\\');
    return at == std::string::npos ? path : path.substr(at + 1);
}
std::string extensionOf(const std::string& name) {
    const auto at = name.find_last_of('.');
    return at == std::string::npos ? std::string() : name.substr(at);
}
bool has(const std::string& text, const std::string& part) {
    return text.find(part) != std::string::npos;
}
} // namespace

bool RansomSigns::matches(const std::string& pattern, const std::string& text) {
    std::size_t p = 0, t = 0, star = std::string::npos, mark = 0;
    while (t < text.size()) {
        if (p < pattern.size() && pattern[p] == '*') {
            star = p++;
            mark = t;
        } else if (p < pattern.size() && (pattern[p] == '?' || pattern[p] == text[t])) {
            ++p;
            ++t;
        } else if (star != std::string::npos) {
            p = star + 1;
            t = ++mark;
        } else {
            return false;
        }
    }
    while (p < pattern.size() && pattern[p] == '*')
        ++p;
    return p == pattern.size();
}
RansomSign RansomSigns::parse(const std::string& line) {
    std::vector<std::string> parts;
    std::istringstream in(line);
    for (std::string part; std::getline(in, part, '|');) {
        const auto first = part.find_first_not_of(" \t\r"), last = part.find_last_not_of(" \t\r");
        parts.push_back(first == std::string::npos ? "" : part.substr(first, last - first + 1));
    }
    parts.resize(std::max<std::size_t>(parts.size(), 4));
    RansomSign sign;
    sign.kind = lower(parts[0]);
    sign.value = parts[1];
    sign.family = parts[2].empty() ? "ransomware" : parts[2];
    sign.sure = parts[3] != "unsure";
    const auto wrong = [&](const char* why) {
        return std::invalid_argument(std::string("Sign \"") + line.substr(0, 120) + "\": " + why);
    };
    const auto letters =
        static_cast<std::size_t>(std::count_if(sign.value.begin(), sign.value.end(), [](char c) {
            return c != '*' && c != '?' && c != '.' && c != ' ' && c != '\\' && c != '/';
        }));
    if (std::any_of(line.begin(), line.end(),
                    [](unsigned char c) { return c < 32 && c != '\t' && c != '\r'; }))
        throw wrong("control characters");
    if (parts.size() > 4 || sign.value.size() > 200)
        throw wrong("use kind|value|family");
    if (sign.kind == "ext") {
        if (sign.value.size() < 3 || sign.value[0] != '.' ||
            sign.value.find('.', 1) != std::string::npos)
            throw wrong("an extension looks like .lockbit");
    } else if (sign.kind == "note" || sign.kind == "file") {
        if (letters < 4) // "*.txt" would mark every computer
            throw wrong("the name needs at least 4 letters that are not * or ?");
    } else if (sign.kind == "hash") {
        sign.value = lower(sign.value);
        if (sign.value.size() != 64 ||
            sign.value.find_first_not_of("0123456789abcdef") != std::string::npos)
            throw wrong("a SHA-256 has 64 hex digits");
    } else if (sign.kind == "ip") {
        if (!netops::Cidr::address(sign.value))
            throw wrong("not an IPv4 address");
    } else {
        throw wrong("the kind is note, ext, file, hash or ip");
    }
    return sign;
}
void RansomSigns::take(RansomSign sign) {
    const auto at = signs_.size();
    const auto key = lower(sign.value);
    if (sign.kind == "ext")
        extensions_.emplace(key, at);
    else if (sign.kind == "hash")
        hashes_.emplace(key, at);
    else if (sign.kind == "ip")
        addresses_.insert(sign.value);
    else if (sign.kind == "file" && has(key, "\\"))
        paths_.push_back(at);
    else if (key.find_first_of("*?") != std::string::npos)
        patterns_.push_back(at);
    else
        names_.emplace(key, at);
    signs_.push_back(std::move(sign));
}
RansomSigns::RansomSigns(const std::string& dataDir) {
    if (!dataDir.empty()) { // first, so that the user's word wins
        std::ifstream in(std::filesystem::u8path(dataDir) / kFile);
        for (std::string line; signs_.size() < 5000 && std::getline(in, line);) {
            if (line.find_first_not_of(" \t\r") == std::string::npos || line[0] == '#')
                continue;
            auto sign = parse(line); // a broken list must not silently find nothing
            sign.own = true;
            take(std::move(sign));
        }
    }
    for (const char* line : kBuiltIn)
        take(parse(line));
}
RansomSign RansomSigns::add(const std::string& dataDir, const std::string& kind,
                            const std::string& value, const std::string& family) {
    const auto clean = [](const std::string& text) {
        if (text.find('|') != std::string::npos || text.find('\n') != std::string::npos)
            throw std::invalid_argument("A sign cannot contain | or a line break");
        return text;
    };
    const auto line = clean(kind) + "|" + clean(value) + "|" + clean(family);
    auto sign = parse(line);
    std::filesystem::create_directories(std::filesystem::u8path(dataDir));
    std::ofstream out(std::filesystem::u8path(dataDir) / kFile, std::ios::app);
    out << line << '\n';
    out.flush();
    if (!out)
        throw std::runtime_error("Cannot write ransomware-ioc.txt");
    sign.own = true;
    return sign;
}
std::optional<RansomSign> RansomSigns::file(const std::string& path) const {
    const auto full = lower(path), name = baseName(full);
    if (const auto it = names_.find(name); it != names_.end())
        return signs_[it->second];
    for (const auto at : paths_) {
        const auto end = lower(signs_[at].value);
        if (full.size() >= end.size() &&
            full.compare(full.size() - end.size(), end.size(), end) == 0 &&
            (full.size() == end.size() || full[full.size() - end.size() - 1] == '\\'))
            return signs_[at];
    }
    if (const auto it = extensions_.find(extensionOf(name)); it != extensions_.end())
        return signs_[it->second];
    for (const auto at : patterns_)
        if (matches(lower(signs_[at].value), name))
            return signs_[at];
    return std::nullopt;
}
std::optional<RansomSign> RansomSigns::hash(const std::string& sha256) const {
    const auto it = hashes_.find(sha256);
    return it == hashes_.end() ? std::nullopt : std::optional<RansomSign>(signs_[it->second]);
}
std::string RansomSigns::addedExtension(const std::string& name) {
    static const std::set<std::string> documents{
        ".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx", ".pdf", ".jpg", ".jpeg", ".png",
        ".mdf", ".ldf",  ".sql", ".csv",  ".dwg", ".psd",  ".mp4", ".zip", ".rar",  ".vhdx"};
    static const std::set<std::string> usual{
        ".bak",  ".old",    ".tmp",  ".temp", ".gz",   ".zip",  ".7z",   ".rar",       ".lnk",
        ".url",  ".txt",    ".html", ".xml",  ".json", ".part", ".log",  ".md5",       ".sha",
        ".sha1", ".sha256", ".sig",  ".asc",  ".gpg",  ".orig", ".copy", ".crdownload"};
    const auto text = lower(name), last = extensionOf(text);
    if (last.size() < 4 || last.size() > 24 || usual.count(last) || documents.count(last) ||
        std::any_of(last.begin() + 1, last.end(),
                    [](unsigned char c) {
                        return !((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_' ||
                                 c == '-');
                    }) ||
        last.find_first_not_of(".0123456789") == std::string::npos) // "a.pdf.001"
        return {};
    return documents.count(extensionOf(text.substr(0, text.size() - last.size()))) ? last
                                                                                   : std::string();
}
std::optional<RansomSigns::LogSign> RansomSigns::log(const std::string& line) const {
    const auto text = lower(line);
    class Words {
    public:
        const char *first, *second, *vi, *en;
    };
    static constexpr Words known[] = {
        {"vssadmin", "delete shadows", "Xóa bản sao lưu bóng (shadow copy)",
         "Shadow copies deleted"},
        {"shadowcopy", "delete", "Xóa bản sao lưu bóng (shadow copy)", "Shadow copies deleted"},
        {"wbadmin", "delete", "Xóa bản sao lưu của Windows", "Windows backups deleted"},
        {"bcdedit", "recoveryenabled no", "Tắt khôi phục của Windows", "Windows recovery disabled"},
        {"bcdedit", "recoveryenabled} no", "Tắt khôi phục của Windows",
         "Windows recovery disabled"},
        {"wevtutil", " cl ", "Xóa nhật ký sự kiện Windows", "Windows event log cleared"},
        {"audit log was cleared", "", "Nhật ký bảo mật Windows bị xóa",
         "Windows security log was cleared"},
        {"cryptoguard", "", "CryptoGuard (Sophos / HitmanPro.Alert) báo có mã hóa hàng loạt",
         "CryptoGuard (Sophos / HitmanPro.Alert) reports mass encryption"},
        {"psexesvc", "", "PsExec được cài từ xa, có thể đang lan ngang",
         "PsExec was installed from afar; possible lateral movement"},
        {"internaltool2m", "", "Mã độc InternalTool2M", "InternalTool2M malware"},
    };
    for (const auto& item : known)
        if (has(text, item.first) && has(text, item.second))
            return LogSign{item.vi, item.en};
    for (const auto& sign : signs_)
        if (sign.kind == "note" && sign.sure &&
            sign.value.find_first_of("*?") == std::string::npos && has(text, lower(sign.value)))
            return LogSign{"Có file ghi chú tống tiền " + sign.value + " (" + sign.family + ")",
                           "Ransom note " + sign.value + " (" + sign.family + ")"};
    for (const auto& address : addresses_) {
        const auto at = text.find(address);
        const auto digit = [&](std::size_t i) {
            return i < text.size() && (std::isdigit(static_cast<unsigned char>(text[i])) != 0);
        };
        if (at != std::string::npos && !digit(at + address.size()) && (at == 0 || !digit(at - 1)))
            return LogSign{"Liên lạc với địa chỉ phát tán mã độc " + address,
                           "Contact with the malware address " + address};
    }
    return std::nullopt;
}
} // namespace eyehorus
