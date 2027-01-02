// Free decryptors by family. Families and publishers: nomoreransom.org and
// noransom.kaspersky.com, read on the date in kAsOf. The limits of Akira, BlackBasta, LockBit 3,
// Mallox, Phobos, REvil and STOP come from the pages of their publishers or from reports on them;
// the others are common knowledge and were not checked. Only pages are named, never a download.
#include "eye_horus/RansomCures.h"

#include <algorithm>

namespace eyehorus {
namespace {
constexpr const char* kNoMoreRansom = "https://www.nomoreransom.org/en/decryption-tools.html";
constexpr const char* kKaspersky = "https://noransom.kaspersky.com/";

// "STOP/Djvu" and "stop / djvu" are the same: letters and digits, in small letters.
std::string plain(const std::string& text) {
    std::string out;
    for (const auto c : text)
        if ((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9'))
            out += c;
        else if (c >= 'A' && c <= 'Z')
            out += static_cast<char>(c + 32);
    return out;
}
std::vector<std::string> names(const std::string& family) {
    std::vector<std::string> out;
    for (std::size_t at = 0; at <= family.size();) {
        const auto end = std::min(family.find('/', at), family.size());
        if (auto name = plain(family.substr(at, end - at)); !name.empty())
            out.push_back(std::move(name));
        at = end + 1;
    }
    return out;
}
} // namespace

const std::vector<RansomCure>& RansomCures::all() {
    static const std::vector<RansomCure> list{
        {"LockBit 3 / LockBit", "Cảnh sát Nhật Bản / Japanese police", kNoMoreRansom,
         "Chỉ dùng được nếu mã nạn nhân nằm trong số khóa mà cảnh sát thu được. Chạy phần kiểm tra "
         "trước. Không dùng cho LockBit 5 hay mã độc giả danh LockBit",
         "Works only when your victim ID is among the keys the police seized. Run its check first. "
         "Not for LockBit 5 or malware that poses as LockBit"},
        {"Akira", "Avast", kNoMoreRansom,
         "Cần một cặp file: bản gốc và bản bị mã hóa; chỉ giải được file không lớn hơn bản gốc đó. "
         "Công cụ ra tháng 6/2023, không chắc hợp với bản mới hơn",
         "Needs a pair: the original and the encrypted file; files larger than that original "
         "cannot be decrypted. The tool is of June 2023 and may not fit newer versions"},
        {"BlackBasta", "SR Labs", kNoMoreRansom,
         "Chỉ cho file bị mã hóa từ 11/2022 tới 12/2023. File dưới 5.000 byte không cứu được, file "
         "trên 1 GB mất 5.000 byte đầu",
         "Files encrypted from November 2022 to December 2023 only. Files under 5,000 bytes stay "
         "lost; files over 1 GB lose their first 5,000 bytes"},
        {"Phobos / 8Base", "Cảnh sát Nhật Bản / Japanese police", kNoMoreRansom,
         "Đuôi .phobos, .8base, .elbie, .faust, .LIZARD; đuôi khác cũng nên thử",
         "Extensions .phobos, .8base, .elbie, .faust, .LIZARD; others are worth a try"},
        {"Hive", "KISA", kNoMoreRansom, "Chỉ cho phiên bản 1 đến 4", "Versions 1 to 4 only"},
        {"GandCrab", "Bitdefender", kNoMoreRansom, "Chỉ cho phiên bản 1, 4 và 5 tới 5.2",
         "Versions 1, 4 and 5 up to 5.2 only"},
        {"REvil / Sodinokibi", "Bitdefender", kNoMoreRansom,
         "Chỉ cho file bị mã hóa trước ngày 13/07/2021",
         "Files encrypted before 13 July 2021 only"},
        {"DarkSide", "Bitdefender", kNoMoreRansom, "Chỉ cho các bản cũ", "Old versions only"},
        {"Babuk", "Avast", kNoMoreRansom, "Chỉ cho các biến thể đã lộ khóa",
         "Variants whose keys leaked only"},
        {"BianLian", "Avast", kNoMoreRansom,
         "Chỉ cho một số biến thể cũ. Nhóm này về sau chỉ lấy cắp dữ liệu, không mã hóa",
         "Some old variants only. The group later stole data without encrypting"},
        {"TargetCompany / Mallox", "Avast", kNoMoreRansom,
         "Chỉ cho bản từ 01/2023 tới khoảng 02/2024, đuôi .mallox, .malox, .malloxx, .mallab, "
         ".ma1x0, .bitenc, .xollam. Phải chạy trên chính máy đã bị mã hóa, nên hãy thu chứng cứ "
         "xong trước",
         "Versions of January 2023 to about February 2024 only: .mallox, .malox, .malloxx, "
         ".mallab, .ma1x0, .bitenc, .xollam. It must run on the computer that was encrypted, so "
         "complete the evidence first"},
        {"STOP / Djvu", "Emsisoft", kNoMoreRansom,
         "Bản cũ (.djvu, .roland, .verasto) thường được; bản từ khoảng 08/2019 chỉ được trong một "
         "số ít trường hợp",
         "Old versions (.djvu, .roland, .verasto) mostly work; those since about August 2019 only "
         "in a few cases"},
        {"Conti", "Kaspersky", kKaspersky, "Chỉ cho biến thể đã lộ khóa",
         "The variant whose keys leaked only"},
        {"777", "Trend Micro", kNoMoreRansom, "", ""},
        {"AES_NI", "Kaspersky, Avast", kNoMoreRansom, "", ""},
        {"Agent.iih", "Kaspersky", kNoMoreRansom, "", ""},
        {"Alcatraz", "Avast", kNoMoreRansom, "", ""},
        {"Alpha", "Bleeping Computer", kNoMoreRansom, "", ""},
        {"Amnesia", "Emsisoft", kNoMoreRansom, "", ""},
        {"Amnesia2", "Emsisoft", kNoMoreRansom, "", ""},
        {"Annabelle", "Bitdefender, Bleeping Computer", kNoMoreRansom, "", ""},
        {"AstraLocker", "Emsisoft", kNoMoreRansom, "", ""},
        {"AtomSilo", "Avast", kNoMoreRansom, "", ""},
        {"Aura", "Kaspersky", kNoMoreRansom, "", ""},
        {"Aurora", "Bleeping Computer, Emsisoft", kNoMoreRansom, "", ""},
        {"AutoIt", "Kaspersky", kNoMoreRansom, "", ""},
        {"AutoLocky", "Trend Micro", kNoMoreRansom, "", ""},
        {"Avaddon", "Bitdefender, Emsisoft", kNoMoreRansom, "", ""},
        {"Avest", "Emsisoft", kNoMoreRansom, "", ""},
        {"BadBlock", "Trend Micro", kNoMoreRansom, "", ""},
        {"BarRax", "Check Point", kNoMoreRansom, "", ""},
        {"Bart", "Avast, Bitdefender", kNoMoreRansom, "", ""},
        {"BigBobRoss", "Avast, Emsisoft", kNoMoreRansom, "", ""},
        {"Bitcryptor", "Kaspersky", kNoMoreRansom, "", ""},
        {"Bitman", "Kaspersky", kKaspersky, "", ""},
        {"BTCWare", "Avast", kNoMoreRansom, "", ""},
        {"Cerber V1", "Trend Micro", kNoMoreRansom, "", ""},
        {"Chaos", "Truesec", kNoMoreRansom, "", ""},
        {"CheckMail7", "Emsisoft", kNoMoreRansom, "", ""},
        {"Chernolocker", "Emsisoft", kNoMoreRansom, "", ""},
        {"Chimera", "Kaspersky, Trend Micro", kNoMoreRansom, "", ""},
        {"CoinVault", "Kaspersky", kNoMoreRansom, "", ""},
        {"Cry128", "Emsisoft", kNoMoreRansom, "", ""},
        {"Cry9", "Emsisoft", kNoMoreRansom, "", ""},
        {"Cryakl", "Kaspersky", kNoMoreRansom, "", ""},
        {"Crybola", "Kaspersky", kNoMoreRansom, "", ""},
        {"CryCryptor", "ESET", kNoMoreRansom, "", ""},
        {"Crypt32", "Emsisoft", kNoMoreRansom, "", ""},
        {"Crypt888", "Avast", kNoMoreRansom, "", ""},
        {"Cryptokluchen", "Kaspersky", kNoMoreRansom, "", ""},
        {"CryptoMix", "CERT-PL, Avast", kNoMoreRansom, "", ""},
        {"CryptON", "Emsisoft", kNoMoreRansom, "", ""},
        {"CryptXXX", "Kaspersky, Trend Micro", kNoMoreRansom, "", ""},
        {"CrySIS", "Kaspersky, Trend Micro", kNoMoreRansom, "", ""},
        {"Cyborg", "Emsisoft", kNoMoreRansom, "", ""},
        {"Damage", "Emsisoft", kNoMoreRansom, "", ""},
        {"Democry", "Kaspersky", kNoMoreRansom, "", ""},
        {"Derialock", "Bleeping Computer", kNoMoreRansom, "", ""},
        {"Dharma", "Kaspersky", kNoMoreRansom, "", ""},
        {"Diavol", "Emsisoft", kNoMoreRansom, "", ""},
        {"DoNex", "Computest Security", kNoMoreRansom, "", ""},
        {"DragonCyber", "Emsisoft", kNoMoreRansom, "", ""},
        {"DXXD", "Trend Micro", kNoMoreRansom, "", ""},
        {"Egregor", "Kaspersky, Emsisoft", kNoMoreRansom, "", ""},
        {"ElvisPresley", "Emsisoft", kNoMoreRansom, "", ""},
        {"EncrypTile", "Avast", kNoMoreRansom, "", ""},
        {"Everbe 1.0", "Bleeping Computer", kNoMoreRansom, "", ""},
        {"FenixLocker", "No More Ransom", kNoMoreRansom, "", ""},
        {"FilesLocker", "Bleeping Computer", kNoMoreRansom, "", ""},
        {"Fonix", "Bitdefender, Kaspersky", kNoMoreRansom, "", ""},
        {"FortuneCrypt", "Kaspersky", kNoMoreRansom, "", ""},
        {"FunkSec", "Avast", kNoMoreRansom, "", ""},
        {"Fury", "Kaspersky", kNoMoreRansom, "", ""},
        {"GalactiCryper", "Emsisoft", kNoMoreRansom, "", ""},
        {"GetCrypt", "Emsisoft", kNoMoreRansom, "", ""},
        {"Globe", "Emsisoft, Trend Micro", kNoMoreRansom, "", ""},
        {"Globe2", "Emsisoft", kNoMoreRansom, "", ""},
        {"Globe3", "Emsisoft", kNoMoreRansom, "", ""},
        {"GlobeImposter", "Emsisoft", kNoMoreRansom, "", ""},
        {"GoGoogle", "Bitdefender", kNoMoreRansom, "", ""},
        {"Gomasom", "Emsisoft", kNoMoreRansom, "", ""},
        {"Hakbit", "Emsisoft", kNoMoreRansom, "", ""},
        {"HermeticRansom", "Avast", kNoMoreRansom, "", ""},
        {"HiddenTear", "Avast, Bleeping Computer", kNoMoreRansom, "", ""},
        {"HildaCrypt", "Emsisoft", kNoMoreRansom, "", ""},
        {"HKCrypt", "Emsisoft", kNoMoreRansom, "", ""},
        {"HomuWitch", "Avast", kNoMoreRansom, "", ""},
        {"Iams00rry", "Emsisoft", kNoMoreRansom, "", ""},
        {"InsaneCrypt", "Bleeping Computer", kNoMoreRansom, "", ""},
        {"Iwanttits", "Emsisoft", kNoMoreRansom, "", ""},
        {"Jaff", "Kaspersky", kNoMoreRansom, "", ""},
        {"JavaLocker", "Emsisoft", kNoMoreRansom, "", ""},
        {"Jett", "Politiet (Norway)", kNoMoreRansom, "", ""},
        {"Jigsaw", "Check Point, Trend Micro, Bleeping Computer, Emsisoft", kNoMoreRansom, "", ""},
        {"JSWorm 2.0", "Emsisoft", kNoMoreRansom, "", ""},
        {"JSWorm 4.0", "Emsisoft", kNoMoreRansom, "", ""},
        {"Judge", "Tesorion", kNoMoreRansom, "", ""},
        {"Kokokrypt", "Emsisoft", kNoMoreRansom, "", ""},
        {"LambdaLocker", "Avast", kNoMoreRansom, "", ""},
        {"Lamer", "Kaspersky", kNoMoreRansom, "", ""},
        {"LeChiffre", "Trend Micro", kNoMoreRansom, "", ""},
        {"Linux.Encoder", "Bitdefender", kNoMoreRansom, "", ""},
        {"LockerGoga", "Bitdefender", kNoMoreRansom, "", ""},
        {"LockFile", "Avast", kNoMoreRansom, "", ""},
        {"Loocipher", "Emsisoft, KISA", kNoMoreRansom, "", ""},
        {"Lorenz", "Tesorion", kNoMoreRansom, "", ""},
        {"Lortok", "Kaspersky", kNoMoreRansom, "", ""},
        {"MacRansom", "Trend Micro", kNoMoreRansom, "", ""},
        {"MafiaWare666", "Avast", kNoMoreRansom, "", ""},
        {"Magniber", "KISA", kNoMoreRansom, "", ""},
        {"Mapo", "CERT-PL", kNoMoreRansom, "", ""},
        {"Marlboro", "Emsisoft", kNoMoreRansom, "", ""},
        {"Marsjoke / Polyglot", "Kaspersky", kNoMoreRansom, "", ""},
        {"Maze", "Kaspersky, Emsisoft", kNoMoreRansom, "", ""},
        {"MegaCortex", "Bitdefender", kNoMoreRansom, "", ""},
        {"MegaLocker", "Emsisoft", kNoMoreRansom, "", ""},
        {"Merry X-Mas", "Emsisoft, Check Point", kNoMoreRansom, "", ""},
        {"Midnight", "Avast", kNoMoreRansom, "", ""},
        {"Mira", "F-Secure", kNoMoreRansom, "", ""},
        {"MirCop", "Trend Micro", kNoMoreRansom, "", ""},
        {"Mole", "CERT-PL", kNoMoreRansom, "", ""},
        {"Muhstik", "Emsisoft", kNoMoreRansom, "", ""},
        {"Nemty", "Tesorion", kNoMoreRansom, "", ""},
        {"Nemucod", "Trend Micro, Emsisoft", kNoMoreRansom, "", ""},
        {"NemucodAES", "Emsisoft", kNoMoreRansom, "", ""},
        {"Nmoreira", "Emsisoft", kNoMoreRansom, "", ""},
        {"Noobcrypt", "Avast", kNoMoreRansom, "", ""},
        {"NoWay", "Emsisoft", kNoMoreRansom, "", ""},
        {"Onyx2", "Truesec", kNoMoreRansom, "", ""},
        {"Ouroboros", "Bitdefender", kNoMoreRansom, "", ""},
        {"Ozozalocker", "Emsisoft", kNoMoreRansom, "", ""},
        {"Paradise", "Emsisoft", kNoMoreRansom, "", ""},
        {"Pewcrypt", "Emsisoft", kNoMoreRansom, "", ""},
        {"Philadelphia", "Emsisoft", kNoMoreRansom, "", ""},
        {"Planetary", "Emsisoft", kNoMoreRansom, "", ""},
        {"Pletor", "Kaspersky", kNoMoreRansom, "", ""},
        {"Plutocrypt", "Prodaft", kNoMoreRansom, "", ""},
        {"Popcorn", "ElevenPaths", kNoMoreRansom, "", ""},
        {"Professeur", "Emsisoft", kNoMoreRansom, "", ""},
        {"Prometheus", "CyCraft, Avast", kNoMoreRansom, "", ""},
        {"Puma", "Emsisoft", kNoMoreRansom, "", ""},
        {"Pylocky", "Cisco, Police nationale", kNoMoreRansom, "", ""},
        {"RagnarLocker", "KISA", kNoMoreRansom, "", ""},
        {"Ragnarok", "Emsisoft", kNoMoreRansom, "", ""},
        {"Rakhni", "Kaspersky", kNoMoreRansom, "", ""},
        {"RanHassan", "Bitdefender", kNoMoreRansom, "", ""},
        {"Rannoh", "Kaspersky", kNoMoreRansom, "", ""},
        {"Ransomwared", "Emsisoft", kNoMoreRansom, "", ""},
        {"Rector", "Kaspersky", kKaspersky, "", ""},
        {"RedRum", "Emsisoft", kNoMoreRansom, "", ""},
        {"Rhysida", "Avast", kNoMoreRansom, "", ""},
        {"Rotor", "Kaspersky", kNoMoreRansom, "", ""},
        {"Sekhmet", "Kaspersky, Emsisoft", kNoMoreRansom, "", ""},
        {"Shade", "Kaspersky, McAfee", kNoMoreRansom, "", ""},
        {"SimpleLocker", "KISA, ESET", kNoMoreRansom, "", ""},
        {"SNSLocker", "Trend Micro", kNoMoreRansom, "", ""},
        {"Solidbit", "Truesec", kNoMoreRansom, "", ""},
        {"SpartCrypt", "Emsisoft", kNoMoreRansom, "", ""},
        {"Stampado", "Trend Micro, Emsisoft", kNoMoreRansom, "", ""},
        {"SynAck", "Emsisoft", kNoMoreRansom, "", ""},
        {"Syrk", "Emsisoft", kNoMoreRansom, "", ""},
        {"Tarrak", "Avast", kNoMoreRansom, "", ""},
        {"Teamxrat / Xpan", "Trend Micro", kNoMoreRansom, "", ""},
        {"TeslaCrypt", "Kaspersky, McAfee, Trend Micro, Cisco", kNoMoreRansom, "", ""},
        {"Thanatos", "Cisco", kNoMoreRansom, "", ""},
        {"ThunderX", "Tesorion", kNoMoreRansom, "", ""},
        {"Trustezeb", "ESET", kNoMoreRansom, "", ""},
        {"TurkStatic", "Emsisoft", kNoMoreRansom, "", ""},
        {"Vandev", "Kaspersky", kKaspersky, "", ""},
        {"VCryptor", "ElevenPaths", kNoMoreRansom, "", ""},
        {"WannaCryFake", "Emsisoft", kNoMoreRansom, "", ""},
        {"Wildfire", "Kaspersky, McAfee", kNoMoreRansom, "", ""},
        {"XData", "Kaspersky", kNoMoreRansom, "", ""},
        {"Xorbat", "Trend Micro", kNoMoreRansom, "", ""},
        {"Xorist", "Trend Micro, Emsisoft, Kaspersky", kNoMoreRansom, "", ""},
        {"Yanluowang", "Kaspersky", kKaspersky, "", ""},
        {"Yatron", "Kaspersky", kNoMoreRansom, "", ""},
        {"ZeroFucks", "Emsisoft", kNoMoreRansom, "", ""},
        {"Ziggy", "Emsisoft", kNoMoreRansom, "", ""},
        {"Zorab", "Emsisoft", kNoMoreRansom, "", ""},
        {"ZQ", "Emsisoft", kNoMoreRansom, "", ""},
    };
    return list;
}
std::vector<RansomCure> RansomCures::find(const std::string& family) {
    std::vector<RansomCure> out;
    // What stands in brackets explains the name and is no name: "InternalTool2M (LockBit fake)".
    const auto wanted = names(family.substr(0, family.find('(')));
    for (const auto& cure : all()) {
        const auto known = names(cure.family);
        if (std::any_of(wanted.begin(), wanted.end(), [&](const auto& name) {
                return std::find(known.begin(), known.end(), name) != known.end();
            }))
            out.push_back(cure);
    }
    return out;
}
const std::vector<RansomCures::Text>& RansomCures::ways() {
    static const std::vector<Text> list{
        {"Xác định đúng dòng mã độc trước: eye_horus --ransom identify với bản sao của ghi chú và "
         "một file bị mã hóa. Dùng nhầm công cụ có thể làm hỏng file",
         "Identify the family first: eye_horus --ransom identify with copies of the note and one "
         "encrypted file. The wrong tool can damage files"},
        {"Tìm công cụ chính thức cho đúng dòng và đúng phiên bản. Có công cụ không có nghĩa là "
         "chắc chắn giải mã được",
         "Look for the official tool for that family and version. That a tool exists does not mean "
         "that it works for you"},
        {"Phục hồi từ bản sao lưu có trước lúc bị nhiễm. Đây là cách chắc nhất",
         "Restore a backup from before the infection. This is the surest way"},
        {"Tìm phần còn sót trong bản sao ổ đĩa: shadow copy, file mà phần mềm chống mã độc đã giữ "
         "lại (C:\\Windows\\CryptoGuard), file đã xóa, bản sao trong email hay trên đám mây",
         "Search the disk image for what is left: shadow copies, files kept by the security "
         "software (C:\\Windows\\CryptoGuard), deleted files, copies in mail or in the cloud"},
        {"Tìm khóa trong bản chụp RAM: một số dòng để lại khóa khi máy chưa khởi động lại. Việc "
         "này cần chuyên gia, nên hãy giữ file RAM",
         "Look for the key in the memory image: some families leave it there until a restart. That "
         "takes a specialist, so keep the image"},
        {"Cứu một phần file lớn: nhiều dòng chỉ mã hóa từng đoạn, nên file SQL (.mdf, .bak) hay ổ "
         "máy ảo có thể còn phần đọc được. Nhờ dịch vụ phục hồi dữ liệu, làm trên bản sao",
         "Save parts of large files: many families encrypt pieces only, so SQL files (.mdf, .bak) "
         "or virtual disks may still hold readable parts. Ask a data recovery service and work on "
         "a copy"},
        {"Chưa có cách nào thì giữ file đã mã hóa và ghi chú, rồi vài tháng tra lại một lần. Khóa "
         "của nhiều nhóm được công bố sau khi họ bị bắt",
         "When nothing works, keep the encrypted files and the note and look again every few "
         "months. The keys of many groups came out after arrests"},
    };
    return list;
}
const std::vector<RansomCures::Text>& RansomCures::care() {
    static const std::vector<Text> list{
        {"Thu đủ chứng cứ và diệt mã độc trước, nếu không file sẽ bị mã hóa lại",
         "Complete the evidence and remove the malware first, or the files are encrypted again"},
        {"Chỉ tải công cụ từ nomoreransom.org hoặc trang của chính hãng. Nhiều trang giải mã là "
         "lừa đảo hoặc chứa mã độc",
         "Get tools only from nomoreransom.org or the maker. Many decryption sites are fraud or "
         "carry malware"},
        {"Chép file đã mã hóa sang ổ khác và làm trên bản chép. Không bao giờ chạy trên bản duy "
         "nhất",
         "Copy the encrypted files to another disk and work on that copy, never on the only one"},
        {"Thử vài file nhỏ trước, mở ra xem đúng chưa, rồi mới chạy hết",
         "Try a few small files first and open them before you run it on everything"},
        {"Đừng đổi tên hay đuôi file trước khi giải mã, và giữ lại ghi chú tống tiền vì nhiều công "
         "cụ cần nó",
         "Do not rename files or change extensions before decrypting, and keep the ransom note, "
         "which many tools need"},
    };
    return list;
}
} // namespace eyehorus
