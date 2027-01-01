#include "WifiTelemetry.h"

#if defined(__linux__)
#include <linux/genetlink.h>
#include <linux/netlink.h>
#include <linux/nl80211.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>

#include <algorithm>
#include <array>
#include <cerrno>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <iomanip>
#include <iterator>
#include <map>
#include <sstream>
#include <string>
#include <utility>
#include <vector>

namespace {

std::size_t align4(std::size_t size) {
    return (size + 3U) & ~static_cast<std::size_t>(3U);
}

class Attribute {
private:
    const unsigned char* bytes_ = nullptr;
    std::size_t length_ = 0;

public:
    Attribute() = default;
    Attribute(const unsigned char* bytes, std::size_t length) : bytes_(bytes), length_(length) {}

    bool present() const {
        return bytes_ != nullptr;
    }
    std::size_t size() const {
        return length_;
    }
    const unsigned char* data() const {
        return bytes_;
    }
    unsigned asUnsigned(unsigned fallback = 0) const {
        std::uint32_t value = 0;
        if (length_ == 1 && bytes_ != nullptr) {
            return bytes_[0];
        }
        if (length_ >= 4 && bytes_ != nullptr) {
            std::memcpy(&value, bytes_, sizeof(value));
            return value;
        }
        if (length_ >= 2 && bytes_ != nullptr) {
            std::uint16_t small = 0;
            std::memcpy(&small, bytes_, sizeof(small));
            return small;
        }
        return fallback;
    }
    int asSigned(int fallback = -1) const {
        if (length_ == 1 && bytes_ != nullptr) {
            return static_cast<signed char>(bytes_[0]);
        }
        if (length_ >= 4 && bytes_ != nullptr) {
            std::int32_t value = 0;
            std::memcpy(&value, bytes_, sizeof(value));
            return value;
        }
        return fallback;
    }
    std::string asText() const {
        if (!present()) {
            return {};
        }
        const auto* end = std::find(bytes_, bytes_ + length_, static_cast<unsigned char>(0));
        return std::string(reinterpret_cast<const char*>(bytes_),
                           static_cast<std::size_t>(end - bytes_));
    }
};

Attribute findAttribute(const unsigned char* data, std::size_t size, std::uint16_t type) {
    if (data == nullptr) {
        return {};
    }
    std::size_t position = 0;
    while (size - position >= sizeof(nlattr)) {
        nlattr attribute{};
        std::memcpy(&attribute, data + position, sizeof(attribute));
        if (attribute.nla_len < sizeof(nlattr) || attribute.nla_len > size - position) {
            break;
        }
        if ((attribute.nla_type & NLA_TYPE_MASK) == type) {
            return Attribute(data + position + sizeof(nlattr), attribute.nla_len - sizeof(nlattr));
        }
        const std::size_t increment = align4(attribute.nla_len);
        if (increment > size - position) {
            break;
        }
        position += increment;
    }
    return {};
}

std::string macText(const Attribute& attr) {
    if (attr.size() != 6) {
        return {};
    }
    std::ostringstream out;
    out << std::hex << std::setfill('0');
    for (std::size_t i = 0; i < attr.size(); ++i) {
        if (i != 0) {
            out << ':';
        }
        out << std::setw(2) << static_cast<unsigned>(attr.data()[i]);
    }
    return out.str();
}

class NetlinkClient {
private:
    int fd_ = -1;
    std::uint32_t sequence_ = 0;
    int error_ = 0;

    static void appendAttribute(std::vector<unsigned char>& message, std::uint16_t type,
                                const void* data, std::size_t length) {
        const std::size_t oldSize = message.size();
        const std::size_t total = sizeof(nlattr) + length;
        message.resize(oldSize + align4(total), 0);
        nlattr attr{};
        attr.nla_len = static_cast<std::uint16_t>(total);
        attr.nla_type = type;
        std::memcpy(message.data() + oldSize, &attr, sizeof(attr));
        if (length != 0) {
            std::memcpy(message.data() + oldSize + sizeof(attr), data, length);
        }
    }

public:
    NetlinkClient() {
        fd_ = socket(AF_NETLINK, SOCK_RAW, NETLINK_GENERIC);
        if (fd_ < 0) {
            return;
        }
        sockaddr_nl addr{};
        addr.nl_family = AF_NETLINK;
        if (bind(fd_, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) != 0) {
            close(fd_);
            fd_ = -1;
            return;
        }
        timeval timeout{};
        timeout.tv_sec = 0;
        timeout.tv_usec = 700000;
        setsockopt(fd_, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout));
    }
    ~NetlinkClient() {
        if (fd_ >= 0) {
            close(fd_);
        }
    }
    NetlinkClient(const NetlinkClient&) = delete;
    NetlinkClient& operator=(const NetlinkClient&) = delete;

    // errno reported by the kernel for the last request, 0 on success.
    int error() const {
        return error_;
    }

    std::vector<std::vector<unsigned char>> request(std::uint16_t family, std::uint8_t command,
                                                    std::uint16_t firstAttr = 0,
                                                    const void* value = nullptr,
                                                    std::size_t length = 0, bool dump = false,
                                                    bool acknowledge = false) {
        std::vector<std::vector<unsigned char>> results;
        error_ = fd_ < 0 ? ENOTCONN : 0;
        if (fd_ < 0) {
            return results;
        }
        std::vector<unsigned char> message(NLMSG_HDRLEN + GENL_HDRLEN, 0);
        if (firstAttr != 0 && value != nullptr) {
            appendAttribute(message, firstAttr, value, length);
        }
        const std::uint32_t seq = ++sequence_;
        nlmsghdr header{};
        header.nlmsg_len = static_cast<std::uint32_t>(message.size());
        header.nlmsg_type = family;
        header.nlmsg_flags = static_cast<std::uint16_t>(NLM_F_REQUEST | (dump ? NLM_F_DUMP : 0) |
                                                        (acknowledge ? NLM_F_ACK : 0));
        header.nlmsg_seq = seq;
        std::memcpy(message.data(), &header, sizeof(header));
        genlmsghdr commandHeader{};
        commandHeader.cmd = command;
        commandHeader.version = 1;
        std::memcpy(message.data() + NLMSG_HDRLEN, &commandHeader, sizeof(commandHeader));

        sockaddr_nl kernel{};
        kernel.nl_family = AF_NETLINK;
        if (sendto(fd_, message.data(), message.size(), 0, reinterpret_cast<sockaddr*>(&kernel),
                   sizeof(kernel)) < 0) {
            error_ = errno;
            return results;
        }

        std::array<unsigned char, 32768> buffer{};
        for (int tries = 0; tries < 64; ++tries) {
            const ssize_t received = recv(fd_, buffer.data(), buffer.size(), 0);
            if (received <= 0) {
                error_ = received < 0 ? errno : ENODATA;
                break;
            }
            std::size_t offset = 0;
            bool done = false;
            while (static_cast<std::size_t>(received) - offset >= sizeof(nlmsghdr)) {
                nlmsghdr reply{};
                std::memcpy(&reply, buffer.data() + offset, sizeof(reply));
                if (reply.nlmsg_len < NLMSG_HDRLEN ||
                    reply.nlmsg_len > static_cast<std::size_t>(received) - offset) {
                    done = true;
                    break;
                }
                if (reply.nlmsg_seq == seq) {
                    if (reply.nlmsg_type == NLMSG_DONE || reply.nlmsg_type == NLMSG_ERROR) {
                        done = true;
                        if (reply.nlmsg_type == NLMSG_ERROR &&
                            reply.nlmsg_len >= NLMSG_HDRLEN + sizeof(int)) {
                            int code = 0;
                            std::memcpy(&code, buffer.data() + offset + NLMSG_HDRLEN, sizeof(code));
                            error_ = -code;
                        }
                    } else if (reply.nlmsg_len >= NLMSG_HDRLEN + GENL_HDRLEN) {
                        const auto* begin = buffer.data() + offset + NLMSG_HDRLEN + GENL_HDRLEN;
                        const std::size_t amount = reply.nlmsg_len - NLMSG_HDRLEN - GENL_HDRLEN;
                        results.emplace_back(begin, begin + amount);
                    }
                }
                const std::size_t next = align4(reply.nlmsg_len);
                if (next > static_cast<std::size_t>(received) - offset) {
                    break;
                }
                offset += next;
            }
            if (done || (!dump && !results.empty())) {
                break;
            }
        }
        return results;
    }

    int familyId(const char* name) {
        const auto responses = request(GENL_ID_CTRL, CTRL_CMD_GETFAMILY, CTRL_ATTR_FAMILY_NAME,
                                       name, std::strlen(name) + 1);
        if (responses.empty()) {
            return -1;
        }
        const auto& bytes = responses.front();
        const Attribute id = findAttribute(bytes.data(), bytes.size(), CTRL_ATTR_FAMILY_ID);
        return id.present() ? static_cast<int>(id.asUnsigned()) : -1;
    }

    // Join the nl80211 "scan" event group. Use a socket that sends no requests.
    bool joinScanEvents() {
        const char name[] = "nl80211";
        const auto responses =
            request(GENL_ID_CTRL, CTRL_CMD_GETFAMILY, CTRL_ATTR_FAMILY_NAME, name, sizeof(name));
        if (responses.empty()) {
            return false;
        }
        const auto& bytes = responses.front();
        const Attribute groups = findAttribute(bytes.data(), bytes.size(), CTRL_ATTR_MCAST_GROUPS);
        for (std::uint16_t i = 1; groups.present() && i <= 32; ++i) {
            const Attribute group = findAttribute(groups.data(), groups.size(), i);
            if (!group.present() ||
                findAttribute(group.data(), group.size(), CTRL_ATTR_MCAST_GRP_NAME).asText() !=
                    "scan") {
                continue;
            }
            const unsigned id =
                findAttribute(group.data(), group.size(), CTRL_ATTR_MCAST_GRP_ID).asUnsigned();
            return setsockopt(fd_, SOL_NETLINK, NETLINK_ADD_MEMBERSHIP, &id, sizeof(id)) == 0;
        }
        return false;
    }

    // True when the kernel reports a finished scan for this interface before the deadline.
    bool waitForScan(int family, int index, std::chrono::steady_clock::time_point deadline) {
        std::array<unsigned char, 32768> buffer{};
        while (std::chrono::steady_clock::now() < deadline) {
            const ssize_t received = recv(fd_, buffer.data(), buffer.size(), 0);
            if (received < 0 && (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR)) {
                continue;
            }
            if (received < static_cast<ssize_t>(NLMSG_HDRLEN + GENL_HDRLEN)) {
                return false;
            }
            nlmsghdr header{};
            genlmsghdr event{};
            std::memcpy(&header, buffer.data(), sizeof(header));
            std::memcpy(&event, buffer.data() + NLMSG_HDRLEN, sizeof(event));
            const std::size_t skip = NLMSG_HDRLEN + GENL_HDRLEN;
            const Attribute target =
                findAttribute(buffer.data() + skip, static_cast<std::size_t>(received) - skip,
                              NL80211_ATTR_IFINDEX);
            if (header.nlmsg_type != family || static_cast<int>(target.asUnsigned()) != index) {
                continue;
            }
            if (event.cmd == NL80211_CMD_NEW_SCAN_RESULTS) {
                return true;
            }
            if (event.cmd == NL80211_CMD_SCAN_ABORTED) {
                return false;
            }
        }
        return false;
    }
};

std::string ssidFromInformationElements(const Attribute& elements) {
    const unsigned char* bytes = elements.data();
    const std::size_t size = elements.size();
    if (bytes == nullptr) {
        return {};
    }
    for (std::size_t at = 0; at + 2 <= size;) {
        const unsigned id = bytes[at];
        const unsigned length = bytes[at + 1];
        at += 2;
        if (length > size - at) {
            break;
        }
        if (id == 0) {
            return std::string(reinterpret_cast<const char*>(bytes + at), length);
        }
        at += length;
    }
    return {};
}

void readCachedAssociation(NetlinkClient& netlink, int family, int index, WifiSample& sample) {
    const auto responses = netlink.request(static_cast<std::uint16_t>(family), NL80211_CMD_GET_SCAN,
                                           NL80211_ATTR_IFINDEX, &index, sizeof(index), true);
    for (const auto& bytes : responses) {
        const auto network = nl80211wire::parseBss(bytes.data(), bytes.size());
        if (!network || !network->associated) {
            continue;
        }
        sample.setConnected(true);
        sample.setBssid(network->bssid);
        sample.setSsid(network->ssid);
        if (network->frequencyMhz > 0) {
            sample.setFrequencyMhz(network->frequencyMhz);
        }
        if (network->rssiDbm) {
            sample.setRssiDbm(*network->rssiDbm);
        }
        return;
    }
}

double bitrate(const Attribute& details, std::uint16_t type) {
    const Attribute rates = findAttribute(details.data(), details.size(), type);
    if (!rates.present()) {
        return -1.0;
    }
    Attribute rate = findAttribute(rates.data(), rates.size(), NL80211_RATE_INFO_BITRATE32);
    if (!rate.present()) {
        rate = findAttribute(rates.data(), rates.size(), NL80211_RATE_INFO_BITRATE);
    }
    return rate.present() ? static_cast<double>(rate.asUnsigned()) / 10.0 : -1.0;
}

void readNoise(NetlinkClient& netlink, int family, int index, WifiSample& sample) {
    const auto responses =
        netlink.request(static_cast<std::uint16_t>(family), NL80211_CMD_GET_SURVEY,
                        NL80211_ATTR_IFINDEX, &index, sizeof(index), true);
    for (const auto& bytes : responses) {
        if (const auto noise = nl80211wire::parseSurveyNoise(bytes.data(), bytes.size())) {
            sample.setNoiseDbm(*noise);
            return;
        }
    }
}

void readStationDetails(NetlinkClient& netlink, int family, int index, WifiSample& sample) {
    if (sample.bssid().empty()) {
        return;
    }
    const auto responses =
        netlink.request(static_cast<std::uint16_t>(family), NL80211_CMD_GET_STATION,
                        NL80211_ATTR_IFINDEX, &index, sizeof(index), true);
    for (const auto& bytes : responses) {
        const Attribute details = findAttribute(bytes.data(), bytes.size(), NL80211_ATTR_STA_INFO);
        if (!details.present()) {
            continue;
        }
        const Attribute signal =
            findAttribute(details.data(), details.size(), NL80211_STA_INFO_SIGNAL);
        if (signal.present()) {
            sample.setRssiDbm(signal.asSigned());
        }
        sample.setTxRateMbps(bitrate(details, NL80211_STA_INFO_TX_BITRATE));
        sample.setRxRateMbps(bitrate(details, NL80211_STA_INFO_RX_BITRATE));
        break;
    }
}

// The scan cache lists the whole BSS set again under every interface of a radio,
// so entries are requested per interface.
std::vector<WifiNetwork> cachedNetworks(NetlinkClient& client, int family, int index,
                                        const std::string& name) {
    std::vector<WifiNetwork> found;
    for (const auto& bytes :
         client.request(static_cast<std::uint16_t>(family), NL80211_CMD_GET_SCAN,
                        NL80211_ATTR_IFINDEX, &index, sizeof(index), true)) {
        if (auto network = nl80211wire::parseBss(bytes.data(), bytes.size())) {
            network->interfaceName = name;
            found.push_back(std::move(*network));
        }
    }
    return found;
}

std::vector<std::pair<int, std::string>> wirelessInterfaces(NetlinkClient& client, int family) {
    std::vector<std::pair<int, std::string>> found;
    for (const auto& bytes : client.request(static_cast<std::uint16_t>(family),
                                            NL80211_CMD_GET_INTERFACE, 0, nullptr, 0, true)) {
        const Attribute index = findAttribute(bytes.data(), bytes.size(), NL80211_ATTR_IFINDEX);
        const Attribute name = findAttribute(bytes.data(), bytes.size(), NL80211_ATTR_IFNAME);
        if (index.present() && name.present()) {
            found.emplace_back(static_cast<int>(index.asUnsigned()), name.asText());
        }
    }
    return found;
}

} // namespace

std::optional<WifiNetwork> nl80211wire::parseBss(const unsigned char* attributes,
                                                 std::size_t size) {
    const Attribute bss = findAttribute(attributes, size, NL80211_ATTR_BSS);
    if (!bss.present()) {
        return std::nullopt;
    }
    WifiNetwork network;
    network.bssid = macText(findAttribute(bss.data(), bss.size(), NL80211_BSS_BSSID));
    if (network.bssid.empty()) {
        return std::nullopt;
    }
    Attribute elements = findAttribute(bss.data(), bss.size(), NL80211_BSS_INFORMATION_ELEMENTS);
    if (!elements.present()) {
        elements = findAttribute(bss.data(), bss.size(), NL80211_BSS_BEACON_IES);
    }
    network.ssid = ssidFromInformationElements(elements);
    if (network.ssid.find_first_not_of('\0') == std::string::npos) {
        network.ssid.clear(); // hidden networks may send an all-zero name
    }
    const Attribute frequency = findAttribute(bss.data(), bss.size(), NL80211_BSS_FREQUENCY);
    if (frequency.present()) {
        network.frequencyMhz = static_cast<int>(frequency.asUnsigned());
    }
    const Attribute mbm = findAttribute(bss.data(), bss.size(), NL80211_BSS_SIGNAL_MBM);
    if (mbm.size() >= 4) {
        network.rssiDbm = mbm.asSigned() / 100;
    }
    const Attribute unspecified = findAttribute(bss.data(), bss.size(), NL80211_BSS_SIGNAL_UNSPEC);
    if (unspecified.present() && unspecified.asUnsigned() <= 100) {
        network.signalPercent = static_cast<int>(unspecified.asUnsigned());
    }
    const Attribute status = findAttribute(bss.data(), bss.size(), NL80211_BSS_STATUS);
    network.associated = status.present() && status.asUnsigned() == NL80211_BSS_STATUS_ASSOCIATED;
    return network;
}

std::optional<int> nl80211wire::parseSurveyNoise(const unsigned char* attributes,
                                                 std::size_t size) {
    const Attribute survey = findAttribute(attributes, size, NL80211_ATTR_SURVEY_INFO);
    if (!survey.present() ||
        !findAttribute(survey.data(), survey.size(), NL80211_SURVEY_INFO_IN_USE).present()) {
        return std::nullopt;
    }
    const Attribute noise = findAttribute(survey.data(), survey.size(), NL80211_SURVEY_INFO_NOISE);
    return noise.size() == 1 ? std::optional<int>(noise.asSigned()) : std::nullopt;
}

WifiScanResult WifiTelemetry::scan(bool trigger) {
    WifiScanResult result;
    NetlinkClient client;
    const int family = client.familyId("nl80211");
    if (family < 0) {
        result.note = "No Wi-Fi driver is loaded (nl80211 not present)";
        return result;
    }
    const auto interfaces = wirelessInterfaces(client, family);
    if (interfaces.empty()) {
        result.note = "No Wi-Fi adapter found";
        return result;
    }
    bool allFresh = trigger;
    for (const auto& [index, name] : interfaces) {
        if (trigger) {
            NetlinkClient events; // joined first, so a quick scan cannot be missed
            const bool listening = events.joinScanEvents();
            client.request(static_cast<std::uint16_t>(family), NL80211_CMD_TRIGGER_SCAN,
                           NL80211_ATTR_IFINDEX, &index, sizeof(index), false, true);
            const int code = client.error();
            // EBUSY: another program is already scanning; wait for its results.
            const bool completed =
                listening && (code == 0 || code == EBUSY) &&
                events.waitForScan(family, index,
                                   std::chrono::steady_clock::now() + std::chrono::seconds(12));
            if (!completed) {
                allFresh = false;
                result.note =
                    code == EPERM || code == EACCES
                        ? "A new scan needs root or CAP_NET_ADMIN; showing the system cache"
                    : code == ENETDOWN ? name + " is down; showing the system cache"
                                       : "No new scan completed; showing the system cache";
            }
        }
        auto found = cachedNetworks(client, family, index, name);
        result.networks.insert(result.networks.end(), std::make_move_iterator(found.begin()),
                               std::make_move_iterator(found.end()));
    }
    result.fresh = allFresh;
    sortNetworks(result.networks);
    return result;
}

const char* WifiTelemetry::backendName() {
    return "Linux generic netlink / nl80211 / cfg80211 (read-only)";
}

std::vector<WifiSample> WifiTelemetry::collect() {
    NetlinkClient client;
    const int family = client.familyId("nl80211");
    if (family < 0) {
        return {};
    }
    const auto interfaces = client.request(static_cast<std::uint16_t>(family),
                                           NL80211_CMD_GET_INTERFACE, 0, nullptr, 0, true);
    std::vector<WifiSample> all;
    for (const auto& bytes : interfaces) {
        const Attribute ifindex = findAttribute(bytes.data(), bytes.size(), NL80211_ATTR_IFINDEX);
        const Attribute ifname = findAttribute(bytes.data(), bytes.size(), NL80211_ATTR_IFNAME);
        if (!ifindex.present() || !ifname.present()) {
            continue;
        }
        WifiSample sample;
        sample.setInterfaceName(ifname.asText());
        sample.setInterfaceMac(
            macText(findAttribute(bytes.data(), bytes.size(), NL80211_ATTR_MAC)));
        sample.setSource("nl80211");
        readCachedAssociation(client, family, static_cast<int>(ifindex.asUnsigned()), sample);
        if (sample.connected()) {
            readStationDetails(client, family, static_cast<int>(ifindex.asUnsigned()), sample);
            readNoise(client, family, static_cast<int>(ifindex.asUnsigned()), sample);
        } else {
            sample.setNote("Disconnected, or associated BSS not exposed by driver/permissions");
        }
        all.push_back(std::move(sample));
    }
    return all;
}
#endif
