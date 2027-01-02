#include "SnmpMonitor.h"
#include <algorithm>
#include <cstdlib>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>
#ifdef NETMON_HAVE_NETSNMP
#include <array>
#include <chrono>
#include <mutex>
#ifdef _MSC_VER
#pragma warning(push, 0)
#endif
#include <net-snmp/net-snmp-config.h>

#include <net-snmp/net-snmp-includes.h>
#ifdef _MSC_VER
#pragma warning(pop)
#endif
#include <openssl/crypto.h>
#endif
namespace netops {
namespace {
class UnsupportedBackend final : public SnmpBackend {
public:
    SnmpReading read(const SnmpProfile&, int) override {
        return SnmpReading(ProbeStatus::Error);
    }
};
#ifdef NETMON_HAVE_NETSNMP
// Serializes library initialization and use; a private session for each request.
// Numeric OIDs, no SET, default credentials, or protocol downgrade.
std::mutex& snmpMutex() {
    static std::mutex guard;
    return guard;
}
// Values typed in by the user. Caller holds snmpMutex().
std::map<std::string, std::string>& typedSecrets() {
    static std::map<std::string, std::string> values;
    return values;
}
const char* secret(const char* name) {
    if (const char* value = std::getenv(name); value && *value)
        return value;
    const auto typed = typedSecrets().find(name);
    return typed == typedSecrets().end() ? nullptr : typed->second.c_str();
}
using Session = std::unique_ptr<void, decltype(&snmp_sess_close)>;
// Caller holds snmpMutex(). Empty when credentials are missing or invalid.
Session openSession(const SnmpProfile& p, int timeout) {
    const auto none = []() { return Session(nullptr, &snmp_sess_close); };
    static const bool initialized = []() {
        netsnmp_ds_set_boolean(NETSNMP_DS_LIBRARY_ID, NETSNMP_DS_LIB_DONT_READ_CONFIGS, 1);
        netsnmp_ds_set_boolean(NETSNMP_DS_LIBRARY_ID, NETSNMP_DS_LIB_DONT_PERSIST_STATE, 1);
        // Only numeric OIDs are used: skip MIB files, whose parse errors flood the terminal.
#ifdef _WIN32
        SOCK_STARTUP;
        _putenv_s("MIBS", ";"); // an empty value would remove the variable
#else
        setenv("MIBS", "", 1);
#endif
        init_snmp("netmonitor");
        return true;
    }();
    (void)initialized;
    netsnmp_session s{};
    snmp_sess_init(&s);
    std::string peer = "udp:" + p.address() + ":161";
    s.peername = peer.data();
    s.timeout = static_cast<long>(timeout) * 1000L;
    s.retries = 0;
    class CleanKeys {
        netsnmp_session& s_;

    public:
        explicit CleanKeys(netsnmp_session& s) : s_(s) {}
        ~CleanKeys() {
            OPENSSL_cleanse(s_.securityAuthKey, sizeof(s_.securityAuthKey));
            OPENSSL_cleanse(s_.securityPrivKey, sizeof(s_.securityPrivKey));
        }
    } clean(s);
    if (p.version() == SnmpVersion::V3) {
        const char* user = secret("NETMON_SNMP_USER");
        const char* auth = secret("NETMON_SNMP_AUTH");
        const char* priv = secret("NETMON_SNMP_PRIV");
        if (!user || !auth || !priv)
            return none();
        const std::string_view u(user), a(auth), v(priv);
        if (u.empty() || u.size() > 32 || a.size() < 8 || a.size() > 256 || v.size() < 8 ||
            v.size() > 256)
            return none();
        s.version = SNMP_VERSION_3;
        s.securityModel = SNMP_SEC_MODEL_USM;
        s.securityName = const_cast<char*>(user);
        s.securityNameLen = u.size();
        s.securityLevel = SNMP_SEC_LEVEL_AUTHPRIV;
        s.securityAuthProto = usmHMAC192SHA256AuthProtocol;
        s.securityAuthProtoLen = 10;
        s.securityPrivProto = usmAESPrivProtocol;
        s.securityPrivProtoLen = 10;
        s.securityAuthKeyLen = sizeof(s.securityAuthKey);
        s.securityPrivKeyLen = sizeof(s.securityPrivKey);
        if (generate_Ku(s.securityAuthProto, static_cast<u_int>(s.securityAuthProtoLen),
                        reinterpret_cast<const u_char*>(auth), a.size(), s.securityAuthKey,
                        &s.securityAuthKeyLen) != SNMPERR_SUCCESS ||
            generate_Ku(s.securityAuthProto, static_cast<u_int>(s.securityAuthProtoLen),
                        reinterpret_cast<const u_char*>(priv), v.size(), s.securityPrivKey,
                        &s.securityPrivKeyLen) != SNMPERR_SUCCESS)
            return none();
    } else {
        const char* allow = secret("NETMON_SNMP_ALLOW_LEGACY");
        const char* community = secret("NETMON_SNMP_COMMUNITY");
        if (!allow || std::string(allow) != "1" || !community)
            return none();
        const std::string_view c(community);
        if (c.empty() || c.size() > 128)
            return none();
        s.version = p.version() == SnmpVersion::V1 ? SNMP_VERSION_1 : SNMP_VERSION_2c;
        s.community = reinterpret_cast<u_char*>(const_cast<char*>(community));
        s.community_len = c.size();
    }
    return Session(snmp_sess_open(&s), &snmp_sess_close);
}
class NativeBackend final : public SnmpBackend {
public:
    SnmpReading read(const SnmpProfile& p, int timeout) override {
        std::lock_guard<std::mutex> lock(snmpMutex());
        const auto session = openSession(p, timeout);
        if (!session)
            return SnmpReading(ProbeStatus::Error);
        const auto start = std::chrono::steady_clock::now();
        // Read uptime first. Optional metric rows are separate
        // so unsupported v1 OIDs cannot suppress the mandatory health check.
        std::map<SnmpMetric, std::uint64_t> values;
        std::string name;
        auto get = [&](const std::string& text, int expected,
                       std::optional<SnmpMetric> metric) -> ProbeStatus {
            oid ids[MAX_OID_LEN]{};
            size_t count = MAX_OID_LEN;
            if (!snmp_parse_oid(text.c_str(), ids, &count))
                return ProbeStatus::Error;
            netsnmp_pdu* req = snmp_pdu_create(SNMP_MSG_GET);
            if (!req)
                return ProbeStatus::Error;
            if (!snmp_add_null_var(req, ids, count)) {
                snmp_free_pdu(req);
                return ProbeStatus::Error;
            }
            netsnmp_pdu* answer = nullptr;
            const int rc = snmp_sess_synch_response(session.get(), req, &answer);
            std::unique_ptr<netsnmp_pdu, decltype(&snmp_free_pdu)> response(answer, &snmp_free_pdu);
            if (rc == STAT_TIMEOUT)
                return ProbeStatus::Timeout;
            if (rc != STAT_SUCCESS || !answer || answer->errstat != SNMP_ERR_NOERROR ||
                answer->command != SNMP_MSG_RESPONSE)
                return ProbeStatus::Error;
            const auto* x = answer->variables;
            if (!x || x->next_variable || x->type != expected ||
                snmp_oid_compare(ids, count, x->name, x->name_length) != 0)
                return ProbeStatus::Error;
            if (!metric) {
                if (x->val_len > 255 || (!x->val.string && x->val_len))
                    return ProbeStatus::Error;
                if (x->val_len)
                    name.assign(reinterpret_cast<const char*>(x->val.string), x->val_len);
            } else if (expected == ASN_COUNTER64) {
                if (!x->val.counter64)
                    return ProbeStatus::Error;
                values[*metric] = (static_cast<std::uint64_t>(x->val.counter64->high) << 32) |
                                  static_cast<std::uint64_t>(x->val.counter64->low);
            } else {
                if (!x->val.integer || (expected == ASN_INTEGER && *x->val.integer < 0))
                    return ProbeStatus::Error;
                values[*metric] = static_cast<std::uint32_t>(*x->val.integer);
            }
            return ProbeStatus::Responding;
        };
        auto state = get(".1.3.6.1.2.1.1.3.0", ASN_TIMETICKS, SnmpMetric::UptimeTicks);
        if (state != ProbeStatus::Responding)
            return SnmpReading(state);
        get(".1.3.6.1.2.1.1.5.0", ASN_OCTET_STR, std::nullopt);
        auto metric = [&](unsigned index, const char* base, int type, SnmpMetric key) {
            if (index)
                get(std::string(base) + std::to_string(index), type, key);
        };
        metric(p.cpuIndex(), ".1.3.6.1.2.1.25.3.3.1.2.", ASN_INTEGER, SnmpMetric::CpuPercent);
        metric(p.memoryIndex(), ".1.3.6.1.2.1.25.2.3.1.4.", ASN_INTEGER, SnmpMetric::MemoryUnits);
        metric(p.memoryIndex(), ".1.3.6.1.2.1.25.2.3.1.5.", ASN_INTEGER, SnmpMetric::MemorySize);
        metric(p.memoryIndex(), ".1.3.6.1.2.1.25.2.3.1.6.", ASN_INTEGER, SnmpMetric::MemoryUsed);
        if (p.version() != SnmpVersion::V1) {
            metric(p.interfaceIndex(), ".1.3.6.1.2.1.31.1.1.1.6.", ASN_COUNTER64,
                   SnmpMetric::InOctets);
            metric(p.interfaceIndex(), ".1.3.6.1.2.1.31.1.1.1.10.", ASN_COUNTER64,
                   SnmpMetric::OutOctets);
        }
        return SnmpReading(
            ProbeStatus::Responding,
            std::chrono::duration<double, std::milli>(std::chrono::steady_clock::now() - start)
                .count(),
            std::move(name), std::move(values));
    }
};
#endif
} // namespace
bool nativeSnmpSupported() {
#ifdef NETMON_HAVE_NETSNMP
    return true;
#else
    return false;
#endif
}
#ifdef NETMON_HAVE_NETSNMP
void setSnmpSecret(const std::string& name, const std::string& value) {
    std::lock_guard<std::mutex> lock(snmpMutex());
    if (value.empty())
        typedSecrets().erase(name);
    else
        typedSecrets()[name] = value;
}
std::vector<SnmpRow> snmpWalk(const SnmpProfile& profile, const std::string& root, int timeoutMs) {
    std::lock_guard<std::mutex> lock(snmpMutex());
    const auto session = openSession(profile, timeoutMs);
    if (!session)
        throw std::runtime_error("SNMP session refused: check the NETMON_SNMP_* variables");
    oid base[MAX_OID_LEN]{}, current[MAX_OID_LEN]{};
    size_t baseLength = MAX_OID_LEN;
    if (!snmp_parse_oid(root.c_str(), base, &baseLength))
        throw std::invalid_argument("invalid SNMP root OID");
    std::copy_n(base, baseLength, current);
    size_t length = baseLength;
    std::vector<SnmpRow> rows;
    for (;;) {
        netsnmp_pdu* request = snmp_pdu_create(SNMP_MSG_GETNEXT);
        if (!request)
            throw std::runtime_error("SNMP request failed");
        if (!snmp_add_null_var(request, current, length)) {
            snmp_free_pdu(request);
            throw std::runtime_error("SNMP request failed");
        }
        netsnmp_pdu* answer = nullptr;
        const int rc = snmp_sess_synch_response(session.get(), request, &answer);
        const std::unique_ptr<netsnmp_pdu, decltype(&snmp_free_pdu)> owner(answer, &snmp_free_pdu);
        if (rc == STAT_TIMEOUT)
            throw std::runtime_error("SNMP timeout: wrong address, community/user, or blocked UDP "
                                     "port 161");
        if (rc != STAT_SUCCESS || !answer)
            throw std::runtime_error("SNMP request rejected by the device");
        if (answer->errstat == SNMP_ERR_NOSUCHNAME)
            break; // end of the tree in SNMPv1
        const auto* x = answer->variables;
        if (answer->errstat != SNMP_ERR_NOERROR || answer->command != SNMP_MSG_RESPONSE || !x)
            throw std::runtime_error("SNMP request rejected by the device");
        if (x->type == SNMP_ENDOFMIBVIEW || x->name_length < baseLength ||
            snmp_oid_compare(base, baseLength, x->name, baseLength) != 0)
            break;
        if (x->name_length > MAX_OID_LEN ||
            snmp_oid_compare(x->name, x->name_length, current, length) <= 0)
            throw std::runtime_error("SNMP table does not advance; walk stopped");
        if (rows.size() >= 100000)
            throw std::runtime_error("SNMP table too large");
        SnmpRow row;
        for (size_t i = 0; i < x->name_length; ++i)
            row.oid += '.' + std::to_string(x->name[i]);
        if (x->type == ASN_OCTET_STR && x->val_len && x->val.string)
            row.value.assign(reinterpret_cast<const char*>(x->val.string), x->val_len);
        else if (x->type == ASN_INTEGER && x->val.integer)
            row.value = std::to_string(*x->val.integer);
        else if ((x->type == ASN_COUNTER || x->type == ASN_GAUGE || x->type == ASN_TIMETICKS) &&
                 x->val.integer)
            row.value = std::to_string(static_cast<std::uint32_t>(*x->val.integer));
        else if (x->type == ASN_COUNTER64 && x->val.counter64)
            row.value = std::to_string((static_cast<std::uint64_t>(x->val.counter64->high) << 32U) |
                                       static_cast<std::uint32_t>(x->val.counter64->low));
        rows.push_back(std::move(row));
        length = x->name_length;
        std::copy_n(x->name, length, current);
    }
    return rows;
}
#else
void setSnmpSecret(const std::string&, const std::string&) {}
std::vector<SnmpRow> snmpWalk(const SnmpProfile&, const std::string&, int) {
    throw std::runtime_error("this build has no Net-SNMP; save snmpwalk output and import it");
}
#endif
std::unique_ptr<SnmpBackend> makeNativeSnmpBackend() {
#ifdef NETMON_HAVE_NETSNMP
    return std::make_unique<NativeBackend>();
#else
    return std::make_unique<UnsupportedBackend>();
#endif
}
} // namespace netops
