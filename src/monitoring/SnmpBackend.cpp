#include "SnmpMonitor.h"
#include <cstdlib>
#include <string>
#include <string_view>
#include <utility>
#ifdef NETMON_HAVE_NETSNMP
#include <array>
#include <chrono>
#include <mutex>
#include <net-snmp/net-snmp-config.h>
#include <net-snmp/net-snmp-includes.h>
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
// Serialize library initialization and use a private session for each request.
// Numeric OIDs, no walks, SET, default credentials, or protocol downgrade.
class NativeBackend final : public SnmpBackend {
public:
    SnmpReading read(const SnmpProfile& p, int timeout) override {
        static std::mutex guard;
        std::lock_guard<std::mutex> lock(guard);
        static const bool initialized = []() {
            netsnmp_ds_set_boolean(NETSNMP_DS_LIBRARY_ID, NETSNMP_DS_LIB_DONT_READ_CONFIGS, 1);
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
            const char* user = std::getenv("NETMON_SNMP_USER");
            const char* auth = std::getenv("NETMON_SNMP_AUTH");
            const char* priv = std::getenv("NETMON_SNMP_PRIV");
            if (!user || !auth || !priv)
                return SnmpReading(ProbeStatus::Error);
            const std::string_view u(user), a(auth), v(priv);
            if (u.empty() || u.size() > 32 || a.size() < 8 || a.size() > 256 || v.size() < 8 ||
                v.size() > 256)
                return SnmpReading(ProbeStatus::Error);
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
                return SnmpReading(ProbeStatus::Error);
        } else {
            const char* allow = std::getenv("NETMON_SNMP_ALLOW_LEGACY");
            const char* community = std::getenv("NETMON_SNMP_COMMUNITY");
            if (!allow || std::string(allow) != "1" || !community)
                return SnmpReading(ProbeStatus::Error);
            const std::string_view c(community);
            if (c.empty() || c.size() > 128)
                return SnmpReading(ProbeStatus::Error);
            s.version = p.version() == SnmpVersion::V1 ? SNMP_VERSION_1 : SNMP_VERSION_2c;
            s.community = reinterpret_cast<u_char*>(const_cast<char*>(community));
            s.community_len = c.size();
        }
        const auto start = std::chrono::steady_clock::now();
        void* raw = snmp_sess_open(&s);
        if (!raw)
            return SnmpReading(ProbeStatus::Error);
        std::unique_ptr<void, decltype(&snmp_sess_close)> session(raw, &snmp_sess_close);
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
std::unique_ptr<SnmpBackend> makeNativeSnmpBackend() {
#ifdef NETMON_HAVE_NETSNMP
    return std::make_unique<NativeBackend>();
#else
    return std::make_unique<UnsupportedBackend>();
#endif
}
} // namespace netops
