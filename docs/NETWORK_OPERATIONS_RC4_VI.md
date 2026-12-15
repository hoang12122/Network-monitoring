# RC4 — SNMP metadata and native route diagnostics

Cumulative C++17 update for original commit d9413d410014cb3ff728a8bd30d028913bd861d7; includes RC3. No directory moves. Applies once to the original revision, not on top of RC3. Existing docs are historical; the RC4 notes supersede their SNMP and macOS traceroute status.

## SNMP

- `SnmpDecoder` validates definite-length ASN.1 BER, bounded message length (65535 bytes), low-number tags, signed Integer32, unsigned TimeTicks/Counter32/Gauge32, Counter64 syntax, base-128 OID encoding, varbind list (maximum 256), v1/v2c/v3-USM PDU shapes. It rejects wrong tags, truncation, length overflow, trailing bytes, unsupported security models and invalid flag combinations. It does not claim complete MIB-semantic validation.
- v1 Trap 0xA4 has its own parser: enterprise OID, agent IPv4, generic/specific trap, TimeTicks, count of VarBinds. Agent address and OID are observations, not authenticated identity. v2c GetBulk and v2/v3 notifications use standard PDU shape. SNMPv3 encrypted ScopedPDU remains opaque, with auth/privacy flags only. No passwords, communities, usernames, raw VarBind values, ciphertext or authentication parameters in capture output.
- `PacketLayers` invokes the decoder on complete non-fragmented UDP payloads involving ports 161/162; the existing offline PCAP/capture description pipeline now reports SNMP metadata. It does not automatically authenticate captured messages.
- Optional `SnmpDecoder::verifySha1` verifies HMAC-SHA-96 on a complete SNMP message from an explicitly authorized management session, using an existing 20-byte localized auth key provided by its caller. It parses the exact authentication field offset, compares MACs with OpenSSL `CRYPTO_memcmp`, and distinguishes a valid MAC from full USM peer authentication, replay/timeliness checking or authorization. It does not derive or recover credentials, sign requests, decrypt captured traffic, or integrate a polling client. No CLI for keys or passwords. `NETMON_REQUIRE_SNMP_CRYPTO=ON` requires OpenSSL >=3.0 Crypto; without it metadata still works and verification returns Unsupported. Prefer a maintained SNMPv3 management implementation with SHA-2 and authPriv for new authorized deployments. See RFC 1157, 3414, 3416, 3826, 7860.

## Trace

Windows keeps IcmpSendEcho with TTL, now terminates on non-timeout/non-TTL-error failure status. macOS adds an experimental native ICMP datagram backend with one request per hop, up to 16 hops, 600 ms deadline each, checks ID/sequence and destination or quoted header. It requires the OS to permit ICMP datagrams and does not automatically elevate privileges or fall back to raw sockets. Linux keeps existing error-queue backend. All three retain the original RC3 explicit locally connected IPv4/loopback restriction. Tests check local loopback on each OS, not a claim of verified multi-hop routes. Windows/macOS branches not built or executed here.

## Build

`cmake -S . -B build/native-rc4 -DNETMON_NATIVE_CHECKS_ONLY=ON -DNETMON_REQUIRE_JOURNAL=ON -DNETMON_REQUIRE_SNMP_CRYPTO=ON -DNETMON_WARNINGS_AS_ERRORS=ON`
`cmake --build build/native-rc4 --config Debug --parallel`
`ctest --test-dir build/native-rc4 -C Debug --output-on-failure --no-tests=error`

Full build also requires FTXUI/GoogleTest as in RC3. OpenSSL is a native library dependency (not a Python runtime). SDKs must be obtained from trusted supported package sources. Do not disable certificate validation or change host security settings to make a build pass.

## Outstanding

SNMPv3 polling/authPriv, SHA-2 verification, timeliness/replay validation, authenticated topology correlation, TCP/IP reassembly, full FTXUI/AppController build, Windows/macOS SDK and runtime tests, live capture and independent security audit remain open. No zero-vulnerability guarantee.
