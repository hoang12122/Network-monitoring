#pragma once
#include "eye_horus/HttpServer.h"
#include "eye_horus/Json.h"
#include "eye_horus/LocalPrograms.h"
#include <chrono>
#include <cstdint>
#include <filesystem>
#include <functional>
#include <mutex>
#include <string>
#include <vector>

namespace eyehorus {
// View-only access from the internet through a Cloudflare Tunnel.
//
// cloudflared connects out from this computer to Cloudflare, so no port is opened in the
// router. It forwards to a second server of ours that knows no action at all: whoever comes
// this way can read, never scan, capture or change something. Each invited person has a code.
class OnlineShare {
public:
    using View = std::function<HttpResponse(const HttpRequest&)>;
    // Service address for a tunnel that is set up in the Cloudflare dashboard.
    static constexpr std::uint16_t kPort = 8766;

    OnlineShare(const std::string& dataDir, View view);
    ~OnlineShare();
    OnlineShare(const OnlineShare&) = delete;
    OnlineShare& operator=(const OnlineShare&) = delete;

    // A temporary address on trycloudflare.com; needs no account.
    void startTemporary();
    // The person's own domain. Without a token, cloudflared already runs as a service.
    // keep uses the stored token when none is given.
    void startDomain(const std::string& hostname, const std::string& token, bool keep);
    void stop();
    // Switches sharing on own domain on again when it was on at the last exit, and starts
    // cloudflared again when it ended. Called now and then by the main loop.
    void tend();
    bool active() const;

    void invite(const std::string& name);
    void remove(const std::string& code);
    void write(Json& json) const;
    HttpResponse handle(const HttpRequest& request);

    static std::string makeCode();
    // Accepts what people paste: an address with https:// and path, or upper case.
    static std::string cleanHostname(const std::string& text);
    // Accepts the token or the whole command of the Cloudflare dashboard.
    static std::string cleanToken(const std::string& text);
    // What cloudflared prints: finds the temporary address, the connection and failures.
    void readLine(const std::string& line);

private:
    class Guest {
    public:
        std::string name, code;
        std::int64_t seenMs = 0;
    };
    class Settings {
    public:
        bool on = false, domain = false;
        std::string hostname, token;
        std::vector<Guest> guests;
    };
    void load();
    void store() const;
    void open(std::uint16_t port);
    void close();
    bool startTunnel(const Settings& settings);
    HttpResponse login(const HttpRequest& request);
    bool welcome(const std::string& code);

    const std::filesystem::path folder_;
    const View view_;
    std::mutex control_; // start and stop, one at a time
    mutable std::mutex mutex_;
    Settings settings_;
    bool open_ = false, connected_ = false, ended_ = false, service_ = false;
    std::string host_, problem_;
    std::chrono::steady_clock::time_point started_;
    ChildProcess tunnel_;
    HttpServer server_;
};
} // namespace eyehorus
