#pragma once
#include <atomic>
#include <condition_variable>
#include <cstdint>
#include <deque>
#include <functional>
#include <map>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

namespace eyehorus {
class HttpRequest {
public:
    std::string method, path, body;
    std::map<std::string, std::string> headers; // lower-case names
    std::map<std::string, std::string> values;  // query string and form fields
    std::string value(const std::string& name, const std::string& fallback = {}) const;
    std::string header(const std::string& name) const;
    std::string cookie(const std::string& name) const;
};
class HttpResponse {
public:
    int status = 200;
    std::string type = "application/json; charset=utf-8";
    std::string body;
    std::vector<std::pair<std::string, std::string>> headers;
};
// Small HTTP/1.1 server for the local interface. It listens on 127.0.0.1 only, so no
// other computer can connect; who may use it on this computer is up to the handler.
class HttpServer {
public:
    using Handler = std::function<HttpResponse(const HttpRequest&)>;

    explicit HttpServer(Handler handler);
    ~HttpServer();
    HttpServer(const HttpServer&) = delete;
    HttpServer& operator=(const HttpServer&) = delete;

    // Port 0 takes any free port. Throws when the port is in use.
    void start(std::uint16_t port);
    void stop();
    std::uint16_t port() const {
        return port_;
    }
    // Empty for text that is not one complete, well-formed request head.
    static bool parseHead(const std::string& head, HttpRequest& request);
    static void parseForm(const std::string& text, std::map<std::string, std::string>& out);
    // Body of a GET to 127.0.0.1, or empty. Finds out whether Eye Horus already runs.
    static std::string localGet(std::uint16_t port, const std::string& target);

private:
    void accept();
    void work();
    void serve(std::intptr_t socket);

    Handler handler_;
    std::intptr_t listener_ = -1;
    std::uint16_t port_ = 0;
    std::atomic<bool> running_{false};
    std::mutex mutex_;
    std::condition_variable wake_;
    std::deque<std::intptr_t> waiting_;
    std::vector<std::thread> threads_;
};
} // namespace eyehorus
