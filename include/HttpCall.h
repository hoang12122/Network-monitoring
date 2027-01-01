#pragma once
#include <string>
#include <vector>

namespace netops {
class HttpAnswer {
public:
    long status = 0;
    std::string body;
};
// One request to a server the user chose. Never follows a redirect, so a key in the
// headers goes to that server only, and always checks the certificate of HTTPS.
class HttpCall {
public:
    std::string url;
    std::vector<std::string> headers;
    std::string body; // empty: GET, otherwise POST
    long seconds = 15;
    bool proxy = true; // false: connect directly, for servers of the local network

    static bool supported(); // built with libcurl
    // Throws std::runtime_error with a readable reason; server names it.
    HttpAnswer send(const std::string& server) const;
};
} // namespace netops
