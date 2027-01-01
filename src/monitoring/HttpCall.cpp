#include "HttpCall.h"

#include <memory>
#include <stdexcept>
#ifdef NETMON_HAVE_CURL
#include "CaBundle.h"
#include <curl/curl.h>
#endif

namespace netops {
bool HttpCall::supported() {
#ifdef NETMON_HAVE_CURL
    return true;
#else
    return false;
#endif
}
HttpAnswer HttpCall::send(const std::string& server) const {
#ifdef NETMON_HAVE_CURL
    static constexpr std::size_t kLargestAnswer = 8U * 1024U * 1024U;
    static const bool initialized = curl_global_init(CURL_GLOBAL_DEFAULT) == CURLE_OK;
    const std::unique_ptr<CURL, decltype(&curl_easy_cleanup)> handle(
        initialized ? curl_easy_init() : nullptr, &curl_easy_cleanup);
    std::unique_ptr<curl_slist, decltype(&curl_slist_free_all)> lines(nullptr,
                                                                      &curl_slist_free_all);
    for (const auto& line : headers) {
        curl_slist* longer = curl_slist_append(lines.get(), line.c_str());
        if (!longer)
            throw std::runtime_error("Out of memory");
        (void)lines.release();
        lines.reset(longer);
    }
    HttpAnswer answer;
    const auto store = [](char* data, std::size_t size, std::size_t count,
                          void* out) -> std::size_t {
        auto& text = *static_cast<std::string*>(out);
        if (text.size() + size * count > kLargestAnswer)
            return 0;
        text.append(data, size * count);
        return size * count;
    };
    auto* h = handle.get();
    if (!h || curl_easy_setopt(h, CURLOPT_URL, url.c_str()) != CURLE_OK ||
        curl_easy_setopt(h, CURLOPT_PROTOCOLS_STR, "http,https") != CURLE_OK ||
        curl_easy_setopt(h, CURLOPT_HTTPHEADER, lines.get()) != CURLE_OK ||
        curl_easy_setopt(h, CURLOPT_FOLLOWLOCATION, 0L) != CURLE_OK ||
        curl_easy_setopt(h, CURLOPT_SSL_VERIFYPEER, 1L) != CURLE_OK ||
        curl_easy_setopt(h, CURLOPT_SSL_VERIFYHOST, 2L) != CURLE_OK ||
        curl_easy_setopt(h, CURLOPT_CONNECTTIMEOUT_MS, 10000L) != CURLE_OK ||
        curl_easy_setopt(h, CURLOPT_TIMEOUT_MS, seconds * 1000L) != CURLE_OK ||
        curl_easy_setopt(h, CURLOPT_NOSIGNAL, 1L) != CURLE_OK ||
        curl_easy_setopt(h, CURLOPT_WRITEFUNCTION, +store) != CURLE_OK ||
        curl_easy_setopt(h, CURLOPT_WRITEDATA, &answer.body) != CURLE_OK ||
        (!body.empty() && (curl_easy_setopt(h, CURLOPT_POSTFIELDS, body.c_str()) != CURLE_OK ||
                           curl_easy_setopt(h, CURLOPT_POSTFIELDSIZE,
                                            static_cast<long>(body.size())) != CURLE_OK)) ||
        (!proxy && curl_easy_setopt(h, CURLOPT_NOPROXY, "*") != CURLE_OK) ||
        !useSystemCertificates(h))
        throw std::runtime_error("The HTTPS client could not start");
    const auto result = curl_easy_perform(h);
    if (result != CURLE_OK)
        throw std::runtime_error(server + " cannot be reached: " + curl_easy_strerror(result));
    curl_easy_getinfo(h, CURLINFO_RESPONSE_CODE, &answer.status);
    return answer;
#else
    throw std::runtime_error(server + " cannot be reached: this build has no HTTPS client");
#endif
}
} // namespace netops
