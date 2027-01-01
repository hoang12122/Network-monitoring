#pragma once
#include <curl/curl.h>
#include <filesystem>
#include <system_error>

namespace netops {
// A packaged program brings its own libcurl, which does not know where each Linux
// distribution keeps its certificates. Elsewhere the defaults of libcurl are right.
inline bool useSystemCertificates(CURL* handle) {
#ifdef __linux__
    for (const char* file :
         {"/etc/ssl/certs/ca-certificates.crt", "/etc/pki/tls/certs/ca-bundle.crt",
          "/etc/ssl/ca-bundle.pem", "/etc/ssl/cert.pem"}) {
        std::error_code ec;
        if (std::filesystem::is_regular_file(file, ec))
            return curl_easy_setopt(handle, CURLOPT_CAINFO, file) == CURLE_OK;
    }
#else
    (void)handle;
#endif
    return true;
}
} // namespace netops
