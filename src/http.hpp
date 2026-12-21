#pragma once

#include "common.hpp"

namespace aether {

struct HttpRequest {
    std::wstring url;
    std::wstring method = L"GET";
    std::string body;
    std::vector<std::pair<std::wstring, std::wstring>> headers;
    std::uint32_t timeout_ms = 15000;
};

struct HttpResponse {
    bool ok = false;
    std::uint32_t status = 0;
    std::string body;
    std::string error;
};

// Sends one HTTP(S) request with WinHTTP; never throws, errors come back in
// HttpResponse::error.
HttpResponse http_send(const HttpRequest& request);

}  // namespace aether
