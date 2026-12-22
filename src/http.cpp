#include "http.hpp"

#include <winhttp.h>

namespace aether {

HttpResponse http_send(const HttpRequest& request) {
    HttpResponse response;
    if (request.url.empty()) {
        response.error = "empty url";
        return response;
    }

    URL_COMPONENTS parts{};
    parts.dwStructSize = sizeof(parts);
    wchar_t host[256] = {};
    wchar_t path[2048] = {};
    wchar_t extra[2048] = {};
    wchar_t scheme[32] = {};
    parts.lpszHostName = host;
    parts.dwHostNameLength = 256;
    parts.lpszUrlPath = path;
    parts.dwUrlPathLength = 2048;
    parts.lpszExtraInfo = extra;
    parts.dwExtraInfoLength = 2048;
    parts.lpszScheme = scheme;
    parts.dwSchemeLength = 32;

    if (!WinHttpCrackUrl(request.url.c_str(), static_cast<DWORD>(request.url.size()), 0, &parts)) {
        response.error = "malformed url";
        return response;
    }
    const bool secure = parts.nScheme == INTERNET_SCHEME_HTTPS;
    if (parts.nScheme != INTERNET_SCHEME_HTTP && !secure) {
        response.error = "only http and https are supported";
        return response;
    }

    // A neutral user agent: the loader's name is not sent to the server.
    HINTERNET session = WinHttpOpen(L"RuntimeBroker/1.0", WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY,
                                    WINHTTP_NO_PROXY_NAME, WINHTTP_NO_PROXY_BYPASS, 0);
    if (!session) {
        session = WinHttpOpen(L"RuntimeBroker/1.0", WINHTTP_ACCESS_TYPE_DEFAULT_PROXY,
                              WINHTTP_NO_PROXY_NAME, WINHTTP_NO_PROXY_BYPASS, 0);
    }
    if (!session) {
        response.error = "WinHttpOpen failed";
        return response;
    }
    WinHttpSetTimeouts(session, static_cast<int>(request.timeout_ms),
                       static_cast<int>(request.timeout_ms), static_cast<int>(request.timeout_ms),
                       static_cast<int>(request.timeout_ms));

    HINTERNET connect = WinHttpConnect(session, host, parts.nPort, 0);
    if (!connect) {
        response.error = "WinHttpConnect failed";
        WinHttpCloseHandle(session);
        return response;
    }

    const std::wstring target = std::wstring(path) + extra;
    HINTERNET handle = WinHttpOpenRequest(connect, request.method.c_str(), target.c_str(), nullptr,
                                          WINHTTP_NO_REFERER, WINHTTP_DEFAULT_ACCEPT_TYPES,
                                          secure ? WINHTTP_FLAG_SECURE : 0);
    if (!handle) {
        response.error = "WinHttpOpenRequest failed";
        WinHttpCloseHandle(connect);
        WinHttpCloseHandle(session);
        return response;
    }

    std::wstring headers;
    for (const auto& [name, value] : request.headers) {
        headers += name;
        headers += L": ";
        headers += value;
        headers += L"\r\n";
    }
    LPVOID body = request.body.empty()
                      ? WINHTTP_NO_REQUEST_DATA
                      : static_cast<LPVOID>(const_cast<char*>(request.body.data()));
    const DWORD body_size = static_cast<DWORD>(request.body.size());

    const BOOL sent = WinHttpSendRequest(
        handle, headers.empty() ? WINHTTP_NO_ADDITIONAL_HEADERS : headers.c_str(),
        static_cast<DWORD>(headers.size()), body, body_size, body_size, 0);
    if (!sent) {
        response.error = "WinHttpSendRequest failed";
        WinHttpCloseHandle(handle);
        WinHttpCloseHandle(connect);
        WinHttpCloseHandle(session);
        return response;
    }

    if (!WinHttpReceiveResponse(handle, nullptr)) {
        response.error = "WinHttpReceiveResponse failed";
        WinHttpCloseHandle(handle);
        WinHttpCloseHandle(connect);
        WinHttpCloseHandle(session);
        return response;
    }

    DWORD status = 0;
    DWORD status_size = sizeof(status);
    WinHttpQueryHeaders(handle, WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
                        WINHTTP_HEADER_NAME_BY_INDEX, &status, &status_size,
                        WINHTTP_NO_HEADER_INDEX);
    response.status = status;

    while (true) {
        DWORD available = 0;
        if (!WinHttpQueryDataAvailable(handle, &available)) {
            response.error = "WinHttpQueryDataAvailable failed";
            break;
        }
        if (available == 0) break;
        std::string chunk(available, '\0');
        DWORD read = 0;
        if (!WinHttpReadData(handle, chunk.data(), available, &read)) {
            response.error = "WinHttpReadData failed";
            break;
        }
        chunk.resize(read);
        response.body += chunk;
    }

    WinHttpCloseHandle(handle);
    WinHttpCloseHandle(connect);
    WinHttpCloseHandle(session);

    response.ok = response.error.empty() && response.status >= 200 && response.status < 300;
    return response;
}

}  // namespace aether
