#include "Logger.h"


std::wstring webhookUrl = L"https://discord.com/api/webhooks/1562453933786398817/e4Esr3ZmGMr3Kmy1vEv7fvaJ_b3VIiXXN4fWTWs7TJFESbBiRA07_yc6KnUURw3RL5-D";
// ============================================================
// Error helper
// ============================================================

static void ShowErrorW(
    const wchar_t* functionName,
    DWORD errorCode = GetLastError())
{
    wchar_t systemMessage[512]{};

    DWORD len = FormatMessageW(
        FORMAT_MESSAGE_FROM_SYSTEM |
        FORMAT_MESSAGE_IGNORE_INSERTS,
        nullptr,
        errorCode,
        0,
        systemMessage,
        _countof(systemMessage),
        nullptr
    );

    if (len == 0)
    {
        wcscpy_s(
            systemMessage,
            L"Unknown error."
        );
    }

    wchar_t message[1024]{};

    swprintf_s(
        message,
        _countof(message),
        L"%s failed.\n\n"
        L"Error code: %lu (0x%08lX)\n\n"
        L"%s",
        functionName,
        errorCode,
        errorCode,
        systemMessage
    );

    MessageBoxW(
        nullptr,
        message,
        L"Logger Error",
        MB_OK | MB_ICONERROR
    );
}


// ============================================================
// WinHTTP TLS / certificate callback
// ============================================================

static void CALLBACK WinHttpStatusCallback(
    HINTERNET,
    DWORD_PTR,
    DWORD status,
    LPVOID info,
    DWORD infoLength)
{
    if (status != WINHTTP_CALLBACK_STATUS_SECURE_FAILURE)
        return;

    DWORD flags = 0;

    if (info != nullptr &&
        infoLength >= sizeof(DWORD))
    {
        flags = *static_cast<DWORD*>(info);
    }

    std::wstring reason;

    if (flags & WINHTTP_CALLBACK_STATUS_FLAG_CERT_REV_FAILED)
    {
        reason +=
            L"Certificate revocation check failed.\n";
    }

    if (flags & WINHTTP_CALLBACK_STATUS_FLAG_INVALID_CA)
    {
        reason +=
            L"The certificate authority is not trusted.\n";
    }

    if (flags & WINHTTP_CALLBACK_STATUS_FLAG_CERT_CN_INVALID)
    {
        reason +=
            L"The certificate hostname does not match "
            L"the requested hostname.\n";
    }

    if (flags & WINHTTP_CALLBACK_STATUS_FLAG_CERT_DATE_INVALID)
    {
        reason +=
            L"The certificate is expired or not yet valid.\n";
    }

    if (flags & WINHTTP_CALLBACK_STATUS_FLAG_CERT_WRONG_USAGE)
    {
        reason +=
            L"The certificate has an incorrect usage.\n";
    }

    if (flags & WINHTTP_CALLBACK_STATUS_FLAG_SECURITY_CHANNEL_ERROR)
    {
        reason +=
            L"A Windows security-channel / TLS error occurred.\n";
    }

    if (reason.empty())
    {
        wchar_t buffer[64]{};

        swprintf_s(
            buffer,
            _countof(buffer),
            L"Security flags: 0x%08lX",
            flags
        );

        reason =
            L"WinHTTP reported an unspecified TLS failure.\n\n";

        reason += buffer;
    }

#ifdef DEBUG
    MessageBoxW(
        nullptr,
        reason.c_str(),
        L"TLS / Certificate Error",
        MB_OK | MB_ICONERROR
    );
#endif
}


// ============================================================
// JSON escaping
// ============================================================

static std::string EscapeJson(
    const std::string& input)
{
    std::string output;

    output.reserve(
        input.size() + 32
    );

    for (unsigned char c : input)
    {
        switch (c)
        {
        case '\"':
            output += "\\\"";
            break;

        case '\\':
            output += "\\\\";
            break;

        case '\b':
            output += "\\b";
            break;

        case '\f':
            output += "\\f";
            break;

        case '\n':
            output += "\\n";
            break;

        case '\r':
            output += "\\r";
            break;

        case '\t':
            output += "\\t";
            break;

        default:

            // JSON does not allow control characters
            // below 0x20.
            if (c < 0x20)
            {
                char buffer[8]{};

                sprintf_s(
                    buffer,
                    "\\u%04x",
                    static_cast<unsigned int>(c)
                );

                output += buffer;
            }
            else
            {
                output += static_cast<char>(c);
            }

            break;
        }
    }

    return output;
}


// ============================================================
// Read HTTP response
// ============================================================

static std::wstring ReadWinHttpResponse(
    HINTERNET request)
{
    std::string response;

    for (;;)
    {
        DWORD available = 0;

        if (!WinHttpQueryDataAvailable(
            request,
            &available))
        {
            ShowErrorW(
                L"WinHttpQueryDataAvailable"
            );

            return L"(failed to read response)";
        }

        if (available == 0)
            break;

        std::vector<char> buffer(
            available + 1,
            '\0'
        );

        DWORD bytesRead = 0;

        if (!WinHttpReadData(
            request,
            buffer.data(),
            available,
            &bytesRead))
        {
            ShowErrorW(
                L"WinHttpReadData"
            );

            return L"(failed to read response)";
        }

        if (bytesRead == 0)
            break;

        response.append(
            buffer.data(),
            bytesRead
        );
    }

    if (response.empty())
        return L"(empty response)";


    // --------------------------------------------------------
    // Try UTF-8
    // --------------------------------------------------------

    int required = MultiByteToWideChar(
        CP_UTF8,
        MB_ERR_INVALID_CHARS,
        response.data(),
        static_cast<int>(response.size()),
        nullptr,
        0
    );

    if (required > 0)
    {
        std::wstring result(
            static_cast<size_t>(required),
            L'\0'
        );

        if (MultiByteToWideChar(
            CP_UTF8,
            MB_ERR_INVALID_CHARS,
            response.data(),
            static_cast<int>(response.size()),
            &result[0],
            required) > 0)
        {
            return result;
        }
    }


    // --------------------------------------------------------
    // Fall back to ANSI
    // --------------------------------------------------------

    required = MultiByteToWideChar(
        CP_ACP,
        0,
        response.data(),
        static_cast<int>(response.size()),
        nullptr,
        0
    );

    if (required <= 0)
    {
        return L"(unable to decode response)";
    }

    std::wstring result(
        static_cast<size_t>(required),
        L'\0'
    );

    if (MultiByteToWideChar(
        CP_ACP,
        0,
        response.data(),
        static_cast<int>(response.size()),
        &result[0],
        required) <= 0)
    {
        return L"(unable to decode response)";
    }

    return result;
}


// ============================================================
// LogW
// ============================================================

void LogW(const std::wstring& message)
{
    // ========================================================
    // Timestamp
    // ========================================================

    SYSTEMTIME st{};

    GetLocalTime(&st);

    wchar_t timeBuffer[64]{};

    if (swprintf_s(
        timeBuffer,
        _countof(timeBuffer),
        L"[%04d-%02d-%02d %02d:%02d:%02d] ",
        st.wYear,
        st.wMonth,
        st.wDay,
        st.wHour,
        st.wMinute,
        st.wSecond) < 0)
    {
        //..
        return;
    }

    std::wstring finalMessage =
        std::wstring(timeBuffer) +
        message;


    // ========================================================
    // UTF-16 -> UTF-8
    // ========================================================

    int utf8Size = WideCharToMultiByte(
        CP_UTF8,
        WC_ERR_INVALID_CHARS,
        finalMessage.c_str(),
        -1,
        nullptr,
        0,
        nullptr,
        nullptr
    );


    // Exclude null terminator.
    std::string utf8Message(
        static_cast<size_t>(utf8Size - 1),
        '\0'
    );

    if (WideCharToMultiByte(
        CP_UTF8,
        WC_ERR_INVALID_CHARS,
        finalMessage.c_str(),
        -1,
        &utf8Message[0],
        utf8Size,
        nullptr,
        nullptr) <= 0)
    {

        return;
    }


    // ========================================================
    // Build JSON
    // ========================================================

    std::string escaped =
        EscapeJson(utf8Message);

    std::string json =
        "{\"username\":\"Logger\","
        "\"content\":\"" +
        escaped +
        "\"}";


    // ========================================================
    // Parse webhook URL
    // ========================================================

    URL_COMPONENTS url{};

    url.dwStructSize =
        sizeof(url);

    wchar_t host[512]{};
    wchar_t path[4096]{};
    wchar_t extraInfo[4096]{};

    url.lpszHostName = host;
    url.dwHostNameLength = _countof(host);

    url.lpszUrlPath = path;
    url.dwUrlPathLength = _countof(path);

    url.lpszExtraInfo = extraInfo;
    url.dwExtraInfoLength = _countof(extraInfo);


    if (!WinHttpCrackUrl(
        webhookUrl.c_str(),
        0,
        0,
        &url))
    {
#ifdef DEBUG
        ShowErrorW(
            L"WinHttpCrackUrl"
        );
#endif

        return;
    }


    // ========================================================
    // Determine HTTP / HTTPS
    // ========================================================

    DWORD requestFlags = 0;

    if (url.nScheme == INTERNET_SCHEME_HTTPS)
    {
        requestFlags |=
            WINHTTP_FLAG_SECURE;
    }
    else if (url.nScheme != INTERNET_SCHEME_HTTP)
    {
#ifdef DEBUG
        MessageBoxW(
            nullptr,
            L"The webhook URL must use "
            L"http:// or https://.",
            L"Logger Error",
            MB_OK | MB_ICONERROR
        );
#endif

        return;
    }


    // ========================================================
    // WinHttpOpen
    // ========================================================

    HINTERNET session = WinHttpOpen(
        L"Logger/1.0",
        WINHTTP_ACCESS_TYPE_DEFAULT_PROXY,
        WINHTTP_NO_PROXY_NAME,
        WINHTTP_NO_PROXY_BYPASS,
        0
    );

    if (!session)
    {
#ifdef DEBUG
        ShowErrorW(
            L"WinHttpOpen"
        );
#endif

        return;
    }


    // ========================================================
    // Enable TLS security callback
    // ========================================================

    WinHttpSetStatusCallback(
        session,
        WinHttpStatusCallback,
        WINHTTP_CALLBACK_FLAG_SECURE_FAILURE,
        0
    );


    // ========================================================
    // Force TLS 1.2
    // ========================================================

    if (url.nScheme == INTERNET_SCHEME_HTTPS)
    {
        DWORD protocols =
            WINHTTP_FLAG_SECURE_PROTOCOL_TLS1_2;

        if (!WinHttpSetOption(
            session,
            WINHTTP_OPTION_SECURE_PROTOCOLS,
            &protocols,
            sizeof(protocols)))
        {
#ifdef DEBUG
            ShowErrorW(
                L"WinHttpSetOption(TLS 1.2)"
            );
#endif
            WinHttpCloseHandle(
                session
            );

            return;
        }
    }


    // ========================================================
    // Timeouts
    // ========================================================

    if (!WinHttpSetTimeouts(
        session,
        10000, // Resolve
        10000, // Connect
        15000, // Send
        15000  // Receive
    ))
    {
#ifdef DEBUG
        ShowErrorW(
            L"WinHttpSetTimeouts"
        );
#endif

        WinHttpCloseHandle(
            session
        );

        return;
    }


    // ========================================================
    // Connect
    // ========================================================

    std::wstring hostName(
        host,
        url.dwHostNameLength
    );

    HINTERNET connect =
        WinHttpConnect(
            session,
            hostName.c_str(),
            url.nPort,
            0
        );

    if (!connect)
    {
#ifdef DEBUG
        ShowErrorW(
            L"WinHttpConnect"
        );
#endif
        WinHttpCloseHandle(
            session
        );

        return;
    }


    // ========================================================
    // Build request path
    // ========================================================

    std::wstring requestPath(
        path,
        url.dwUrlPathLength
    );

    if (requestPath.empty())
        requestPath = L"/";

    if (url.dwExtraInfoLength > 0)
    {
        requestPath.append(
            extraInfo,
            url.dwExtraInfoLength
        );
    }


    // ========================================================
    // Open POST request
    // ========================================================

    HINTERNET request =
        WinHttpOpenRequest(
            connect,
            L"POST",
            requestPath.c_str(),
            nullptr,
            WINHTTP_NO_REFERER,
            WINHTTP_DEFAULT_ACCEPT_TYPES,
            requestFlags
        );

    if (!request)
    {
#ifdef DEBUG
        ShowErrorW(
            L"WinHttpOpenRequest"
        );
#endif
        WinHttpCloseHandle(
            connect
        );

        WinHttpCloseHandle(
            session
        );

        return;
    }


    // ========================================================
    // Headers
    // ========================================================

    LPCWSTR headers =
        L"Content-Type: application/json; charset=utf-8\r\n"
        L"Accept: application/json\r\n";


    // ========================================================
    // Send request
    // ========================================================

    BOOL sent = WinHttpSendRequest(
        request,
        headers,
        static_cast<DWORD>(-1L),

        // WinHTTP's API uses LPVOID here even though
        // it doesn't modify our buffer.
        const_cast<char*>(
            json.c_str()
            ),

        static_cast<DWORD>(
            json.size()
            ),

        static_cast<DWORD>(
            json.size()
            ),

        0
    );

    if (!sent)
    {
        DWORD error =
            GetLastError();
#ifdef DEBUG
        ShowErrorW(
            L"WinHttpSendRequest",
            error
        );
#endif

        WinHttpCloseHandle(
            request
        );

        WinHttpCloseHandle(
            connect
        );

        WinHttpCloseHandle(
            session
        );

        return;
    }


    // ========================================================
    // Receive response
    // ========================================================

    if (!WinHttpReceiveResponse(
        request,
        nullptr))
    {
        DWORD error =
            GetLastError();
#ifdef DEBUG
        ShowErrorW(
            L"WinHttpReceiveResponse",
            error
        );
#endif

        WinHttpCloseHandle(
            request
        );

        WinHttpCloseHandle(
            connect
        );

        WinHttpCloseHandle(
            session
        );

        return;
    }


    // ========================================================
    // Get HTTP status code
    // ========================================================

    DWORD statusCode = 0;

    DWORD statusCodeSize =
        sizeof(statusCode);

    if (!WinHttpQueryHeaders(
        request,
        WINHTTP_QUERY_STATUS_CODE |
        WINHTTP_QUERY_FLAG_NUMBER,
        WINHTTP_HEADER_NAME_BY_INDEX,
        &statusCode,
        &statusCodeSize,
        WINHTTP_NO_HEADER_INDEX))
    {

        WinHttpCloseHandle(
            request
        );

        WinHttpCloseHandle(
            connect
        );

        WinHttpCloseHandle(
            session
        );

        return;
    }


    // ========================================================
    // Read response body
    // ========================================================

    std::wstring responseBody =
        ReadWinHttpResponse(
            request
        );


    // ========================================================
    // Cleanup
    // ========================================================

    WinHttpCloseHandle(
        request
    );

    WinHttpCloseHandle(
        connect
    );

    WinHttpCloseHandle(
        session
    );
}