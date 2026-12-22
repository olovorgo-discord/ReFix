#include "gow_eday_runtime_net_trace.h"

#ifndef NOMINMAX
#define NOMINMAX
#endif
#include "../../minhook/MinHook.h"

#include <Windows.h>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <cstdarg>
#include <cstdio>
#include <cstring>
#include <mutex>

namespace refix {
namespace {
// Diagnostics live in user-owned storage because ProgramData permissions can
// differ across MSIX activations. The heartbeat is unconditional; the detailed
// trace still obeys either REFIX_GOW_DAY_NET_TRACE=1 or either marker file.
constexpr char kTraceMarkerPathProgramData[] = "C:\\ProgramData\\EasyAntiCheat_EOS\\traces\\gow-day-net-trace.enabled";

char g_traceDirectory[MAX_PATH] = {};
char g_traceMarkerPathLocal[MAX_PATH] = {};
char g_traceLogPath[MAX_PATH] = {};
char g_heartbeatLogPath[MAX_PATH] = {};
bool g_tracePathsResolved = false;

bool ResolveTracePaths() {
    if (g_tracePathsResolved) return true;

    char localAppData[MAX_PATH] = {};
    const DWORD localAppDataLength =
        GetEnvironmentVariableA("LOCALAPPDATA", localAppData, sizeof(localAppData));
    if (localAppDataLength == 0 || localAppDataLength >= sizeof(localAppData)) {
        std::snprintf(localAppData, sizeof(localAppData), "C:\\Users\\unrea\\AppData\\Local");
    }

    CreateDirectoryA(localAppData, nullptr);
    std::snprintf(g_traceDirectory, sizeof(g_traceDirectory), "%s\\GearsEACEmulator", localAppData);
    CreateDirectoryA(g_traceDirectory, nullptr);

    std::snprintf(g_traceMarkerPathLocal, sizeof(g_traceMarkerPathLocal),
                  "%s\\gow-day-net-trace.enabled", g_traceDirectory);
    std::snprintf(g_traceLogPath, sizeof(g_traceLogPath),
                  "%s\\GoWDayRuntimeNetTrace.log", g_traceDirectory);
    std::snprintf(g_heartbeatLogPath, sizeof(g_heartbeatLogPath),
                  "%s\\GoWDayRuntimeNetTrace.load.log", g_traceDirectory);

    CreateDirectoryA("C:\\ProgramData\\EasyAntiCheat_EOS", nullptr);
    CreateDirectoryA("C:\\ProgramData\\EasyAntiCheat_EOS\\traces", nullptr);
    g_tracePathsResolved = true;
    return true;
}

void AppendLog(const char* path, const char* format, ...) {
    if (!path || !path[0]) return;

    char message[4096] = {};
    va_list arguments;
    va_start(arguments, format);
    std::vsnprintf(message, sizeof(message), format, arguments);
    va_end(arguments);

    SYSTEMTIME time{};
    GetLocalTime(&time);

    FILE* file = std::fopen(path, "a");
    if (!file) return;

    std::fprintf(file,
                  "[%04u-%02u-%02u %02u:%02u:%02u.%03u] [T%04lu] %s\n",
                  (unsigned)time.wYear,
                  (unsigned)time.wMonth,
                  (unsigned)time.wDay,
                  (unsigned)time.wHour,
                  (unsigned)time.wMinute,
                  (unsigned)time.wSecond,
                  (unsigned)time.wMilliseconds,
                  (unsigned long)GetCurrentThreadId(),
                  message);
    std::fclose(file);
}

void HeartbeatLog(const char* format, ...) {
    if (!g_tracePathsResolved) return;

    char message[4096] = {};
    va_list arguments;
    va_start(arguments, format);
    std::vsnprintf(message, sizeof(message), format, arguments);
    va_end(arguments);
    AppendLog(g_heartbeatLogPath, "%s", message);
}

void TraceLog(const char* format, ...) {
    if (!g_tracePathsResolved) return;

    char message[4096] = {};
    va_list arguments;
    va_start(arguments, format);
    std::vsnprintf(message, sizeof(message), format, arguments);
    va_end(arguments);
    AppendLog(g_traceLogPath, "%s", message);
}

constexpr std::uintptr_t kRvaResultAggregator = 0x92a21f4;
constexpr std::uintptr_t kRvaSessionResultPublisher = 0x92c9b98;
constexpr std::uintptr_t kRvaLoginResultHandlerA = 0x9393468;
constexpr std::uintptr_t kRvaAggregatorReturnAfterConnectionPublish = 0x92cf1b5;
constexpr std::uintptr_t kRvaSessionPublisherReturnAfterServerReady = 0x1254bce;

constexpr std::array<std::uint8_t, 12> kAggregatorSignature = {
    0x40, 0x55, 0x56, 0x57, 0x41, 0x55, 0x41, 0x56, 0x41, 0x57, 0x48, 0x8d
};
constexpr std::array<std::uint8_t, 12> kSessionPublisherSignature = {
    0x48, 0x3b, 0xd1, 0x0f, 0x84, 0x8b, 0x00, 0x00, 0x00, 0xc5, 0xfc, 0x10
};

// Login_ResultHandler_A compares the qword at result+0x18 with this token.
constexpr std::array<std::uint8_t, 12> kLoginResultHandlerSignature = {
    0x48, 0x89, 0x5c, 0x24, 0x18,
    0x48, 0x89, 0x74, 0x24, 0x20,
    0x55, 0x57
};
constexpr std::uint64_t kLoginSuccessToken = 0xdf9633a4ULL;

constexpr std::array<std::uint32_t, 5> kWantedResultCodes = {
    0x5637ed35, 0x20bbe5c0, 0xccfc0c5b, 0xdcb4cf30,
    static_cast<std::uint32_t>(kLoginSuccessToken)
};

using ResultAggregator = void(*)(void*, void*, std::uintptr_t, std::uintptr_t);
using SessionResultPublisher = void*(*)(void*, void*);
using LoginResultHandlerA = void(*)(void*, void*, void*);

ResultAggregator g_originalResultAggregator = nullptr;
SessionResultPublisher g_originalSessionResultPublisher = nullptr;
LoginResultHandlerA g_originalLoginResultHandlerA = nullptr;
std::uintptr_t g_base = 0;
std::uintptr_t g_expectedAggregatorReturn = 0;
std::uintptr_t g_expectedSessionPublisherReturn = 0;
bool g_installed = false;

bool IsReadableAddress(const void* address) {
    MEMORY_BASIC_INFORMATION info{};
    if (VirtualQuery(address, &info, sizeof(info)) != sizeof(info)) return false;
    if (!(info.State & MEM_COMMIT)) return false;
    if (info.Protect & PAGE_GUARD) return false;
    if (info.Protect & PAGE_NOACCESS) return false;
    if ((info.Protect & 0xff) == 0) return false;
    return true;
}

bool ReadAddressRange(const void* address, std::size_t byteCount, void* destination) noexcept {
    if (!address || !destination || byteCount == 0) return false;

    std::uint8_t* out = static_cast<std::uint8_t*>(destination);
    const std::uint8_t* source = static_cast<const std::uint8_t*>(address);
    std::size_t copied = 0;

    while (copied < byteCount) {
        const void* p = source + copied;
        if (!IsReadableAddress(p)) return false;

        MEMORY_BASIC_INFORMATION info{};
        if (VirtualQuery(p, &info, sizeof(info)) != sizeof(info)) return false;
        const auto* regionBegin = static_cast<const std::uint8_t*>(info.BaseAddress);
        const std::size_t remainingRegion = info.RegionSize -
            static_cast<std::size_t>(reinterpret_cast<const std::uint8_t*>(p) - regionBegin);
        const std::size_t remainingInput = byteCount - copied;
        const std::size_t span = std::min(remainingRegion, remainingInput);

        if (span == 0) return false;
        std::memcpy(out + copied, p, span);
        copied += span;
    }

    return copied == byteCount;
}

bool ReadQword(const void* address, std::uintptr_t& value) noexcept {
    return ReadAddressRange(address, sizeof(value), &value);
}

bool SignatureMatches(std::uintptr_t address, const std::array<std::uint8_t, 12>& bytes) noexcept {
    if (!address) return false;
    if (!IsReadableAddress(reinterpret_cast<void*>(address))) return false;
    if (address + bytes.size() < address) return false;

    std::array<std::uint8_t, 12> actual{};
    if (!ReadAddressRange(reinterpret_cast<void*>(address), actual.size(), actual.data())) {
        return false;
    }
    return actual == bytes;
}

bool TokenMatches(std::uint32_t value) noexcept {
    return std::find(kWantedResultCodes.begin(), kWantedResultCodes.end(), value) !=
           kWantedResultCodes.end();
}

void AppendWords(char* buffer, size_t bufferSize, const std::uint32_t* words, size_t count,
                 size_t startIndex, size_t endIndex) {
    for (size_t i = startIndex; i < endIndex && i < count; ++i) {
        std::snprintf(buffer + strlen(buffer), bufferSize - strlen(buffer), "%08x ", words[i]);
    }
}

void DumpWords(const char* tag, std::uintptr_t pointer, std::uint32_t sequence) {
    std::array<std::uint32_t, 32> words{};
    if (!ReadAddressRange(reinterpret_cast<void*>(pointer), words.size() * sizeof(words[0]),
                          words.data())) {
        TraceLog("[GoWNetTrace] seq=%03u %s=%016llx READ_FAIL",
              sequence, tag, static_cast<unsigned long long>(pointer));
        return;
    }

    char line[512] = {};
    std::snprintf(line, sizeof(line), "[GoWNetTrace] seq=%03u %s=%016llx DW=",
                  sequence, tag, static_cast<unsigned long long>(pointer));

    AppendWords(line, sizeof(line), words.data(), words.size(), 0, 8);
    std::snprintf(line + strlen(line), sizeof(line) - strlen(line), "| ");

    AppendWords(line, sizeof(line), words.data(), words.size(), 8, 16);
    std::snprintf(line + strlen(line), sizeof(line) - strlen(line), "| ");
    AppendWords(line, sizeof(line), words.data(), words.size(), 16, 24);
    std::snprintf(line + strlen(line), sizeof(line) - strlen(line), "| ");
    AppendWords(line, sizeof(line), words.data(), words.size(), 24, 32);

    bool hasWantedToken = false;
    for (std::uint32_t w : words) if (TokenMatches(w)) hasWantedToken = true;

    TraceLog("%s WANT=%d", line, hasWantedToken ? 1 : 0);
}

void DumpIndirect(const char* tagPrefix, const void* address, std::uint32_t sequence) {
    std::uintptr_t pointer = 0;
    if (!ReadQword(address, pointer)) {
        TraceLog("[GoWNetTrace] seq=%03u %s.indirect QWORD_FAIL=%016llx",
              sequence, tagPrefix, static_cast<unsigned long long>(
                  reinterpret_cast<std::uintptr_t>(address)));
        return;
    }

    char tag[16] = {};
    std::snprintf(tag, sizeof(tag), "%s.d", tagPrefix);
    DumpWords(tag, pointer, sequence);
}

void HookResultAggregator(void* a1, void* a2, std::uintptr_t a3, std::uintptr_t a4) {
    static std::uint32_t sequence = 0;
    const std::uintptr_t returnAddress = reinterpret_cast<std::uintptr_t>(_ReturnAddress());

    if (!g_originalResultAggregator) return;
    if (returnAddress != g_expectedAggregatorReturn) {
        g_originalResultAggregator(a1, a2, a3, a4);
        return;
    }

    const std::uint32_t seq = ++sequence;
    TraceLog("[GoWNetTrace] seq=%03u AGGREGATOR_FILTERED a1=%016llx a2=%016llx "
          "a3=%016llx a4=%016llx ret=%016llx",
          seq, static_cast<unsigned long long>(reinterpret_cast<std::uintptr_t>(a1)),
          static_cast<unsigned long long>(reinterpret_cast<std::uintptr_t>(a2)),
          static_cast<unsigned long long>(a3),
          static_cast<unsigned long long>(a4),
          static_cast<unsigned long long>(returnAddress));

    g_originalResultAggregator(a1, a2, a3, a4);

    DumpWords("A1", reinterpret_cast<std::uintptr_t>(a1), seq);
    DumpWords("A2", reinterpret_cast<std::uintptr_t>(a2), seq);
    DumpWords("A3", static_cast<std::uintptr_t>(a3), seq);

    DumpIndirect("A1", a1, seq);
    DumpIndirect("A2", a2, seq);
    DumpIndirect("A3", &a3, seq);
}

void HookLoginResultHandlerA(void* context, void* payload, void* result) {
    static std::uint32_t sequence = 0;
    if (!g_originalLoginResultHandlerA) return;

    const std::uint32_t seq = ++sequence;
    std::uint64_t resultToken = 0;
    const bool resultTokenRead =
        ReadAddressRange(reinterpret_cast<const std::uint8_t*>(result) + 0x18,
                         sizeof(resultToken), &resultToken);

    TraceLog("[GoWNetTrace] seq=%03u LOGIN_RESULT_BEGIN context=%016llx "
          "payload=%016llx result=%016llx tokenRead=%d token=%016llx success=%d",
          seq,
          static_cast<unsigned long long>(reinterpret_cast<std::uintptr_t>(context)),
          static_cast<unsigned long long>(reinterpret_cast<std::uintptr_t>(payload)),
          static_cast<unsigned long long>(reinterpret_cast<std::uintptr_t>(result)),
          resultTokenRead ? 1 : 0,
          static_cast<unsigned long long>(resultToken),
          (resultTokenRead && resultToken == kLoginSuccessToken) ? 1 : 0);

    DumpWords("LOGIN_CONTEXT", reinterpret_cast<std::uintptr_t>(context), seq);
    DumpWords("LOGIN_PAYLOAD", reinterpret_cast<std::uintptr_t>(payload), seq);
    DumpWords("LOGIN_RESULT", reinterpret_cast<std::uintptr_t>(result), seq);
    DumpIndirect("LOGIN_CONTEXT", context, seq);

    g_originalLoginResultHandlerA(context, payload, result);

    std::uint64_t resultTokenAfter = 0;
    const bool resultTokenAfterRead =
        ReadAddressRange(reinterpret_cast<const std::uint8_t*>(result) + 0x18,
                         sizeof(resultTokenAfter), &resultTokenAfter);

    TraceLog("[GoWNetTrace] seq=%03u LOGIN_RESULT_END context=%016llx "
          "payload=%016llx result=%016llx tokenRead=%d token=%016llx success=%d",
          seq,
          static_cast<unsigned long long>(reinterpret_cast<std::uintptr_t>(context)),
          static_cast<unsigned long long>(reinterpret_cast<std::uintptr_t>(payload)),
          static_cast<unsigned long long>(reinterpret_cast<std::uintptr_t>(result)),
          resultTokenAfterRead ? 1 : 0,
          static_cast<unsigned long long>(resultTokenAfter),
          (resultTokenAfterRead && resultTokenAfter == kLoginSuccessToken) ? 1 : 0);

    DumpWords("LOGIN_CONTEXT_AFTER", reinterpret_cast<std::uintptr_t>(context), seq);
    DumpIndirect("LOGIN_CONTEXT_AFTER", context, seq);
}

void* HookSessionResultPublisher(void* a1, void* a2) {
    static std::uint32_t sequence = 0;
    const std::uintptr_t returnAddress = reinterpret_cast<std::uintptr_t>(_ReturnAddress());

    if (!g_originalSessionResultPublisher) return nullptr;
    if (returnAddress != g_expectedSessionPublisherReturn) {
        return g_originalSessionResultPublisher(a1, a2);
    }

    const std::uint32_t seq = ++sequence;
    TraceLog("[GoWNetTrace] seq=%03u SESSION_PUBLISHER_FILTERED a1=%016llx a2=%016llx ret=%016llx",
          seq, static_cast<unsigned long long>(reinterpret_cast<std::uintptr_t>(a1)),
          static_cast<unsigned long long>(reinterpret_cast<std::uintptr_t>(a2)),
          static_cast<unsigned long long>(returnAddress));

    void* result = g_originalSessionResultPublisher(a1, a2);

    DumpWords("S1", reinterpret_cast<std::uintptr_t>(a1), seq);
    DumpWords("S2", reinterpret_cast<std::uintptr_t>(a2), seq);
    DumpWords("SRET", reinterpret_cast<std::uintptr_t>(result), seq);
    DumpIndirect("S1", a1, seq);
    DumpIndirect("S2", a2, seq);

    return result;
}

} // namespace

void InstallGoWDayRuntimeNetTrace() {
    static bool triedInstall = false;
    if (triedInstall) return;
    triedInstall = true;

    ResolveTracePaths();

    HMODULE dllModule = nullptr;
    GetModuleHandleExA(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS |
                           GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
                       reinterpret_cast<LPCSTR>(&ResolveTracePaths),
                       &dllModule);
    char dllPath[MAX_PATH] = {};
    if (dllModule) GetModuleFileNameA(dllModule, dllPath, sizeof(dllPath));

    HeartbeatLog("[GoWNetTrace] proxy module loaded dll='%s' pid=%lu",
                 dllPath,
                 (unsigned long)GetCurrentProcessId());

    char enabled[8] = {};
    const DWORD environmentLength =
        GetEnvironmentVariableA("REFIX_GOW_DAY_NET_TRACE", enabled, sizeof(enabled));
    const bool environmentEnabled =
        environmentLength > 0 && environmentLength < sizeof(enabled) &&
        strcmp(enabled, "1") == 0;
    const bool localMarkerEnabled =
        GetFileAttributesA(g_traceMarkerPathLocal) != INVALID_FILE_ATTRIBUTES;
    const bool programDataMarkerEnabled =
        GetFileAttributesA(kTraceMarkerPathProgramData) != INVALID_FILE_ATTRIBUTES;

    if (!environmentEnabled && !localMarkerEnabled && !programDataMarkerEnabled) {
        TraceLog("[GoWNetTrace] not enabled (set REFIX_GOW_DAY_NET_TRACE=1 or create %s)",
                 g_traceMarkerPathLocal);
        HeartbeatLog("[GoWNetTrace] detailed trace disabled; localMarker=%d programDataMarker=%d",
                     localMarkerEnabled ? 1 : 0,
                     programDataMarkerEnabled ? 1 : 0);
        return;
    }

    TraceLog("[GoWNetTrace] enable check environment=%d localMarker=%d programDataMarker=%d marker_path=%s log_path=%s",
             environmentEnabled ? 1 : 0,
             localMarkerEnabled ? 1 : 0,
             programDataMarkerEnabled ? 1 : 0,
             g_traceMarkerPathLocal,
             g_traceLogPath);
    HeartbeatLog("[GoWNetTrace] detailed trace enabled; localMarker=%d programDataMarker=%d",
                 localMarkerEnabled ? 1 : 0,
                 programDataMarkerEnabled ? 1 : 0);

    HMODULE gameModule = GetModuleHandleW(nullptr);
    if (!gameModule) {
        TraceLog("[GoWNetTrace] GetModuleHandle(main) failed");
        return;
    }
    g_base = reinterpret_cast<std::uintptr_t>(gameModule);
    if (!g_base) {
        TraceLog("[GoWNetTrace] main-module base was null");
        return;
    }

    const std::uintptr_t aggregator = g_base + kRvaResultAggregator;
    const std::uintptr_t publisher = g_base + kRvaSessionResultPublisher;
    const std::uintptr_t loginResultHandler = g_base + kRvaLoginResultHandlerA;
    if (!SignatureMatches(aggregator, kAggregatorSignature)) {
        TraceLog("[GoWNetTrace] aggregator signature mismatch base=%016llx target=%016llx",
              static_cast<unsigned long long>(g_base),
              static_cast<unsigned long long>(aggregator));
        return;
    }
    if (!SignatureMatches(publisher, kSessionPublisherSignature)) {
        TraceLog("[GoWNetTrace] session publisher signature mismatch base=%016llx target=%016llx",
              static_cast<unsigned long long>(g_base),
              static_cast<unsigned long long>(publisher));
        return;
    }

    if (!SignatureMatches(loginResultHandler, kLoginResultHandlerSignature)) {
        TraceLog("[GoWNetTrace] login result handler signature mismatch base=%016llx target=%016llx",
              static_cast<unsigned long long>(g_base),
              static_cast<unsigned long long>(loginResultHandler));
        return;
    }

    g_expectedAggregatorReturn = g_base + kRvaAggregatorReturnAfterConnectionPublish;
    g_expectedSessionPublisherReturn = g_base + kRvaSessionPublisherReturnAfterServerReady;

    MH_STATUS mhInit = MH_Initialize();
    if (mhInit != MH_OK && mhInit != MH_ERROR_ALREADY_INITIALIZED) {
        TraceLog("[GoWNetTrace] MH_Initialize failed status=%d", static_cast<int>(mhInit));
        return;
    }

    const MH_STATUS aggCreate = MH_CreateHook(reinterpret_cast<void*>(aggregator),
                                               reinterpret_cast<void*>(&HookResultAggregator),
                                               reinterpret_cast<void**>(&g_originalResultAggregator));
    const MH_STATUS pubCreate = MH_CreateHook(reinterpret_cast<void*>(publisher),
                                               reinterpret_cast<void*>(&HookSessionResultPublisher),
                                               reinterpret_cast<void**>(&g_originalSessionResultPublisher));
    const MH_STATUS loginCreate = MH_CreateHook(reinterpret_cast<void*>(loginResultHandler),
                                                  reinterpret_cast<void*>(&HookLoginResultHandlerA),
                                                  reinterpret_cast<void**>(&g_originalLoginResultHandlerA));

    if (aggCreate != MH_OK || pubCreate != MH_OK || loginCreate != MH_OK) {
        TraceLog("[GoWNetTrace] hook creation failed agg=%d pub=%d login=%d",
              static_cast<int>(aggCreate), static_cast<int>(pubCreate),
              static_cast<int>(loginCreate));
        if (aggCreate == MH_OK) MH_RemoveHook(reinterpret_cast<void*>(aggregator));
        if (pubCreate == MH_OK) MH_RemoveHook(reinterpret_cast<void*>(publisher));
        if (loginCreate == MH_OK) MH_RemoveHook(reinterpret_cast<void*>(loginResultHandler));
        g_originalResultAggregator = nullptr;
        g_originalSessionResultPublisher = nullptr;
        g_originalLoginResultHandlerA = nullptr;
        return;
    }

    const MH_STATUS aggEnable = MH_EnableHook(reinterpret_cast<void*>(aggregator));
    const MH_STATUS pubEnable = MH_EnableHook(reinterpret_cast<void*>(publisher));
    const MH_STATUS loginEnable = MH_EnableHook(reinterpret_cast<void*>(loginResultHandler));
    if (aggEnable != MH_OK || pubEnable != MH_OK || loginEnable != MH_OK) {
        TraceLog("[GoWNetTrace] hook enable failed agg=%d pub=%d login=%d",
              static_cast<int>(aggEnable), static_cast<int>(pubEnable),
              static_cast<int>(loginEnable));
        MH_DisableHook(reinterpret_cast<void*>(aggregator));
        MH_DisableHook(reinterpret_cast<void*>(publisher));
        MH_DisableHook(reinterpret_cast<void*>(loginResultHandler));
        MH_RemoveHook(reinterpret_cast<void*>(aggregator));
        MH_RemoveHook(reinterpret_cast<void*>(publisher));
        MH_RemoveHook(reinterpret_cast<void*>(loginResultHandler));
        g_originalResultAggregator = nullptr;
        g_originalSessionResultPublisher = nullptr;
        g_originalLoginResultHandlerA = nullptr;
        return;
    }

    g_installed = true;
    TraceLog("[GoWNetTrace] installed base=%016llx aggregator=%016llx publisher=%016llx "
          "loginResult=%016llx wantedTokens=5637ed35,20bbe5c0,ccfc0c5b,dcb4cf30,df9633a4",
          static_cast<unsigned long long>(g_base),
          static_cast<unsigned long long>(aggregator),
          static_cast<unsigned long long>(publisher),
          static_cast<unsigned long long>(loginResultHandler));
}

} // namespace refix
