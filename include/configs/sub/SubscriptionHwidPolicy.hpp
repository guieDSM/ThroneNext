#pragma once

#include <algorithm>
#include <array>
#include <cctype>
#include <charconv>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace Subscription {

struct HeaderPair {
    std::string name;
    std::string value;
};

struct HwidResponseMeta {
    bool hwidNotSupported = false;
    bool hwidActive = false;
    bool hwidLimit = false;
    std::string profileTitle;
    std::string announce;
    std::string supportUrl;
    std::string profileWebPageUrl;
};

struct SubscriptionUserInfo {
    bool hasTotal = false;
    bool hasUsage = false;
    std::int64_t usedBytes = 0;
    std::int64_t totalBytes = 0;
    std::int64_t expireEpoch = 0;

    [[nodiscard]] std::int64_t remainingBytes() const {
        if (!hasTotal || totalBytes <= 0) return -1;
        return std::max<std::int64_t>(0, totalBytes - usedBytes);
    }
};

struct ParsedReleaseVersion {
    std::vector<int> core;
    int epoch = 1;          // 0 = legacy calendar tag (YYYY.MM.DD), 1 = semantic version (MAJOR.MINOR.PATCH)
    int prereleaseType = 3; // 0 = alpha, 1 = beta, 2 = rc, 3 = stable
    int prereleaseNum = 0;
    bool valid = false;
};

struct ReleaseAssetCandidate {
    std::string name;
    std::string downloadUrl;
    bool isInstaller = false;
};

inline std::string trimAscii(std::string_view input) {
    std::size_t start = 0;
    while (start < input.size() && std::isspace(static_cast<unsigned char>(input[start]))) {
        ++start;
    }
    std::size_t end = input.size();
    while (end > start && std::isspace(static_cast<unsigned char>(input[end - 1]))) {
        --end;
    }
    return std::string(input.substr(start, end - start));
}

inline std::string toLowerAscii(std::string_view input) {
    std::string out;
    out.reserve(input.size());
    for (unsigned char c : input) {
        out.push_back(static_cast<char>(std::tolower(c)));
    }
    return out;
}

inline bool equalsIgnoreCaseAscii(std::string_view a, std::string_view b) {
    if (a.size() != b.size()) return false;
    for (std::size_t i = 0; i < a.size(); ++i) {
        if (std::tolower(static_cast<unsigned char>(a[i])) != std::tolower(static_cast<unsigned char>(b[i]))) {
            return false;
        }
    }
    return true;
}

inline std::string findHeaderValue(const std::vector<HeaderPair>& headers, std::string_view name) {
    for (const auto& pair : headers) {
        if (equalsIgnoreCaseAscii(pair.name, name)) {
            return trimAscii(pair.value);
        }
    }
    return {};
}

inline bool isTruthyHeaderValue(std::string_view value) {
    const auto normalized = toLowerAscii(trimAscii(value));
    return normalized == "true" || normalized == "1" || normalized == "yes";
}

inline std::optional<std::string> decodeBase64Utf8(std::string_view input) {
    static constexpr auto buildTable = []() {
        std::array<int, 256> t{};
        t.fill(-1);
        for (int i = 'A'; i <= 'Z'; ++i) t[static_cast<unsigned char>(i)] = i - 'A';
        for (int i = 'a'; i <= 'z'; ++i) t[static_cast<unsigned char>(i)] = i - 'a' + 26;
        for (int i = '0'; i <= '9'; ++i) t[static_cast<unsigned char>(i)] = i - '0' + 52;
        t[static_cast<unsigned char>('+')] = 62;
        t[static_cast<unsigned char>('-')] = 62;
        t[static_cast<unsigned char>('/')] = 63;
        t[static_cast<unsigned char>('_')] = 63;
        return t;
    };
    static constexpr auto kTable = buildTable();

    std::string cleaned;
    cleaned.reserve(input.size());
    for (unsigned char c : input) {
        if (std::isspace(c)) continue;
        if (c == '=') continue;
        if (kTable[c] < 0) return std::nullopt;
        cleaned.push_back(static_cast<char>(c));
    }
    if (cleaned.empty() || cleaned.size() % 4 == 1) return std::nullopt;

    std::string out;
    out.reserve((cleaned.size() * 3) / 4);
    std::uint32_t acc = 0;
    int bits = 0;
    for (unsigned char c : cleaned) {
        acc = (acc << 6) | static_cast<std::uint32_t>(kTable[c]);
        bits += 6;
        if (bits >= 8) {
            bits -= 8;
            out.push_back(static_cast<char>((acc >> bits) & 0xFF));
        }
    }
    return out;
}

inline std::string sanitizeUtf8Metadata(std::string_view input, bool allowNewlines, std::size_t maxBytes) {
    std::string out;
    out.reserve(std::min(input.size(), maxBytes));
    bool lastWasNewline = false;
    for (std::size_t i = 0; i < input.size();) {
        const auto c = static_cast<unsigned char>(input[i]);
        if (c < 0x80) {
            if (c == '\r' || c == '\n') {
                if (allowNewlines) {
                    if (!out.empty() && !lastWasNewline && out.size() + 1 <= maxBytes) {
                        out.push_back('\n');
                        lastWasNewline = true;
                    }
                } else if (!out.empty() && out.back() != ' ' && out.size() + 1 <= maxBytes) {
                    out.push_back(' ');
                }
            } else if (c == '\t' || c >= 0x20) {
                if (out.size() + 1 > maxBytes) break;
                out.push_back(static_cast<char>(c));
                lastWasNewline = false;
            }
            ++i;
            continue;
        }
        std::size_t seqLen = 0;
        if ((c & 0xE0) == 0xC0) seqLen = 2;
        else if ((c & 0xF0) == 0xE0) seqLen = 3;
        else if ((c & 0xF8) == 0xF0) seqLen = 4;
        else {
            ++i;
            continue;
        }
        if (i + seqLen > input.size()) break;
        bool validCont = true;
        for (std::size_t k = 1; k < seqLen; ++k) {
            if ((static_cast<unsigned char>(input[i + k]) & 0xC0) != 0x80) {
                validCont = false;
                break;
            }
        }
        if (!validCont) {
            ++i;
            continue;
        }
        if (out.size() + seqLen > maxBytes) break;
        out.append(input.substr(i, seqLen));
        lastWasNewline = false;
        i += seqLen;
    }
    return trimAscii(out);
}

inline std::string decodeHeaderMetadata(std::string_view raw, bool allowNewlines, std::size_t maxBytes) {
    const std::string trimmed = trimAscii(raw);
    if (trimmed.empty()) return {};

    constexpr std::string_view kBase64Prefix = "base64:";
    if (trimmed.size() > kBase64Prefix.size()
        && equalsIgnoreCaseAscii(std::string_view(trimmed).substr(0, kBase64Prefix.size()), kBase64Prefix)) {
        const auto payload = std::string_view(trimmed).substr(kBase64Prefix.size());
        if (auto decoded = decodeBase64Utf8(payload)) {
            return sanitizeUtf8Metadata(*decoded, allowNewlines, maxBytes);
        }
        return {};
    }
    return sanitizeUtf8Metadata(trimmed, allowNewlines, maxBytes);
}

inline HwidResponseMeta inspectHwidResponse(const std::vector<HeaderPair>& headers) {
    HwidResponseMeta meta;
    meta.hwidNotSupported = isTruthyHeaderValue(findHeaderValue(headers, "X-Hwid-Not-Supported"));
    meta.hwidActive = isTruthyHeaderValue(findHeaderValue(headers, "X-Hwid-Active"));
    meta.hwidLimit = isTruthyHeaderValue(findHeaderValue(headers, "X-Hwid-Limit"));
    meta.profileTitle = decodeHeaderMetadata(findHeaderValue(headers, "Profile-Title"), false, 96);
    meta.announce = decodeHeaderMetadata(findHeaderValue(headers, "Announce"), true, 512);
    meta.supportUrl = sanitizeUtf8Metadata(findHeaderValue(headers, "Support-Url"), false, 256);
    meta.profileWebPageUrl = sanitizeUtf8Metadata(findHeaderValue(headers, "Profile-Web-Page-Url"), false, 256);
    return meta;
}

inline bool resolveGroupHwidEnabled(int groupSetting, bool globalSetting) {
    if (groupSetting > 0) return true;
    if (groupSetting == 0) return false;
    return globalSetting;
}

inline std::string formatWindowsDeviceModel(std::string_view systemModel,
                                            std::string_view baseBoard,
                                            std::string_view fallbackPrettyName) {
    const std::string model = sanitizeUtf8Metadata(systemModel, false, 128);
    const std::string board = sanitizeUtf8Metadata(baseBoard, false, 128);
    if (!model.empty() && !board.empty()) {
        return model == board ? model : (model + "/" + board);
    }
    if (!model.empty()) return model;
    if (!board.empty()) return board;
    return sanitizeUtf8Metadata(fallbackPrettyName, false, 128);
}

inline std::optional<std::int64_t> parseNonNegativeInt64(std::string_view value) {
    const std::string trimmed = trimAscii(value);
    if (trimmed.empty()) return std::nullopt;
    std::int64_t parsed = 0;
    const auto* begin = trimmed.data();
    const auto* end = begin + trimmed.size();
    const auto [ptr, ec] = std::from_chars(begin, end, parsed);
    if (ec != std::errc{} || ptr != end || parsed < 0) return std::nullopt;
    return parsed;
}

inline SubscriptionUserInfo parseSubscriptionUserInfo(std::string_view info) {
    SubscriptionUserInfo result;
    std::size_t pos = 0;
    while (pos < info.size()) {
        std::size_t end = info.find_first_of(";,\n", pos);
        if (end == std::string_view::npos) end = info.size();
        const auto token = trimAscii(info.substr(pos, end - pos));
        pos = end + 1;
        if (token.empty()) continue;

        const auto eq = token.find('=');
        if (eq == std::string::npos) continue;
        const auto key = toLowerAscii(trimAscii(std::string_view(token).substr(0, eq)));
        const auto val = parseNonNegativeInt64(std::string_view(token).substr(eq + 1));
        if (!val) continue;

        if (key == "upload") {
            result.usedBytes += *val;
            result.hasUsage = true;
        } else if (key == "download") {
            result.usedBytes += *val;
            result.hasUsage = true;
        } else if (key == "total") {
            result.totalBytes = *val;
            result.hasTotal = true;
            result.hasUsage = true;
        } else if (key == "expire") {
            result.expireEpoch = *val;
        }
    }
    return result;
}

inline std::optional<int> parseNonNegativeInt(std::string_view value) {
    const auto parsed = parseNonNegativeInt64(value);
    if (!parsed || *parsed > 1000000000LL) return std::nullopt;
    return static_cast<int>(*parsed);
}

inline ParsedReleaseVersion parseReleaseVersion(std::string_view raw) {
    ParsedReleaseVersion parsed;
    std::string text = trimAscii(raw);
    if (text.empty()) return parsed;

    constexpr std::string_view kThronePrefix = "Throne-";
    if (text.size() > kThronePrefix.size()
        && equalsIgnoreCaseAscii(std::string_view(text).substr(0, kThronePrefix.size()), kThronePrefix)) {
        text = text.substr(kThronePrefix.size());
    }
    if (!text.empty() && (text.front() == 'v' || text.front() == 'V')) {
        text = text.substr(1);
    }

    std::string_view mainPart = text;
    std::string_view prePart;
    if (const auto dash = mainPart.find('-'); dash != std::string_view::npos) {
        prePart = mainPart.substr(dash + 1);
        mainPart = mainPart.substr(0, dash);
        if (const auto nextDash = prePart.find('-'); nextDash != std::string_view::npos) {
            prePart = prePart.substr(0, nextDash);
        }
    }

    std::size_t pos = 0;
    while (pos < mainPart.size()) {
        std::size_t dot = mainPart.find('.', pos);
        if (dot == std::string_view::npos) dot = mainPart.size();
        const auto seg = mainPart.substr(pos, dot - pos);
        const auto num = parseNonNegativeInt(seg);
        if (!num) return {};
        parsed.core.push_back(*num);
        pos = dot + 1;
    }
    if (parsed.core.size() < 3) return {};
    parsed.epoch = parsed.core[0] >= 2000 ? 0 : 1;

    if (!prePart.empty()) {
        // Stop before any trailing OS/arch suffix like -windows64.zip if passed an asset name.
        std::size_t pPos = 0;
        while (pPos < prePart.size()) {
            std::size_t dot = prePart.find('.', pPos);
            if (dot == std::string_view::npos) dot = prePart.size();
            const auto seg = toLowerAscii(prePart.substr(pPos, dot - pPos));
            pPos = dot + 1;
            if (seg == "alpha") {
                parsed.prereleaseType = 0;
            } else if (seg == "beta") {
                parsed.prereleaseType = 1;
            } else if (seg == "rc") {
                parsed.prereleaseType = 2;
            } else if (const auto n = parseNonNegativeInt(seg)) {
                parsed.prereleaseNum = *n;
                break;
            }
        }
    }

    parsed.valid = true;
    return parsed;
}

inline bool isNewerReleaseVersion(std::string_view candidateRaw, std::string_view currentRaw) {
    const auto candidate = parseReleaseVersion(candidateRaw);
    const auto current = parseReleaseVersion(currentRaw);
    if (!candidate.valid || !current.valid) return false;

    if (candidate.epoch != current.epoch) {
        return candidate.epoch > current.epoch;
    }

    const std::size_t len = std::max(candidate.core.size(), current.core.size());
    for (std::size_t i = 0; i < len; ++i) {
        const int a = i < candidate.core.size() ? candidate.core[i] : 0;
        const int b = i < current.core.size() ? current.core[i] : 0;
        if (a != b) return a > b;
    }
    if (candidate.prereleaseType != current.prereleaseType) {
        return candidate.prereleaseType > current.prereleaseType;
    }
    return candidate.prereleaseNum > current.prereleaseNum;
}

inline std::optional<ReleaseAssetCandidate> selectWindowsReleaseAsset(
    const std::vector<ReleaseAssetCandidate>& assets,
    std::string_view archPattern,
    bool preferZipForUpdater) {
    auto containsInsensitive = [](std::string_view haystack, std::string_view needle) {
        const auto h = toLowerAscii(haystack);
        const auto n = toLowerAscii(needle);
        return h.find(n) != std::string::npos;
    };
    auto endsWithInsensitive = [](std::string_view haystack, std::string_view suffix) {
        if (haystack.size() < suffix.size()) return false;
        return equalsIgnoreCaseAscii(haystack.substr(haystack.size() - suffix.size()), suffix);
    };

    std::optional<ReleaseAssetCandidate> zipMatch;
    std::optional<ReleaseAssetCandidate> installerMatch;

    for (const auto& asset : assets) {
        if (asset.downloadUrl.empty()) continue;
        if (endsWithInsensitive(asset.name, ".sha256") || endsWithInsensitive(asset.name, ".sig")) continue;

        if (endsWithInsensitive(asset.name, ".zip")
            && (containsInsensitive(asset.name, archPattern)
                || containsInsensitive(asset.name, "windows-x64")
                || containsInsensitive(asset.name, "windows64"))) {
            auto candidate = asset;
            candidate.isInstaller = false;
            if (!zipMatch) zipMatch = candidate;
        } else if (endsWithInsensitive(asset.name, ".exe")
                   && (containsInsensitive(asset.name, "setup") || containsInsensitive(asset.name, "installer"))
                   && (containsInsensitive(asset.name, "x64")
                       || containsInsensitive(asset.name, "windows-x64")
                       || containsInsensitive(asset.name, "universal")
                       || containsInsensitive(asset.name, archPattern))) {
            auto candidate = asset;
            candidate.isInstaller = true;
            if (!installerMatch) installerMatch = candidate;
        }
    }

    if (preferZipForUpdater && zipMatch) return zipMatch;
    if (installerMatch) return installerMatch;
    return zipMatch;
}

inline std::string_view selectReleaseVersionToken(std::string_view tag, std::string_view assetName) {
    if (parseReleaseVersion(tag).valid) return tag;
    return assetName;
}

inline bool isBetterReleaseCandidate(std::string_view candidateTag,
                                     std::string_view candidateAsset,
                                     std::string_view currentBestTag,
                                     std::string_view currentBestAsset) {
    const auto candToken = selectReleaseVersionToken(candidateTag, candidateAsset);
    const auto bestToken = selectReleaseVersionToken(currentBestTag, currentBestAsset);
    if (!parseReleaseVersion(candToken).valid) return false;
    if (!parseReleaseVersion(bestToken).valid) return true;
    return isNewerReleaseVersion(candToken, bestToken);
}

inline std::string selectWindowsSha256AssetUrl(
    const std::vector<ReleaseAssetCandidate>& assets,
    std::string_view selectedAssetName) {
    if (selectedAssetName.empty()) return {};
    const std::string expectedName = std::string(selectedAssetName) + ".sha256";
    for (const auto& asset : assets) {
        if (!asset.downloadUrl.empty() && equalsIgnoreCaseAscii(asset.name, expectedName)) {
            return asset.downloadUrl;
        }
    }
    return {};
}

inline std::string parseSha256ChecksumLine(std::string_view raw) {
    const std::string trimmed = trimAscii(raw);
    if (trimmed.size() < 64) return {};
    const std::string_view prefix(trimmed.data(), 64);
    std::string out;
    out.reserve(64);
    for (unsigned char c : prefix) {
        if (!std::isxdigit(c)) return {};
        out.push_back(static_cast<char>(std::tolower(c)));
    }
    if (trimmed.size() > 64) {
        const char next = trimmed[64];
        if (!std::isspace(static_cast<unsigned char>(next)) && next != '*') {
            return {};
        }
    }
    return out;
}

inline std::string toLowerUtf8AsciiAndCyrillic(std::string_view input) {
    std::string out;
    out.reserve(input.size());
    for (std::size_t i = 0; i < input.size();) {
        const auto c = static_cast<unsigned char>(input[i]);
        if (c < 0x80) {
            out.push_back(static_cast<char>(std::tolower(c)));
            ++i;
            continue;
        }
        if (i + 1 < input.size()) {
            const auto c2 = static_cast<unsigned char>(input[i + 1]);
            // Cyrillic UTF-8 uppercase:
            // D0 81 (Ё) -> D1 91 (ё)
            if (c == 0xD0 && c2 == 0x81) {
                out.push_back(static_cast<char>(0xD1));
                out.push_back(static_cast<char>(0x91));
                i += 2;
                continue;
            }
            // D0 90..9F (А..П) -> D0 B0..BF (а..п)
            if (c == 0xD0 && c2 >= 0x90 && c2 <= 0x9F) {
                out.push_back(static_cast<char>(0xD0));
                out.push_back(static_cast<char>(c2 + 0x20));
                i += 2;
                continue;
            }
            // D0 A0..AF (Р..Я) -> D1 80..8F (р..я)
            if (c == 0xD0 && c2 >= 0xA0 && c2 <= 0xAF) {
                out.push_back(static_cast<char>(0xD1));
                out.push_back(static_cast<char>(c2 - 0x20));
                i += 2;
                continue;
            }
        }
        out.push_back(static_cast<char>(c));
        ++i;
    }
    return out;
}

struct SubscriptionProfileHint {
    std::string name;
    std::string server;
    int port = 0;
};

inline bool isHwidPromptProfileName(std::string_view rawName) {
    const std::string lower = toLowerUtf8AsciiAndCyrillic(trimAscii(rawName));
    if (lower.empty()) return false;
    static constexpr std::array<std::string_view, 19> kPhrases{
        "включите опцию hwid",
        "включите hwid",
        "включить hwid",
        "включите отправку hwid",
        "отправку hwid",
        "отправка hwid",
        "не передан hwid",
        "нужен hwid",
        "требуется hwid",
        "без hwid",
        "enable hwid",
        "turn on hwid",
        "hwid required",
        "hwid is required",
        "missing hwid",
        "no hwid",
        "приложение не поддерживается",
        "app not supported",
        "unsupported client",
    };
    for (const auto phrase : kPhrases) {
        if (lower.find(phrase) != std::string::npos) {
            return true;
        }
    }
    return false;
}

inline bool looksLikeHwidPlaceholderProfiles(
    const std::vector<SubscriptionProfileHint>& profiles,
    bool hwidActiveHeader) {
    if (profiles.empty()) return false;
    if (profiles.size() == 1) {
        const auto& only = profiles.front();
        if (only.server == "0.0.0.0" && only.port <= 1
            && (hwidActiveHeader || isHwidPromptProfileName(only.name))) {
            return true;
        }
    }
    if (profiles.size() <= 25) {
        for (const auto& p : profiles) {
            if (isHwidPromptProfileName(p.name)) {
                return true;
            }
        }
    }
    return false;
}

inline std::vector<std::string> filterRestartArguments(const std::vector<std::string>& rawArgs) {
    std::vector<std::string> out;
    for (std::size_t i = 0; i < rawArgs.size(); ++i) {
        const auto& arg = rawArgs[i];
        if (arg == "-tray" || arg == "-flag_restart_tun_on" || arg == "-flag_restart_dns_set") {
            continue;
        }
        out.push_back(arg);
    }
    return out;
}

} // namespace Subscription
