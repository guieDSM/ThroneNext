#include "include/configs/sub/SubscriptionHwidPolicy.hpp"

#include <cassert>
#include <string>
#include <vector>

int main() {
    using namespace Subscription;

    // Group tri-state override over global HWID toggle.
    assert(!resolveGroupHwidEnabled(-1, false));
    assert(resolveGroupHwidEnabled(-1, true));
    assert(!resolveGroupHwidEnabled(0, true));
    assert(!resolveGroupHwidEnabled(0, false));
    assert(resolveGroupHwidEnabled(1, false));
    assert(resolveGroupHwidEnabled(1, true));

    // Remnawave / subscription header inspection (including base64 metadata).
    const std::vector<HeaderPair> rejectedHeaders{
        {"x-hwid-active", "true"},
        {"X-Hwid-Limit", "1"},
        {"X-Hwid-Not-Supported", "TRUE"},
        {"Profile-Title", "base64:TW9ua1ZQTg=="},
        {"Announce", "base64:0JXRgdC70LggVlBOINC90LUg0YDQsNCx0L7RgtCw0LXRgg=="},
        {"Support-Url", "https://t.me/monkvpnsupport\r\n"},
    };
    const auto rejected = inspectHwidResponse(rejectedHeaders);
    assert(rejected.hwidActive);
    assert(rejected.hwidLimit);
    assert(rejected.hwidNotSupported);
    assert(rejected.profileTitle == "MonkVPN");
    assert(!rejected.announce.empty());
    assert(rejected.supportUrl == "https://t.me/monkvpnsupport");

    // Plaintext title sanitization strips newlines/control chars and respects UTF-8 boundaries.
    assert(decodeHeaderMetadata("  My\r\nVPN\x07Title  ", false, 64) == "My VPNTitle");
    assert(decodeHeaderMetadata("base64:!!!invalid!!!", false, 64).empty());
    const std::string utf8Bounded = sanitizeUtf8Metadata("\xD0\x9F\xD1\x80\xD0\xB8\xD0\xB2\xD0\xB5\xD1\x82", false, 7);
    assert(utf8Bounded == "\xD0\x9F\xD1\x80\xD0\xB8"); // 3 Cyrillic 2-byte chars = 6 bytes; 4th would exceed 7
    const std::string utf8EmojiBounded = sanitizeUtf8Metadata("\xF0\x9F\x8C\x90\xF0\x9F\x8C\x90", false, 6);
    assert(utf8EmojiBounded == "\xF0\x9F\x8C\x90"); // 1 emoji = 4 bytes; 2nd would exceed 6

    // Windows model formatting never produces dangling slashes.
    assert(formatWindowsDeviceModel("Predator PH317-52", "Sienna_CFS", "Windows 11")
           == "Predator PH317-52/Sienna_CFS");
    assert(formatWindowsDeviceModel("ThinkPad", "ThinkPad", "Windows 11") == "ThinkPad");
    assert(formatWindowsDeviceModel("", "Sienna_CFS", "Windows 11") == "Sienna_CFS");
    assert(formatWindowsDeviceModel("Predator\r\n", "", "Windows 11") == "Predator");
    assert(formatWindowsDeviceModel("", "", "Windows 11 Home") == "Windows 11 Home");

    // Subscription-Userinfo parsing handles unlimited/zero expiry and clamps negative remain.
    const auto unlimited = parseSubscriptionUserInfo("upload=0; download=5369088298; total=0; expire=0");
    assert(unlimited.hasUsage);
    assert(unlimited.hasTotal);
    assert(unlimited.usedBytes == 5369088298LL);
    assert(unlimited.totalBytes == 0);
    assert(unlimited.remainingBytes() == -1);
    assert(unlimited.expireEpoch == 0);

    const auto overLimit = parseSubscriptionUserInfo("upload=100; download=250; total=300; expire=1800000000");
    assert(overLimit.hasUsage);
    assert(overLimit.hasTotal);
    assert(overLimit.usedBytes == 350);
    assert(overLimit.remainingBytes() == 0);
    assert(overLimit.expireEpoch == 1800000000LL);

    const auto usageOnly = parseSubscriptionUserInfo("upload=10; download=20");
    assert(usageOnly.hasUsage);
    assert(!usageOnly.hasTotal);
    assert(usageOnly.usedBytes == 30);
    assert(usageOnly.remainingBytes() == -1);

    assert(!parseSubscriptionUserInfo("").hasUsage);

    // Release version comparisons (date tags & semver, with semver epoch superseding YYYY.MM.DD).
    assert(isNewerReleaseVersion("v2026.12.17", "2026.09.29"));
    assert(!isNewerReleaseVersion("v2026.09.29", "2026.09.29"));
    assert(isNewerReleaseVersion("2026.12.17.1", "2026.12.17"));
    assert(isNewerReleaseVersion("Throne-1.2.3-windows64.zip", "1.2.2"));
    assert(isNewerReleaseVersion("1.2.3-beta.2", "1.2.3-beta.1"));
    assert(isNewerReleaseVersion("1.2.3", "1.2.3-rc.1"));
    assert(!isNewerReleaseVersion("1.2.3-rc.1", "1.2.3"));
    assert(isNewerReleaseVersion("v1.0.0", "2026.12.17"));
    assert(isNewerReleaseVersion("1.0.0-rc.1", "2026.12.17"));
    assert(!isNewerReleaseVersion("v2026.12.17", "1.0.0"));
    assert(isNewerReleaseVersion("1.1.0", "1.0.5"));
    assert(!isNewerReleaseVersion("v2026.12.17", ""));

    // Windows release asset matching avoids .sha256 and distinguishes installer vs zip.
    const std::vector<ReleaseAssetCandidate> setupOnly{
        {"ThroneNext-Windows-x64-Setup.exe.sha256", "https://example.invalid/sha", false},
        {"ThroneNext-Windows-x64-Setup.exe", "https://example.invalid/setup.exe", false},
    };
    const auto pickedSetup = selectWindowsReleaseAsset(setupOnly, "windows64", true);
    assert(pickedSetup.has_value());
    assert(pickedSetup->name == "ThroneNext-Windows-x64-Setup.exe");
    assert(pickedSetup->isInstaller);
    assert(selectWindowsSha256AssetUrl(setupOnly, pickedSetup->name) == "https://example.invalid/sha");

    const std::vector<ReleaseAssetCandidate> both{
        {"ThroneNext-Windows-x64-Setup.exe", "https://example.invalid/setup.exe", false},
        {"Throne-2026.12.17-windows64.zip", "https://example.invalid/app.zip", false},
        {"Throne-2026.12.17-windows64.zip.sha256", "https://example.invalid/app.zip.sha256", false},
    };
    const auto pickedZip = selectWindowsReleaseAsset(both, "windows64", true);
    assert(pickedZip.has_value());
    assert(pickedZip->name == "Throne-2026.12.17-windows64.zip");
    assert(!pickedZip->isInstaller);
    assert(selectWindowsSha256AssetUrl(both, pickedZip->name) == "https://example.invalid/app.zip.sha256");
    assert(selectWindowsSha256AssetUrl(both, "missing.zip").empty());

    const auto pickedInstallerPref = selectWindowsReleaseAsset(both, "windows64", false);
    assert(pickedInstallerPref.has_value());
    assert(pickedInstallerPref->name == "ThroneNext-Windows-x64-Setup.exe");
    assert(pickedInstallerPref->isInstaller);

    // SHA-256 checksum line parsing.
    assert(parseSha256ChecksumLine("0DCCF024FE256FB2102ABCCDA927205D162D7E55EBEC56B666E1884CD6060A50 *Throne.zip\n")
           == "0dccf024fe256fb2102abccda927205d162d7e55ebec56b666e1884cd6060a50");
    assert(parseSha256ChecksumLine("  0dccf024fe256fb2102abccda927205d162d7e55ebec56b666e1884cd6060a50  ")
           == "0dccf024fe256fb2102abccda927205d162d7e55ebec56b666e1884cd6060a50");
    assert(parseSha256ChecksumLine("0dccf024fe256fb2102abccda927205d162d7e55ebec56b666e1884cd6060a50extra").empty());
    assert(parseSha256ChecksumLine("not-a-hash").empty());

    // Restart argument filtering keeps -appdata and removes one-shot relaunch flags.
    const std::vector<std::string> rawArgs{"-tray", "-appdata", "D:\\Throne Next\\data", "-flag_restart_tun_on", "-debug"};
    const auto keptArgs = filterRestartArguments(rawArgs);
    assert((keptArgs == std::vector<std::string>{"-appdata", "D:\\Throne Next\\data", "-debug"}));

    // HWID placeholder detection handles both 0.0.0.0:1 and named prompt banners (e.g. Custom Xray Config).
    // "Включите опцию HWID в приложении"
    assert(isHwidPromptProfileName("\xD0\x92\xD0\xBA\xD0\xBB\xD1\x8E\xD1\x87\xD0\xB8\xD1\x82\xD0\xB5 \xD0\xBE\xD0\xBF\xD1\x86\xD0\xB8\xD1\x8E HWID \xD0\xB2 \xD0\xBF\xD1\x80\xD0\xB8\xD0\xBB\xD0\xBE\xD0\xB6\xD0\xB5\xD0\xBD\xD0\xB8\xD0\xB8"));
    assert(isHwidPromptProfileName("Please ENABLE HWID in client"));
    assert(!isHwidPromptProfileName("Finland, Helsinki"));

    const std::vector<SubscriptionProfileHint> customMultiPlaceholder{
        {"\xD0\x92\xD0\xBA\xD0\xBB\xD1\x8E\xD1\x87\xD0\xB8\xD1\x82\xD0\xB5 \xD0\xBE\xD0\xBF\xD1\x86\xD0\xB8\xD1\x8E HWID \xD0\xB2 \xD0\xBF\xD1\x80\xD0\xB8\xD0\xBB\xD0\xBE\xD0\xB6\xD0\xB5\xD0\xBD\xD0\xB8\xD0\xB8", "", 0},
        {"Germany DE", "", 0},
        {"Germany 2 DE", "", 0},
    };
    assert(looksLikeHwidPlaceholderProfiles(customMultiPlaceholder, false));

    const std::vector<SubscriptionProfileHint> monkSinglePlaceholder{
        {"Placeholder", "0.0.0.0", 1},
    };
    assert(looksLikeHwidPlaceholderProfiles(monkSinglePlaceholder, true));
    assert(!looksLikeHwidPlaceholderProfiles({{"Finland", "1.2.3.4", 443}}, true));

    // Selecting best release when GitHub returns v2026.12.17 before v1.0.1.
    assert(isBetterReleaseCandidate("v1.0.1", "Throne-1.0.1-windows64.zip",
                                    "v2026.12.17", "Throne-2026.12.17-windows64.zip"));
    assert(!isBetterReleaseCandidate("v2026.12.17", "Throne-2026.12.17-windows64.zip",
                                     "v1.0.1", "Throne-1.0.1-windows64.zip"));
    assert(isBetterReleaseCandidate("v1.0.2", "Throne-1.0.2-windows64.zip",
                                    "v1.0.1", "Throne-1.0.1-windows64.zip"));
}
