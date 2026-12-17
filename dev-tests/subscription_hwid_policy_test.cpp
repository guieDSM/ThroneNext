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

    // Release version comparisons (date tags & semver).
    assert(isNewerReleaseVersion("v2026.12.17", "2026.09.29"));
    assert(!isNewerReleaseVersion("v2026.09.29", "2026.09.29"));
    assert(isNewerReleaseVersion("2026.12.17.1", "2026.12.17"));
    assert(isNewerReleaseVersion("Throne-1.2.3-windows64.zip", "1.2.2"));
    assert(isNewerReleaseVersion("1.2.3-beta.2", "1.2.3-beta.1"));
    assert(isNewerReleaseVersion("1.2.3", "1.2.3-rc.1"));
    assert(!isNewerReleaseVersion("1.2.3-rc.1", "1.2.3"));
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

    const std::vector<ReleaseAssetCandidate> both{
        {"ThroneNext-Windows-x64-Setup.exe", "https://example.invalid/setup.exe", false},
        {"Throne-2026.12.17-windows64.zip", "https://example.invalid/app.zip", false},
    };
    const auto pickedZip = selectWindowsReleaseAsset(both, "windows64", true);
    assert(pickedZip.has_value());
    assert(pickedZip->name == "Throne-2026.12.17-windows64.zip");
    assert(!pickedZip->isInstaller);

    const auto pickedInstallerPref = selectWindowsReleaseAsset(both, "windows64", false);
    assert(pickedInstallerPref.has_value());
    assert(pickedInstallerPref->name == "ThroneNext-Windows-x64-Setup.exe");
    assert(pickedInstallerPref->isInstaller);
}
