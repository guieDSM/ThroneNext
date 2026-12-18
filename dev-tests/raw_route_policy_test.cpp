#include <cassert>

#include <QJsonDocument>

#include "include/database/entities/RawRoutePolicy.hpp"

using namespace Configs::RawRoutePolicy;

static QJsonObject parseObj(const char* json) {
    const QJsonDocument doc = QJsonDocument::fromJson(QByteArray(json));
    assert(doc.isObject());
    return doc.object();
}

int main() {
    // 1. Direct sites, proxy sites, direct IPs (including bare IP normalization),
    //    hijacked IPs, rule_sets, and direct process selectors from raw JSON.
    const QJsonObject route = parseObj(R"({
        "final": "proxy",
        "rule_set": [
            {"tag": "custom-local-set", "type": "local", "format": "binary", "path": "custom.srs"}
        ],
        "rules": [
            {
                "action": "route",
                "outbound": -2,
                "process_path": [
                    "D:\\Program Files\\Steam\\steam.exe",
                    "D:\\Program Files\\Steam\\bin\\cef\\cef.win64\\steamwebhelper.exe"
                ]
            },
            {
                "action": "route",
                "outbound": "direct",
                "process_name": ["steam.exe", "cs2.exe"],
                "process_path_regex": "(?i)^C:\\\\Program Files\\\\FACEIT AC\\\\.+\\.exe$"
            },
            {
                "action": "route",
                "outbound": -2,
                "domain": "exact.example.ru",
                "domain_suffix": ["steampowered.com", "steamserver.net"],
                "domain_keyword": ["steam"],
                "domain_regex": ["^cdn\\..*\\.steamstatic\\.com$"],
                "rule_set": ["geosite-ru", "custom-local-set"]
            },
            {
                "action": "route",
                "outbound": "direct",
                "ip_cidr": ["185.63.188.35", "46.174.54.206/32", "2001:db8::1"],
                "rule_set": ["geoip-ru"]
            },
            {
                "action": "route",
                "outbound": "proxy",
                "domain_suffix": ["teams.microsoft.com"],
                "ip_cidr": ["52.112.0.0/14"]
            },
            {
                "action": "route",
                "outbound": -1,
                "domain_suffix": "example.org",
                "ip_is_private": true
            },
            {
                "action": "route",
                "outbound": "direct",
                "invert": true,
                "domain_suffix": ["should-not-be-extracted.com"],
                "ip_cidr": ["1.2.3.4/32"],
                "process_name": ["ignored.exe"]
            },
            {
                "type": "logical",
                "mode": "or",
                "action": "route",
                "outbound": "direct",
                "rules": [
                    {"domain_suffix": ["logical-direct.ru"]},
                    {"ip_cidr": ["8.8.4.4"]},
                    {"process_name": ["logical-app.exe"]}
                ]
            }
        ]
    })");

    const QStringList directSites = extractRawDirectSites(route);
    assert(directSites.contains("ruleset:geosite-ru"));
    assert(!directSites.contains("ruleset:custom-local-set"));
    assert(directSites.contains("domain:exact.example.ru"));
    assert(directSites.contains("suffix:steampowered.com"));
    assert(directSites.contains("suffix:steamserver.net"));
    assert(directSites.contains("suffix:logical-direct.ru"));
    assert(directSites.contains("keyword:steam"));
    assert(directSites.contains("regex:^cdn\\..*\\.steamstatic\\.com$"));
    assert(!directSites.contains("suffix:teams.microsoft.com"));
    assert(!directSites.contains("suffix:should-not-be-extracted.com"));

    const QStringList proxySites = extractRawProxySites(route);
    assert(proxySites.contains("suffix:teams.microsoft.com"));
    assert(proxySites.contains("suffix:example.org"));
    assert(!proxySites.contains("suffix:steampowered.com"));

    const QStringList directIps = extractRawDirectIps(route);
    assert(directIps.contains("ruleset:geoip-ru"));
    assert(directIps.contains("ip:185.63.188.35/32"));
    assert(directIps.contains("ip:46.174.54.206/32"));
    assert(directIps.contains("ip:2001:db8::1/128"));
    assert(directIps.contains("ip:8.8.4.4/32"));
    assert(!directIps.contains("ip:1.2.3.4/32"));

    const QStringList privateRanges = {"10.0.0.0/8", "192.168.0.0/16"};
    const QStringList hijackedIps = extractRawHijackedIps(route, privateRanges);
    assert(hijackedIps.contains("52.112.0.0/14"));
    assert(hijackedIps.contains("10.0.0.0/8"));
    assert(hijackedIps.contains("192.168.0.0/16"));
    assert(!hijackedIps.contains("185.63.188.35/32"));

    const QStringList usedRuleSets = extractRawUsedRuleSets(route);
    assert(usedRuleSets.contains("geosite-ru"));
    assert(usedRuleSets.contains("geoip-ru"));
    assert(!usedRuleSets.contains("custom-local-set"));

    const DirectProcessSelectors directProcs = extractRawDirectProcessSelectors(route);
    assert(directProcs.processNames.contains("steam.exe"));
    assert(directProcs.processNames.contains("cs2.exe"));
    assert(directProcs.processNames.contains("logical-app.exe"));
    assert(!directProcs.processNames.contains("ignored.exe"));
    assert(directProcs.processPaths.contains("D:\\Program Files\\Steam\\steam.exe"));
    assert(directProcs.processPathRegexes.contains("(?i)^C:\\\\Program Files\\\\FACEIT AC\\\\.+\\.exe$"));

    // 2. Sniff and hijack-dns detection for non-locked raw profiles.
    assert(!rawRulesHaveSniff(route.value("rules").toArray()));
    assert(!rawRulesHaveDnsHijack(route.value("rules").toArray()));

    const QJsonObject withPlumbing = parseObj(R"({
        "rules": [
            {"action": "sniff"},
            {"protocol": "dns", "action": "hijack-dns"}
        ]
    })");
    assert(rawRulesHaveSniff(withPlumbing.value("rules").toArray()));
    assert(rawRulesHaveDnsHijack(withPlumbing.value("rules").toArray()));

    const QJsonObject withInboundOnlyDnsHijack = parseObj(R"({
        "rules": [
            {"inbound": "dns-in", "action": "hijack-dns"}
        ]
    })");
    assert(!rawRulesHaveDnsHijack(withInboundOnlyDnsHijack.value("rules").toArray()));

    return 0;
}
