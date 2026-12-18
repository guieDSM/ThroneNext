#pragma once

#include <QJsonArray>
#include <QJsonObject>
#include <QJsonValue>
#include <QSet>
#include <QString>
#include <QStringList>

namespace Configs::RawRoutePolicy {

    struct DirectProcessSelectors {
        QStringList processNames;
        QStringList processPaths;
        QStringList processPathRegexes;

        [[nodiscard]] bool isEmpty() const {
            return processNames.isEmpty() && processPaths.isEmpty() && processPathRegexes.isEmpty();
        }
    };

    inline QStringList stringListFromField(const QJsonObject& obj, const QString& key) {
        QStringList out;
        const QJsonValue val = obj.value(key);
        if (val.isString()) {
            const QString s = val.toString().trimmed();
            if (!s.isEmpty()) out << s;
        } else if (val.isArray()) {
            for (const auto& item : val.toArray()) {
                if (!item.isString()) continue;
                const QString s = item.toString().trimmed();
                if (!s.isEmpty()) out << s;
            }
        }
        return out;
    }

    inline QString normalizeIpCidr(const QString& raw) {
        const QString s = raw.trimmed();
        if (s.isEmpty()) return {};
        if (s.contains(QLatin1Char('/'))) return s;
        if (s.contains(QLatin1Char(':'))) return s + QStringLiteral("/128");
        return s + QStringLiteral("/32");
    }

    inline QString effectiveAction(const QJsonObject& rule) {
        const QString act = rule.value(QStringLiteral("action")).toString().trimmed();
        return act.isEmpty() ? QStringLiteral("route") : act;
    }

    inline bool isDirectOutbound(const QJsonValue& outbound) {
        return (outbound.isString() && outbound.toString() == QStringLiteral("direct")) ||
               (outbound.isDouble() && outbound.toInt() == -2);
    }

    inline bool isProxyOutbound(const QJsonValue& outbound) {
        return (outbound.isString() && outbound.toString() == QStringLiteral("proxy")) ||
               (outbound.isDouble() && outbound.toInt() == -1);
    }

    inline void appendUnique(QStringList& target, QSet<QString>& seen, const QString& value) {
        if (value.isEmpty() || seen.contains(value)) return;
        seen.insert(value);
        target << value;
    }

    inline void collectSiteSelectorsFromRule(const QJsonObject& rule,
                                             const QString& inheritedAction,
                                             const QJsonValue& inheritedOutbound,
                                             bool matchDirect,
                                             QStringList& out,
                                             QSet<QString>& seen) {
        if (rule.value(QStringLiteral("invert")).toBool(false)) return;

        const QString act = rule.contains(QStringLiteral("action"))
                                ? effectiveAction(rule)
                                : inheritedAction;
        const QJsonValue outbound = rule.contains(QStringLiteral("outbound"))
                                        ? rule.value(QStringLiteral("outbound"))
                                        : inheritedOutbound;

        if (rule.value(QStringLiteral("type")).toString() == QStringLiteral("logical")) {
            const QString mode = rule.value(QStringLiteral("mode")).toString().trimmed();
            if (mode == QStringLiteral("or")) {
                for (const auto& child : rule.value(QStringLiteral("rules")).toArray()) {
                    if (child.isObject()) {
                        collectSiteSelectorsFromRule(child.toObject(), act, outbound, matchDirect, out, seen);
                    }
                }
            }
            return;
        }

        if (act != QStringLiteral("route")) return;
        if (matchDirect ? !isDirectOutbound(outbound) : !isProxyOutbound(outbound)) return;

        for (const auto& rset : stringListFromField(rule, QStringLiteral("rule_set"))) {
            if (rset.startsWith(QStringLiteral("geosite-"))) {
                appendUnique(out, seen, QStringLiteral("ruleset:") + rset);
            }
        }
        for (const auto& d : stringListFromField(rule, QStringLiteral("domain"))) {
            appendUnique(out, seen, QStringLiteral("domain:") + d);
        }
        for (const auto& s : stringListFromField(rule, QStringLiteral("domain_suffix"))) {
            appendUnique(out, seen, QStringLiteral("suffix:") + s);
        }
        for (const auto& k : stringListFromField(rule, QStringLiteral("domain_keyword"))) {
            appendUnique(out, seen, QStringLiteral("keyword:") + k);
        }
        for (const auto& r : stringListFromField(rule, QStringLiteral("domain_regex"))) {
            appendUnique(out, seen, QStringLiteral("regex:") + r);
        }
    }

    inline QStringList extractRawDirectSites(const QJsonObject& route) {
        QStringList out;
        QSet<QString> seen;
        for (const auto& item : route.value(QStringLiteral("rules")).toArray()) {
            if (item.isObject()) {
                collectSiteSelectorsFromRule(item.toObject(), QStringLiteral("route"), QJsonValue(), true, out, seen);
            }
        }
        return out;
    }

    inline QStringList extractRawProxySites(const QJsonObject& route) {
        QStringList out;
        QSet<QString> seen;
        for (const auto& item : route.value(QStringLiteral("rules")).toArray()) {
            if (item.isObject()) {
                collectSiteSelectorsFromRule(item.toObject(), QStringLiteral("route"), QJsonValue(), false, out, seen);
            }
        }
        return out;
    }

    inline void collectDirectIpsFromRule(const QJsonObject& rule,
                                         const QString& inheritedAction,
                                         const QJsonValue& inheritedOutbound,
                                         QStringList& out,
                                         QSet<QString>& seen) {
        if (rule.value(QStringLiteral("invert")).toBool(false)) return;

        const QString act = rule.contains(QStringLiteral("action"))
                                ? effectiveAction(rule)
                                : inheritedAction;
        const QJsonValue outbound = rule.contains(QStringLiteral("outbound"))
                                        ? rule.value(QStringLiteral("outbound"))
                                        : inheritedOutbound;

        if (rule.value(QStringLiteral("type")).toString() == QStringLiteral("logical")) {
            if (rule.value(QStringLiteral("mode")).toString().trimmed() == QStringLiteral("or")) {
                for (const auto& child : rule.value(QStringLiteral("rules")).toArray()) {
                    if (child.isObject()) {
                        collectDirectIpsFromRule(child.toObject(), act, outbound, out, seen);
                    }
                }
            }
            return;
        }

        if (act != QStringLiteral("route") || !isDirectOutbound(outbound)) return;

        for (const auto& rset : stringListFromField(rule, QStringLiteral("rule_set"))) {
            if (rset.startsWith(QStringLiteral("geoip-"))) {
                appendUnique(out, seen, QStringLiteral("ruleset:") + rset);
            }
        }
        for (const auto& ip : stringListFromField(rule, QStringLiteral("ip_cidr"))) {
            appendUnique(out, seen, QStringLiteral("ip:") + normalizeIpCidr(ip));
        }
    }

    inline QStringList extractRawDirectIps(const QJsonObject& route) {
        QStringList out;
        QSet<QString> seen;
        for (const auto& item : route.value(QStringLiteral("rules")).toArray()) {
            if (item.isObject()) {
                collectDirectIpsFromRule(item.toObject(), QStringLiteral("route"), QJsonValue(), out, seen);
            }
        }
        return out;
    }

    inline void collectHijackedIpsFromRule(const QJsonObject& rule,
                                           const QString& inheritedAction,
                                           const QJsonValue& inheritedOutbound,
                                           const QStringList& privateRanges,
                                           QStringList& out,
                                           QSet<QString>& seen) {
        if (rule.value(QStringLiteral("invert")).toBool(false)) return;

        const QString act = rule.contains(QStringLiteral("action"))
                                ? effectiveAction(rule)
                                : inheritedAction;
        const QJsonValue outbound = rule.contains(QStringLiteral("outbound"))
                                        ? rule.value(QStringLiteral("outbound"))
                                        : inheritedOutbound;

        if (rule.value(QStringLiteral("type")).toString() == QStringLiteral("logical")) {
            if (rule.value(QStringLiteral("mode")).toString().trimmed() == QStringLiteral("or")) {
                for (const auto& child : rule.value(QStringLiteral("rules")).toArray()) {
                    if (child.isObject()) {
                        collectHijackedIpsFromRule(child.toObject(), act, outbound, privateRanges, out, seen);
                    }
                }
            }
            return;
        }

        if (act == QStringLiteral("route") && isDirectOutbound(outbound)) return;
        if (act != QStringLiteral("route") && act != QStringLiteral("reject")) return;

        if (rule.value(QStringLiteral("ip_is_private")).toBool(false)) {
            for (const auto& range : privateRanges) {
                appendUnique(out, seen, range);
            }
        }
        for (const auto& cidr : stringListFromField(rule, QStringLiteral("ip_cidr"))) {
            appendUnique(out, seen, normalizeIpCidr(cidr));
        }
    }

    inline QStringList extractRawHijackedIps(const QJsonObject& route, const QStringList& privateRanges) {
        QStringList out;
        QSet<QString> seen;
        for (const auto& item : route.value(QStringLiteral("rules")).toArray()) {
            if (item.isObject()) {
                collectHijackedIpsFromRule(item.toObject(), QStringLiteral("route"), QJsonValue(), privateRanges, out, seen);
            }
        }
        return out;
    }

    inline void collectRuleSetsRec(const QJsonValue& node,
                                   const QSet<QString>& declaredTags,
                                   QStringList& out,
                                   QSet<QString>& seen) {
        if (node.isArray()) {
            for (const auto& item : node.toArray()) {
                collectRuleSetsRec(item, declaredTags, out, seen);
            }
            return;
        }
        if (!node.isObject()) return;

        const QJsonObject obj = node.toObject();
        for (const auto& tag : stringListFromField(obj, QStringLiteral("rule_set"))) {
            if (!declaredTags.contains(tag)) {
                appendUnique(out, seen, tag);
            }
        }
        if (obj.value(QStringLiteral("rules")).isArray()) {
            collectRuleSetsRec(obj.value(QStringLiteral("rules")), declaredTags, out, seen);
        }
    }

    inline QStringList extractRawUsedRuleSets(const QJsonObject& route) {
        QSet<QString> declaredTags;
        for (const auto& item : route.value(QStringLiteral("rule_set")).toArray()) {
            if (!item.isObject()) continue;
            const QString tag = item.toObject().value(QStringLiteral("tag")).toString().trimmed();
            if (!tag.isEmpty()) declaredTags.insert(tag);
        }
        QStringList out;
        QSet<QString> seen;
        collectRuleSetsRec(route.value(QStringLiteral("rules")), declaredTags, out, seen);
        return out;
    }

    inline void collectDirectProcessesFromRule(const QJsonObject& rule,
                                               const QString& inheritedAction,
                                               const QJsonValue& inheritedOutbound,
                                               DirectProcessSelectors& out,
                                               QSet<QString>& seenNames,
                                               QSet<QString>& seenPaths,
                                               QSet<QString>& seenRegexes) {
        if (rule.value(QStringLiteral("invert")).toBool(false)) return;

        const QString act = rule.contains(QStringLiteral("action"))
                                ? effectiveAction(rule)
                                : inheritedAction;
        const QJsonValue outbound = rule.contains(QStringLiteral("outbound"))
                                        ? rule.value(QStringLiteral("outbound"))
                                        : inheritedOutbound;

        if (rule.value(QStringLiteral("type")).toString() == QStringLiteral("logical")) {
            if (rule.value(QStringLiteral("mode")).toString().trimmed() == QStringLiteral("or")) {
                for (const auto& child : rule.value(QStringLiteral("rules")).toArray()) {
                    if (child.isObject()) {
                        collectDirectProcessesFromRule(child.toObject(), act, outbound, out, seenNames, seenPaths, seenRegexes);
                    }
                }
            }
            return;
        }

        if (act != QStringLiteral("route") || !isDirectOutbound(outbound)) return;

        for (const auto& name : stringListFromField(rule, QStringLiteral("process_name"))) {
            appendUnique(out.processNames, seenNames, name);
        }
        for (const auto& path : stringListFromField(rule, QStringLiteral("process_path"))) {
            appendUnique(out.processPaths, seenPaths, path);
        }
        for (const auto& regex : stringListFromField(rule, QStringLiteral("process_path_regex"))) {
            appendUnique(out.processPathRegexes, seenRegexes, regex);
        }
    }

    inline DirectProcessSelectors extractRawDirectProcessSelectors(const QJsonObject& route) {
        DirectProcessSelectors out;
        QSet<QString> seenNames;
        QSet<QString> seenPaths;
        QSet<QString> seenRegexes;
        for (const auto& item : route.value(QStringLiteral("rules")).toArray()) {
            if (item.isObject()) {
                collectDirectProcessesFromRule(item.toObject(), QStringLiteral("route"), QJsonValue(),
                                               out, seenNames, seenPaths, seenRegexes);
            }
        }
        return out;
    }

    inline bool rawRulesHaveSniff(const QJsonArray& rules) {
        for (const auto& item : rules) {
            if (!item.isObject()) continue;
            if (item.toObject().value(QStringLiteral("action")).toString().trimmed() == QStringLiteral("sniff")) {
                return true;
            }
        }
        return false;
    }

    inline bool rawRulesHaveDnsHijack(const QJsonArray& rules) {
        for (const auto& item : rules) {
            if (!item.isObject()) continue;
            const QJsonObject obj = item.toObject();
            if (obj.value(QStringLiteral("action")).toString().trimmed() != QStringLiteral("hijack-dns")) {
                continue;
            }
            const QStringList protos = stringListFromField(obj, QStringLiteral("protocol"));
            if (protos.contains(QStringLiteral("dns"))) {
                return true;
            }
            if (protos.isEmpty() && !obj.contains(QStringLiteral("inbound"))) {
                return true;
            }
        }
        return false;
    }

} // namespace Configs::RawRoutePolicy
