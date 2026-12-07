#pragma once
#include <QByteArray>
#include <QByteArrayView>
#include <QJsonDocument>
#include <QJsonObject>
#include <QStringView>
#include <cstring>
#include <initializer_list>
#include <utility>

namespace SecretJson {
inline QByteArray compact(const QJsonObject &fields, std::initializer_list<std::pair<const char *, QStringView>> secrets,
                          QByteArrayView suffix = {}) {
    const QByteArray plain = QJsonDocument(fields).toJson(QJsonDocument::Compact);
    qsizetype capacity = plain.size() + suffix.size() + 1;
    for (const auto &secret : secrets) capacity += qsizetype(std::strlen(secret.first)) + 6 + 6 * secret.second.size();
    QByteArray bytes;
    bytes.reserve(capacity);
    if (plain.size() >= 2) bytes.append(plain.constData(), plain.size() - 1);
    else bytes.append('{');
    static constexpr char digits[] = "0123456789abcdef";
    for (const auto &secret : secrets) {
        if (bytes.size() > 1) bytes.append(',');
        bytes.append('"'); bytes.append(secret.first); bytes.append("\":\"");
        for (const QChar unit : secret.second) {
            const char16_t code = unit.unicode();
            if (code >= 0x20 && code < 0x7f && code != u'"' && code != u'\\') { bytes.append(char(code)); continue; }
            bytes.append("\\u");
            for (int shift = 12; shift >= 0; shift -= 4) bytes.append(digits[(code >> shift) & 0xf]);
        }
        bytes.append('"');
    }
    bytes.append('}');
    if (!suffix.isEmpty()) bytes.append(suffix.data(), suffix.size());
    return bytes;
}
}
