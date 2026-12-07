#pragma once
#include <QList>
#include <QString>
#include <array>
#include <utility>

namespace UnicodeScalar {
inline bool hidden(char32_t value) {
    static constexpr std::array<std::pair<char32_t,char32_t>,17> ranges{{
#include "../third_party/unicode/default_ignorable_ranges.inc"
    }};
    for (const auto &[first,last]:ranges) if (value>=first && value<=last) return true;
    return false;
}
inline bool letterOrDigit(char32_t value) { return (QChar::isLetter(value) || (value >= U'0' && value <= U'9')) && !hidden(value); }
inline bool lettersAndDigits(const QString &name) {
    if (name.isEmpty() || name.size() > 80 || QString::fromUtf8(name.toUtf8()) != name) return false;
    for (const auto codepoint : name.normalized(QString::NormalizationForm_C).toUcs4())
        if (!letterOrDigit(codepoint)) return false;
    return true;
}
inline QString onlyLettersAndDigits(const QString &text) {
    QString result;
    for (const char32_t codepoint : text.normalized(QString::NormalizationForm_C).toUcs4()) {
        if (!letterOrDigit(codepoint)) continue;
        const auto piece = QString::fromUcs4(&codepoint,1);
        if (result.size()+piece.size() > 80) break;
        result += piece;
    }
    return result;
}
}
