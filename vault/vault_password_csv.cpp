#include "vault_password_csv.h"
#include "qt_secret_memory.h"
#include <QScopeGuard>
#include <QByteArrayView>
#include <algorithm>
#include <array>

namespace {
using namespace VaultPasswordCsv;
bool unicode(Input value) {
    const auto text = QByteArrayView(reinterpret_cast<const char *>(value.data()), qsizetype(value.size()));
    return text.isValidUtf8() && !text.contains('\0');
}
}

VaultPasswordCsv::Result VaultPasswordCsv::read(Input input, const Consumer &consume, Counts &counts, char delimiter, size_t *headerEnd) {
    counts = {};
    if (input.size() > MaximumBytes) return Result::Limit;
    if (!consume || (delimiter != ',' && delimiter != ';' && delimiter != '\t')) return Result::InvalidInput;
    const size_t originalSize=input.size();
    if (input.size() >= 3 && input[0] == 0xef && input[1] == 0xbb && input[2] == 0xbf) input = input.subspan(3);
    if (input.empty()) return Result::InvalidHeader;
    enum class State { Start, Text, Quoted, Closed, Invalid };
    Bytes decoded;
    std::array<size_t,MaximumColumns+1> boundaries{};
    std::array<Input,MaximumColumns> fields{};
    size_t offset = 0, width = 0;
    while (offset < input.size()) {
        if (counts.readable + counts.invalid >= MaximumRows) return Result::Limit;
        if (!decoded.empty()) OPENSSL_cleanse(decoded.data(),decoded.size());
        decoded.clear();
        size_t columns = 1;
        State state = State::Start;
        bool invalid = false;
        bool blank = true;
        while (offset < input.size()) {
            const auto ch = input[offset++];
            if (state != State::Quoted && (ch == '\r' || ch == '\n')) {
                if (ch == '\r' && offset < input.size() && input[offset] == '\n') ++offset;
                break;
            }
            blank = false;
            if (state == State::Invalid) continue;
            if (state != State::Quoted && ch == static_cast<unsigned char>(delimiter)) {
                if (columns == MaximumColumns) invalid = true;
                else boundaries[columns++] = decoded.size();
                state = State::Start;
                continue;
            }
            if (ch == '"') {
                if (state == State::Start) { state = State::Quoted; continue; }
                if (state == State::Quoted) { state = State::Closed; continue; }
                if (state == State::Closed) state = State::Quoted;
                else { invalid = true; state = State::Invalid; continue; }
            } else if (state == State::Closed) {
                invalid = true;
                state = State::Invalid;
                continue;
            } else if (state == State::Start) state = State::Text;
            if (decoded.size() - boundaries[columns-1] >= MaximumField) invalid = true;
            if (!invalid) decoded.push_back(ch);
        }
        if (blank) continue;
        const bool header = width == 0;
        boundaries[columns] = decoded.size();
        const Input data(decoded);
        for (size_t i=0; i<columns; ++i) fields[i] = data.subspan(boundaries[i],boundaries[i+1]-boundaries[i]);
        const Row row(fields.data(),columns);
        invalid = invalid || state == State::Quoted || (!header && width != row.size())
            || !std::all_of(row.begin(),row.end(),unicode);
        if (invalid) {
            if (header) return Result::InvalidHeader;
            ++counts.invalid;
            continue;
        }
        if (header) {
            width = row.size();
            if (headerEnd) *headerEnd=originalSize-input.size()+offset;
        }
        if (!consume(row,header)) return Result::Stopped;
        if (!header) ++counts.readable;
    }
    return width ? Result::Complete : Result::InvalidHeader;
}

VaultPasswordCsv::WriteResult VaultPasswordCsv::appendRow(const Row &row, Bytes &output, size_t &blockedColumn) {
    if (row.empty() || row.size()>MaximumColumns) return WriteResult::Invalid;
    size_t size = 2;
    for (size_t column=0; column<row.size(); ++column) {
        const auto field = row[column];
        if (field.size()>MaximumField) return WriteResult::FieldTooLong;
        if (!unicode(field)) return WriteResult::Invalid;
        const QByteArrayView bytes(reinterpret_cast<const char *>(field.data()),qsizetype(field.size()));
        auto text = QString::fromUtf8(bytes);
        const auto wipe = qScopeGuard([&]{ QtSecretMemory::clear(text); });
        for (const QChar ch : text) {
            const auto code = ch.unicode();
            if (ch=='=' || ch=='+' || ch=='-' || ch=='@' || ch=='\t' || ch=='\r' || ch=='\n'
                || code==0xff1d || code==0xff0b || code==0xff0d || code==0xff20) {
                blockedColumn = column;
                return WriteResult::Formula;
            }
            if (!ch.isSpace() && ch.category()!=QChar::Other_Format && ch.category()!=QChar::Other_Control) break;
        }
        size += field.size()+2+size_t(column!=0)+size_t(std::count(field.begin(),field.end(),'"'));
    }
    if (output.size()>MaximumBytes || size>MaximumBytes-output.size()) return WriteResult::Limit;
    for (size_t column=0; column<row.size(); ++column) {
        if (column) output.push_back(',');
        output.push_back('"');
        for (const auto byte : row[column]) {
            if (byte=='"') output.push_back('"');
            output.push_back(byte);
        }
        output.push_back('"');
    }
    output.push_back('\r');
    output.push_back('\n');
    return WriteResult::Ready;
}
