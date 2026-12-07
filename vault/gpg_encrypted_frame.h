#pragma once
#include <QByteArray>
#include <QFile>
#include <atomic>
#include <limits>

namespace NitoEncryptedFrame {
class Reader {
public:
    Reader(QFile &file, qint64 size, const std::atomic_bool *cancel) : m_file(file), m_size(size), m_cancel(cancel) {}
    bool initialize() {
        if (m_size < 0 || !m_file.seek(0)) return false;
        const auto prefix = m_file.peek(65536);
        qsizetype first = prefix.startsWith("\xef\xbb\xbf") ? 3 : 0;
        while (first < prefix.size() && whitespace(prefix[first])) ++first;
        m_armored = prefix.mid(first).startsWith("-----BEGIN PGP MESSAGE");
        if (!m_armored) return true;
        bool began = false;
        for (;;) {
            auto line = rawLine(); if (!m_good) return false;
            if (!began && line.startsWith("\xef\xbb\xbf")) line.remove(0,3);
            line = line.trimmed();
            if (!began) {
                if (line.isEmpty()) continue;
                if (line != "-----BEGIN PGP MESSAGE-----") return false;
                began = true; continue;
            }
            if (line.isEmpty()) return true;
            if (!line.contains(':') || line.startsWith("-----")) return false;
        }
    }
    bool byte(quint8 &value) {
        if (!available()) return false;
        if (!m_armored) {
            char octet = 0; if (m_file.read(&octet,1) != 1) return false;
            value = quint8(octet); return true;
        }
        value = quint8(m_decoded[m_offset++]); return true;
    }
    bool skip(quint64 amount) {
        if (stopped()) return false;
        if (!m_armored) {
            const auto position = m_file.pos();
            return position >= 0 && position <= m_size && amount <= quint64(m_size-position)
                && m_file.seek(position+qint64(amount));
        }
        while (amount) {
            if (!available()) return false;
            const auto count = qMin<quint64>(amount,quint64(m_decoded.size()-m_offset));
            m_offset += qsizetype(count); amount -= count;
        }
        return true;
    }
    bool end() {
        if (stopped()) return false;
        if (!m_armored) return m_file.pos() == m_size && m_file.error() == QFileDevice::NoError;
        return !available() && m_good && m_ended && m_pending.isEmpty() && m_file.pos() == m_size;
    }
private:
    static bool whitespace(char value) { return value == ' ' || value == '\t' || value == '\r' || value == '\n' || value == '\v' || value == '\f'; }
    static bool alphabet(char value) { return (value >= 'A' && value <= 'Z') || (value >= 'a' && value <= 'z') || (value >= '0' && value <= '9') || value == '+' || value == '/'; }
    bool stopped() const { return !m_good || (m_cancel && m_cancel->load()); }
    QByteArray rawLine() {
        if (stopped() || m_file.pos() < 0 || m_file.pos() >= m_size) { m_good = false; return {}; }
        auto line = m_file.readLine(qMin<qint64>(8192,m_size-m_file.pos())+1);
        if (line.isEmpty() || m_file.pos() > m_size || m_file.error() != QFileDevice::NoError
            || (line.size() == 8192 && !line.endsWith('\n'))) m_good = false;
        return line;
    }
    bool tail() {
        while (m_file.pos() < m_size) {
            if (stopped()) return false;
            const auto bytes = m_file.read(qMin<qint64>(65536,m_size-m_file.pos()));
            if (bytes.isEmpty() || m_file.error() != QFileDevice::NoError) return false;
            for (const auto value : bytes) if (!whitespace(value)) return false;
        }
        return m_file.pos() == m_size;
    }
    bool available() {
        if (stopped()) return false;
        if (!m_armored) return m_file.pos() >= 0 && m_file.pos() < m_size;
        while (m_offset == m_decoded.size() && !m_ended && m_good) {
            m_decoded.clear(); m_offset = 0;
            const auto line = rawLine().trimmed(); if (!m_good) return false;
            if (line.isEmpty()) continue;
            if (line == "-----END PGP MESSAGE-----") {
                m_ended = true; m_good = m_pending.isEmpty() && tail(); break;
            }
            if (line.startsWith('=')) {
                if (m_crc || !m_pending.isEmpty() || line.size() != 5) { m_good = false; break; }
                for (int index = 1; index < 5; ++index) if (!alphabet(line[index])) m_good = false;
                if (!m_good) break;
                m_crc = true; continue;
            }
            if (m_crc || m_padded) { m_good = false; break; }
            for (const auto value : line) if (!alphabet(value) && value != '=') m_good = false;
            if (!m_good) break;
            m_pending += line;
            const auto ready = m_pending.size()/4*4;
            if (!ready) continue;
            const auto encoded = m_pending.first(ready); m_pending.remove(0,ready);
            const auto padding = encoded.indexOf('=');
            if (padding >= 0) {
                if (padding < encoded.size()-2 || !m_pending.isEmpty()) { m_good = false; break; }
                for (auto index = padding; index < encoded.size(); ++index) if (encoded[index] != '=') m_good = false;
                m_padded = true;
            }
            const auto decoded = QByteArray::fromBase64Encoding(encoded,QByteArray::AbortOnBase64DecodingErrors);
            if (!m_good || !decoded || decoded.decoded.toBase64() != encoded) { m_good = false; break; }
            m_decoded = decoded.decoded;
        }
        return m_good && m_offset < m_decoded.size();
    }
    QFile &m_file;
    qint64 m_size;
    const std::atomic_bool *m_cancel;
    QByteArray m_decoded, m_pending;
    qsizetype m_offset = 0;
    bool m_armored = false, m_good = true, m_ended = false, m_crc = false, m_padded = false;
};
inline bool length(Reader &source, quint64 &size, bool &partial) {
    quint8 first = 0; if (!source.byte(first)) return false;
    size = 0; partial = false;
    if (first < 192) { size = first; return true; }
    if (first < 224) { quint8 second = 0; if (!source.byte(second)) return false; size = (quint64(first)-192)*256+second+192; return true; }
    if (first == 255) {
        for (int index = 0; index < 4; ++index) { quint8 value = 0; if (!source.byte(value)) return false; size = size*256+value; }
        return true;
    }
    partial = true; size = quint64(1) << (first&31); return true;
}
inline bool parse(Reader &source) {
    if (!source.initialize()) return false;
    bool marker = false; int recipients = 0, recipientVersion = 0;
    for (int packet = 0; packet < 66; ++packet) {
        quint8 header = 0; if (!source.byte(header) || !(header&0x80)) return false;
        int tag = -1; quint64 size = 0; bool partial = false;
        if (header&0x40) { tag = header&0x3f; if (!length(source,size,partial)) return false; }
        else {
            tag = (header>>2)&15; const auto type = header&3;
            if (type == 3) return false;
            for (int index = 0; index < (1<<type); ++index) { quint8 value = 0; if (!source.byte(value)) return false; size = size*256+value; }
        }
        if (tag == 10 && !marker && !recipients && !partial && size == 3) {
            quint8 p = 0,g = 0,last = 0;
            if (!source.byte(p) || !source.byte(g) || !source.byte(last) || p != 'P' || g != 'G' || last != 'P') return false;
            marker = true; continue;
        }
        if (tag == 1) {
            quint8 version = 0;
            if (partial || size < 10 || size > 8192 || ++recipients > 64 || !source.byte(version)
                || (version != 3 && version != 6) || (recipientVersion && recipientVersion != version) || !source.skip(size-1)) return false;
            recipientVersion = version; continue;
        }
        if ((tag != 18 && tag != 20) || !recipients || !size) return false;
        quint8 version = 0; if (!source.byte(version) || version != (recipientVersion == 6 ? 2 : 1) || !source.skip(size-1)) return false;
        while (partial) { if (!length(source,size,partial) || !source.skip(size)) return false; }
        return source.end();
    }
    return false;
}
}
inline bool checkEncryptedFrame(QFile &source, qint64 size, const std::atomic_bool *cancel = nullptr) {
    const auto position = source.pos();
    if (position < 0 || size < 0) return false;
    bool valid = false;
    try { NitoEncryptedFrame::Reader reader(source,size,cancel); valid = NitoEncryptedFrame::parse(reader); }
    catch (...) { valid = false; }
    const bool restored = source.seek(position);
    return valid && restored && source.error() == QFileDevice::NoError;
}
