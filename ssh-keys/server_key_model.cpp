#include "server_key_model.h"
#include <QCryptographicHash>
#include <QScopeGuard>
#include <QtEndian>
#include <algorithm>

namespace {
bool space(char ch) { return ch == ' ' || ch == '\t'; }
bool control(const QByteArray &value) {
    return std::any_of(value.cbegin(),value.cend(),[](unsigned char ch) { return (ch < 32 && ch != '\t') || ch == 127; });
}
bool token(const QByteArray &line, qsizetype &position, QByteArray &value) {
    while (position < line.size() && space(line[position])) ++position;
    const auto first = position; bool quoted = false, escaped = false;
    while (position < line.size()) {
        const auto ch = line[position];
        if (escaped) escaped = false;
        else if (ch == '\\') escaped = true;
        else if (ch == '"') quoted = !quoted;
        else if (!quoted && space(ch)) break;
        ++position;
    }
    if (quoted || escaped || first == position) return false;
    value = line.mid(first,position-first); return true;
}
bool algorithmName(const QByteArray &name) {
    if (name.isEmpty() || name.size() > 128 || (!name.startsWith("ssh-") && !name.startsWith("ecdsa-") && !name.startsWith("sk-"))) return false;
    for (const auto ch : name)
        if (!((ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') || (ch >= '0' && ch <= '9') || ch == '-' || ch == '_' || ch == '@' || ch == '.')) return false;
    return true;
}
bool string(const QByteArray &bytes, qsizetype &position, QByteArray &value) {
    if (position < 0 || bytes.size()-position < 4) return false;
    const auto size = qFromBigEndian<quint32>(bytes.constData()+position); position += 4;
    if (size > quint64(bytes.size()-position)) return false;
    value = bytes.mid(position,size); position += size; return true;
}
bool positive(const QByteArray &value, qsizetype maximum) {
    return !value.isEmpty() && value.size() <= maximum && quint8(value.front()) < 128
        && (value.front() != '\0' || (value.size() > 1 && quint8(value[1]) >= 128));
}
bool keyFields(const QByteArray &algorithm, const QByteArray &blob, qsizetype &position, bool &known) {
    QByteArray first, second, application; known = true;
    if (!string(blob,position,first)) return false;
    if (algorithm == "ssh-ed25519") return first.size() == 32;
    if (algorithm == "ssh-mldsa44-ed25519" || algorithm == "ssh-mldsa44-ed25519@openssh.com") return first.size() == 1344;
    if (algorithm == "sk-ssh-ed25519@openssh.com") return first.size() == 32 && string(blob,position,application) && !application.isEmpty() && application.size() <= 1024;
    if (algorithm == "ssh-rsa") return positive(first,16) && first != "\1" && (quint8(first.back()) & 1)
        && string(blob,position,second) && positive(second,16385) && second.size() >= 64 && (quint8(second.back()) & 1);
    if (algorithm == "ssh-dss") {
        if (!positive(first,1025)) return false;
        for (int i=0;i<3;++i) if (!string(blob,position,second) || !positive(second,i == 0 ? 65 : 1025)) return false;
        return true;
    }
    QByteArray curve; int pointBytes = 0;
    if (algorithm == "ecdsa-sha2-nistp256" || algorithm == "sk-ecdsa-sha2-nistp256@openssh.com") { curve = "nistp256"; pointBytes = 65; }
    else if (algorithm == "ecdsa-sha2-nistp384") { curve = "nistp384"; pointBytes = 97; }
    else if (algorithm == "ecdsa-sha2-nistp521") { curve = "nistp521"; pointBytes = 133; }
    if (pointBytes) {
        if (first != curve || !string(blob,position,second) || second.size() != pointBytes || second.front() != '\x04') return false;
        return !algorithm.startsWith("sk-") || (string(blob,position,application) && !application.isEmpty() && application.size() <= 1024);
    }
    known = false;
    while (position < blob.size()) if (!string(blob,position,second)) return false;
    return !first.isEmpty();
}
bool stringList(const QByteArray &bytes, bool pairs) {
    qsizetype position = 0; QByteArray value; int count = 0;
    while (position < bytes.size()) {
        if (++count > 4096 || !string(bytes,position,value)) return false;
        if (pairs && (value.isEmpty() || !string(bytes,position,value))) return false;
    }
    return true;
}
bool wire(const QByteArray &algorithm, const QByteArray &blob, bool &known, bool &certificate) {
    qsizetype position = 0; QByteArray type;
    if (!string(blob,position,type) || type != algorithm) return false;
    certificate = algorithm.endsWith("-cert-v01@openssh.com");
    QByteArray ordinary = algorithm;
    if (certificate) {
        ordinary.chop(int(QByteArray("-cert-v01@openssh.com").size()));
        if (ordinary.startsWith("sk-")) ordinary += "@openssh.com";
        QByteArray nonce;
        if (!string(blob,position,nonce)) return false;
    }
    if (!keyFields(ordinary,blob,position,known)) return false;
    if (!certificate) return position == blob.size();
    if (!known || blob.size()-position < 12) return false;
    position += 8; const auto kind = qFromBigEndian<quint32>(blob.constData()+position); position += 4;
    if (kind != 1 && kind != 2) return false;
    QByteArray keyId, principals, critical, extensions, reserved, signer, signature;
    if (!string(blob,position,keyId) || !string(blob,position,principals) || !stringList(principals,false) || blob.size()-position < 16) return false;
    position += 16;
    if (!string(blob,position,critical) || !stringList(critical,true) || !string(blob,position,extensions) || !stringList(extensions,true)
        || !string(blob,position,reserved) || !string(blob,position,signer) || signer.isEmpty()
        || !string(blob,position,signature) || signature.isEmpty() || position != blob.size()) return false;
    qsizetype signerPosition = 0; QByteArray signerType;
    if (!string(signer,signerPosition,signerType) || !algorithmName(signerType) || signerType.endsWith("-cert-v01@openssh.com")) return false;
    bool signerKnown = false;
    if (!keyFields(signerType,signer,signerPosition,signerKnown) || signerPosition != signer.size()) return false;
    qsizetype signaturePosition = 0; QByteArray signatureType, signatureValue;
    return string(signature,signaturePosition,signatureType) && !signatureType.isEmpty()
        && string(signature,signaturePosition,signatureValue) && !signatureValue.isEmpty() && signaturePosition == signature.size();
}
bool decode(const QByteArray &algorithm, const QByteArray &encoded, ServerKeyModel::Entry &entry) {
    if (!algorithmName(algorithm) || encoded.isEmpty() || encoded.size() > ServerKeyModel::MaximumLineBytes) return false;
    for (const auto ch : encoded) if (!((ch >= 'A' && ch <= 'Z') || (ch >= 'a' && ch <= 'z') || (ch >= '0' && ch <= '9') || ch == '+' || ch == '/' || ch == '=')) return false;
    const auto decoded = QByteArray::fromBase64Encoding(encoded,QByteArray::AbortOnBase64DecodingErrors);
    if (!decoded || decoded.decoded.isEmpty()) return false;
    const auto canonical = decoded.decoded.toBase64();
    auto unpadded = canonical; while (unpadded.endsWith('=')) unpadded.chop(1);
    if (encoded != canonical && encoded != unpadded) return false;
    bool known = false, certificate = false;
    if (!wire(algorithm,decoded.decoded,known,certificate)) return false;
    entry.algorithm = algorithm; entry.blob = decoded.decoded; entry.knownAlgorithm = known; entry.certificate = certificate;
    entry.publicKey = algorithm+' '+canonical;
    auto hash = QCryptographicHash::hash(entry.blob,QCryptographicHash::Sha256).toBase64(); while (hash.endsWith('=')) hash.chop(1);
    entry.fingerprint = "SHA256:"+QString::fromLatin1(hash); return true;
}
bool options(const QByteArray &value, bool &authority) {
    authority = false;
    if (value.isEmpty()) return true;
    qsizetype first = 0; bool quoted = false, escaped = false;
    const auto part = [&](qsizetype last) {
        const auto option = value.mid(first,last-first); const auto equals = option.indexOf('=');
        const auto name = equals < 0 ? option : option.first(equals);
        if (name.isEmpty() || !((name.front() >= 'a' && name.front() <= 'z') || (name.front() >= 'A' && name.front() <= 'Z'))) return false;
        for (const auto ch : name) if (!((ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') || (ch >= '0' && ch <= '9') || ch == '-')) return false;
        if (equals >= 0) {
            const auto text = option.mid(equals+1);
            if (text.isEmpty()) return false;
            if (text.startsWith('"')) {
                if (text.size() < 2 || !text.endsWith('"')) return false;
                bool slash = false;
                for (qsizetype i=1;i<text.size()-1;++i) {
                    if (slash) slash = false;
                    else if (text[i] == '\\') slash = true;
                    else if (text[i] == '"') return false;
                }
                if (slash) return false;
            } else if (text.contains('"')) return false;
        }
        if (name.toLower() == "cert-authority") { if (equals >= 0) return false; authority = true; }
        return true;
    };
    for (qsizetype i=0;i<value.size();++i) {
        const auto ch = value[i];
        if (escaped) escaped = false;
        else if (ch == '\\') escaped = true;
        else if (ch == '"') quoted = !quoted;
        else if (ch == ',' && !quoted) { if (!part(i)) return false; first = i+1; }
    }
    return !quoted && !escaped && part(value.size());
}
QVector<QByteArray> lines(const QByteArray &content) {
    QVector<QByteArray> result;
    for (qsizetype first=0;first<content.size();) {
        const auto end = content.indexOf('\n',first);
        const auto next = end < 0 ? content.size() : end+1;
        result.append(content.mid(first,next-first)); first = next;
    }
    return result;
}
bool fail(QString *error, const char *message) { if (error) *error = QString::fromLatin1(message); return false; }
QByteArray preferredNewline(const QByteArray &content) {
    const auto end=content.indexOf('\n');
    return (end>0 && content[end-1]=='\r') || (end<0 && content.endsWith('\r')) ? QByteArray("\r\n") : QByteArray("\n");
}
bool appendContent(QByteArray &result, const QByteArray &content, const QByteArray &newline, QString *error) {
    if (content.isEmpty()) return true;
    const auto boundary=result.isEmpty() || result.endsWith('\n') ? QByteArray() : result.endsWith('\r') ? QByteArray("\n") : newline;
    if (content.size()>ServerKeyModel::MaximumFileBytes-result.size()-boundary.size()) return fail(error,"Authorized key files are limited to 2 MiB.");
    result+=boundary; result+=content; return true;
}
qsizetype footerOffset(const QByteArray &content) {
    auto offset=content.size();
    const auto records=lines(content);
    for (auto i=records.size();i>0;--i) {
        auto line=records[i-1]; offset-=line.size();
        if (line.endsWith('\n')) line.chop(1);
        if (line.endsWith('\r')) line.chop(1);
        if (std::all_of(line.cbegin(),line.cend(),space)) continue;
        return line=="# Nito" ? offset : -1;
    }
    return -1;
}
}

bool ServerKeyModel::parseLine(const QByteArray &input, Entry &entry) {
    entry = {};
    if (input.size() > MaximumLineBytes) return false;
    auto line = input;
    if (line.endsWith('\n')) line.chop(1);
    if (line.endsWith('\r')) line.chop(1);
    if (control(line)) return false;
    qsizetype position = 0; while (position < line.size() && space(line[position])) ++position;
    if (position == line.size() || line[position] == '#') return false;
    QByteArray first, second, encoded;
    if (!token(line,position,first) || !token(line,position,second)) return false;
    auto commentAt = position;
    if (decode(first,second,entry)) entry.options.clear();
    else {
        if (!token(line,position,encoded) || !decode(second,encoded,entry)) return false;
        entry.options = first; commentAt = position;
    }
    bool authority = false;
    if (!options(entry.options,authority)) { entry = {}; return false; }
    while (commentAt < line.size() && space(line[commentAt])) ++commentAt;
    entry.comment = QString::fromUtf8(line.mid(commentAt)); entry.rawLine = line;
    entry.authenticationKey = entry.knownAlgorithm && !entry.certificate && !authority; return true;
}
ServerKeyModel::ParsedFile ServerKeyModel::parseFile(const QString &path, const QByteArray &content) {
    ParsedFile result; result.path = path; result.content = content;
    if (content.size() > MaximumFileBytes) { result.error = QStringLiteral("Authorized key files are limited to 2 MiB."); return result; }
    if (content.contains('\0')) { result.error = QStringLiteral("The authorized key file contains binary data."); return result; }
    int index = 0;
    for (qsizetype first=0;first<content.size();++index) {
        if (index >= MaximumLines) { result.error = QStringLiteral("An authorized key file contains too many lines."); return result; }
        const auto end = content.indexOf('\n',first);
        const auto next = end < 0 ? content.size() : end+1;
        const auto record = content.mid(first,next-first); first = next;
        if (record.size() > MaximumLineBytes) { result.error = QStringLiteral("An authorized key line exceeds 64 KiB."); return result; }
        Entry entry;
        if (!parseLine(record,entry)) continue;
        if (result.entries.size() >= MaximumKeys) { result.error = QStringLiteral("An authorized key file contains too many keys."); return result; }
        entry.path = path; entry.lineIndex = index; result.entries.append(std::move(entry));
    }
    result.valid = true; return result;
}
QByteArray ServerKeyModel::canonicalPublicKey(const QByteArray &input, const QString &comment, QString *error) {
    if (error) error->clear();
    Entry entry;
    if (!parseLine(input.trimmed(),entry) || !entry.options.isEmpty() || !entry.knownAlgorithm || entry.certificate) {
        fail(error,"The selected public key is invalid or unsupported."); return {};
    }
    auto name = comment.isEmpty() ? entry.comment : comment;
    QVector<char32_t> points;
    const auto original = name.left(MaximumLineBytes).toUcs4(); points.reserve(original.size());
    for (auto point : original) {
        const auto category = QChar::category(point);
        if (category == QChar::Other_Control || category == QChar::Other_Format || category == QChar::Separator_Line
            || category == QChar::Separator_Paragraph || category == QChar::Other_Surrogate) point = ' ';
        points.append(char32_t(point));
    }
    name = QString::fromUcs4(points.constData(),points.size()).simplified();
    points.clear();
    for (const auto point : name.toUcs4()) { if (points.size() == 512) break; points.append(char32_t(point)); }
    name = QString::fromUcs4(points.constData(),points.size());
    return entry.publicKey+(name.isEmpty() ? QByteArray() : ' '+name.toUtf8());
}
bool ServerKeyModel::sameKey(const QByteArray &first, const QByteArray &second) {
    Entry a, b; return parseLine(first.trimmed(),a) && parseLine(second.trimmed(),b) && a.blob == b.blob;
}
bool ServerKeyModel::rewriteFile(const ParsedFile &file, const QSet<int> &removedLines, const QVector<QByteArray> &additions, QByteArray &result, QString *error) {
    if (error) error->clear();
    result.clear();
    const auto parsed = parseFile(file.path,file.content);
    if (!file.valid || !parsed.valid) return fail(error,"The authorized key file could not be edited safely.");
    QSet<int> keyLines; for (const auto &entry : parsed.entries) keyLines.insert(entry.lineIndex);
    for (const int index : removedLines) if (!keyLines.contains(index)) return fail(error,"Only recognized authorized key entries can be removed.");
    const auto records = lines(file.content); QByteArray newline("\n");
    const auto first = file.content.indexOf('\n'); if (first > 0 && file.content[first-1] == '\r') newline = "\r\n";
    for (int i=0;i<records.size();++i) if (!removedLines.contains(i)) result += records[i];
    QSet<QByteArray> added;
    for (const auto &value : additions) {
        const auto canonical = canonicalPublicKey(value,{},error);
        if (canonical.isEmpty()) { result.clear(); return false; }
        Entry entry; if (!parseLine(canonical,entry)) { result.clear(); return fail(error,"The selected public key is invalid or unsupported."); }
        if (added.contains(entry.blob)) continue;
        added.insert(entry.blob);
        if (!result.isEmpty() && !result.endsWith('\n')) result += newline;
        result += canonical+newline;
        if (result.size() > MaximumFileBytes) { result.clear(); return fail(error,"Authorized key files are limited to 2 MiB."); }
    }
    const auto verified = parseFile(file.path,result);
    if (!verified.valid) { result.clear(); return fail(error,"The authorized key file could not be edited safely."); }
    return true;
}
bool ServerKeyModel::managedFooter(const QByteArray &content, QByteArray &result, QString *error) {
    if (error) error->clear();
    bool done=false; const auto clear=qScopeGuard([&] { if (!done) result.clear(); });
    const auto parsed=parseFile({},content);
    if (!parsed.valid) { if (error) *error=parsed.error; return false; }
    if (footerOffset(content)>=0) { result=content; done=true; return true; }
    auto updated=content; const auto newline=preferredNewline(content);
    if (!appendContent(updated,"# Nito"+newline,newline,error)) return false;
    const auto verified=parseFile({},updated);
    if (!verified.valid) { if (error) *error=verified.error; return false; }
    result=std::move(updated); done=true; return true;
}
bool ServerKeyModel::consolidateFiles(const QByteArray &primary, const QVector<QByteArray> &secondary,
                                     const QVector<QByteArray> &additions, QByteArray &result, QString *error) {
    if (error) error->clear();
    bool done=false; const auto clear=qScopeGuard([&] { if (!done) result.clear(); });
    if (secondary.size()>MaximumLines || additions.size()>MaximumKeys) return fail(error,"The authorized key file could not be edited safely.");
    QByteArray merged; QVector<Entry> expected;
    const auto newline=preferredNewline(primary.isEmpty() && !secondary.isEmpty() ? secondary.front() : primary);
    const auto append=[&](const QByteArray &content) {
        const auto parsed=parseFile({},content);
        if (!parsed.valid) { if (error) *error=parsed.error; return false; }
        if (parsed.entries.size()>MaximumKeys-expected.size()) return fail(error,"An authorized key file contains too many keys.");
        if (!appendContent(merged,content,newline,error)) return false;
        expected+=parsed.entries; return true;
    };
    if (!append(primary)) return false;
    for (const auto &content : secondary) if (!append(content)) return false;
    const auto footer=footerOffset(merged); const auto tail=footer<0 ? QByteArray() : merged.mid(footer);
    if (footer>=0) merged.truncate(footer);
    for (const auto &key : additions) {
        const auto canonical=canonicalPublicKey(key,{},error);
        if (canonical.isEmpty() || canonical!=key || !append(canonical+newline)) return fail(error,"The selected public key is invalid or unsupported.");
    }
    if (!tail.isEmpty() && !appendContent(merged,tail,newline,error)) return false;
    QByteArray completed; if (!managedFooter(merged,completed,error)) return false;
    const auto verified=parseFile({},completed);
    if (!verified.valid || verified.entries.size()!=expected.size()) return fail(error,"The authorized key file could not be edited safely.");
    for (int i=0;i<expected.size();++i) if (verified.entries[i].rawLine!=expected[i].rawLine) return fail(error,"The authorized key file could not be edited safely.");
    result=std::move(completed); done=true; return true;
}
bool ServerKeyModel::additiveStage(const QByteArray &before, const QByteArray &desired, QByteArray &result, QString *error) {
    if (error) error->clear();
    result.clear();
    const auto current=parseFile({},before), wanted=parseFile({},desired);
    if (!current.valid || !wanted.valid) return fail(error,"The authorized key file could not be edited safely.");
    const auto bare=[](QByteArray line) { if (line.endsWith('\n')) line.chop(1); return line; };
    QSet<QByteArray> existing, added;
    for (const auto &line : lines(before)) existing.insert(bare(line));
    const auto newline=preferredNewline(before.isEmpty() ? desired : before);
    QByteArray staged=before;
    for (const auto &record : lines(desired)) {
        const auto line=bare(record);
        auto text=line; if (text.endsWith('\r')) text.chop(1);
        if (existing.contains(line) || added.contains(text) || std::all_of(text.cbegin(),text.cend(),space)) continue;
        Entry entry;
        if (text!="# Nito" && (!parseLine(text,entry) || !entry.options.isEmpty() || !entry.authenticationKey))
            return fail(error,"New server entries must be valid public keys without authorization options.");
        added.insert(text);
        if (!appendContent(staged,text+newline,newline,error)) return false;
    }
    if (!parseFile({},staged).valid) return fail(error,"The authorized key file could not be edited safely.");
    result=std::move(staged); return true;
}
bool ServerKeyModel::containsAuthenticationKey(const QByteArray &content, const QByteArray &publicKey) {
    Entry wanted;
    if (!parseLine(publicKey.trimmed(),wanted) || !wanted.authenticationKey) return false;
    const auto parsed=parseFile({},content);
    return parsed.valid && std::any_of(parsed.entries.cbegin(),parsed.entries.cend(),[&wanted](const Entry &entry) {
        return entry.authenticationKey && entry.blob==wanted.blob;
    });
}
