#pragma once
#include <QByteArray>
#include <QString>
#include <openssl/crypto.h>

namespace QtSecretMemory {
inline void clear(QByteArray &value) noexcept {
    if (value.capacity() > 0 && value.isDetached()) {
        auto &storage = value.data_ptr();
        OPENSSL_cleanse(storage.data()-storage.freeSpaceAtBegin(),size_t(value.capacity()));
    }
    value.clear();
}
inline void clear(QString &value) noexcept {
    if (value.capacity() > 0 && value.isDetached()) {
        auto &storage = value.data_ptr();
        OPENSSL_cleanse(storage.data()-storage.freeSpaceAtBegin(),size_t(value.capacity())*sizeof(QChar));
    }
    value.clear();
}
}
