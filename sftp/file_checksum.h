#pragma once
#include <QChar>
#include <QString>
#include <atomic>
namespace FileChecksum {
inline constexpr qint64 Limit = 1024 * 1024;
QString local(const QString &, const std::atomic_bool &cancel);
}
