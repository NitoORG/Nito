#pragma once
#include <QHostAddress>
#include <QRegularExpression>
namespace Pg {
inline bool hostValid(const QString &name) {
    if (name.isEmpty() || name.size() > 253 || name.contains(QChar::Null) || name.contains('%') || name != name.trimmed())
        return false;
    QHostAddress ip;
    if (ip.setAddress(name))
        return true;
    static const QRegularExpression dns(QStringLiteral(
        R"(\A(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)*[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.?\z)"));
    return dns.match(name).hasMatch();
}
struct ForwardListener {
    bool ready = false, portBusy = false;
    void observe(const QString &diagnostics, int port) {
        const auto number = QString::number(port);
        const auto bind = "bind [127.0.0.1]:" + number + ": ";
        if (diagnostics.contains(bind + "Address already in use", Qt::CaseInsensitive) ||
            diagnostics.contains(bind + "Only one usage", Qt::CaseInsensitive))
            portBusy = true;
        const auto announcement = "debug1: Local forwarding listening on 127.0.0.1 port " + number + ".";
        const auto start = diagnostics.startsWith(announcement) ? 0 : diagnostics.indexOf('\n' + announcement);
        static const QRegularExpression channel(QStringLiteral(R"((?:^|\n)debug1: channel [0-9]+: new (?:port-listener )?\[port listener\])"));
        if (start >= 0 && channel.match(diagnostics, start).hasMatch())
            ready = true;
    }
};
}
