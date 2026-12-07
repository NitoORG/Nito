#pragma once
#include <QChar>
#include <QDeadlineTimer>
#include <QList>
#include <QString>

inline bool isSshSharingPrompt(const QString &text, const QString &hint) {
    return hint == "confirm" && (text.startsWith("Allow shared connection to ")
        || text.startsWith("Terminate shared connection to ") || text.startsWith("Open ")
        || text.startsWith("Allow forward to ") || text.startsWith("Disable further multiplexing on ")
        || text.startsWith("Allow multiplex proxy connection"));
}

class SshReuseGuard {
public:
    void authorize(const QString &token, QDeadlineTimer deadline = QDeadlineTimer(10000)) {
        if (token.isEmpty()) return;
        revoke(token);
        m_requests.append({token, deadline});
    }
    void revoke(const QString &token) {
        for (auto it = m_requests.begin(); it != m_requests.end();) {
            if (it->token == token || it->deadline.hasExpired()) it = m_requests.erase(it);
            else ++it;
        }
    }
    void clear() { m_requests.clear(); }
    bool accept(const QString &text, const QString &hint) {
        if (hint != "confirm" || !text.startsWith("Allow shared connection to ")) return false;
        revoke({});
        if (m_requests.isEmpty()) return false;
        m_requests.removeFirst();
        return true;
    }
private:
    struct Request { QString token; QDeadlineTimer deadline; };
    QList<Request> m_requests;
};
