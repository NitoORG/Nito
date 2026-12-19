import json
import os
import pty
import pwd
import re
import resource
import secrets
import select
import shlex
import signal
import stat
import sys
import time

MAX_REQUEST = 64 * 1024
MAX_OUTPUT = 256 * 1024
PROMPT_SECONDS = 15
TOTAL_SECONDS = 60
NAME = re.compile(r'[a-z_][a-z0-9_-]{0,31}')
PROGRAM_DIRECTORIES = ('/usr/bin', '/bin', '/usr/sbin', '/sbin', '/usr/local/bin')
MANAGERS = ('apt-get', 'dnf', 'yum', 'zypper', 'pacman', 'apk', 'xbps-install')

SCRIPT = r'''
PATH=/usr/sbin:/usr/bin:/sbin:/bin:/usr/local/sbin:/usr/local/bin; export PATH
LC_ALL=C; export LC_ALL
user=$1; mark=$2
# The script and the package manager it starts go on when the connection or this helper ends: a hangup of the
# terminal is ignored from here on. A package manager that is cut off half-way can leave the server unable to
# install anything until it is repaired by hand.
trap '' HUP
say() { printf '%s %s\n' "$mark" "$1" 2>/dev/null; }
[ "$(id -u)" = 0 ] || { say 'ERR notroot'; exit 1; }
say START
# An account without a password (login with a key only, or a locked password) cannot answer the password question
# of sudo, so setting sudo up would not help: nothing is changed and Nito says so. Only what /etc/shadow says about
# a local account counts; an account that is not listed there (a directory service) is left to sudo.
shadow=/etc/shadow
if [ -r "$shadow" ]; then
    while IFS=: read -r name hash rest; do
        [ "$name" = "$user" ] || continue
        case "$hash" in ''|'!'*|'*'*) say 'ERR nopassword'; exit 1;; esac
        break
    done < "$shadow"
fi
if ! command -v sudo >/dev/null 2>&1; then
    if command -v apt-get >/dev/null 2>&1; then
        DEBIAN_FRONTEND=noninteractive; export DEBIAN_FRONTEND
        apt-get -y -q install sudo </dev/null >/dev/null 2>&1 || { apt-get -q update </dev/null >/dev/null 2>&1; apt-get -y -q install sudo </dev/null >/dev/null 2>&1; }
    elif command -v dnf >/dev/null 2>&1; then dnf -y -q install sudo </dev/null >/dev/null 2>&1
    elif command -v yum >/dev/null 2>&1; then yum -y -q install sudo </dev/null >/dev/null 2>&1
    elif command -v zypper >/dev/null 2>&1; then zypper --non-interactive --quiet install sudo </dev/null >/dev/null 2>&1
    elif command -v pacman >/dev/null 2>&1; then
        pacman -S --noconfirm --needed sudo </dev/null >/dev/null 2>&1 || pacman -Sy --noconfirm --needed sudo </dev/null >/dev/null 2>&1
    elif command -v apk >/dev/null 2>&1; then apk add --no-progress sudo </dev/null >/dev/null 2>&1
    elif command -v xbps-install >/dev/null 2>&1; then
        xbps-install -y sudo </dev/null >/dev/null 2>&1 || xbps-install -Sy sudo </dev/null >/dev/null 2>&1
    else say 'ERR nomanager'; exit 1
    fi
    command -v sudo >/dev/null 2>&1 || { say 'ERR install'; exit 1; }
    say INSTALLED
fi
command -v visudo >/dev/null 2>&1 || { say 'ERR novisudo'; exit 1; }
# Most systems keep the settings in /etc/sudoers; some (openSUSE) ship them in /usr/etc/sudoers. Either way the
# file has to read /etc/sudoers.d, where the one file of this script goes.
settings=/etc/sudoers
[ -f "$settings" ] || settings=/usr/etc/sudoers
[ -f "$settings" ] || { say 'ERR nosudoers'; exit 1; }
grep -Eq '^[#@]includedir[[:space:]]+/etc/sudoers\.d[[:space:]]*$' "$settings" || { say 'ERR noinclude'; exit 1; }
[ -d /etc/sudoers.d ] || mkdir -m 0750 /etc/sudoers.d || { say 'ERR write'; exit 1; }
umask 077
# A name with a dot is skipped by sudo, so the unfinished file cannot take effect.
new=$(mktemp /etc/sudoers.d/.nito.XXXXXX) || { say 'ERR write'; exit 1; }
target=/etc/sudoers.d/90-nito-$user
printf '# Added by Nito: this account may use sudo.\n%s ALL=(ALL:ALL) ALL\n' "$user" > "$new" && chmod 0440 "$new" && chown 0:0 "$new" || { rm -f "$new"; say 'ERR write'; exit 1; }
visudo -c -f "$new" >/dev/null 2>&1 || { rm -f "$new"; say 'ERR invalid'; exit 1; }
had=0; [ -e "$target" ] && had=1
if [ "$had" = 1 ]; then cp -p "$target" "$new.old" || { rm -f "$new"; say 'ERR write'; exit 1; }; fi
mv -f "$new" "$target" || { rm -f "$new" "$new.old"; say 'ERR write'; exit 1; }
# The whole configuration is checked with the new file in place; it is taken back when sudo rejects it.
if ! visudo -c >/dev/null 2>&1; then
    if [ "$had" = 1 ]; then mv -f "$new.old" "$target"; else rm -f "$target"; fi
    say 'ERR invalid'; exit 1
fi
rm -f "$new.old"
say OK
'''

class Error(Exception):
    def __init__(self, message, code='unsupported'):
        super().__init__(message)
        self.code = code

def fail(message, code='unsupported'):
    raise Error(message, code)

def encoded(value):
    return json.dumps(value, separators=(',', ':'), ensure_ascii=True).encode()

def root_only(path):
    current = '/'
    try:
        for part in path.split('/')[1:]:
            current = os.path.join(current, part)
            info = os.stat(current, follow_symlinks=False)
            if info.st_uid != 0 or (not stat.S_ISLNK(info.st_mode) and info.st_mode & 0o022):
                return False
    except OSError:
        return False
    return True

def trusted_program(name):
    for directory in PROGRAM_DIRECTORIES:
        path = os.path.join(directory, name)
        if not os.path.exists(path):
            continue
        real = os.path.realpath(path)
        try:
            if root_only(path) and root_only(real) and stat.S_ISREG(os.stat(real, follow_symlinks=False).st_mode) and os.access(real, os.X_OK):
                return path
        except OSError:
            continue
    return None

def account():
    name = pwd.getpwuid(os.getuid()).pw_name
    if not NAME.fullmatch(name):
        fail('The name of this server account cannot be used in the sudo settings safely.')
    return name

def package_manager():
    if os.path.exists('/run/ostree-booted') or os.statvfs('/').f_flag & getattr(os, 'ST_RDONLY', 1):
        return ''
    return next((name for name in MANAGERS if trusted_program(name)), '')

def state():
    root = os.geteuid() == 0
    sudo = trusted_program('sudo') is not None
    manager = package_manager()
    return {'ok': True, 'root': root, 'user': '' if root else account(), 'sudo': sudo, 'doas': trusted_program('doas') is not None,
            'su': trusted_program('su') is not None, 'manager': manager}

def install(request):
    if os.geteuid() == 0:
        fail('sudo could not be set up on this server.', 'refused')
    password = request.get('sudoPassword')
    if not isinstance(password, str) or not password or len(password) > 1024 or any(ch in password for ch in '\r\n\x00'):
        fail('The root password is invalid.', 'denied')
    su = trusted_program('su')
    shell = trusted_program('sh')
    if not su or not shell:
        fail('The su command is not available on this server, so Nito cannot become root. Install sudo as root and try again.')
    user = account()
    if not trusted_program('sudo') and not package_manager():
        fail('sudo is not installed and this server has no package manager that Nito supports. Install sudo as root and try again.', 'refused')
    mark = 'NITO-SUDO-' + secrets.token_hex(16)
    command = shell + ' -c ' + shlex.quote(SCRIPT) + ' nito ' + shlex.quote(user) + ' ' + shlex.quote(mark)
    environment = {'PATH': '/usr/sbin:/usr/bin:/sbin:/bin', 'LC_ALL': 'C', 'LANG': 'C', 'TERM': 'dumb'}
    pid, terminal = pty.fork()
    if pid == 0:
        try:
            os.execve(su, ['su', '-s', shell, 'root', '-c', command], environment)
        finally:
            os._exit(127)
    output = b''
    sent = False
    closed = False
    started = time.monotonic()
    deadline = started + PROMPT_SECONDS
    done = (mark + ' OK').encode(), (mark + ' ERR ').encode()
    try:
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                break
            ready, _, _ = select.select([terminal], [], [], min(remaining, 1.0))
            if not ready:
                continue
            try:
                chunk = os.read(terminal, 4096)
            except OSError:
                closed = True
                break
            if not chunk:
                closed = True
                break
            output += chunk
            if len(output) > MAX_OUTPUT:
                break
            if any(word in output for word in done) and output.endswith(b'\n'):
                break
            if not sent and mark.encode() not in output and output.rstrip().endswith(b':'):
                os.write(terminal, password.encode('utf-8') + b'\n')
                sent = True
                deadline = started + TOTAL_SECONDS
    finally:
        password = None
        lines = [line.strip()[len(mark) + 1:] for line in output.decode('utf-8', 'replace').splitlines() if line.strip().startswith(mark + ' ')]
        verdict = 'OK' in lines or any(line.startswith('ERR ') for line in lines)
        finished = False
        for _ in range(30 if closed else 1):
            try:
                finished = os.waitpid(pid, os.WNOHANG)[0] == pid
            except OSError:
                finished = True
            if finished or not closed:
                break
            time.sleep(0.1)
        working = not finished and not closed and 'START' in lines and not verdict
        if not finished and not working:
            if not verdict:
                try:
                    os.kill(pid, signal.SIGKILL)
                except OSError:
                    pass
            for _ in range(30):
                try:
                    if os.waitpid(pid, os.WNOHANG)[0] == pid:
                        break
                except OSError:
                    break
                time.sleep(0.1)
        try:
            os.close(terminal)
        except OSError:
            pass
    if working:
        fail('Setting up sudo is taking longer than expected and continues on the server. Wait a minute, then open this window again.', 'uncertain')
    if 'START' not in lines:
        if not sent:
            fail('This server did not ask for the root password. Root may have no password here; install sudo from the server console.', 'denied')
        fail('The root password was not accepted.', 'denied')
    problem = next((line[4:] for line in lines if line.startswith('ERR ')), None)
    if problem == 'nomanager':
        fail('sudo is not installed and this server has no package manager that Nito supports. Install sudo as root and try again.', 'refused')
    if problem == 'install':
        fail('The package manager of this server could not install sudo. Install sudo as root and try again.', 'refused')
    if problem == 'nopassword':
        fail('This account has no password on this server, so sudo cannot be used with it. Set a password for the account as root, then try again.', 'refused')
    if problem == 'noinclude':
        fail('The sudo settings of this server do not read /etc/sudoers.d. Allow this account in /etc/sudoers as root.', 'refused')
    if problem == 'invalid':
        fail('sudo did not accept the new setting, so it was taken back. Nothing was changed.', 'refused')
    if problem is not None:
        fail('sudo could not be set up on this server.', 'refused')
    if 'OK' not in lines:
        fail('sudo could not be set up on this server.', 'refused')
    return {'ok': True, 'installed': 'INSTALLED' in lines, 'user': user}

def main():
    os.umask(0o077)
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    os.environ['PATH'] = '/usr/sbin:/usr/bin:/sbin:/bin'
    os.environ['LC_ALL'] = 'C'
    os.environ['LANG'] = 'C'
    try:
        raw = sys.stdin.buffer.read(MAX_REQUEST + 1)
        if len(raw) > MAX_REQUEST:
            fail('The server management request is too large.')
        request = json.loads(raw)
        if not isinstance(request, dict) or request.get('op') not in ('inspect', 'install'):
            fail('The server management request is invalid.')
        response = state() if request['op'] == 'inspect' else install(request)
    except Error as error:
        response = {'ok': False, 'error': str(error), 'code': error.code}
    except (OSError, ValueError, KeyError, TypeError):
        response = {'ok': False, 'error': 'The server operation could not be completed safely.', 'code': 'denied'}
    sys.stdout.buffer.write(encoded(response) + b'\n')
    sys.stdout.buffer.flush()

if __name__ == '__main__':
    main()
