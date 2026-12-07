# Manage server helpers

These are the scripts Nito sends to a server when you use the Dashboard
right-click menu **Manage server**, with their comments removed
([`research-tests/publication_strip.py`](../research-tests/publication_strip.py)).
`Nito -helpers <folder>` writes the scripts inside your Nito byte for byte, and
[`research-tests/verify_helpers.py`](../research-tests/verify_helpers.py) shows that they are the
same code as here and pass these tests. Nito uploads the script over the existing SSH
connection, runs it with the server's own fixed-path Python 3, sends one JSON request
on standard input and reads one JSON reply. Nothing is installed or left behind.

| Script | Window |
| --- | --- |
| `src/server_key_remote.py` | SSH Key: install, renew and remove keys, with a login test before anything is removed |
| `src/server_users_remote.py` | Users: accounts, groups, passwords and SSH access |
| `src/server_disk_remote.py` | Disks |
| `src/server_network_remote.py` | Network: addresses, gateway, DNS, MTU and routes. The helper protects the SSH connection. |
| `src/server_system_remote.py` | Updates, Firewall, Services, Logs, Swap and Reboot |
| `src/server_sudo_remote.py` | The offer to install sudo when the login account has no sudo or doas |

Rules these scripts follow (and the tests check):

- every request first tests that the function can work on this server; a change is
  made only after that test passed;
- only the server's own tools are used (package manager, `ufw`/`firewalld`/`nftables`,
  `systemctl`, `journalctl`, shadow-utils), never `shell=True` or `os.system`;
- the account Nito is logged in with, root and the SSH connection are protected,
  so you cannot lock yourself out.

Run the tests (no root and no real server needed):

```sh
python3 -m unittest discover -s tests -p 'test_*.py'
```
