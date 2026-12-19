# Manage server helpers

Nito 1.07.58 includes 14 Python files for Manage server. The files in
[`src/`](src/) are published with Python comments removed. The
[comparison tool](../research-tests/verify_helpers.py) checks them against
the original resources exported by `Nito -helpers`.

| Script | Purpose |
| --- | --- |
| `server_disk_remote.py` | Disks and storage |
| `server_key_remote.py` | SSH keys, login checks and SSH access |
| `server_mail_remote.py` | Postfix, Dovecot, domains and mailboxes |
| `server_network_remote.py` | Addresses, gateways, DNS, MTU and routes |
| `server_nginx_remote.py` | Websites, reverse proxies and certificates |
| `server_postgresql_remote.py` | PostgreSQL and Valkey setup, logins and SSH forwarding |
| `server_services_remote.py` | System services |
| `server_site_remote.py` | Site-to-site VPN |
| `server_sudo_remote.py` | sudo setup |
| `server_system_remote.py` | Shared system operations, packages, firewall, logs, swap and reboot |
| `server_updates_remote.py` | Software updates, schedules and release upgrades |
| `server_users_remote.py` | Accounts, groups, passwords and SSH access |
| `server_vpn_remote.py` | Shared VPN functions |
| `server_wireguard_remote.py` | WireGuard setup and peers |

Nito sends the code for the selected operation over SSH. It combines the
system library with the web, mail, database, service, update and VPN helpers.
Both VPN helpers also use the VPN library. Database setup includes the SSH
key helper. The export contains each original file separately.

## Check the helpers

For a quick comparison on Windows, Linux or macOS, run `python3 verify.py --nito "/path/to/Nito"`
from the repository root. On Windows use `py -3` in place of `python3`.
The quick comparison checks both the exported bytes and the published code.

For the full suite on Linux, run these commands as an ordinary user.
Install OpenSSH client and server tools, OpenSSL and util-linux to include
the tests that use them. One account test requires root and otherwise skips.

```sh
python3 verify.py --full
python3 verify.py --nito "/path/to/Nito" --full
```

The first command tests the published files. The second checks the embedded
files and runs the same tests on a matching export. Neither command needs
access to a remote server. See the [verification guide](../research-tests/README.md).
