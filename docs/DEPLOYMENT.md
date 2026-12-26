# Production deployment

The steps from the demo to a real installation.

1. Install the package from `packaging/build.sh`. Or use the hardened service file, [packaging/nabasiem.service](../packaging/nabasiem.service), whose first lines explain the installation, or the [Dockerfile](../packaging/Dockerfile).
2. Edit `/etc/nabasiem/nabasiem.yml`. To accept connections from other machines you must set `tls`; the server refuses to start without it.
3. `sudo nabasiem init` prints the first tokens, once. Then `sudo systemctl enable --now nabasiem`.
4. **Protect the sign-in.** People can add codes from a phone app on their account page, and `second_factor: required` makes everybody do so. Or let them sign in through your company with OpenID Connect, such as Entra ID, Okta, Google or Keycloak (`sign_in.oidc`).
5. **Set `backup.dir`** to a folder on another disk or machine. The server then copies all data once a day while it runs, and keeps seven copies. `nabasiem backup check` tests one, and `nabasiem restore` brings it back into an empty folder. Try that once before you need it. If others look after that disk, encrypt the backups: `nabasiem backup-key /etc/nabasiem/backup.key` makes a key, and `backup.key_file` names it. **Keep a copy of the key somewhere else.** Without it nobody can open the backups.
6. **Watch the watcher.** `/metrics` gives numbers to Prometheus and the like. Make a token with the role `monitor` for it, which can read nothing else.
7. Read [SECURITY.md](../SECURITY.md) for what is protected, what is not, and a short checklist.
8. **If the monitoring must go on when a machine fails**, run several servers. See [High availability](CLUSTER.md).
