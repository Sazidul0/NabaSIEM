# Log sources and rules

How to send logs without the agent, which products are understood, and how to add parsers and detection rules.

- **HTTP:** `POST /v1/ingest`, one event per line, with an ingest token. If you retry, repeat the same `X-Batch-Id` and the batch is counted once. Bodies may be compressed with zstd or gzip, up to 16 MB unpacked.
- **Syslog:** TCP or UDP on port 5514, in both common framings. Syslog has no sign-in, so you must list the networks that may send it (`syslog_allow`). One address may hold 32 connections. Many devices write their local time without saying so. The server notices this after about five minutes and reads their times correctly from then on.
- **Encrypted syslog** (`syslog_tls`): the same over TLS. Senders can be asked for a certificate, which then replaces the list of networks.
- **Cloud services** (`sources`): the server fetches the logs of Okta, GitHub, Microsoft Entra and Defender, Microsoft 365, Google Cloud and AWS CloudTrail. `nabasiem source <name>` tries one and shows what it says. These were tested against stand-ins that we built from the public documentation, **not yet against the real services**.

JSON, syslog, CEF and LEEF are understood. A line that no parser knows is still stored, marked `unparsed`. If it clearly tells of a sign-in, with a name and an address, [any-sign-in.yml](../parsers/any-sign-in.yml) reads it anyway, so password guessing is noticed in programs that we never heard of.

| Source | Parser |
|---|---|
| Windows event logs, 95 kinds of events, including Sysmon, Security, PowerShell and Defender | [windows.yml](../parsers/windows.yml) |
| Linux SSH, sudo, account changes, services, firewall and audit | [linux-*.yml](../parsers/) |
| FortiGate, Palo Alto, Cisco, Sophos, pfSense | [fortigate.yml](../parsers/fortigate.yml) and others |
| Okta, Entra, Azure, Microsoft 365, GitHub, Google Cloud, AWS, Kubernetes | [okta.yml](../parsers/okta.yml) and others |
| nginx and Apache access logs | [web-access.yml](../parsers/web-access.yml) |
| IIS, HAProxy, Squid, ModSecurity, Cloudflare | [iis.yml](../parsers/iis.yml) and others |
| Suricata, Zeek, Falco, osquery, ClamAV, Fail2ban | [zeek.yml](../parsers/zeek.yml) and others |
| BIND, dnsmasq, Unbound, Pi-hole, Samba, Docker, Asterisk | [dns-servers.yml](../parsers/dns-servers.yml) and others |
| VMware ESXi and vCenter, Proxmox, MikroTik, Duo | [vmware.yml](../parsers/vmware.yml) and others |
| Juniper, Check Point, SonicWall, WatchGuard, NetScaler, F5, strongSwan | [juniper.yml](../parsers/juniper.yml) and others |
| Google Workspace, Keycloak, HashiCorp Vault, GitLab, Nextcloud | [google-workspace.yml](../parsers/google-workspace.yml) and others |
| MongoDB, Oracle, Elasticsearch, storage servers of Synology and QNAP | [mongodb.yml](../parsers/mongodb.yml) and others |
| Alerts of GuardDuty, Security Hub, CrowdStrike, Microsoft Defender, SentinelOne, Sophos Central, ESET, Symantec and Wazuh 4 | [aws-guardduty.yml](../parsers/aws-guardduty.yml) and others |
| Other products that speak CEF or LEEF | [generic-cef.yml](../parsers/generic-cef.yml), [generic-leef.yml](../parsers/generic-leef.yml) |

The parsers for the last eight rows were tried only with lines that we wrote from public documentation, never with a real device. For some we found no complete sample line at all: Juniper, F5, Check Point over syslog, Synology, strongSwan, SentinelOne, Sophos Central, and successful sign-ins of Proxmox. Run your own lines through `nabasiem test` before you rely on them.

**Add a source** by adding a YAML file to [parsers/](../parsers/). **Add detections** by adding Sigma rules to [rules/](../rules/). The 346 rules that come with it, 46 of which count or combine what others found, cover break-ins on Linux and Windows, ways to stay, stolen passwords, wiped logs, [attacks in several steps](../rules/chains.yml), [services such as Vault, Proxmox and Google Workspace](../rules/services.yml), [web servers](../rules/web.yml), [names and hosts](../rules/names-and-hosts.yml), misuse of [cloud accounts](../rules/cloud.yml) and, in [data-theft.yml](../rules/data-theft.yml), data that is packed and sent out. To see how your lines are understood and which rules they trigger, without storing anything:

```bash
./target/release/nabasiem test my-logs.txt
```

**Use public rules.** One command fetches a collection from SigmaHQ, checks each rule and puts it to use. Nothing about your machines is sent:

```bash
nabasiem rules                             # which collections there are, and which are in use
nabasiem rules add sigma-core+             # about 2,700 rules
nabasiem test past 24                      # what they would have found on your own events of the last day
nabasiem rules remove sigma-core+
```

Always look at `test past` first. It shows which rules would be noisy at your place, and changes nothing. The collection finds more and costs more: see [Detection coverage](EVALUATION.md#detection-coverage).

**Come from Wazuh 4.** `nabasiem rules from-wazuh <folder>` turns your own rules in XML into rules for this program. It names each one that it cannot turn, with the reason. Of the rules that come with Wazuh 4 and have an example, 86% fire on that example after the change. Those rules are under the GPL, so they are not part of this project. To keep Wazuh agents for a while, send the alerts of its manager here: they are read as alerts.

Changed rules are used within half a minute. A rule that does not load is reported, and the old ones stay in use. Changed parsers need a restart.
