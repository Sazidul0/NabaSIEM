# Endpoint agent

How to install the agent on Linux and Windows, manage many machines at once, and what it does when something goes wrong.

One small program collects logs and watches the machine. Everything it watches is off until you switch it on.

| Part | Linux | Windows |
|---|---|---|
| Logs | Files, the systemd journal | Files, event logs |
| Programs: each start, its parents, account and fingerprint | Told by the kernel (eBPF), so nothing is too fast | Looks twice a second. With `audit on`, or with Sysmon, Windows itself records every start |
| Connections, and the program behind each | Told by the kernel | Looks every two seconds |
| Changes to important files | Within seconds, with the program and account | Within 15 seconds, without the program |
| Accounts, administrators, open ports, software, what starts by itself | Compared every two minutes, and within 15 seconds when an important file changed | The same. New registry entries within two minutes |
| Forensics: record the state, examine in depth, copy files and memory | See [Forensics](FORENSICS.md). Can be left out | The same |
| Response: contain, clean up | After approval, see [Response](RESPONSE.md#response) | The same |
| Also noticed | Programs that run from memory, take control of others, gain root rights or load kernel modules. Command histories that were wiped or switched off, and settings such as `LD_PRELOAD` that slip a library into programs | |

**Many machines at once.** On the **Agents** page, or with `nabasiem join-key default 24 50`, make a key that is good for a day and 50 machines. On each of them, as root or administrator:

```bash
nabasiem-agent join https://siem.example.com:7443 - --managed   # Paste the key when it waits for it
nabasiem-agent check                                            # Changes nothing
nabasiem-agent install                                          # Run it again after an update. The packages do that
```

Each machine gets a token of its own for the key. It can report only for this machine and takes orders only for it. Nobody can take the place of a known machine with a join key. If the certificate of your server comes from your own authority, add `--ca FILE`.

**Settings for groups.** With `--managed`, a machine also takes the settings that its group shares on the server, see [agents.example.yml](../agents.example.yml). They say what to collect and watch, within a minute after you change them. They never switch anything off, and what may be done to a machine is decided on that machine only.

**One machine by hand.** Create a token named after it, `nabasiem token add default web01 agent`. Then:

**Linux**

1. Copy the program to the machine, and [agent.example.yml](../agent.example.yml) to `/etc/nabasiem-agent/agent.yml`. Set the server address there, and save the token as `token` beside it.
2. `sudo nabasiem-agent check`, then `sudo nabasiem-agent install`. This writes a hardened service that suits the systemd of the machine.

One build runs on all common distributions if you link it statically (needs `musl-gcc`):

```bash
rustup target add x86_64-unknown-linux-musl
cargo build --release --target x86_64-unknown-linux-musl
```

`packaging/build.sh` makes deb and rpm packages of the server and the agent from it. New systems such as Fedora 45 refuse packages without a signature. Set `RPM_KEY` to your own OpenPGP key to sign them, and give the public half to your machines with `rpm --import`. To run the server in a container, see [packaging/Dockerfile](../packaging/Dockerfile).

| Tested | How |
|---|---|
| AlmaLinux 8.10, 9.9 and 10.3 (built from the same sources as Red Hat Enterprise Linux 8, 9 and 10) | In virtual machines with SELinux on: installing, watching, all response measures, restarts, removal |
| Alpine 3.25, which has OpenRC instead of systemd | In a virtual machine: the same, but the agent runs as root there |
| Packages on Debian 13 and Fedora 45 | In containers: installing, joining, backup, updating and removing. Not with the service running |
| CentOS 7, Fedora 45, Amazon Linux 2 and 2023, openSUSE Leap 15.6, Debian 11, Ubuntu 18.04 | In containers: server and agent start, `check` works. Not the kernel part, the service or the response |

The kernel part needs a kernel with type information (`/sys/kernel/btf/vmlinux`). Red Hat 8 with its kernel 4.18 has it. Elsewhere the agent looks once a second and says so. Blocking addresses needs `nftables` or `iptables`, which small Red Hat images leave out: `dnf install nftables`.

**Windows** (10, Server 2016 or newer)

1. Copy `nabasiem-agent.exe` to `C:\Program Files\NabaSIEM-Agent`.
2. Copy [agent.windows.example.yml](../agent.windows.example.yml) to `C:\ProgramData\NabaSIEM-Agent\agent.yml`, set the server address, and save the token as `token` beside it.
3. As administrator, run `nabasiem-agent check`, then `nabasiem-agent install`.
4. Recommended: `nabasiem-agent audit on` lets Windows record every program that starts, with its command line.

To build it, run `cargo build --release -p nabasiem-agent` on Windows. Tested on Windows Server 2022.

The **Agents** page of the console shows each machine, when it was last seen, how much is waiting to be sent and what is wrong. These things raise an alert: an agent that is quiet for five minutes, a problem that lasts longer than five minutes, a firewall or program that has sent nothing for a day (`sender_silent_hours`), and a token that ends within 30 days. To remove a machine, revoke its token.

One agent can also serve devices that only speak syslog: let `rsyslog` on that machine write their messages to a file, and list that file.

## What happens when things go wrong

| Situation | What the agent does |
|---|---|
| Log rotated by renaming, or copied and emptied, also several times or while the agent is off | Reads the old file to its end, then the new one |
| Several files filled between two looks, or before the first one | Finds and reads those in between |
| Power cut, and the log comes back shorter than it was | Continues at the last place that still fits, and reports the loss |
| Windows event log cleared, or overwritten before it was read | Reads what is there and reports the gap |
| Rotated **and packed** while the agent is off | The unread end of the packed file is lost. This is written to the agent's own log |
| Agent or machine killed at any moment | Continues at the exact line. Nothing is repeated |
| Server or network down | Buffers up to 256 MB on disk, then stops reading and leaves the logs in their files |
| Disk nearly full, or the state folder cannot be written | Pauses and reports it. It never fills the disk |
| A proxy answers instead of the server, or the reply is lost | Keeps the batch and sends it again under the same name, so it counts once |
| Batch too large for a proxy | Splits it. A single line that still does not fit is set aside and reported |
| Token expired or replaced | Keeps everything and uses the new token file as soon as it is there |
| Very long lines, broken text, holes in files | Keeps the first 256 KB of a line, marks bad bytes, skips holes |
| UTF-16 text, or entries of several lines | Reads UTF-16. Joins indented lines for files listed in `join_indented` |
| Far too many programs or connections at once | Counts what goes beyond the limit and says so. Rare programs are still listed one by one |
| A part of the agent fails | The whole agent ends and the service starts it again, so it never runs half blind |
| A part hangs, for example on a network folder that does not answer | Reports which part, and the server raises an alert |
| A program keeps its memory or files on a disk that never answers | Does not read them, and names the program |
| A folder holds far too many files to compare | Leaves out that folder only, and says so |
| Someone fills a log folder with thousands of files, links in circles or files of terabytes without content | Reads the real logs first, skips the empty space, and gives every file its turn |
| Windows cannot show an entry of its event log, for example after a power cut | Tries once more, then goes on after it and says how many are missing |
| Log file emptied or deleted without a rotated copy | Reports it. For system logs this raises a high alert, because intruders do this |
