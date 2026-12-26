# Security

NabaSIEM is an early version and has had no outside security review. Do not make it your only line of defence yet.

## Reporting a problem

Please report privately, not in a public issue. Use "Report a vulnerability" on the repository's Security tab. Include the version, the steps, and what an attacker gains.

## What is protected, and how

| Risk | Protection |
|---|---|
| Someone reads tokens or logs on the network | TLS 1.2 or 1.3. The server refuses to listen beyond its own machine without it, unless told a proxy handles it |
| A sender's token is stolen | It can only send events. It cannot read, search or approve, and cannot speak for an agent. At most 20 GB a day are taken from one sender (`max_sender_gb_per_day`), then it has to wait and an alert is raised |
| Someone tries tokens until one fits | Tokens have 256 random bits. Many wrong ones from one address raise an alert |
| A person's token is stolen | With a second factor it is not enough. Each code works once, and after wrong ones the account has to wait. The console trades the token for a session of some hours and forgets it. Tokens expire (90 days for people) and can be revoked within 10 seconds. Creation, revocation, failed sign-ins and refused requests are in the audit log |
| The database is stolen | Only token hashes are stored. **Logs are not encrypted on disk**, so use an encrypted volume |
| Forged syslog | Only listed networks are accepted. UDP addresses can be faked, so prefer syslog over TLS with certificates of the senders, or the HTTP API |
| A join key leaks | It ends after a time and a number of machines, and can only make tokens for machines that are not known yet. Each use is in the audit log, and `join-key <tenant> end` ends all keys |
| Someone takes over the server and changes the settings of all agents | Agents take shared settings only if their own settings allow it. These can add things to watch, never switch anything off, never allow a measure, and only name log files below folders that the machine itself allows |
| An attacker hides behind an exception | Only an approver can make one, for one rule and something certain such as a machine. A name that somebody typed in at a failed sign-in does not count. For rules that count, only what they count by does. It ends by itself, and what it hides is counted. The making and the ending are in the audit log |
| A stolen key of a cloud service | Keys are read from files, never from the settings, and are sent only to the service they belong to. The next page of an answer must come from the same place. Give each key the reading rights named in the example settings and no more |
| Data reaches a service on the internet | Off by default. Reputation services get only fingerprints of files and public addresses. Messages name no machines or accounts unless `notify.names` is set. Claude gets the case file with aliases, see below |
| A collection of rules is broken or hostile | Rules can only raise alerts, never act. Each one is checked before a collection is used, and if one file cannot be read the old collection stays as it was. `test past` shows what it would do before it does it |
| Somebody floods the services that cost money | Models, reputation services and messages have limits per minute or day. When they are used up, fixed rules go on alone |
| A threat list is poisoned | Private networks, huge networks and your own exceptions are left out, whatever a list says. Lists only raise alerts. They never block anything by themselves |
| The server is lost, or its data encrypted | Set `backup.dir` to another machine. Each backup lists the fingerprint of every file, and `restore` refuses one that was changed or a folder that is not empty |
| Somebody reads or changes the backups | With `backup.key_file` every file is encrypted before it leaves the server (AES-256-GCM, with a key of its own for each file). A changed, shortened or swapped file is refused. Only names and sizes of files can be seen. Without a key the backups are readable, see below |
| A firewall's token is stolen | It can only fetch the list of blocked addresses and names |
| An attacker wants the block list to cut off your own network | Only what a person approved gets on it. Private addresses, everything under `policy.protected` and the common public name servers are refused, and each block ends after seven days |
| Somebody sends false orders to your automation | Each call carries a signature over its time and body. The receiver has to check it, see [Response](docs/RESPONSE.md#response) |
| Someone stops or blinds an agent | An alert is raised after five minutes without a sign of life, and for every problem that lasts longer. The agent starts a program of its own now and then to see if the kernel still reports it. It also notices when one of its parts hangs |
| Someone switches off a firewall's logs | A sender that is quiet for a day raises an alert (`sender_silent_hours`) |
| A user makes a disk or a program that never answers, so that the agent waits for ever | The agent does not read from disks that are really a program of some user. Whatever else could hang has a time limit, and a lint forbids the functions without one |
| Someone wipes a log | Lines are normally on the server within seconds, so wiping comes too late. Emptying or deleting a system log raises an alert |
| Someone wipes the command history or switches it off | On Linux the agent compares the size and the ends of the history files and reads a few settings of each program that starts. Both raise an alert |
| Someone who may write logs tries to bury the agent in work | Files, links, folders, long names, long commands and chains of programs all have a limit. What goes beyond is left out and named, and what belongs to the system comes first |
| Another user of a machine tricks its agent into sending a private file | The agent does not follow links that a wildcard matched |
| Someone takes over an agent | The agent opens no port. On Linux the part that reads logs runs under a throwaway account that can read but not change the system. On Windows it runs as LocalSystem, see below |
| Someone takes over the server and uses it to attack the machines | An agent knows ten measures and nothing else. It never runs a command that the server sends. Each machine's own settings say which measures are allowed, by default none. The agent checks every target again, refuses what would break the machine, and takes at most 60 orders an hour |
| A user sets a trap for the measures, such as a folder that turns into a link to `/etc` | The agent holds the folders it works in and follows only links that belong to the system. A test swaps a folder thousands of times while files are taken away and put back |
| A program hides behind its name or its arguments | A process counts as part of the kernel only if the kernel says so. Odd names, endless arguments and a dead first thread do not stop the agent from seeing or ending it |
| A user feeds the agent an endless file, a pipe or a link to a secret | It reads only ordinary files in users' folders, and only up to a limit |
| An approved measure hits the wrong program | A program is known by its number, start time and file. A file is known by its fingerprint. If anything differs, the agent refuses |
| A machine that is cut off gets free by a restart | On Linux a service of its own blocks again before the network is up. It needs no server and no valid settings. On Windows the firewall keeps its rules |
| Someone gives a machine that is cut off a false address of the server | The agent opens a way only to an address that proves itself with the server's certificate |
| A measure locks people out | Every measure except stopping a program can be undone, on the machine itself too: `nabasiem-agent undo all`. The last administrator on Windows and accounts with root rights on Linux are refused, and so are files and services that a machine needs to start, sign people in or stay reachable |
| One bad approval spreads over the network | Measures may touch at most 20 machines, accounts and addresses an hour (`max_affected_per_hour`). An order that an agent did not fetch within an hour expires |
| An agent acts for another machine | An agent needs a token with the role `agent`, named after its machine (`web01`, `web01.example.com` or `agent-web01`). With it, it can report only for this machine, fetch only its own orders and hand in only evidence that was asked for |
| Someone changes evidence later | Each piece is stored with its SHA-256, which is also in the audit log. The console checks it before showing it. Exported packages are signed, and `nabasiem verify` finds any change, also hidden additions between the files |
| Evidence is malware and attacks who opens it | The server never runs it and reads it with limits on size and time. It is kept packed, under its fingerprint instead of its name |
| Someone fills the disk | An agent can hand in only what was ordered, at most 1 GB a piece, and `dfir.max_total_gb` limits all of it. When less than `min_free_mb` is left, the server takes nothing more and says so. Agents keep their events until there is room |
| Text in evidence gives orders to the AI | It is recognised, raises its own observation and is kept from the model |
| Text in an ordinary log poses as a report from the agent | Where a line came from is recorded apart from its text, so nothing written in a log can change it. Fields that only the server may set are dropped. A stolen agent token can still send false reports |
| An intruder names a program after a trusted tool | A name alone never lowers a finding. The program must also be in a system folder that only administrators can change, and that folder must be the real one: a program can be given a view of its own in which `/usr/bin` is something else |
| A small upload unpacks to an enormous one | Unpacking stops at 16 MB, and reading stops after a fixed number of entries, so many tiny ones cannot fill the memory either |
| One sender uses up the server | Each token has its own share of the uploads, and each syslog sender of the connections and memory. Large floods are stored in turns, so people can still work meanwhile |
| Someone guesses thousands of names, or tries every port, to keep the server busy | Rules that count different values take a repeated value only once in a while and remember no more than they need. Such an attack cost 40 seconds for 30,000 lines before December 2026, and takes 3 to 6 now |
| Someone floods sign-in | Bad tokens are refused and recorded a few times, never once per attempt. Valid tokens from the same address keep working, so nobody can silence your senders this way |
| The log on the server's disk is damaged | The record is read again from the disk. If it stays bad, only that record is left out, an alert says so, and the damaged part is kept |
| A line that crashes a parser | That line is kept as `unparsed` and counted in `/api/stats`. Detection carries on |
| Hostile text in logs, aimed at the browser | The console shows it as plain text, and the browser runs only the script it was built with |
| Hostile text in logs, aimed at the AI | The model can only recommend. Claims without stored evidence are removed. See [ARCHITECTURE.md](docs/ARCHITECTURE.md#defending-against-text-planted-in-logs) |
| One tenant sees another's data | The tenant comes from the token on every request. Tests cover each route |
| One person acts alone | High-impact actions need someone other than the requester, or two approvers with `two_person_high` |
| Somebody pretends to be a node of a cluster | Nodes prove their keys to each other before a byte of a message is read (TLS 1.3), and only keys from the settings count. Without a `cluster` section there is no such port |
| Somebody reaches a node that does not lead | It passes requests on with the token of whoever asks, and the leader checks everything again. What only nodes may ask is out of reach that way. Such a node answers searches itself only if its copy is at most 3 seconds old, so a revoked token still ends within 10 seconds |
| A node of a cluster was cut off or frozen | It stops answering before another one can lead, so it does not show old data as new |
| Someone edits the audit log | Entries are chained by hash, and `nabasiem audit` finds changes. The latest hash is printed hourly |

## What is not protected

- **An administrator of the server** can read everything and could rebuild the audit log. Send the hourly `audit head` line to another machine, so a rebuilt log can be noticed.
- **An administrator of the server can order measures.** Orders are not signed by the person who approved them, so someone who controls the server completely can use whatever the agents allow: stop programs, cut machines off, switch off accounts. They cannot run code of their own that way. On machines where even this is too much, leave `respond` empty.
- **One approver is enough** for what the rules or the AI model propose. Only requests by a person need someone else. Set `two_person_high` if you want two people for cutting a machine off and switching off an account.
- **Nobody is told by default.** Until you set `notify.url`, alerts wait in the console.
- **The part that carries out measures runs as root** (on Windows as LocalSystem). It is a program of its own on Linux, reads no logs, and is installed only if `respond` names a measure.
- **Evidence is sensitive.** It holds command lines, command history and account names. Analysts can read it. Copies of files and of memory (`collect_file`, `collect_memory`) need an approver, and `all` does not include them. The memory of programs that hold passwords is never copied, but that of others can hold secrets, too. If you want none of this, see [how to leave the module out](docs/FORENSICS.md#leave-it-out).
- **Every node of a cluster holds everything.** Each server has the whole database, and a witness sees all changes and new events pass by. Whoever takes over one server can also change the database of all others. So protect each node like a single server, and encrypt its disk. `cluster remove` shuts out one that you do not trust any more.
- **A cluster does not replace backups.** It copies mistakes and deletions as fast as everything else.
- **The key that signs packages** is in `signing.key` in the data folder, or in the database of a cluster. Whoever has it can sign false packages. Keep a note of `nabasiem key` elsewhere, so that a new key is noticed.
- **A machine that an intruder controls fully** can send false logs or fake signs of life. What it sent before that stays on the server.
- **An agent that watches the machine can read all of it.** On Linux it holds four rights: `CAP_BPF`, `CAP_PERFMON`, `CAP_SYS_PTRACE` and `CAP_DAC_READ_SEARCH`. On Windows it is a full administrator. `install` refuses if others can change its program, settings or token. If you only collect logs, leave `monitor` out and remove these rights, as the service file explains.
- **The agent reads the environment of programs that start**, which can hold passwords and keys. It keeps and sends only ten named settings, such as `LD_PRELOAD`, `BASH_ENV` and `HISTFILE`. Their values are stored as they are. Of command histories, only the size and a fingerprint are kept, never the text. To record the text is a step of its own, see *Evidence is sensitive*.
- **Command lines can contain passwords.** They are stored as they are, because an investigation needs them, and everyone who may sign in to the console can read them. They are removed only from what the AI model sees and from downloaded reports. On Windows, `audit on` also writes command lines to the Security log of that machine.
- **A stuck reader cannot be killed.** If a program holds up the agent in a way that we did not think of, Linux may not let that thread end before the program does. The rest of the agent goes on, and the server says which process to look at.
- **What an agent can miss.** On Windows, a program that runs for less than half a second can go unseen unless Windows records it (`audit on`, or Sysmon) and the agent collects that log. A connection shorter than two seconds can be missed too. On Linux the same holds only where the kernel part cannot run. The Agents page names the machines where programs can be missed.
- **Lines waiting on an agent's disk** are readable by administrators of that machine, like the logs themselves.
- **A second factor is a choice** until you set `sign_in.second_factor: required`. The codes can be phished like all codes of six digits. The sign-in of your company with security keys is safer.
- **Backups hold everything**: logs, evidence, token hashes and the signing key. Settings are copied, too. The files are readable only by the account of the server, but they are encrypted only if you set `backup.key_file`. The key itself is never copied into a backup, and the server refuses one that lies beside them.
- **What happens behind a signed call** is up to your automation. Names of accounts and machines come from logs, so an attacker can choose them. Never build a command line from them.
- **`triage.mode: claude` sends case files over the internet.** Names that the server knows become aliases, and passwords and keys that it recognises are removed. It cannot recognise every one: a name or a secret in an odd place, such as inside a command line, can go out. Use `rules` or `local` if that is not acceptable.
- **Reputation services learn what you ask.** They see fingerprints of files and addresses that turned up at your place, which can tell them that you found something. Your own MISP server is also asked about domains.
- **Fetching lists tells others what you use.** The sites with lists of weaknesses can see which distributions your machines run. Use `nabasiem lists` and `vulnerabilities.dir` to avoid that.
- **The Windows version of these protections is less tried.** The checks for links, folders and firewall rules on Windows were rewritten after our last test on a real Windows machine, and more were added since: files that are held back, accounts compared by their number, and stricter rules for a machine that is cut off. They compile and are reviewed, but have not run there yet.
- **YARA rules come from the server.** Whoever controls it could learn, match by match, what files on a machine contain.
- **Connection floods** are limited only by the system. Keep the port behind a firewall, and open the port of a cluster only to its nodes.
- **Token names** identify people in the audit log. Give each person their own.

## Checklist

1. Run it with [packaging/nabasiem.service](packaging/nabasiem.service).
2. Set `tls`, and `syslog_allow` if you use syslog.
3. Put `data_dir` on an encrypted disk.
4. Give each person and each machine a separate token, named after the person or the machine. Let only administrators write to the agent's program and settings.
5. List your domain controllers and other critical machines in `policy.protected`, and allow only the measures you need under `respond` on each machine.
6. Set `two_person_high: true` if at least three people can approve or request. Set `notify.url`, so that somebody hears of alerts.
7. Forward the service's output, which includes the `audit head` line, to another machine.
8. Require a second factor or use the sign-in of your company. Give monitoring programs a token with the role `monitor`.
9. Set `backup.dir` and, if others look after that disk, `backup.key_file`. Keep a copy of the key elsewhere. Bring a backup back once to see that it works.
10. With several servers: let only the nodes reach the port in `cluster.listen`, and stop the leader once on purpose to see that another one takes over.
11. Check dependencies for known problems with `cargo audit` before each release.
