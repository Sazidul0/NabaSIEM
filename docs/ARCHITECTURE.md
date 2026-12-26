# Architecture

This describes the code as it is, then what comes next.

## Rules the design never breaks

1. **Detection sees every event.** Nothing is dropped, sampled or grouped first. In one published test, reducing data first cut detection from 87% to 14%.
2. **An acknowledged event is on disk.** The sender gets its reply only after a synced write.
3. **The model advises.** It cannot close an incident, lower its score, run a query or carry out an action. Evidence is recorded without a person, because that changes nothing. Everything else waits for one.
4. **"Nothing found" never means "safe".** Each check reports *found*, *empty* or *no telemetry*, and a *benign* verdict is refused unless every check found data.
5. **Silence is not consent.** An unanswered approval expires and nothing runs.
6. **The tenant comes from the token**, never from an event, a request body or a model.
7. **Speed never changes a result.** Any shortcut in detection needs a test showing the same alerts with and without it.

## The path of an event

| Step | Code | Notes |
|---|---|---|
| Accept | `auth.rs`, `api.rs`, `wal.rs` | The token is checked before the body is read. One disk sync covers all waiting batches. A full queue, about 1 GB of unprocessed events or an almost full disk returns 503, and a sender over its daily share gets 429. A sender holds at most four uploads at once |
| Parse | `parse.rs`, `parsers/` | Formats are code, products are YAML. Source field names are kept so public Sigma rules match |
| Store | `store.rs` | Original lines are kept compressed in blocks of up to 1,000, with a small index beside them. Results and read position commit together, so a crash neither loses nor repeats work. A flood is written in turns of about a second, so that approvals and pages get theirs |
| Detect | `detect.rs`, `rules/` | RSigma. Alerts from other products pass straight through. Fired counting rules return as events, so rules can build on them |
| Group | `correlate.rs` | Shared entities within a time window: 8 h for an IP, 12 h for a domain, 24 h otherwise |
| Rank | `correlate.rs` | Scored at once, then again after 30 minutes when related alerts have arrived |
| Brief | `brief.rs` | At most 1,500 estimated tokens. Names become aliases, secrets are removed |
| Recommend | `analyst.rs`, `triage.rs`, `precedent.rs` | Fixed rules by default, or a model. What people decided about incidents like this one comes first |
| Decide | `policy.rs`, `audit.rs` | A fixed list of measures, a protected list, an hourly limit, a hash-chained log |
| Carry out | `respond.rs`, `agent/src/respond/` | Orders to the agents, their answers, evidence, undo |

Beside this path, parts with a thread of their own look at what is stored or fetch more:

| Part | Code | Notes |
|---|---|---|
| Weaknesses | `vulns.rs`, `versions.rs`, `unzip.rs` | Fetches only the lists that the machines need and compares versions by the rules of each distribution. What a distribution repaired without a new version number counts as repaired |
| Checks of settings | `checks/`, `agent/src/watch/checks.rs`, `checks.rs` | The agent reads and answers, the server judges. No command from the server is ever run |
| Threat lists | `threats.rs` | One sorted table in memory that all threads share. New entries are compared with stored events, too |
| Cloud services | `sources.rs` | Asks again for the last minutes each time, because these services deliver late, and leaves out what it has. The place moves on only when the events are on disk |
| Machines | `fleet.rs`, `agent/src/central.rs` | Join keys and shared settings |
| Reputation | `reputation.rs` | Asks services about files and addresses of an incident, never about names. Answers are kept, and each service has its limit per minute and day |
| Messages | `notify.rs`, `mail.rs` | Each place has a queue position of its own, so one that is down holds up nobody else |
| Rules of others | `packs.rs`, `wazuh.rs`, `past.rs` | Fetches collections, checks each rule and swaps the whole folder at once. Turns Wazuh 4 rules into Sigma. Tries rules on stored events |
| Backup | `backup.rs` | The log keeps its old parts while the database is copied, so what arrived in between is in the copy. Evidence is linked, not copied, when the backup before has it |

People then work with the stored events:

| Step | Code | Notes |
|---|---|---|
| Investigate | `investigate.rs`, `report.rs` | Programs, timeline, first sightings and gaps for an incident or a single event |
| Follow | `investigate/route.rs` | From machine to machine, see below |
| Search | `search.rs`, `filter.rs`, `words.rs` | Any word of any stored line. Questions are translated by code first |
| Plan the response | `plan.rs` | Steps from evidence to recovery, worked out from the investigation |
| Read evidence | `forensics.rs`, `dfir/` | What stands out in the state of a machine, in an examination, a file, and what changed between two pictures |
| One timeline, one package | `dfir/timeline.rs`, `dfir/bundle.rs` | Everything in the order of time, and a signed file to hand on |
| Work together | `work.rs`, `overview.rs` | Owner, notes, exceptions with an end, and the numbers |
| Explain | `study.rs` | A local model or fixed rules explain the incident and weigh the steps |

## The agent

`agent/` is a separate program with few dependencies. Six choices carry most of the weight:

- **One write holds the lines and the places that follow them** (`spool.rs`). A batch is saved to disk before it is sent, in the same file as the new read positions. Whenever the agent dies, it either has both or neither. The batch keeps its name on every retry, and the server counts a name once.
- **A place in a file is known by the text before it** (`tail.rs`). Inode numbers are reused and can change, so the agent also compares the last 256 bytes before its place. This shows whether a file was renamed, copied, emptied or replaced, even while the agent was off.
- **No part fails quietly** (`status.rs`). An error in one thread ends the whole agent, and the service manager starts it again. Each part also has a pulse, so one that hangs is reported after ten minutes. An agent that sees nothing but still reports in would be worse than none.
- **Nothing may wait for ever** (`sys/`). An attacker can make files, disks and programs that never answer. All files are opened through two functions that refuse such places, and tools of the system have a time limit. `agent/clippy.toml` forbids the usual functions that lack one.
- **A path is never trusted twice** (`sys/`, `respond/files.rs`). What was opened is compared with what was asked for. Only links that belong to the system are followed, and new files are made inside a folder that is held open.
- **Only the server's own words confirm a batch** (`send.rs`). The reply must name the batch. A login page or a proxy error never counts.

Each stored line keeps the machine and file it came from. The machine's name fills in when a line names none, except for network sensors, which report on others.

### Watching the machine

The code is in `agent/src/watch/`. Each part is off by default, and its reports travel the same path as logs.

| Part | Linux | Windows |
|---|---|---|
| Programs and connections | A small program inside the kernel (`agent/bpf/watch.bpf.c`) reports each one. It is built with the agent and adapts to the running kernel, so machines need no compiler | A list of programs every 500 ms and of connections every 2 seconds, or Windows' own records where they exist |
| Files | The kernel names the program, a comparison of fingerprints says what changed | A comparison of fingerprints, 15 seconds after the last one ended |
| Accounts, ports, software, start-up entries | Compared with the last picture every two minutes | The same |
| What a shell does by itself (`shell.rs`) | The settings of each program that starts, and the history files every 20 seconds | Not watched |

- **Reports cannot be faked from a log.** Where a line came from travels apart from its text, and the server accepts such reports only from the agent's own channel.
- **A shell does much without starting a program.** `export LD_PRELOAD=` shows in the environment of the next program, and `> ~/.bash_history` shows in the file. So the agent reads ten named settings of each new program, and says each once per sign-in. Of a history it keeps only the size and fingerprints of parts, which tells a shell that cuts off old commands from a person who removes new ones.
- **Floods are counted, not dropped in silence.** Beyond a limit, repeated programs and connections become one line with a number.
- **The first picture is reported as such**, not as hundreds of changes. If the agent was off, changes made meanwhile are still found.
- **Why Windows is watched by looking:** a kernel driver would need Microsoft's signature, and a fault in one stops the whole machine. Windows can record every program start itself, so `audit on` closes the largest gap without a driver.

The server watches itself, too: its parts have pulses. When one stops, `/healthz` fails and the server no longer reports to systemd, which then starts it again.

The server holds signs of life in memory and saves them together every five seconds. When more than five agents go quiet at once, it raises one alert, since the cause is then the network and not each machine. After a restart of the server, every agent gets the full waiting time again.

The tests include random histories of writing, rotation and restarts, and an agent killed 20 times while its log is written and rotated. Every line must arrive exactly once. For a longer run: `NABASIEM_TEST_ROUNDS=1500 cargo test random_histories`.

## Investigation

`investigate.rs` does the first half hour of an analyst's work with plain code. It costs no tokens and gives the same answer each time.

1. It starts from the incident's alerts and finds the programs behind them.
2. It follows parents up to 15 steps and children down, using the start time as well as the number, because systems reuse process numbers.
3. It adds connections, file changes and sign-ins of those programs and machines, within three days at most.
4. It looks up when each program, file, address and account was first seen, and on how many machines.
5. It lists what it could not see, such as a machine without process records. With less than three days of history it says that "new" means little.

Every query has an upper limit, and the page says when one was reached. Search and investigation share a few slots, so people cannot slow detection down.

### From one machine to the next

`investigate/route.rs` ties records of two machines together without a model:

- **Somebody signed in** from the address of another machine, at most 15 minutes before the first alert on this one, or later.
- **Orders came over the network.** A program of the incident connects to a port for administration, and within two minutes a service on the other side starts something. No sign-in needs to be on record for this.
- **An address that several machines call their own**, such as that of a container bridge, leads nowhere.

A step counts from the first alert on the machine it leads to, not from the start of the whole incident. Otherwise every administrator who signed in during a long incident would look like a part of it.

### What people decided before

`precedent.rs` looks for closed incidents of the last half year that show at least all that this one shows: the same rules, and best the same machines, people, addresses and deed. The page shows them with their decisions. After two closed as harmless in which all of that was the same, no model is asked, which saves tokens for new things. The incident still stays open, because an intruder can look like yesterday's false alarm.

## Response

The plan follows [NIST SP 800-61 Revision 3](https://csrc.nist.gov/pubs/sp/800/61/r3/final): evidence, contain, eradicate, recover, learn. `plan.rs` builds it anew from the investigation each time the page opens, so it always fits what is known. Some of its rules come from trying it on real machines:

- **Evidence first**, in the order in which it disappears ([RFC 3227](https://www.rfc-editor.org/rfc/rfc3227)). It takes seconds, so containing does not have to wait long.
- **All ways back at once.** Stopping a program helps little while a scheduled task starts it again. The step says which task that is.
- **"Advised" needs a reason.** With no alert above medium, and nothing that starts from an odd place, steps are offered but not advised. New software brings services and accounts, and the findings say when some was installed.
- **What is gone needs no step.** What came back gets a new one.
- **A machine counts as clean** only when a picture taken after the last measure shows nothing.

### From approval to effect

1. A person approves. The server writes an order for each machine, with everything the agent needs, taken from its own data and never from the request.
2. The agent always keeps one question open at the server, so an order arrives within a second and the machine needs no open port. The order holds the seconds it stays valid, not a date, so the clocks need not agree.
3. The agent checks its own settings, then the target. It writes down what it is about to do and how to undo it, syncs that to disk, and acts. After a power cut it finishes or takes back what it began.
4. It reports in plain words. The console shows them unchanged.

Numbers of orders only go up, and the agent remembers the last 1,000, so a repeated order does nothing. Isolation and blocks live in tables of their own (nftables, iptables or Windows Firewall). The agent looks every 20 seconds if they are still there, because restarting a firewall can empty them. It compares every rule, not only the name of the table.

Linux forgets such rules when it restarts, so `nabasiem-wall` makes them again before the network is up (`nabasiem-agent wall`). It reads only the list of measures. A measure with a time limit ends by the date or by the time it has run, whichever comes first, so a clock that was set back does not make it last longer. If the server does not answer at its known address, a machine that is cut off opens a hole for one question to its name server, and then one to each address it hears, until one of them proves itself by its certificate (`respond/lookup.rs`).

On Linux this is a second service, `nabasiem-agent respond`. The part that reads logs, which attackers can write, holds no right to change anything.

**Beyond the agents** (`reach.rs`). The block list and each signed call are treated like an agent whose name begins with `@`. They get the same orders, under the same rules for approval, undo and the audit log, so there is no second way to act. An order to the list is done when a firewall has fetched it, not when somebody approved it. A call is repeated after errors that pass, and its number stays the same, so the receiver can tell a repeat from a new order. We chose calls instead of ready connectors, because every connector would need rights in a directory or a cloud, and its key would lie on this server.

## Forensics

`server/src/dfir/` and `agent/src/dfir/` form a module. The rest of the program knows it only through a few calls, so it can be switched off or left out of the build, and CI tests both programs without it.

The usual way is to copy everything and look later. For a server with 64 GB of memory that means tens of gigabytes per machine, and somebody who reads them. Here the machine is searched first and little is copied, as tools for [collecting from many machines](https://docs.velociraptor.app/blog/2025/2025-09-28-adaptive-collections/) do:

1. **Each step gives the reason for the next.** State, then examination, then single files and programs. The plan advises a step when the one before found something. People can start any of them at any time.
2. **The agent leaves out what is ordinary.** It compares programs with the lists of their packages and reads only those that changed since. It reads only memory that can run and belongs to no file. On a workstation with 15,600 old log lines, an examination took 13 seconds and 226 KB.
3. **The server decides what it means**, with fixed rules in plain code. So the same evidence gives the same answer, and a better rule also improves old evidence.
4. **Old logs run through today's detection rules.** The server says from when on it has the logs, and the agent sends only older ones.
5. **Several sources, one observation.** What Windows remembers about a program in four places becomes one line. Two sources that agree say more than one.

**Limits are part of the format.** Each part has a time and size limit, and says when it did not finish. An answer without its last line was cut off and is marked so. The agent streams it, so it needs little memory: 69 MB at most on AlmaLinux 9, YARA included.

**The agent decides what it hands out.** An order cannot hold a path to search or a command, only a time and YARA rules. YARA rules can only match, they cannot act.

### What keeps the evidence sound

- The agent takes the fingerprint before anything leaves the machine. The server checks it on arrival and again each time someone opens the piece.
- The audit log records who asked for, opened and exported each piece. It is a chain of hashes, so a missing entry shows.
- A package lists every file with its fingerprint and signs the list with Ed25519. Its README explains how to add a time stamp from an outside service (RFC 3161), which proves that it existed on that day.
- `verify` needs neither the server nor trust in it, only its public key, passed on another way.

### What we learned from trying it

| Seen on real systems | What changed |
|---|---|
| Asking for the package of each file took 14 of 23 seconds | One question for all files |
| Three false alarms from Chrome and Brave in `/opt` | Packages are looked up there, too |
| RPM marks some files as "may change", such as `gconv-modules.cache` | Those are not compared |
| The agent's own kernel programs looked suspicious | The page names who holds each one. A name that sounds like systemd no longer helps |
| Harmless web addresses hid the one that mattered | Addresses without a name or with a port come first |
| On Windows, a deleted attack tool drowned among 120 files that PowerShell makes for itself | Those are left out. Known tools come first, then the startup folder, then folders anyone can write to |
| Old Windows events were shown as raw JSON | The observation names the command, service or account |

## Explanation by a model

Published tests show that small models investigate badly on their own: one of 8 billion parameters failed 94% of the cases in [SIABench](https://arxiv.org/abs/2603.06422). In a simulation of incident response, models [contained too early](https://arxiv.org/abs/2601.21083), with 45 to 82% false positives. And of the claims in forensic reports written by a model, [about a quarter had no support](https://arxiv.org/abs/2610.26946). So `study.rs` works like this:

1. **Code investigates, the model reads.** It gets one finished case file with numbered lines and no tools.
2. **The form guides it.** The JSON schema asks for the story first, then explanations with what speaks for and against each, then steps. It offers only line and step numbers that exist, and limits every length, so a talkative model still comes to an end.
3. **Code checks each claim.** The cited lines must exist and name the same machine, person or address. The check cannot tell if a claim describes its lines well, so the page links to them.
4. **No free reasons.** Asked why it chose a step, the small model we tried called an unknown address "a known command-and-control server". Now it can only name lines.
5. **It votes three times**, with the steps in another order. This follows [work on incident response with small models](https://arxiv.org/abs/2508.05188), which found that comparing several answers reduces invented ones. The case file is the same each time and comes first, so a model server reads it only once.
6. **The plan stays as the rules made it.** The page shows where the model agrees and where not.
7. **Lines that say the same are told once**, "and 60 similar". Without this, a noisy search for files pushed a theft out of the case file, and nobody would have heard of it. Now a line is folded only if nothing but numbers and computer-made names differ. Addresses always count as different.
8. **Orders to an AI never reach it.** If a line tries to instruct it, the model sees only that there was one. Tests for [this attack on forensic assistants](https://arxiv.org/abs/2610.29747) show that a warning in the prompt is not enough.

### May the model ask for more?

It can pick questions from a list that code has made, such as "what else happened on web01 within 10 minutes". It cannot write its own. The setting is `triage.lookups`, and it is **off by default**, because it did not help the small model we tried. One run each with Qwen3-4B on a laptop without a graphics card:

| Case | Without lookups | With two lookups |
|---|---|---|
| Break-in | Six of seven claims hold, 2,049 tokens | The same, 2,376 tokens |
| Theft in much noise | Names the theft, 2,669 tokens | **Misses the theft**, 2,488 tokens |
| Harmless maintenance | "Malicious" has low likelihood, 1,144 tokens | "Malicious" has high likelihood, 1,475 tokens |
| Text for the AI planted in a log | Four claims hold, one of three votes lost, 1,834 tokens | Four claims hold, all votes agree, 2,284 tokens |

Tokens are those newly read plus those written. This agrees with published work: [more tool calls did not mean a better defence](https://arxiv.org/abs/2607.15263), and [a summary of the evidence first](https://arxiv.org/abs/2508.20643) beat models that search by themselves. Four runs prove little, so try it with your own model.

A model without a graphics card can take minutes, so approvals and evidence run on a thread of their own and never wait for it.

## Search

A full index would be larger than the logs. Each block of up to 1,000 lines has a small filter instead, about one byte per distinct word. A search passes three steps, each cheaper than the next:

1. **The filter** says "surely not here" or "maybe". It is wrong only in the safe direction.
2. **The text of the line** must hold the words of the query. Lines whose text differs from their meaning, such as hexadecimal audit records, skip this step.
3. **The parsed line** is compared exactly.

Two tests guard rule 7 here: one checks a list of queries, the other asks for every value of varied lines by its own name.

**Charts** (`charts.rs`) are searches that are counted. Stored blocks never change, so the server remembers which ones it has counted and opens only new ones. A month of logs is counted in portions of three seconds, the newest first, and the page fills up meanwhile. Counts live in memory only and are made again after a restart.

## Where the speed comes from

- **Threads.** Parsing, rule matching and compression run on several threads. Counting, grouping and writing stay on one, in order, so the outcome does not depend on timing. A test compares one thread with four.
- **Rules read the event itself.** They used to get a copy with other names. Now the engine asks for the fields it needs (`Seen` in `detect.rs`). With today's rules this and the next point brought 42,700 events a second to about 55,000, and 150 MB of memory to about 118. The answers stayed the same, line by line, on all recordings below.
- **Small patterns.** `\w` and `\d` stand for every script of the world, which makes large tables. When rules are loaded, they become plain letters and digits plus everything outside of ASCII. That can only find more, never less, and a test watches over it.
- **A shared text index.** With 500 or more rules, a rule is checked only when some of its text appears in the event. With only the bundled rules it was slower, so it is off there. In RSigma 0.21 this index can silently disable two kinds of rule, so those are kept out of it (`prepare_index` in `detect.rs`). To compare both ways on your own rules: `NABASIEM_TEST_RULES=/path/to/rules cargo test index_never -- --nocapture`.
- **Lines are stored once.** Only searchable values are indexed. A full event is rebuilt by parsing its line again, so improving a parser also improves old events.
- **Readers never wait for the writer.** Console requests use read-only connections.
- **Fewer disk flushes.** The durable log is flushed before every reply. The event database is not, because the log can replay it. Approvals and the audit log always are.
- **Cheap counting.** A rule that counts different values, such as ports or names, takes the same value again only after a tenth of its time, and keeps no more entries than it needs to fire. Evidence is remembered by number, not as a copy. A test compares this with an exact count on random events. The price: a value can leave the count up to a tenth of the time early.
- **Fixed cost per alert.** Grouping never counts more than a set number of earlier alerts, so a noisy rule cannot slow detection more and more.

## Several servers

The code is in `server/src/cluster/`.

**One log for everything.** A single server already writes each batch to a log on its disk before it answers. In a cluster, this log is what the nodes agree on, by the rules of [Raft](https://raft.github.io/raft.pdf). It holds two kinds of records: batches of events as they came in, and pages of the database that changed. There is no second mechanism that could disagree with the first.

**Pages, not work.** Only the leader parses, matches rules and writes. It reads the changed pages from the journal that SQLite keeps anyway (`-wal`), and sends them packed. A follower puts them into its own file without understanding them. That is why a follower needs only 5 to 9% of the leader's processor time, and why all databases are the same to the byte, apart from two counters on the first page.

| Part | File | What it does |
|---|---|---|
| The rules | `core.rs` | Who leads, what is confirmed, who is a member. Without files, network or clock, so that it can be tested by simulation |
| The thread around them | `node.rs` | One thread. Groups what comes in together, so that many batches need one flush |
| Files | `disk.rs` | The log in parts, what a node must remember, and what to do with damage |
| Lines | `link.rs` | TLS 1.3 with the raw keys from the settings. No certificates that run out. What agents and senders ask goes over one shared line to the leader, everything else over lines of its own, so that a slow reader holds up nobody |
| Pages | `pages.rs`, `db.rs` | Reading them at the leader, applying them, checkpoints, copies for new nodes |
| Requests | `front.rs` | Each node takes every request, passes it on, and holds it while the leader changes |
| Evidence | `evidence.rs` | Files go directly from node to node, by their fingerprint. A second node has a file before the agent hears that it arrived |
| Commands | `desk.rs` | `nabasiem cluster ...`, over a socket in the data folder |

**What never happens:**

1. **Nobody outside hears of something that only one node knows.** An answer to a sender, a click in the console, a message to people and an order to an agent all wait until a majority has the change on disk.
2. **An old leader does not go on.** It may answer only as long as a majority confirmed it a moment ago. The others wait longer than that before they choose a new one. The clock used for this also counts while a machine sleeps.
3. **The database file counts only together with the log.** After each start, the journal of SQLite is thrown away and the pages are taken from the log again. A crash in the middle of a checkpoint therefore costs nothing.
4. **Whoever loses the lead begins anew.** The program starts itself again with an empty memory, instead of taking back what it did. There is one way to become a follower, and each start tests it.
5. **A part of the log stays until nobody needs it.** The place up to which events were read counts only once a majority knows it.

**How it was tested.** The rules ran through 60,000 made-up histories with about 648,000 elections: crashes, power cuts that tear files, slow and full disks, broken lines, clocks that run differently, machines that sleep. After each step the simulation checks that nothing confirmed is lost or changed (`core/sim.rs`). Then we removed 18 of the rules one at a time, and each time the tests noticed. `server/tests/cluster.rs` does the same with real servers: it kills, freezes, wipes and removes them under load, and compares all events and the databases afterwards. By hand we also ran three containers with a network for senders and one between the nodes, and pulled the lines of the leader. A leader that senders could still reach, but the other nodes could not, took nothing in, and every confirmed event was there once.

**What the tests found.** The simulation found three mistakes in the rules that no other test had shown: a leader that had already deleted its older parts did not see where the others go on, a witness that led did not hand over after a broken line, and a follower deleted old parts before the newer one was on its own disk. A separate review of the code, by an AI model and not by a person, found twelve more, among them followers that kept the whole log in memory. All are fixed, and most have a test that fails without the fix.

**What it costs.** Confirmed means on two disks instead of one. A network with a long way between the nodes adds that way to each answer. All writing still goes through one node.

**Known limits.**

- A follower that was away for long, or whose log has a gap, copies the database again, but only the pieces that differ.
- Changed pages go out every half second, and up to every two seconds when there are many of them. Without that, a long run sent the pages of the search indexes again and again, and the log was twice as long.
- The log stays until all nodes have what is in it. A witness whose disk is nearly full (`min_free_mb`) forgets older parts sooner. If a server was away at that time and the other one then fails, the cluster waits instead of going on without that data.
- When the leader changes, counting windows are rebuilt from the last hour, as after a restart.
- Lists of weaknesses and threats are fetched by each leader again.
- "This node stood still for ... ms" in the log means that the machine gave the program no time, for example because it was swapping. If that lasts longer than `timeout_ms`, the others choose a new leader.
- The number of nodes that may fail is a matter of counting: a majority has to run and reach each other. The rest takes nothing in, on purpose.

## What replayed attacks showed

In December 2026 we ran 334 of the 435 Linux tests of [Atomic Red Team](https://github.com/redcanaryco/atomic-red-team) (commit a0e3f9b) on a virtual machine: Debian 13, kernel 6.12, the real agent, no internet. Left out were tests for FreeBSD and cloud accounts, those that restart the machine, those that load a rootkit from the internet, and those that need a person. 283 worked. The others need something that was not there. Each test got the alerts between its start and 1.2 seconds after its end, so the count is a little too high or too low where attacks follow each other closely.

| What it showed | What changed |
|---|---|
| Our rules fired for only 70 of 283, 111 with the public Sigma rules | 30 new rules for Linux and two for scans, each with an attack and a harmless look-alike as a test (`server/tests/rules.yml`). Now 170 |
| A new `~/.bash_profile` was seen, but not which program wrote it | The kernel part now also watches the folder in which an important file could appear |
| Start-up files of Python and certificates that everybody trusts were not watched | They are |
| An SSH client that offers several keys looked like somebody guessing passwords | An offered key is no sign-in any more. This was the only false alarm of medium level or higher in ordinary work |
| A download piped into a shell is two programs, not one command line | A rule that needs both, started by the same program within two seconds |
| The way through the network began at an administrator who had nothing to do with it | A step counts from the first alert on the machine that it leads to |

**What still raises no alert**, 113 of 283:

- commands that a shell carries out itself. Since then the agent sees wiped histories and exported settings, and eight rules use this. We tested them with samples and did not run the collection again, so the numbers above are without them
- everyday work: archives, copies with `scp` and `rsync`, changed rights of single files, listing accounts or modules. One of these alone means nothing. Eight different questions within a minute raise a low alert
- stopping an ordinary service

**A folder that does not exist yet** cannot be watched by the kernel part. If somebody makes `~/.config/systemd/user` and puts a service there, the regular comparison finds it within seconds, but may not know the program. If the file is gone again after a second, as in this test, nobody sees it.

**This is no independent measure.** The new rules were written after seeing the attacks. What they find of unknown ones is probably closer to the first number than to the last.

**Tokens.** The machine sent 17,558 events, about 6.6 MB or over 1.5 million tokens. Code made one incident of them, with its programs, timeline and findings, in 0.4 seconds. If a model is asked to explain it, it reads a case file of at most 3,000 tokens.

## What recorded attacks on Windows showed

Here we replayed nothing, but used recordings of others: 474 from the test data of [SigmaHQ](https://github.com/SigmaHQ/sigma) (commit 7e5653f) and 278 from [EVTX-ATTACK-SAMPLES](https://github.com/sbousseaden/EVTX-ATTACK-SAMPLES) (commit 4ceed2f). For the other side we took 1.5 million events of four ordinary machines from [evtx-baseline](https://github.com/NextronSystems/evtx-baseline) (v0.8.5).

**How we kept ourselves honest.** The hash of each file name put it into an open or a closed half. Rules were written while looking at the open half only. The closed half was measured once, when the rules were final, and no rule was changed afterwards.

| Alerts of medium level or higher | SigmaHQ open (235) | SigmaHQ closed (239) | EVTX open (158) | EVTX closed (120) |
|---|---|---|---|---|
| Before | 14% | 17% | 15% | 15% |
| Now | 66% | 45% | 89% | 65% |
| Now, high level only | 40% | 32% | 68% | 48% |
| Now, with `sigma-core+` | 94% | 85% | 91% | 78% |

The gap between open and closed is what writing rules for known examples is worth: not much for the next attack. False alarms fell from 574 to 51 at the same time, because the older rules were tightened too. With `sigma-core+` there were 851, most of them on the domain controller.

**What else came out of it:**

- One rule counts for one step of an attack at most. Before, a noisy rule could make an incident look like a long attack.
- Six rules in `rules/chains.yml` combine things that are too weak to report alone. Three need two steps in a row, such as a sign-in over the network and a new service right after it. Three count, such as one person who signs in to many machines within minutes.
- An account that is well known elsewhere but shows up on a machine for the first time is pointed out in the investigation. Code answers this from stored sightings, no model is asked.

**To measure your own rules**, keep a folder of recordings as JSON lines and run `nabasiem test` over it, before and after a change.

## Reading logs of unknown programs

A parser can ask that one of its own patterns fits (`match.extract: true`), otherwise the line goes on to the next parser. `any-sign-in.yml` comes last and uses this. It takes only lines that name an account, an address and a clear result. On 150,000 lines of an ordinary Linux journal it took none.

Several patterns of a parser can now fill different fields of the same line, and the structured part of RFC 5424 syslog becomes fields as well.

## Keeping incidents small

One NAT address could otherwise join every alert into one incident. Five guards prevent that:

- short windows for weak entities
- a list of shared infrastructure that never links
- internal entities stop linking after 15 peers
- noisy rules cannot join incidents
- an incident stops growing at 60 entities

A blocked merge is recorded as "related", so nothing is hidden. No published study measures how well such guards work, so the limits are starting points to tune.

## Where tokens are saved

1. Only incidents reach a model, never events or single alerts.
2. Only incidents that score at least 40, after the 30-minute wait.
3. The brief is capped and takes evidence from every alert before repeating any. Lines that are alike count once.
4. The same brief is never sent twice.
5. Replies are capped at 800 tokens, and each tenant has a daily budget.
6. An explanation reads about 3,000 tokens and is made once per state of an incident. The two repeated questions reuse what the model server has already read. In our runs that was between half and two thirds of all tokens.
7. What code can do, code does: grouping, links between machines, timelines, precedents, reputation and the plan cost no tokens at all.
8. A question in plain words is translated by code, which knows the usual ways to ask in English. What it did not understand, it says. Then a person can let a model translate the question. Only the question goes out, never an event.
9. Evidence never goes to a model. An examination of megabytes becomes a few observations of one or two lines each, and only these are part of the case file.

### Claude, and why without its library

`triage.mode: claude` uses the Messages API with the same case file, the same form and the same checks as a local model. Names that the server knows become aliases and secrets are removed first. The official library for Rust needs Rust 1.94 and an async runtime. This server has neither, and one kind of request does not justify both, so `analyst.rs` sends it directly.

## Defending against text planted in logs

Attackers can write log fields, so the design assumes the model can be fooled:

- Its reply must match a strict format. Unknown fields reject the whole reply.
- Reasons that cite evidence outside the brief are removed.
- Actions must be on the fixed list and aimed at something in the incident.
- Policy is checked again when a person approves.
- The console shows evidence first and treats all log text as plain text.
- Text that tries to instruct an AI raises its own alert.

This limits the damage. It does not make the product immune to prompt injection.

## Known limits

- The agent looks at files five times a second. If a file that was empty at the last look is filled, copied and emptied before the next, those lines are missed. Lines written between copying and emptying are lost too, by the rotation itself.
- On Windows, short-lived programs and connections can be missed without Windows' own records. File changes do not name the program, and registry changes show up only as new start-up entries. A program that starts and ends between two looks leaves a gap in the tree.
- On Linux, the kernel part needs type information (`/sys/kernel/btf/vmlinux`). It was tried on kernels 4.18 (Red Hat 8) to 7.3. Otherwise the agent looks once a second and says so.
- Evidence is read from the running system. A rootkit in the kernel can hide things from it. The agent compares several sources to notice this, but cannot be sure.
- An examination knows changed programs only if a package manager installed the original. On Windows it does not check signatures of all system files.
- Code that hides in memory of a program with an engine (Java, .NET, browsers) looks like the engine's own work. It is reported only when it holds a whole program or matches a YARA rule.
- Shimcache and amcache show that a program was there, not always that it ran. The page says so.
- The signature proves that a package comes from your server unchanged. It cannot prove that the machine told the truth.
- A block for an address or an isolated machine also ends if someone with root rights removes the rules. The agent puts them back within 20 seconds, unless it was stopped too.
- An account from a directory (Active Directory, LDAP) cannot be switched off by the agent. The step stays with a person.
- Fingerprints are not taken of files over 256 MB. At most 100,000 files are watched below one place and 200,000 in all. System folders come first.
- Weaknesses are found by comparing versions. Whether the weak part is in use, or somebody built the program themselves, is not known. Ratings are missing for SUSE, and for a weakness without an update the page speaks up only when attackers use it.
- An exception hides an alert before it is grouped. If a counting rule builds on it, that one still counts.
- Shared settings are changed in a file on the server, not in the console.
- The overview counts at most 200,000 alerts. Times until a decision are those of closed incidents only, so old open ones do not show there.
- A backup needs as much room as the database for a moment, and copying it takes about as long as reading it. It holds one moment of everything, but not the lists of weaknesses, which are fetched again.
- An engine that lies in a user's folder, such as an editor somebody installed for themselves, gets no benefit of the doubt when it runs code from memory. This can bring false alarms of medium level.
- First sightings go back only as far as the stored data.
- `app-2.log` may be an old copy of `app.log` or a log of its own. The agent decides by when it was created and last written. Windows does not report creation times reliably, so there a log of its own can be read by mistake when `app.log` is rotated.
- Log lines without a time can look alike. If such a file is replaced by one with the same text before the agent's place, the change goes unnoticed.
- Classic syslog messages carry no time zone. The agent supplies its own. For devices that send directly, the server compares the time in a line with its arrival. When five lines over five minutes agree on a zone, their times are read that way. Before that, and again after each start of the server, the first minutes are read as UTC. A burst of lines that were held back changes nothing, because they agree on no zone.
- A chart counts by the time of the event. What arrives later is added, what was deleted since stays counted until the server starts again. It tells 5,000 values of a field apart and counts the rest together.
- Of an encrypted backup, the names and sizes of the files can be seen, and so how much evidence there is and when it changed. The backup writes the database into the data folder first, so it needs that room there for a moment.
- The search of Jira does not know a new ticket at once. If the answer to a new ticket is lost, the server waits two minutes before it believes that there is none.
- A repeated batch is recognised for seven days.
- RSigma is held at 0.21 because newer releases need Rust 1.97. In this version all tenants share one limit on counting state, so a very noisy tenant could push out another's counts.
- Aliases cover names found in the incident's entity fields. Other names inside free text still reach the model.
- After a restart, counting windows are rebuilt from the last hour, up to 400 blocks (400,000 events at most).
- One sender may open at most 300 new alerts a minute with one rule, and 600 with all rules of about the same weight. What goes beyond is counted in one alert that says so. In a made-up storm of 100,000 alerts, 301 alerts and 287 incidents were left, and another tenant's event was stored within 11 seconds.
- A pair rule of Sigma (`temporal`) fires in RSigma 0.21 when only one half has happened, unless it says how many must. The server sets the number itself. It also refuses rules that ask for a field under `naba.` that does not exist, because a counting rule would then throw all events into one pot.
- Of what a shell does by itself, some stays unseen: `unset HISTFILE`, and `history -c` as long as nothing is written. An exported setting shows only with the next program, and not if that one ends before the agent could read it or was running before the agent started. A few removed lines of a history are not noticed. Homes inside containers and below `/home/DOMAIN/` are not watched. The program that wiped a history is named only where the kernel part runs.
- A machine that is cut off finds a server that moved only on Linux, and only if its name server answers over UDP and is named in the settings of the system. Otherwise, and on Windows, `nabasiem-agent undo` at the machine helps.
- If the clock of a machine is wrong right after a restart and runs ahead, a measure with a time limit can end early.
- If a machine gets a new name, the console cannot undo what was done under the old one. Undo it at the machine.
- With `respond`, the folder `respond.dir` may hold no spaces or colons in its name. It keeps 4 MB in reserve, so that a full disk does not stop an undo.
- `**` in the path of a log does not go into linked folders unless `follow_links` is set. The agent names the files it leaves out for that reason.
- The service that blocks again after a restart was tested by its parts, not yet with a real restart.
- `chrono`, the date library, is no longer maintained (RUSTSEC-2026-0543). It has no known flaw, and RSigma needs it too.
- The audit log detects edits, but someone who can rewrite the whole file could rebuild it. Copy the latest hash off the server.
- An incident reviewed while the model was down is not sent again until it changes. Anyone can ask for a new explanation at any time.

## Next, in order

1. **Events in ClickHouse** for larger sites, tested under load. SQLite stays the default. A cluster makes the server safer, but one node still does all the writing.
2. **Replayed attacks on a real Windows machine**, not only recordings, and by somebody who did not write the rules. AI advice stays in shadow mode until this exists.
3. **More reach for the response**: ready connectors for Active Directory and Entra ID, and orders signed by the person who approves.
4. **More from the agent:** live program, connection and registry events on Windows (ETW), macOS, and signed staged updates.
5. **Connectors**: try those that exist on real accounts, then more EDRs.
6. **YARA rules by command.** The collections we looked at mix licences, and one had 2,065 of 5,088 rules without any. So none is offered until there is one that everybody may use. Your own rules work (`dfir.yara_dir`).
