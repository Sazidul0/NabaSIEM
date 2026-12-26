# Investigation

What the server finds out about your machines by itself, and how to work on incidents in the console.

## Weaknesses, settings and threat intelligence

**Weaknesses.** The server compares the software on your machines with public lists of known weaknesses, and names the version that repairs each one. What attackers already use comes first and raises an alert. Covered are Ubuntu, Debian, Red Hat, AlmaLinux, Rocky, SUSE, openSUSE, Alpine and Windows itself. Not covered are other Windows programs, other distributions, and packages of languages such as npm or pip. For a server without internet, `nabasiem lists` fills a folder that you carry over.

**Settings.** 77 checks (45 for Linux, 32 for Windows) look at sign-in, SSH, firewall, logging, updates and the rights of important files. Each says what to change and why, and to which parts of common standards it is related. They are our own checks and not the CIS benchmarks, so passing them is no proof of compliance. An own check is a few lines of YAML.

**Reputation.** Under `reputation` you can name services that are asked about the files and addresses of an incident: VirusTotal, AbuseIPDB, your own MISP, and CIRCL hashlookup for files that are known to be harmless. Only fingerprints and public addresses leave, never names. Answers are kept for a week, and the limits of free accounts are built in. **The free key of VirusTotal is not for business use.**

**Threat lists.** Name lists of addresses, domains and files under `threats`. Whatever meets one of them raises an alert, also when it happened before the list knew: stored events of the last 30 days are compared again.

## Working on an incident

Open an incident and the console answers the usual first questions from the stored logs, without AI:

- **What happened:** findings in plain words, each with a link to its events
- **Programs:** the tree of what started what
- **Timeline:** alerts, programs, connections, files, sign-ins and changes in one list
- **Seen before:** when and where each program, file, address and account first appeared
- **What this cannot tell:** which logs were missing

The same view exists for any single event. **Download the report** gives a file to hand on. **Machines** shows what is installed, open and set to start on each one.

**Search** looks through every field of every stored line:

| Query | Finds |
|---|---|
| `failed password` | Lines with both words |
| `user:mia -host:web01` | That account, except on that machine |
| `ip:10.0.0.0/8 DestinationPort:>1024` | Networks and number ranges, in any field of the original log |
| `cmdline:*curl*` | Part of a value |
| `(process:*bash OR process:*sh) "exact words"` | Alternatives and exact phrases |

**Ask in plain words.** The search field also takes questions, such as *failed sign-ins of mia on web01 last night*. Code translates times, machines, accounts, addresses and kinds of events, and shows the search it made. Only what it does not understand can go to a model, if you use one and press the button for it.

**From machine to machine.** When somebody went from one machine to the next, the incident shows the way: who signed in from where, which program gave orders to which machine, and what started there. Other incidents on the way are named.

**What was decided before.** An incident that looks like earlier ones says so, with what people decided then. After two that were closed as harmless, no model is asked again (`same_before`), but the incident stays open for a person.

**Work together.** Take an incident or give it to someone, and write notes that stay with it, also in the report. **Overview** shows incidents and events per day, which steps of an attack were seen and which your rules look for, how long decisions take, and which rules raise the most alerts for nothing.

**Charts.** Any search can be counted instead of listed: over time, or by the most common values of a field, such as the accounts with the most failed sign-ins. Press **Count this in a chart** below a search, also one that you asked for in plain words. Everybody in your team sees the same charts. Each stored block of events is read once for a chart, and later only what is new.

**Leave out what is known.** If an alert is harmless, an approver can make an exception on the evidence page: for this rule, and only for a machine, account, address, program or the like. It needs a reason, ends by itself after at most a year, and says before you make it what it would have hidden. The events are still stored, and hidden alerts are counted.
