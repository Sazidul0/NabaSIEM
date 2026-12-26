# Forensics

How machines are examined for traces of an attack, how evidence is handed on, and how to leave the module out.

Full copies of memory and disks are large, slow and mostly irrelevant. So the agent looks for traces on the machine itself and sends only those: in our tests less than 0.5 MB. The response plan suggests a step when the one before found something, and you can start any of them at any time.

| Step | What it does | Who starts it |
|---|---|---|
| **Record the state** (`collect_evidence`) | Programs, connections, sign-ins, kernel modules, temporary files, what starts by itself, accounts, command history and more. Takes seconds | By itself from a score of 50 on (`auto_evidence_score`), or an analyst |
| **Examine in depth** (`examine_host`) | Looks for traces of the past and for what hides, see below. Takes seconds to a few minutes at the lowest priority | An analyst, or by itself from `examine_score` on |
| **Copy a file** (`collect_file`) | The server describes the program inside without running it | An approver |
| **Copy the memory of one program** (`collect_memory`) | Never from programs that hold passwords, such as `lsass.exe` or `ssh-agent` | An approver |

**An examination finds**

- code in memory that comes from no file, and programs whose code was changed while they run
- system programs that differ from what their package installed, or that no package brought (dpkg, rpm, apk)
- open files that were deleted, programs that read network traffic directly, small programs inside the kernel and who holds them
- on Windows: programs that ran, also deleted ones, from four sources (prefetch, shimcache, amcache and UserAssist), deleted and renamed files from the disk's own journal, downloads and where they came from, remote desktop targets, and files with a false date
- **attacks from before you installed this.** Old logs on the machine run through today's rules, up to 30 days back
- matches for your own YARA rules, on disk and in memory (`dfir.yara_dir`)

The **Forensics** page shows what stands out first, and every row on request. The **timeline** joins live events, old logs, traces and measures, and exports to CSV or [Timesketch](https://timesketch.org).

**Hand it on.** *Download the package* gives one zip file with the report, timeline, original records, evidence and the list of who touched it. It is signed. Anyone can check it without your server:

```bash
nabasiem key                               # on your server. Pass it on another way than the package
nabasiem verify incident-7.zip <that key>
```

**A machine without the agent, or without a network:** copy the agent to a stick and run `nabasiem-agent examine <folder>` as root or administrator. Later, `nabasiem import <folder> <tenant>` on the server makes an incident of it, with a plan.

## Leave it out

| Where | How | Effect |
|---|---|---|
| Server settings | `dfir: { enabled: false }` | No agent is asked for evidence. Detection, investigation and response stay |
| One machine | Leave the four measures out of `respond` | That machine never hands anything out |
| The programs | `cargo build --release --no-default-features` | The code is not there at all |

YARA is a separate choice and off by default: `cargo build --release -p nabasiem-agent --features yara`. Sizes of the Linux programs:

| | Without the module | With it | With YARA, too |
|---|---|---|---|
| Agent | 9.3 MB | 9.9 MB | 12.4 MB |
| Server | 22.8 MB | 23.8 MB | |

## How well it was tried

We laid harmless traces on machines: a program that exists only in memory, foreign code inside another program, an altered and an added system program, false dates, a deleted attack tool, a password attack in old logs.

| System | Result |
|---|---|
| AlmaLinux 9.9 with SELinux on, installed as a service | All traces found. The agent used 69 MB of memory at most |
| Windows Server 2022, installed as a service | All traces found in 11 to 21 seconds, with 38 MB at most, on a slow emulated machine |
| Alpine, openSUSE Leap 15.6, CentOS 7, Debian 13 | In containers: altered and added programs found |
| An ordinary workstation with 15,600 old log lines | 13 seconds, 226 KB, no serious false alarm |

These traces were our own, so they do not show how much a careful intruder could hide. The readers for amcache and UserAssist were tried only on data we made ourselves, because the test machine had none.

**This is triage, not a full image.** It shows what happened in most cases, but it does not copy a whole disk or all memory. If a case may go to court, have a specialist take a full image as well, before cleaning up.
