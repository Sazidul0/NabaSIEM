# Detection coverage and performance

What we measured, how, and how far the numbers can be trusted.

## Detection coverage

No product has a rule for everything, and neither do we. So we measured it, on Windows with recordings and on Linux with replayed attacks.

### Windows

The recordings of attacks come from the test data of [SigmaHQ](https://github.com/SigmaHQ/sigma) and from [EVTX-ATTACK-SAMPLES](https://github.com/sbousseaden/EVTX-ATTACK-SAMPLES). We split them by chance into two halves, wrote rules while looking at one half only, and measured the other half once, at the end. The table shows that unseen half: how many recordings raised an alert of medium level or higher. The last column counts all alerts in 1.5 million events of [ordinary Windows machines](https://github.com/NextronSystems/evtx-baseline).

| Rules | SigmaHQ (239) | EVTX-ATTACK-SAMPLES (120) | False alarms, any level (medium or higher) |
|---|---|---|---|
| Ours before | 17% | 15% | 574 |
| **Ours now** | **45%** | **65%** | **51 (19)** |
| Ours now, with the public collection `sigma-core+` | 85% | 78% | 851 (819) |

- On the half that we did look at, our rules reach 66% and 89%. That is the number to distrust.
- The public collection was made with the SigmaHQ recordings, so its 85% there is flattering. The other set is the fairer comparison.
- For companies with somebody who can sort out noisy rules, we recommend to add the collection. It needs about 215 MB more memory.
- A recording is often a single event. In a real attack several steps have to go unnoticed, not one.

**Compatible with Sigma.** The public Sigma collection is not bundled, but works: of 447 attacks recorded by that project with a rule in its main set, all 447 are detected.

### Linux

We ran 334 attacks of the public [Atomic Red Team](https://github.com/redcanaryco/atomic-red-team) collection on a Debian 13 machine that had the agent and no internet. 283 of them worked. A rule fired for:

| Rules | Any level | Medium or higher |
|---|---|---|
| Ours before this test | 70 (25%) | 64 (23%) |
| Ours before, with 2,700 public rules of Sigma | 111 (39%) | 110 (39%) |
| Ours now | 170 (60%) | 121 (43%) |

**Read the last line with care.** We wrote the new rules after seeing these attacks, so it says how much of this collection is covered now, not how much of the unknown. The first line is the fairer guess for things we have not seen. Many attacks without an alert are everyday commands, such as making an archive or listing accounts, where an alert each time would only be noise. Everything is stored and searchable either way.

The 17,558 events of this machine became 222 alerts and one incident. Its investigation took less than half a second and no tokens. The same work of an administrator without an attack, 11 seconds of ordinary commands, raised two kinds of alert: a new scheduled job (medium, and right) and many questions about the machine in a short time (low). [More about this test](ARCHITECTURE.md#what-replayed-attacks-showed).

## Performance

Measured on a laptop (Intel i5-1135G7, 4 worker threads, other programs running, disk nearly full) with 3,168 public Sigma rules loaded:

| Load | Events per second |
|---|---|
| Mixed short lines, about 220 bytes, sent over HTTP | 36,700 |
| Full-size Windows events, about 1,650 bytes, sent over HTTP | 14,700 |
| One million mixed events in a row (`bench`) | 16,000 to 28,100, depending on the disk. At worst 10,800, on a disk that was 96% full |
| The same without a disk (250,000 events in memory, bundled rules only) | 51,000 to 56,500 |
| The same with the public collection, 3,078 rules | 34,600 to 38,500 |
| 30,000 attempts from one address, each with another name or port (bundled rules only) | 5,400 for names, 8,400 for ports |
| Alert storm: 6 in 10 events raise an alert (`bench`) | about 5,000 |

Memory peaked at 346 MB with the public collection, and at 131 MB with only the bundled rules. Stored events, indexes included, took 140 bytes for a short line and 230 bytes for a full-size Windows event. These are made-up events, so measure your own with `nabasiem bench my-logs.txt`.

**Search:** over one million stored lines (230 MB on disk), a rare or absent word took 12 to 15 ms, and a phrase on one machine 115 ms. Common words such as `host:web007 user:user42`, or part of a word in one field, took 240 to 380 ms.

**Agent, logs only:** following 100 files and the journal took 9 MB of memory and 0.3% of one core. Catching up on a million lines (105 MB) took 8.4 and 13.5 seconds in two runs until all were stored, with 0.8 seconds of agent CPU time and at most 16 MB of memory.

**Cluster:** three servers with their data in memory, on the same laptop, compared with one server under the same load (short lines sent over HTTP):

| | One server | Cluster | Sent to followers |
|---|---|---|---|
| 300,000 events | 38,900 to 39,500 per second | 37,100 to 37,600 | 37,200 to 37,400 |
| 2,000,000 events without a pause | 28,400 to 28,500 per second | 25,500 to 25,800 | 25,600 |

The leader needed 13% more processor time than a single server in the short run and 24% more in the long one. Each follower needed 5 to 9% of what the leader needs, and 140 to 195 MB of memory. 4,000 agents that wait for orders at a follower take 120 MB there, and one line to the leader. A quiet cluster writes nothing. On real disks each batch has to be on two of them before the sender hears of it, so the slower one of the two fastest disks counts.

**Static build:** with 32 bundled rules, 27,200 events per second through all steps, against 17,600 for the normal build in the same test. The load on the machine differed, so take it as "not slower".

**Agent, everything switched on:** 37 MB of memory and 1.3% of one core at rest. Starting a program took 6% longer. This was measured in a slow, emulated machine, so expect less on real hardware.
