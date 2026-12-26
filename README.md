# NabaSIEM

[![Licence: Apache 2.0](https://img.shields.io/badge/licence-Apache_2.0-blue.svg)](LICENSE)
[![Rust 1.90+](https://img.shields.io/badge/rust-1.90%2B-orange.svg)](https://www.rust-lang.org)
![Agent: Linux and Windows](https://img.shields.io/badge/agent-Linux_%7C_Windows-informational.svg)
![Status: early version](https://img.shields.io/badge/status-early_version-yellow.svg)

**A lightweight, open source SIEM with its own endpoint agent for Linux and Windows.**

NabaSIEM collects logs from machines, firewalls and cloud services, detects attacks with Sigma rules, groups related alerts into incidents, and proposes a response that a person approves. It runs as a single program with an embedded database. AI is optional: detection, investigation and response planning work without it.

> [!WARNING]
> NabaSIEM is an early version and not ready for production. It has had no outside security review. Read the [known limitations](docs/LIMITATIONS.md) before you rely on it.

![An incident in the console: the findings, the path of the attack, and two measures that wait for approval](docs/images/incident.png)

## Features

- **Log collection.** Receives events over HTTP and syslog (plain or TLS), and fetches logs from cloud services. 74 parsers cover operating systems, firewalls, web servers, identity providers and cloud platforms.
- **Detection.** 346 rules are included, 46 of which count or combine events. Public Sigma collections can be added with one command, and Wazuh 4 rules can be converted.
- **Endpoint agent.** Watches programs, connections, important files, accounts and installed software. On Linux it uses eBPF where the kernel supports it.
- **Investigation.** Shows findings in plain words, process trees, a timeline, and the path an attacker took from machine to machine. Each finding links to its events.
- **Approved response.** Blocks addresses, isolates machines, stops programs and disables accounts, but only after a person approves. What the agent did can be undone on the machine itself, even without the server. Only a stopped program stays stopped.
- **Forensics.** Examines machines for traces of the past and exports signed evidence packages. The module can be left out.
- **Exposure checks.** Finds known vulnerabilities in installed packages, and checks 77 security settings.
- **High availability.** Three servers, or two and a witness, hold the same data. If one fails, another takes over within seconds.
- **Optional AI.** A model on your own network, or Claude, can explain incidents. It sees aliases instead of the names that the server knows, and it cannot carry out anything.

## How it works

```mermaid
flowchart LR
    A[Agents, syslog,<br>HTTP, cloud logs] --> B[Durable log<br>on disk]
    B --> C[Parse and store]
    C --> D[Detect<br>Sigma rules]
    D --> E[Group and rank<br>incidents]
    E --> F[Investigate<br>and plan]
    F --> G{Person<br>approves?}
    G -- yes --> H[Agent or firewall<br>carries it out]
    G -- no --> I[Nothing happens]
```

A sender gets its confirmation only after the event is safely on disk. [Architecture](docs/ARCHITECTURE.md) explains the design and the reasons behind it.

## Quick start

You need Rust 1.90 or newer and a C compiler. On Linux you also need `clang`, and on some platforms CMake.

1. Clone this repository, then build and start the demo in its folder:

   ```bash
   cargo build --release
   ./target/release/nabasiem init  --config samples/demo.yml   # Prints three tokens, once
   ./target/release/nabasiem serve --config samples/demo.yml
   ```

2. In a second terminal, send a made-up attack:

   ```bash
   TOKEN=<the ingest token> samples/send-demo.sh
   ```

3. Open <http://127.0.0.1:7443> and sign in with the **approver** token. The incident is reviewed after about five seconds.

## Installation

**Server.** Build deb and rpm packages with [packaging/build.sh](packaging/build.sh), use the [systemd service](packaging/nabasiem.service), or run it in a [container](packaging/Dockerfile). Start from the example settings in [nabasiem.example.yml](nabasiem.example.yml) and follow the [deployment guide](docs/DEPLOYMENT.md).

**Agent.** Create a join key on the **Agents** page of the console. Then run this on each machine, as root or administrator:

```bash
nabasiem-agent join https://siem.example.com:7443 - --managed   # Paste the key when asked
nabasiem-agent check                                            # Changes nothing
nabasiem-agent install
```

An agent only collects at first. It carries out a measure only if its own settings list that measure under `respond`, see [agent.example.yml](agent.example.yml). The [agent guide](docs/AGENT.md) covers Windows, groups of machines and supported systems.

## Documentation

| Guide | Contents |
|---|---|
| [Deployment](docs/DEPLOYMENT.md) | From the demo to a real installation: TLS, sign-in, backups, monitoring |
| [Endpoint agent](docs/AGENT.md) | Installing and managing agents, tested systems, behaviour when something fails |
| [Log sources and rules](docs/LOG_SOURCES.md) | Sending logs, supported products, adding parsers and rules |
| [Investigation](docs/INVESTIGATION.md) | Incidents, search, charts, exceptions, vulnerabilities, threat lists |
| [Response and notifications](docs/RESPONSE.md) | Approvals, undo, firewalls, automation, e-mail, chat and tickets |
| [Forensics](docs/FORENSICS.md) | Examining machines, signed evidence packages, leaving the module out |
| [High availability](docs/CLUSTER.md) | Running several servers with failover |
| [AI models](docs/AI_MODELS.md) | Local models and Claude, and what leaves your network |
| [Command reference](docs/COMMANDS.md) | All commands of the server and the agent |
| [Detection coverage and performance](docs/EVALUATION.md) | Measurements, and how far to trust them |
| [Architecture](docs/ARCHITECTURE.md) | How it is built, why, and what comes next |
| [Known limitations](docs/LIMITATIONS.md) | What is missing or not yet proven |

## Project status

Measured on one laptop. Methods and caveats are in [Detection coverage and performance](docs/EVALUATION.md).

| | Result |
|---|---|
| Throughput | 36,700 short events per second over HTTP, with 3,168 rules loaded |
| Server memory | At most 131 MB with the included rules, 346 MB with a large public collection |
| Windows attack recordings, not used while writing the rules | 45% and 65% raised an alert of medium level or higher, in two public collections |
| Failover after the leading server dies | 0.4 to 1.4 seconds |

The main gaps are an outside security review, tests against real attackers, and tests of the cluster on separate machines. The planned work is listed under [Next, in order](docs/ARCHITECTURE.md#next-in-order).

## Contributing

Bug reports, parsers, detection rules and code are welcome. For larger changes, please open an issue first.

Before you send a pull request, run the linter and the tests. The [test workflow](.github/workflows/test.yml) repeats them on Linux and Windows:

```bash
cargo clippy --locked --workspace --all-targets
cargo test --locked
```

- **Parsers** are YAML files in [parsers/](parsers/), and **rules** are Sigma files in [rules/](rules/). `nabasiem test <file>` shows how your own log lines are read and which rules they trigger.
- Remove names, addresses and secrets from log lines before you share them.
- Do not copy rules or code under licences that do not fit Apache 2.0, such as the GPL.

## Security

Please report vulnerabilities privately, as described in [SECURITY.md](SECURITY.md), and not in a public issue. That file also says what is protected, what is not, and what to check before you go live.

## Licence

NabaSIEM is released under the [Apache License 2.0](LICENSE), including its rules and parsers. The only exception is the small part of the agent that runs inside the Linux kernel, which may be used under the MIT licence or the GPL 2.0, see [NOTICE](NOTICE).

Rules from SigmaHQ are not included. If you add them, their licence (DRL 1.1) requires that the author stays visible on every alert, which the console takes care of.
