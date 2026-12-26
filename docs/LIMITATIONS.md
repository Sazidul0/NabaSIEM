# Known limitations

What does not exist yet, and what exists but was never proven. Read this before you rely on the project.

- **Not tried with real attackers.** The attacks in our tests are harmless copies of known methods, on one Linux machine and not on Windows. See [Detection coverage](EVALUATION.md#detection-coverage). How much it misses in the wild is unknown.
- **No outside security review.** Our own review in December 2026 found and fixed serious flaws, see [SECURITY.md](../SECURITY.md). There may be more.
- **The latest agent for Windows ran only in Wine**, where its tests pass, but not on a real Windows. Its protections were rewritten, and the checks of settings added, after the last test on a real machine. Three tests cannot work in Wine, among them stopping a program with everything it started.
- **Services of others were never tried for real**, only against stand-ins: cloud logs, company sign-in, e-mail and ticket systems, reputation services and Claude.
- **Fewer checks than older products.** Wazuh brings the CIS benchmarks. We may not, because they are under copyright. For more rules, add a collection with `rules add`.
- **Not tried on Red Hat Enterprise Linux itself**, only on AlmaLinux, nor on Windows 10, 11 or a domain controller.
- There is no ready connector to Microsoft 365, Active Directory or a certain firewall. The block list and the signed calls reach them, but the automation behind a call is yours to build. Neither was tried with a real firewall yet.
- Forensics copies the memory of single programs, not all memory, and no disks. On Windows it does not read the record of network use per program (SRUM).
- Packages for handing on can hold up to 4 GB.
- On Windows the agent does not know which program changed a file, and does not see registry changes as they happen, only new entries that make a program start.
- A change to a command history is noticed only on Linux, and only in the home folders of the machine itself, not in those of containers or in `/home/DOMAIN/`.
- There is no agent for macOS.
- There is no network sensor, but Suricata alerts can be imported.
- **The cluster is new.** It was tested with killed, frozen and wiped servers, with containers whose network lines were pulled, and with 60,000 made-up histories of failures. All of that ran on one machine. It has not run on separate machines, through real power cuts or over months. It makes the server safer, not faster: one node still does all the writing. ClickHouse is planned for larger sites.
- Logs are not encrypted on disk. Use an encrypted volume. Backups can be encrypted.
- Agents do not update themselves. The console marks old ones, and your package manager brings the new version.
- From other EDRs, only alerts of Microsoft Defender, CrowdStrike, SentinelOne, Sophos Central, ESET and Symantec are read. The server does not fetch those of the last four, nor the logs of Google Workspace. Something has to send them.
- **Rules do not see everything.** On Windows, our own rules miss about half of the single techniques that we had not looked at, see [Detection coverage](EVALUATION.md#detection-coverage). An investigation says which programs and accounts are new on a machine, but that alone raises no alert. Slow, regular calls to an attacker's server are not recognised as such.
- If TheHive takes a message but its answer is lost, the same alert can be made twice. For Jira the server looks for the ticket first.
- AI was tried on four incidents with one small model, and never with Claude itself. That is too little to state an accuracy.
