# Command reference

All commands of the server and the agent.

| Command | What it does |
|---|---|
| `init` | Creates the database and the first tokens |
| `serve` | Runs the server |
| `token add <tenant> <name> <role> [days]` | Adds a token. Roles: `agent` (one machine), `ingest` (log senders), `monitor` (`/metrics` only), `firewall` (block lists only), `analyst`, `approver` |
| `token renew <tenant> <name> [days]` | Gives a new token for the same name. The old one ends |
| `token list` | Shows who has access, when it was last used and when it ends |
| `token revoke <tenant> <name>` | Ends a token within 10 seconds |
| `token no-factor <tenant> <name>` | Removes the second factor of somebody who lost the phone |
| `join-key <tenant> [hours] [machines]` | Makes a key with which new machines get their own tokens. `join-key <tenant> end` ends all of them |
| `backup [folder]`, `backup check <backup>` | Copies all data while the server runs, and checks a copy |
| `backup-key <file>` | Makes a key that encrypts backups |
| `restore <backup>` | Brings a backup back into an empty data folder |
| `source <name>` | Tries a cloud service from the settings. Stores nothing |
| `lists <folder> <system> ...` | Fetches lists of weaknesses for a server without internet |
| `audit` | Checks that the audit log has not been altered |
| `audit show [words]` | Prints its newest entries, such as failed sign-ins and refused requests |
| `notify-test` | Sends a test message to every place under `notify` |
| `check` | Checks the settings, rules and parsers, and tries the AI model if there is one |
| `test <file>` | Shows how each line is understood and which rules it triggers |
| `test past <hours> [tenant] [--each]` | Runs the rules in use now over your stored events. Changes nothing |
| `rules` | Shows collections of public rules and which are in use |
| `rules add <pack> [version or file]`, `rules remove <pack>` | Fetches a collection and uses it, or does without it |
| `rules from-wazuh <folder> [--level N]` | Turns rules written for Wazuh 4 into rules for this program |
| `verify <package> [key]` | Checks that an exported package was not changed |
| `key` | Prints the key that packages of this server are signed with |
| `cluster key`, `start`, `status`, `hand-over`, `remove`, `add`, `alone` | Runs several servers as one, see [High availability](CLUSTER.md) |
| `import <folder> <tenant> [incident]` | Takes in what `nabasiem-agent examine` collected |
| `bench [events or file]` | Measures speed on your machine, with made-up events or your own logs |

| Agent command | What it does |
|---|---|
| `check` | Shows what would be read and watched, and tests the connection. Changes nothing |
| `join <server> <key> [--ca FILE] [--managed]` | Gets a token for this machine and writes the settings if there are none |
| `install`, `uninstall` | Sets up or removes the service |
| `measures` | Shows what was done to this machine and is still in force |
| `undo <number or all>` | Ends a measure, also without the server |
| `forget <number>` | Takes a measure off that list that cannot be undone any more. Undoes nothing |
| `wall` | Linux: blocks again what was blocked before a restart. A service does this by itself |
| `examine <folder> [--days N] [--yara FILE]` | Looks for traces of an attack and writes them into a new folder, without a server |
| `audit on` | Windows only: lets Windows record every program that starts |

Run the tests with `cargo test`.
