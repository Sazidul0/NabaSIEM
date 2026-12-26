# High availability

How to run several servers with the same data, so that monitoring goes on when one of them fails.

One server is enough for most companies, and it is the simplest. If the monitoring must go on when a machine fails, run a cluster: several servers with the same data. One of them leads and does the work. The others hold a copy that is usually less than a second old (up to about two seconds under heavy load), and one of them takes over by itself.

| Nodes | May fail at the same time |
|---|---|
| Two servers and a witness | 1 |
| Three servers | 1 |
| Five servers | 2 |

A **witness** votes and keeps the newest events, but has no database. A small machine is enough. Two servers without a witness are worse than one: if either fails, both stop. Put the nodes into different racks or rooms, each with a disk of its own.

**Begin.** Install the program with the same rules, parsers and settings on each machine. Then:

1. Run `nabasiem cluster key` on each machine. It prints the public key of that machine.
2. Name all nodes in the settings, with the same list on each machine:

```yaml
cluster:
  listen: 0.0.0.0:7444
  nodes:
    - { name: siem1, address: "siem1.example.com:7444", key: 5f1c... }
    - { name: siem2, address: "siem2.example.com:7444", key: a02b... }
    - { name: small, address: "small.example.com:7444", key: 77de..., witness: true }
```

3. On the one server that has your data, or a new one after `nabasiem init`: stop it, run `nabasiem cluster start` as the account of the server, and start it again.
4. Start the others with an empty data folder. They copy the database and come in by themselves.
5. `nabasiem cluster status` shows who leads, how far each one is, and how many may fail now.

Only the nodes need to reach port 7444. Close it for everybody else.

**Send to any node.** Each one takes logs, syslog and people, and passes on what only the leader can do. For agents and people, give one DNS name the addresses of all servers, and use a certificate for that name on each of them. The agent tries the next address when one does not answer. A load balancer works as well (`/healthz` says whether the cluster works). Syslog devices that know only one address need a load balancer or a shared address.

**What you notice when a server fails**, measured with three servers on one machine and the usual `timeout_ms: 2000`, for somebody who sends to one of the other two:

| What happens | Longest pause |
|---|---|
| You work on the leader (`cluster hand-over`, or stopping the service) | 0.2 seconds |
| The program of the leader dies | 0.4 to 1.4 seconds |
| The leader hangs or its network is gone | 2.6 to 3.8 seconds |

What was confirmed to a sender before is on a majority of the nodes, so it is not lost, and nothing is stored twice. Senders see a pause and no error. Agents that wait for orders at that moment ask again within seconds: 4,000 at one node were all back 4 seconds after the leader was killed.

**Day by day.**

- Updates: one node after the other, the leader last. Run `nabasiem cluster hand-over` there first.
- A node with a new, empty disk only has to be started. Keep `cluster/node.key` from its data folder, or put its new key into the settings of all.
- `cluster remove <node>` shuts a node out, for example when it was stolen. `cluster add` lets it in again.
- If most of the nodes are lost for good, `cluster alone` makes a single server of one that is left. It says first what may be missing.
- Rules, parsers and settings are not copied between the nodes. The server warns when the rules or parsers of a node differ.
- **A cluster is no backup.** What somebody deletes is deleted everywhere. Set `backup.dir` on each server. The one that leads makes the backups.
