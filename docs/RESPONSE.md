# Response and notifications

How measures are proposed, approved, carried out and undone, and who is told about incidents.

## Response

The **Response** page of an incident holds a plan that code makes from the evidence. It follows the usual order of incident response, and a person decides on each step:

1. **Record evidence.** From a score of 50 on (`auto_evidence_score`), this happens at once and by itself, because programs and connections disappear. It changes nothing on the machine. If something odd shows, the plan advises a deeper look, see [Forensics](FORENSICS.md).
2. **Contain:** stop a program, block an address, cut a machine off from the network, switch off an account.
3. **Clean up:** remove what starts by itself, take files out of use, switch off accounts that the attacker made. Finding and closing the way in is work for a person, and the plan says so.
4. **Recover:** record the state again to see if the machine is clean, undo the measures, watch for 72 hours.
5. **Learn:** what to improve.

An analyst can ask for a step and an approver decides. Steps marked "weigh this" are possible but not advised.

**Allow it on each machine.** An agent does nothing until its own settings name the measure under `respond`, see [agent.example.yml](../agent.example.yml). Nobody can change this from the console. The agent also refuses what would break the machine, whoever approves: stopping system processes, blocking its own server, switching off the last administrator, moving a file that belongs to installed software or that the machine needs to start, or switching off services that keep it reachable. A deleted folder is not made again to put a file back: make it first.

**Beyond the agents** (`reach`). Two ways carry an approved step to systems without an agent. Both are off until you set them up:

- **A block list for firewalls** (`reach.block_list`). An approver can block an address or a name for the whole network. Firewalls and name servers fetch the list from `/lists/addresses` and `/lists/domains` with a token of the role `firewall`, which can read nothing else. pfSense, OPNsense, FortiGate, Palo Alto and Pi-hole can read such lists. The step counts as done only when somebody has fetched the list, and the block ends after seven days. Private addresses, everything under `policy.protected` and the name servers that everybody uses never get on it. List your own public addresses there.
- **Signed calls to your own automation** (`reach.hooks`), such as n8n, Shuffle, Tines or a script. It can then switch off an account in Active Directory or Entra ID, or cut off a machine at the switch. An undo is a second call. If nobody answers, the call is repeated with the same `id`.

Check each call before you act on it. The signature covers the time and the body exactly as they came:

```python
import hashlib, hmac, time

def is_real(key: str, headers, body: bytes) -> bool:
    sent = headers["x-nabasiem-time"]
    want = "sha256=" + hmac.new(key.encode(), sent.encode() + b"." + body, hashlib.sha256).hexdigest()
    return hmac.compare_digest(want, headers["x-nabasiem-signature"]) and abs(time.time() - int(sent)) < 300
```

The body is JSON with `id`, `action`, `undo`, `target` (`kind` and `value`), `incident`, `approved_by` and `until`. Answer with a status of 200 to 299 when it is done, and with another one below 500 when it cannot be done. **Never put a value into a command line for a shell.** Names of accounts and machines come from logs, and an attacker can choose them.

**Undo works without the server.** `nabasiem-agent measures` shows what is in force on a machine, and `nabasiem-agent undo all` ends it. Measures survive a restart. A blocked address is free again after seven days.

**A machine that is cut off stays cut off.** On Linux the rules are back before the network comes up after a restart. If your server moves to a new address meanwhile, the machine looks its name up again and lets only the server through that proves itself with its certificate. On Windows such a machine has to be freed by hand. A measure that can no longer be undone, for example because the account was deleted, leaves the list with `nabasiem-agent forget <number>`. The console then shows it as ended but not undone.

## Notifications

Set `notify.url` to an incoming webhook of Slack, Mattermost, Teams or Discord. You then get a message for serious incidents, for measures that wait for approval, for agents and senders that went quiet, and when the server itself has a problem. Messages name no machines or accounts unless you set `notify.names`.

More places go under `notify.also`: e-mail, PagerDuty, Jira, TheHive and further webhooks. Each can have its own `min_score`, so a call at night needs more than a ticket. Closing an incident ends the call at PagerDuty. If a place does not answer, only that one is tried again. Try all of them with `nabasiem notify-test`. They were tested against stand-ins built from the public documentation, **not yet against the real services**.

Without it, nobody hears of an incident until they open the console.
