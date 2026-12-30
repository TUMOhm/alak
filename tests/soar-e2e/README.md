# Blocking test with a real firewall

Runs the whole chain in Docker, with nothing simulated between the attack and the packet that is dropped:

```text
internet machine -> MikroTik CHR (virtual machine) -> server with sshd
                          ^                               | syslog
                          | HTTPS                         v
                    n8n + shipped example <- HTTPS - TUM-OpenSIEM
```

The attacks are wrong passwords typed into the server's own `sshd`. The checks are new and open TCP connections through the firewall.

| Checked | How |
| :--- | :--- |
| Automatic block and its end | one attacker, then twenty at once; an open connection is cut; a customer keeps working |
| What is never blocked | never-block list, private addresses, above the hourly limit, trial mode |
| A person decides | approve, reject, lift by hand; refused without the permission or a sign-in |
| Orders and reports | unsigned, wrongly signed and old messages are refused by n8n and the appliance |
| Breakdowns | the appliance restarts during a block, n8n is down, the firewall does not answer |
| `revoke-sessions` | the signed-in user is thrown out of the server |
| The record | ledger intact, every entry in ClickHouse |

`.github/workflows/soar-e2e.yml` runs it. `setup.sh` changes the machine's bridge settings and starts a virtual machine as root, so use a machine that you can throw away. All names, passwords and addresses are made up; the networks have no way out.

## Other destinations

`channels.py` sends real alerts to the other places that TUM-OpenSIEM can write to, and reads them back there. It needs no firewall.

| Destination | Receiver |
| :--- | :--- |
| Signed webhook | n8n |
| Email | Postfix and Dovecot |
| Slack | Mattermost, which takes the same messages |
| Discord, Teams | a stand-in that follows the vendor's documentation |
| `isolate-host` | the Linux agent on a machine that is really cut off; the EDR that does it is a stand-in |

It also covers filters, repeated tries, wrong certificates and receivers that are down.

Not covered: the real Slack, Discord and Teams clouds, OPNsense, physical devices, IPv6.
