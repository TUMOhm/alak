# Kernel Sensor on the Linux Agent (off by default)

- **Code References:** `Tum.Siem.Agent/Services/KernelSensor.cs`, `Tum.Siem.Agent/Services/KernelTypes.cs`, `Tum.Siem.Agent/Services/SecretFileWatcher.cs`, `Tum.Siem.Agent/Security/CommandLineMasker.cs`, `Tum.Log/Infrastructure/Ebpf/KernelProbeHost.cs`
- **Tests:** `tests/Tum.Log.Tests/KernelSensorTests.cs`, `tests/Tum.Log.Tests/KernelProbeTests.cs`

The agent reports the steps of a break-in as they happen: a program starts, a program connects out, a program opens a credential file. It sends them at once, not with the next round of logs. The server then raises an alert when a web server starts a shell (rule `web_proc_shell_spawn`), and when a service's shell reads a secret and connects to the internet ([process lineage](DETECTION_ENGINE.md)).

The sensor only reports. It never stops a program and never cuts off a computer.

## Turn it on

1. Run the agent as root, as its installer sets it up.
2. Install `bpftrace` 0.14 or later with the system's package manager. The agent does not install it. Ubuntu 22.04 and 24.04 and Debian 12 and 13 have a new enough one. Debian 11 and Ubuntu 20.04 do not: there the agent reports that it cannot see program starts and connections.
3. Set `"enableKernelSensor": true` in the agent's configuration, or `ALAK_ENABLE_KERNEL_SENSOR=true`, and restart the agent.

| Setting | Default | Meaning |
| :--- | :--- | :--- |
| `enableKernelSensor` | `false` | Turn the sensor on. |
| `kernelSensorMaxEventsPerSecond` | `200` | Drop events beyond this many per second (1 to 10000). The server gets an `AGENT.KERNEL_EVENTS_LOST` event with the count. |
| `decoyFiles` | none | Full paths of decoy files, see below. Environment: `ALAK_DECOY_FILES`, separated by commas. |

**Ubuntu 22.04:** its `bpftrace` 0.14 cannot run the sensor's usual script, so the agent gives versions before 0.17 another form of it, with the places of the fields from the kernel's own description (`/sys/kernel/btf/vmlinux`). The events and their limits are the same. Tested with 0.14; 0.15 and 0.16 get the same form but were not tested. Kernel headers are not needed. If the agent still reports that `linux/types.h` is not found, install the package `linux-libc-dev`.

Without `bpftrace` the agent works as before. It writes to its log that it cannot see program starts and connections, still watches credential files, and tries again every five minutes.

## What it sends

| Event | Sigma log source | Fields |
| :--- | :--- | :--- |
| `PROCESS.START` | `linux`, `process_creation` | `Image`, `ParentImage`, `CommandLine`, `User`, `ProcessId`, `ParentProcessId` |
| `NET.CONNECT` | `linux`, `network_connection` | `Image`, `ProcessId`, `DestinationIp`, `DestinationPort` |
| `FILE.OPEN` | `linux`, `file_access` | `Image`, `ProcessId`, `TargetFilename` |
| `FILE.DECOY.OPEN` | `linux`, `file_access` | the same as `FILE.OPEN` |
| `PROCESS.RUNNING` | none | a process that was running before, sent when another event refers to it |

**Passwords on command lines:** the agent masks them before anything leaves the computer. It knows common option names (`--password`, `--token`), variables (`DB_PASSWORD=`), addresses with a password, `Authorization` headers, the password options of common programs such as `mysql`, `sshpass`, `curl`, `redis-cli`, `docker login`, `openssl` and `smbclient`, and the shape of AWS, GitHub, GitLab and Slack tokens. This is best effort: it cannot recognise a secret under a name that says nothing (`--from-literal=db=...`) or a bare word for a program it does not know, so do not rely on it alone.

**Who may open a credential file:** opening `/etc/shadow` or a private SSH key raises a critical alert, unless the program is one that does so for its work: the sign-in, account and cron programs, or `ssh` and its helpers, in the system's own folders. Perl opens `/etc/shadow` whenever a script of root looks up an account, as the installation of a package does; the event then names the script, and scripts in the system's own folders raise nothing. A backup, antivirus or file integrity program that reads these files raises it too. Add a suppression rule for that program. Tools that read SSH keys themselves, such as Python scripts with Paramiko, need the same.

## Decoy files

A decoy is a file with made-up passwords that no program needs, for example `/srv/backup/db.env`. Whoever opens it is looking around for secrets, and the rule `decoy_file_opened` raises a critical alert at once. Choose a place that an intruder would look at and that your own programs do not, and leave the decoy out of backups and virus scans, as they open every file.

The agent writes a decoy that does not exist yet, if its folder exists, and never changes a file that is already there. Everyone on the computer may read it. Renaming it first does not help the intruder. Give the real path: a decoy that is a link, or lies behind one, is refused. The agent reports the state of its decoys as `Decoy files`, and a decoy that is no longer watched raises an alert. The agent does not remove it when you remove the agent. Decoys work without `bpftrace`; they are not available on Windows.

## What it does not see

- Anything in a container, if the agent itself runs in one without the host's process ids (`--pid=host`).
- Some events of a program that floods the computer with starts or connections: one process gets at most half of the limit. Starts by a shell, opened credential files and decoys have limits of their own, so a flood of program starts does not push them out. What is dropped is counted.
- Connections over UDP, such as a tunnel in DNS or QUIC, and connections to the computer itself.
- An application's own `.env` or configuration file being opened. The application opens it on every request. A command that names the file is seen.
- More than about 200 bytes of arguments of a program that ends at once.
- The same process opening the same file, or connecting to the same address, again within a minute.
