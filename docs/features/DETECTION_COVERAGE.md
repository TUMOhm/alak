# What the Built-In Rules Detect, and What They Miss

- **Code References:** `rules/`, `Tum.Log/Infrastructure/Sigma/SigmaRuleEngine.cs`, `Tum.Log/Infrastructure/DynamicRiskEngine.cs`
- **Measured:** 2027-01-01

No list of rules finds every attack. This page says what was tried and with what result, so that you can judge what you need beside it.

## What was tried

| Tried | Raised an alert | Marked only | Not seen |
| :--- | ---: | ---: | ---: |
| 278 recorded attacks on Windows (event logs of the public EVTX-ATTACK-SAMPLES collection) | 208 | 57 | 13 |

"Marked only" means that a rule matched, but the event alone is not enough for an alert: an administrator does the same thing on an ordinary day. The event is marked and can be found under its rule.

Rules for Linux commands, web requests, network devices and cloud services were tried with examples that we wrote after the documented log formats and attack descriptions. Such examples show that a rule works. They do not show how many real attacks it finds, so no number is given here.

Ordinary logs were tried as well: the events of freshly installed and working Windows 10, Windows 11, Server 2022 and Server 2025 computers and of Linux computers. None of them reached the alert score. Your own computers run other programs, so expect a few false alerts at first and add exceptions for them.

## What the rules need

- **Windows:** the command line of each program start. The agent installer asks for it; see [Log Ingestion](LOG_INGESTION.md). Without it, or without Sysmon, most rules about programs have nothing to read.
- **Linux:** the [kernel sensor](AGENT_KERNEL_SENSOR.md) or auditd for program starts. Both are off until you turn them on.
- **Domain controllers:** the audit policy for Kerberos and directory service access.
- **Network devices, cloud services and applications:** send their logs to ALAK. A device that sends nothing is not covered.

## What one event cannot show

- **Attacks without a log line:** programs that run in memory only, key loggers that use graphics functions, system calls made directly.
- **Attacks that look like ordinary use:** a stolen password used from the usual place at the usual time, files copied with an account that may read them, a remote desktop tunnel seen only as a local connection.
- **Steps that need the network traffic itself:** calls of remote procedures such as PetitPotam and Zerologon, unless the domain controller logs their result.
- **Slow attacks:** the counting rules look at minutes, not weeks.
- **New attacks** that do nothing a rule knows.
