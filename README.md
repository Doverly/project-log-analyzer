# Security Log Analyzer (study project)

A small Python tool that reads authentication and firewall logs and flags four common attack patterns: brute force logins, port scans, failed sudo attempts and activity outside business hours.

**I didn't write this code.** It came from my mentor, Carter ([CarterPerez-dev](https://github.com/CarterPerez-dev) on GitHub), who gave it to me to study during a cybersecurity mentorship in 2026. I keep it here because working through it is part of how I'm learning detection logic. If I add something of my own, I'll list it on this page.

## What it detects

| Detection | MITRE ATT&CK | Severity | How it decides |
|-----------|--------------|----------|----------------|
| Brute force | T1110 | High | 5 or more failed logins from one IP address |
| Port scan | T1046 | Medium | One IP address reaches 10 or more different ports |
| Privilege escalation | T1548 | High | Any failed or refused sudo command, counted per user |
| Off-hours activity | none | Low | 2 or more events from one source before 06:00 or from 22:00 on |

## Run it

It needs Python 3 and nothing else.

```bash
python3 analyzer.py samples/auth.log
python3 analyzer.py samples/firewall.log
```

The first command prints this:

```
============================================================
  SECURITY LOG ANALYSIS REPORT
  Log type:        Authentication Log
  Events analyzed: 50
  Findings:        4
============================================================

  [HIGH]
------------------------------------------------------------
  Brute Force (MITRE T1110)
    Source:  192.168.1.100
    Detail:  15 failed login attempts

  Privilege Escalation Attempt (MITRE T1548)
    Source:  jsmith
    Detail:  2 failed sudo attempt(s)

  Privilege Escalation Attempt (MITRE T1548)
    Source:  intern
    Detail:  1 failed sudo attempt(s)


  [LOW]
------------------------------------------------------------
  Off-Hours Activity
    Source:  198.51.100.77
    Detail:  6 events outside business hours (6:00-22:00)
```

The logs in `samples/` are made up.

## How it works

1. A parser reads each log line and pulls out the time, user, IP address or port, and action.
2. Four separate functions each look for one pattern in that list of events.
3. The report groups the findings by severity.

The limits are set at the top of `analyzer.py`, so they can be tuned without touching the detection code.

## Where it falls short

- **It ranks the worst event in the sample log as Low.** Between 02:15 and 04:00, 198.51.100.77 logs in successfully as three different users. The tool only reports it as off-hours activity.
- **It has no time window.** Five failed logins in a minute and five in a day count the same.
- **It never links failures to a success.** A brute force that ends in a working login looks the same as one that fails.

## Credit and license

Shared with me by Carter (CarterPerez-dev). `analyzer.py` names Josias A as its author, and I've left that line as it was. See `LICENSE` for the terms.
