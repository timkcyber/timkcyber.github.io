---
title: "HackSmarter: Bank Smarter"
categories: ctf
tags: [snmp, windows]
ctf:
  platform: HackSmarter
  machine: Bank Smarter
  os: Windows
  foothold: SNMP enumeration exposing cleartext credentials
---

A UDP scan of the target reveals SNMP on port 161. The service accepts a public community string over SNMPv1/v2c, and walking the tree exposes a set of cleartext credentials.

## Enumeration

### Nmap

A quick UDP scan of the most common ports looks for anything reachable over UDP.

```
sudo nmap --top-ports 10 -sU banksmarter.hsm -Pn
```

![nmap udp scan results](/assets/img/hacksmarter-bank-smarter/01.png)

### SNMP (port 161)

SNMP is open. Following the HackTricks SNMP methodology, we check for a readable community string and the SNMP version in use.

![snmp enumeration per hacktricks](/assets/img/hacksmarter-bank-smarter/02.png)

The service responds to the default `public` community string, confirming the older, unauthenticated version is enabled.

![public community string and default version](/assets/img/hacksmarter-bank-smarter/03.png)

Walking the SNMP tree exposes a set of cleartext credentials stored in the MIB:

```
layne.stanley:REDACTED
```

These credentials provide a starting point for authenticating to the host.

## References

- [HackTricks: SNMP enumeration](https://book.hacktricks.xyz/network-services-pentesting/pentesting-snmp)
