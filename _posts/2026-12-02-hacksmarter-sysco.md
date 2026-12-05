---
title: "HackSmarter: Sysco"
categories: ctf
tags: [active-directory, kerberos, kerbrute, asreproast, md5crypt, bloodhound]
ctf:
  platform: HackSmarter
  machine: Sysco
  os: Active Directory
  foothold: AS-REP roast of jack.dowland
  privesc: credential reuse and md5crypt crack (in progress)
---

Sysco is an external penetration test against a Managed Service Provider's Active Directory domain. We harvest employee names from the company website, turn them into valid usernames with kerbrute, and AS-REP roast `jack.dowland` to crack an offline password. Reusing those credentials on Roundcube exposes a router config with a crackable md5crypt hash, which we spray to reach `lainey.moore` and ingest the domain into BloodHound to map the path onward.

* TOC
{:toc}

## Scenario

Sysco is a Managed Service Provider that has tasked us with an external penetration test of their Active Directory domain. The goal is to obtain an initial foothold, move laterally, and escalate to Domain Administrator while evading antivirus and other security controls, simulating a determined adversary to find weaknesses before a real attacker does.

## Recon

We scan the target with RustScan, piping results into Nmap for default scripts (`-sC`) and service/version detection (`-sV`). A batch size of 500 trades speed for stability; the default of 1500 balances both, while much larger sizes increase throughput but risk missed responses and instability.

```
rustscan -b 500 -a sysco.hs -- -sC -sV -Pn
```

![rustscan output](/assets/img/hacksmarter-sysco/01.png)

The results identify a Windows host named DC01 on domain SYSCO.LOCAL exposing DNS (Simple DNS Plus) on 53, HTTP (Apache 2.4.58 / PHP 8.2.12) on 80, Kerberos on 88, LDAP on 389 and LDAPS on 636, kpasswd on 464, MSRPC on 135, NetBIOS/SMB on 139 and 445 (SMB signing required), RPC-over-HTTP on 593, AD Web Services (.NET message framing) on 9389, and RDP on 3389 (cert: DC01.SYSCO.LOCAL), plus several ephemeral MSRPC ports.

![nmap service detail](/assets/img/hacksmarter-sysco/02.png)

## Web

We browse the website manually and find a static page.

![static website](/assets/img/hacksmarter-sysco/03.png)

Scrolling to the team section reveals the first and last names of several team members.

![team section](/assets/img/hacksmarter-sysco/04.png)

We save these for later:

```
greg shields
sarah jhonson
jack dowland
lainey moore
```

The footer carries a contact email that also uses the `sysco.local` domain.

![footer email](/assets/img/hacksmarter-sysco/05.png)

A recursive directory scan with Feroxbuster turns up the static site's directories plus a Roundcube webmail instance.

```
feroxbuster -w /usr/share/wordlists/seclists/Discovery/Web-Content/directory-list-lowercase-2.3-medium.txt -u 'http://sysco.hs'
```

![feroxbuster results](/assets/img/hacksmarter-sysco/06.png)

![roundcube login](/assets/img/hacksmarter-sysco/07.png)

We have no credentials yet, but Roundcube is a good place to try reusing login information later.

## SMB

The guest account is disabled:

```
nxc smb sysco.hs -u guest -p ''
```

Anonymous authentication works, however:

```
nxc smb sysco.hs -u '' -p ''
```

We use that to generate an `/etc/hosts` entry with NetExec:

```
nxc smb sysco.hs -u '' -p '' --generate-hosts-file hosts
```

## Kerberos

We have names but no usernames yet. Rather than brute force Roundcube logins, we use the domain controller's exposed Kerberos service to enumerate valid usernames. First we generate candidate usernames from the harvested names with [username-anarchy](https://github.com/urbanadventurer/username-anarchy):

```
username-anarchy -i team.txt > usernames.txt
```

![username-anarchy output](/assets/img/hacksmarter-sysco/08.png)

We then test the candidates with kerbrute and identify three valid accounts, which we save to `users.txt`:

```
greg.shields
lainey.moore
jack.dowland
```

## Access as jack.dowland

With valid usernames but no passwords, we try AS-REP roasting. AS-REP roasting targets accounts with the "Do not require Kerberos preauthentication" flag set: the KDC returns an AS-REP whose encrypted portion is derived from the user's password and can be cracked offline. See the [AS-REP roasting reference](https://www.thehacker.recipes/ad/movement/kerberos/roasting/asreproast).

We AS-REP roast with NetExec and retrieve a crackable blob for `jack.dowland`:

```
nxc ldap SYSCO.LOCAL -u users.txt -p '' --asreproast output.txt
```

We crack the AS-REP blob (hashcat mode 18200, Kerberos 5 AS-REP etype 23) against rockyou and recover `jack.dowland`'s password:

```
hashcat -m 18200 -a 0 output.txt /usr/share/wordlists/rockyou.txt
```

The credentials authenticate over SMB and list shares:

```
nxc smb SYSCO.LOCAL -u 'jack.dowland' -p 'REDACTED' --shares
```

We reuse the same credentials to log in to Roundcube.

## Access as lainey.moore

In Roundcube we check the Sent folder and find a router configuration sent by the Level 1 Help Desk user `lainey.moore`. The config contains an md5crypt (`$1$`) hash, an insecure algorithm that cracks quickly against a weak password. We crack it with John:

```
john --format=md5crypt --wordlist=/usr/share/wordlists/rockyou.txt hash.txt
```

With a valid password in hand, we spray it against the other known users with NetExec to confirm where it is reused:

```
nxc smb SYSCO.LOCAL -u valid_users.txt -p 'REDACTED' --continue-on-success
```

We then ingest the domain into BloodHound with [RustHound-CE](https://github.com/g0h4n/RustHound-CE), a fast Rust collector for the BloodHound Community Edition data model, and review the groups, ACLs, and shortest paths to Domain Admins.

![bloodhound ingest](/assets/img/hacksmarter-sysco/09.png)

## Access as greg.shields

The source notes for this stage are incomplete. The BloodHound review of `greg.shields` is captured in the following screenshots; the remaining lateral movement and privilege escalation to Domain Administrator were not documented in the original write-up.

![bloodhound path 1](/assets/img/hacksmarter-sysco/10.png)

![bloodhound path 2](/assets/img/hacksmarter-sysco/11.png)

## References

- [The Hacker Recipes: AS-REP roasting](https://www.thehacker.recipes/ad/movement/kerberos/roasting/asreproast)
- [kerbrute](https://github.com/ropnop/kerbrute)
- [username-anarchy](https://github.com/urbanadventurer/username-anarchy)
- [RustHound-CE](https://github.com/g0h4n/RustHound-CE)
