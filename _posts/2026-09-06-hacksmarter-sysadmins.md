---
title: "HackSmarter: SysAdmins"
categories: ctf
tags: [linux, ftp, snmp, password-spraying, sudo, cve-2025-32463]
ctf:
  platform: HackSmarter
  machine: SysAdmins
  os: Linux
  foothold: SNMPv3 credential spray
  privesc: CVE-2025-32463 (sudo chroot)
summary: >-
  Anonymous FTP leaks a breach notice pointing to a list of exposed passwords. Spraying those against SNMPv3 with usernames from the company website exposes an SSH password in the SNMP tree, and a vulnerable sudo version (CVE-2025-32463) gives root.
---


* TOC
{:toc}

## Scenario

You have been hired to perform a penetration test against a sensitive Linux server in the client's internal network. Your task is to thoroughly enumerate the machine, identify all vulnerabilities, and (if possible) elevate your privileges to root to demonstrate impact.

**Initial access:** the client has provided VPN access but no other information.

## Summary

We begin by scanning the target, discovering FTP (vsftpd 3.0.5) on port 21 with anonymous login enabled, SSH (OpenSSH 9.6p1) on port 22, and nginx 1.24.0 on port 80 serving a website titled "Sysadmins." A UDP scan additionally reveals SNMPv3, which requires valid credentials to query. Anonymous FTP access yields a `data_breach_notification.txt` file referencing a recent breach and linking to a Pastebin list of exposed credentials, providing an ideal wordlist for credential spraying.

Enumeration of the web application with Feroxbuster uncovers a `/team` page listing three employees: waserby, helena and peter. Spraying these usernames against the leaked password list over SNMPv3 with Legba yields valid credentials for waserby. Walking the SNMP tree with snmpwalk using these credentials reveals helena's SSH password, granting an initial foothold via SSH and the user flag from `/home/helena/user.txt`.

Privilege escalation is achieved by identifying that the installed sudo 1.9.16p2 falls within the vulnerable range for CVE-2025-32463, which affects versions 1.9.14 through 1.9.17 and was patched in 1.9.17p1. This local privilege escalation vulnerability abuses sudo's `--chroot` option to load an attacker-controlled `/etc/nsswitch.conf` and malicious NSS libraries as root. A public PoC grants a root shell and the root flag from `/root/root.txt`.

## Recon

We use RustScan to find open TCP ports on the target, piping the results into Nmap, which runs the default NSE scripts (`-sC`), service and version detection (`-sV`), and treats the host as online without an ICMP echo (`-Pn`).

```
rustscan -b 500 -a 10.1.71.170 --top -- -sC -sV -Pn
```

A batch size of 500 trades speed for stability. The default of 1500 balances both, while much larger sizes increase throughput but risk missed responses and instability.

The target is a Linux host running nginx 1.24.0 on port 80, serving a website titled "Sysadmins - System Administration Services." FTP is exposed on port 21 via vsftpd 3.0.5 with anonymous login enabled, revealing a `data_breach_notification.txt` file in the root directory. SSH is available on port 22 running OpenSSH 9.6p1 (Ubuntu).

![rustscan and nmap results](/assets/img/hacksmarter-sysadmins/01.png)

A UDP scan also reveals SNMPv3. Unlike SNMPv1 and SNMPv2c, which rely on easily guessable community strings, SNMPv3 uses a **user-based security model** that requires valid credentials, including a username and authentication passphrase. This is a dead end for now, but we may find credentials later.

```
udpz 10.1.71.170
```

![udpz UDP scan results](/assets/img/hacksmarter-sysadmins/02.png)

## FTP

We log in to FTP anonymously and retrieve `data_breach_notification.txt`.

```
ftp 10.1.71.170
```

![anonymous FTP session](/assets/img/hacksmarter-sysadmins/03.png)

The notice concerns a recent breach and urges employees to compare their credentials against those in a Pastebin list. This is an ideal wordlist for credential spraying later, so we save it.

![data breach notification contents](/assets/img/hacksmarter-sysadmins/04.png)

```
curl https://pastebin.com/raw/mqPMU1cF -o passwords.txt
```

## Web

Next, we browse the website manually. It appears to be a static page.

```
http://10.1.71.170/
```

![Sysadmins website](/assets/img/hacksmarter-sysadmins/05.png)

We take note of the email address on the page, and add `sysadmins.hsm` to `/etc/hosts`.

![email address on the site](/assets/img/hacksmarter-sysadmins/06.png)

Directory brute-forcing with Feroxbuster finds a team page:

```
feroxbuster -w /usr/share/wordlists/seclists/Discovery/Web-Content/directory-list-2.3-medium.txt -u 'http://sysadmins.hsm'
```

```
http://sysadmins.hsm/team
```

![team page](/assets/img/hacksmarter-sysadmins/07.png)

We save the team members' names as usernames for a password spray:

```
waserby
helena
peter
```

## SNMP access as waserby

We spray the usernames and leaked passwords against SNMPv3 using [Legba](https://github.com/evilsocket/legba), a multiprotocol credential brute-forcer and password sprayer.

```
legba snmp3 --target 10.1.71.170 --username ../users.txt --password ../passwords.txt
```

Combining the usernames from the team page with the passwords from the breach notification, we find valid SNMPv3 credentials for waserby.

![Legba identifies valid SNMPv3 credentials](/assets/img/hacksmarter-sysadmins/08.png)

## SSH access as helena

Using the discovered credentials, we enumerate the SNMP service with snmpwalk:

```
snmpwalk -v3 -u waserby -A REDACTED 10.1.71.170 -l authNoPriv
```

![snmpwalk output](/assets/img/hacksmarter-sysadmins/09.png)

The SNMP data contains the password helena uses to log in via SSH.

![helena's SSH password in the SNMP data](/assets/img/hacksmarter-sysadmins/10.png)

We authenticate as helena over SSH and find the user flag at `/home/helena/user.txt`.

```
ssh helena@sysadmins.hsm
```

![SSH session and user flag](/assets/img/hacksmarter-sysadmins/11.png)

## Privilege escalation to root

Initial enumeration, both manual and with linpeas, does not yield any immediate results, so we look for kernel exploits and vulnerabilities in installed software.

```
sudo --version
```

![sudo version](/assets/img/hacksmarter-sysadmins/12.png)

The installed sudo 1.9.16p2 is within the vulnerable range for CVE-2025-32463, which affects versions 1.9.14 through 1.9.17 and was patched in 1.9.17p1.

CVE-2025-32463 is a local privilege escalation vulnerability in sudo that lets a local user escalate to root by abusing the `--chroot` (`-R`) option. Because sudo switches the root directory before completing policy evaluation, it loads an attacker-controlled `/etc/nsswitch.conf` and malicious NSS libraries (`libnss_*.so`) as root.

Using a public PoC for CVE-2025-32463, we become root and find the root flag at `/root/root.txt`.

![root shell and root flag](/assets/img/hacksmarter-sysadmins/13.png)

## References

- [Legba](https://github.com/evilsocket/legba)
- [Sudo security advisory: chroot bug (CVE-2025-32463)](https://www.sudo.ws/security/advisories/chroot_bug/)
- [NVD: CVE-2025-32463](https://nvd.nist.gov/vuln/detail/CVE-2025-32463)
