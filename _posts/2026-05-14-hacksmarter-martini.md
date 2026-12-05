---
title: "HackSmarter: Martini"
categories: ctf
tags: [active-directory, windows, smb, rid-brute-force, kerberoast, password-spraying]
ctf:
  platform: HackSmarter
  machine: Martini
  os: Active Directory
  foothold: guest SMB share leaking cleartext credentials
  privesc: Kerberoast then password reuse to a tier-0 admin account
summary: >-
  An internal black box engagement against the "Martini Bars" domain controller. Guest access to SMB exposes a readable share containing cleartext credentials for mprice. Those credentials enable a Kerberoast attack against ATHENA_SVC, whose cracked password turns out to be reused by the tier-0 admin account athena.t0. With administrative access we run secretsdump to dump domain secrets, including the krbtgt hash.
---


* TOC
{:toc}

## Scenario

The adult beverage company "Martini Bars" suffered a corporate breach, and the compliance and risk team has authorized an internal black box penetration test against one of their branch offices. The client has provided VPN access to their internal network but no credentials.

## Recon

We use RustScan to find open TCP ports on the target, piping the results into Nmap, which runs the default NSE scripts (`-sC`), service and version detection (`-sV`), and treats the host as online without an ICMP echo (`-Pn`).

```
rustscan -b 500 -a 10.1.16.162 --top -- -sC -sV -Pn
```

A batch size of 500 trades speed for stability. The default of 1500 balances both, while much larger sizes increase throughput but risk missed responses and instability.

The target 10.1.16.162 is a domain controller, DC01.DRY.MARTINI.BARS. DNS is exposed on port 53 and Kerberos on port 88, alongside the Kerberos password change service on port 464. LDAP and LDAPS are available on ports 389 and 636. SMB is exposed on ports 139 and 445 with message signing enabled but not required. Remote management is available through RDP on port 3389 and WinRM on port 5985. The host also exposes a .NET Message Framing service on port 9389, RPC over HTTP on port 593, and several MSRPC endpoints on ports 135, 49664, and 49667 onward.

## SMB enumeration

We begin by enumerating the domain controller's SMB service with NetExec, following the orange-cyberdefense AD mindmap. Since we do not have any users yet, we try to authenticate as guest.

```
nxc smb 10.1.16.162 -u guest -p '' --shares
```

We successfully authenticate as guest and immediately find a share called `notes` that we can read and write. We also have read access to the `IPC$` share, which lets us perform a RID brute force.

```
nxc smb 10.1.16.162 -u guest -p '' --rid
```

We add the enumerated users to our `users.txt` file.

```
Administrator
Guest
krbtgt
DC01$
mprice
athena.t0
ATHENA_SVC
```

Finally, we create a hosts file entry.

```
nxc smb 10.1.16.162 -u guest -p '' --generate-hosts-file hosts
```

```
10.1.16.162     DC01.DRY.MARTINI.BARS DRY.MARTINI.BARS DC01
```

## Access as mprice

Next we connect to the `notes` share and find a file named `notes.txt`, which we download.

```
smbclient.py guest:''@DC01.DRY.MARTINI.BARS
```

The note contains the plaintext credentials of the user mprice. We test them with NetExec and authenticate successfully.

```
nxc smb DC01.DRY.MARTINI.BARS -u 'mprice' -p 'REDACTED' --shares
```

## BloodHound enumeration

Next we try to collect BloodHound data over LDAP, but the collector did not run properly in this case, so we continue blind.

```
nxc ldap DC01.DRY.MARTINI.BARS -u 'mprice' -p 'REDACTED' --bloodhound --collection All --dns-server 10.1.16.162
```

## Access as ATHENA_SVC

With valid credentials we attempt Kerberoasting. When requesting a service ticket (ST), a user sends a valid ticket granting ticket (TGT) and the service name of the wanted service. The ST is encrypted with the target service account's NT hash, so if a service account has a human-defined password and a servicePrincipalName set, an attacker can request the ST and crack it offline to recover that account's password.

We use the NetExec module to retrieve the Kerberos 5, etype 23, TGS-REP blob for ATHENA_SVC.

```
nxc ldap DC01.DRY.MARTINI.BARS -u 'mprice' -p 'REDACTED' --kerberoast kerberoastables.txt
```

The hash is cracked with hashcat.

```
hashcat -m 13100 -a 0 kerberoastables.txt /usr/share/wordlists/rockyou.txt
```

We test the recovered credentials and authenticate successfully.

```
nxc smb DC01.DRY.MARTINI.BARS -u 'ATHENA_SVC' -p 'REDACTED' --shares
```

## Access as athena.t0

We return to the user list from the RID brute force. The service account name resembles the t0 account, and based on its name the t0 account appears to be a tier-0 administrator. With a larger user list we could run a password spray here, but we try the t0 account manually first to check for password reuse.

```
nxc smb DC01.DRY.MARTINI.BARS -u 'athena.t0' -p 'REDACTED' --shares
```

We authenticate as athena.t0 using the ATHENA_SVC password, and confirm that this account is indeed an administrator.

## Domain compromise

With administrative access we dump the SAM and LSA secrets using Impacket's secretsdump, retrieving the krbtgt hash.

```
secretsdump.py 'athena.t0:REDACTED@DC01.DRY.MARTINI.BARS'
```

Key techniques across the chain: guest SMB access, RID brute forcing, share enumeration, Kerberoasting, and password spraying with reused credentials to reach a tier-0 admin account.

## References

- [Kerberoast - The Hacker Recipes](https://www.thehacker.recipes/ad/movement/kerberos/kerberoast)
- [SAM and LSA secrets - The Hacker Recipes](https://www.thehacker.recipes/ad/movement/credentials/dumping/sam-and-lsa-secrets)
- [NetExec documentation](https://www.netexec.wiki/)
