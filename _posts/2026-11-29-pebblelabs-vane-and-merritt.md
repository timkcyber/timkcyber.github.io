---
title: "PebbleLabs: Vane & Merritt"
categories: ctf
tags: [active-directory, responder, netntlmv2, hashcat, layer-2]
ctf:
  platform: PebbleLabs
  machine: Vane & Merritt
  os: Active Directory
  foothold: Layer-2 Responder NetNTLMv2 capture and offline crack
  privesc: captured account is a Domain Admin
summary: >-
  An internal assessment of the vml.local domain for the Vane & Merritt law firm, starting with network access only. The VPN hands out a Layer-2 interface, which makes LLMNR/NBT-NS poisoning with Responder viable. A captured NetNTLMv2 hash for svc_backup cracks against a modern breach wordlist, and svc_backup turns out to be a Domain Admin, giving full domain compromise.
---


* TOC
{:toc}

## Network access

On connecting, the VPN interface comes up as `tap0` rather than the more common `tun0`.

- `tap0` is a Layer 2 (data link) virtual Ethernet interface that carries full Ethernet frames, including MAC addresses and broadcast traffic.
- `tun0` is a Layer 3 (network) routed interface that carries bare IP packets.

Because `tap0` gives us Layer 2 access, broadcast name resolution traffic reaches us, so Responder can send poisoned answers and capture NetNTLMv2 hashes from failed lookups on the internal network.

## Enumeration

The usual unauthenticated footholds against the domain controller all fail:

- null and guest SMB sessions
- ldapsearch null binds
- kerbrute user enumeration and password spraying

With those closed off, the Layer 2 interface is the opening. We run Responder bound to `tap0`.

```
sudo responder -I tap0
```

![Responder running on the tap0 interface](/assets/img/pebblelabs-vane-and-merritt/01.png)

After a short wait, a NetNTLMv2 hash for the svc_backup account comes in.

## Cracking the hash

Common wordlists such as rockyou do not crack this hash. [Weakpass](https://weakpass.com/wordlists/) hosts modern wordlists built from breaches and other data sources, which fit this case better. The `hashmob.net_2025.userfound` list is under 1 GB and is a good first choice.

NetNTLMv2 is hashcat mode 5600.

```
hashcat -m 5600 svc_backup.hash hashmob.net_2025.user.found
```

![hashcat cracking the NetNTLMv2 hash](/assets/img/pebblelabs-vane-and-merritt/02.png)

The hash cracks in about fifteen seconds. The recovered password is redacted here.

## Domain compromise

We confirm the credentials with NetExec before going further.

```
nxc smb $IP -u svc_backup -p 'REDACTED'
```

NetExec marks the account `Pwn3d!`, meaning svc_backup is a Domain Admin. We use it to open a remote session and read the flag from the Administrator's desktop. The flag is redacted here.

```
evil-winrm -i $IP -u svc_backup -p 'REDACTED'
```

## References

- [Responder](https://github.com/lgandx/Responder)
- [The Hacker Recipes: MITM and coerced authentications](https://www.thehacker.recipes/ad/movement/mitm-and-coerced-authentications)
- [Weakpass wordlists](https://weakpass.com/wordlists/)
