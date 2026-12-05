---
title: "HackSmarter: Implicit"
categories: ctf
tags: [web, oauth, implicit-grant, flask, python]
ctf:
  platform: HackSmarter
  machine: Implicit
  os: Web
  foothold: OAuth implicit-grant authentication bypass to impersonate administrator
summary: >-
  Implicit is a web challenge built around a new "HackSmarter ID" single sign-on using an OAuth-style implicit grant flow. The goal is to log in as the `administrator` user. The implicit flow returns a token to the client but never binds that token to the username the client submits, so proxying the auth request and swapping the username while keeping a valid token logs us in as the administrator. We finish by reviewing the server code and patching the flaw.
---


* TOC
{:toc}

## Scenario

The engineering team is rolling out "HackSmarter ID," a centralized single sign-on (SSO) solution for internal platforms. To support lightweight, browser-based applications, the developers implemented an OAuth-style implicit grant flow. We have been asked to perform a targeted penetration test against the integration before it goes live, and to log in as the `administrator` user.

## Enumeration

An Nmap service scan shows SSH on 22, a Werkzeug (Flask) HTTP server on port 80, a second SSH service on 222, and Gitea on port 3000.

```
PORT     STATE SERVICE VERSION
22/tcp   open  ssh     OpenSSH 9.6p1 Ubuntu 3ubuntu13.14 (Ubuntu Linux; protocol 2.0)
80/tcp   open  http    Werkzeug httpd 3.0.1 (Python 3.10.19)
|_http-server-header: Werkzeug/3.0.1 Python/3.10.19
|_http-title: Login | Hack Smarter
222/tcp  open  ssh     OpenSSH 9.3 (protocol 2.0)
3000/tcp open  http    Golang net/http server
|_http-title: Gitea: Git with a cup of tea
```

The landing page is a login form for the Hack Smarter SSO.

![sso login landing page](/assets/img/hacksmarter-implicit/01.png)

Wappalyzer confirms the application is built on Flask and Python.

![wappalyzer technology stack](/assets/img/hacksmarter-implicit/02.png)

The account registration page leaks whether a user already exists, which lets us enumerate valid usernames (including `administrator`).

![registration page leaks user exists](/assets/img/hacksmarter-implicit/03.png)

## Foothold: implicit-grant authentication bypass

The implicit grant flow hands the client an access token directly and then trusts the client to say which user it belongs to. By proxying the auth request and forwarding the follow-up request, we can modify the `username` while keeping a valid token, and the server accepts it, letting us impersonate the `administrator`.

![proxied auth request](/assets/img/hacksmarter-implicit/04.png)
![forwarded request with valid token](/assets/img/hacksmarter-implicit/05.png)

![modifying the username field](/assets/img/hacksmarter-implicit/06.png)
![submitting the tampered request](/assets/img/hacksmarter-implicit/07.png)

![logged in as administrator](/assets/img/hacksmarter-implicit/08.png)

## Code review and fix

After exploiting the flow, we review the server code to patch it.

![vulnerable server-side code](/assets/img/hacksmarter-implicit/09.png)

At line 103 the vulnerable check only confirms that the submitted token is one of the valid tokens, without checking that the token actually belongs to the submitted username:

```python
if client_token in valid_tokens:
    session['username'] = client_username
```

We replace it with a check that verifies the token was issued for that username:

```python
if client_token in valid_tokens and valid_tokens[client_token] == client_username:
    session['username'] = client_username
```

This binds the token to its owner and closes the impersonation bypass.

## References

- [PortSwigger: OAuth 2.0 authentication vulnerabilities](https://portswigger.net/web-security/oauth)
- [PortSwigger lab: Authentication bypass via OAuth implicit flow](https://portswigger.net/web-security/oauth/lab-oauth-authentication-bypass-via-oauth-implicit-flow)
