# Testing against OWASP Juice Shop

OWASP Juice Shop is a deliberately insecure online shop for security training. Run your
**own copy**: it is legal, repeatable, and works offline.

> Do not scan 172.67.166.16. That address belongs to Cloudflare's shared reverse-proxy
> network (172.64.0.0/13), which serves thousands of unrelated websites. Scanning it would
> mean scanning Cloudflare without permission, and Nmap would only see Cloudflare's servers,
> not Juice Shop.

## Option A: Docker (easiest)

1. Install **Docker Desktop** (Windows) or `docker.io` (Linux).
2. Start Juice Shop:
   ```
   docker run --rm -p 3000:3000 bkimminich/juice-shop
   ```
3. Open http://localhost:3000 in a browser to check it is running.

## Option B: Node.js (no Docker)

1. Install Node.js 22 LTS.
2. Download the latest `juice-shop-..._node22_win32_x64.zip` (Windows) or
   `..._linux_x64.tgz` from https://github.com/juice-shop/juice-shop/releases, unzip it,
   then in that folder run `npm start`.

## Running the checks in VulnScan

| Test | Target to enter | Check type | Expected |
|---|---|---|---|
| Website check | `localhost:3000` (choose **A website**) | Website check | Grade **D**: 2 High (no HTTPS, open `/ftp` folder), 5 Medium |
| Device check | `127.0.0.1` (choose **A computer or device**) | Quick or Standard | Nmap finds port 3000; the website checks then run on it automatically |
| From another PC/VM | `http://<juice-shop-pc-ip>:3000/` | Website check | Same as above |

Expected website findings (verified against Juice Shop v20.5):

| Finding | OWASP Top 10:2025 | Evidence |
|---|---|---|
| No HTTPS | A04 Cryptographic Failures | served over http:// only |
| Directory listing | A01 Broken Access Control | `/ftp/` lists files incl. `coupons_2013.md.bak`, `incident-support.kdbx`; robots.txt points to it |
| No Content-Security-Policy | A02 Security Misconfiguration | header missing |
| Wildcard CORS | A01 Broken Access Control | `Access-Control-Allow-Origin: *` |
| Exposed metrics | A02 Security Misconfiguration | `/metrics` returns Prometheus data |
| Stack traces | A10 Mishandling of Exceptional Conditions | `/api/<random>` shows a stack trace and "Express ^4.22.1" |
| Public API docs | A02 Security Misconfiguration | `/api-docs/` Swagger UI |

## What VulnScan does NOT find in Juice Shop (and why)

Juice Shop's main challenges (SQL injection on login, XSS, broken authentication) need
active attacks such as sending crafted input. VulnScan deliberately only makes read-only
requests, so these are out of scope (IR section 1.5.2). Say this in the evaluation
chapter. It is the honest boundary between an automated hygiene check and a penetration
test, and the report itself lists it under "What this check does not cover".
