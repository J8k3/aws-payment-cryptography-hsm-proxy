# Security policy

## Reporting a vulnerability

Please report security issues privately through GitHub: open this repository's **Security** tab and choose **Report a vulnerability** (https://github.com/J8k3/aws-payment-cryptography-hsm-proxy/security/advisories/new). Don't open a public issue for a vulnerability.

Include what you found, how to reproduce it, and the version or commit you tested. I'll acknowledge the report, and when a fix is released I'll publish an advisory that credits you, unless you'd rather not be named.

## Supported versions

Only the latest release receives security fixes.

## Verifying releases

Every release asset is signed with a GitHub artifact attestation. Check a download with:

```sh
gh attestation verify <file> -R J8k3/aws-payment-cryptography-hsm-proxy
```
