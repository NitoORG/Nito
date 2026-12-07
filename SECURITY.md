# Security

## Reporting a vulnerability

Please do not open a public issue for a security problem in Nito or in this code.
Report it privately through the contact details on [nito.org](https://nito.org),
or use GitHub's **Report a vulnerability** button on this repository
(Security → Advisories).

The Ed25519 release key signs downloads. To arrange an encrypted report, first
request an encryption-capable reporting key through a private channel.

Please include the Nito version, the operating system and the steps to reproduce.
We will confirm receipt, keep you informed and credit you in the release notes if
you wish.

## Verifying downloads

Every Nito download on nito.org has a SHA-256 checksum and two detached GPG
signatures (ML-DSA-87+Ed448 and ed25519). Only download Nito from nito.org.

## Scope

- The Nito application (all platforms).
- The code in this repository.
- The third-party libraries as shipped with Nito (please also report upstream).
