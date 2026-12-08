# Security policy

Unmark runs a LocalSystem service that deletes files, registry keys and system objects. A
vulnerability in it can give an attacker SYSTEM privileges or let them destroy data, so we take
reports seriously and fix them first.

## Supported versions

| Version | Supported |
| --- | --- |
| 0.1.x | Yes |
| < 0.1 | No |

## Reporting a vulnerability

**Please do not open a public issue, discussion or pull request for a security problem.**

Report it privately through GitHub's
[private vulnerability reporting](https://github.com/amemiya02/unmark/security/advisories/new)
(**Security → Report a vulnerability** on the repository page). Please include:

- the affected version (`unmark-service.exe --version`) and Windows build;
- what an attacker needs: a standard user? a sandboxed process? a malicious installer being tracked? network access?
- steps to reproduce or a proof of concept, and what you expected instead;
- whether the issue is already public.

What to expect:

- an acknowledgement within 3 working days;
- an assessment within 10 working days;
- a fix and a published advisory with credit (unless you'd rather stay anonymous) in a coordinated release.

## Scope

In scope: anything that lets a non-administrator change the system through Unmark, read other
users' data, plant data the service trusts, or redirect a service file operation. Also in scope:
bypasses of the pipe's client checks, of the Reparse Point Guard, of quarantine-first or of the
audit chain, and attacks on `unmark-setup.exe` or the update channel.

Out of scope:

- actions by a local administrator (they are trusted);
- the documented residual risks in [docs/security.md](docs/security.md#residual-risks);
- denial of service that needs administrator rights.
