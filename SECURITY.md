# Security policy

This is a modified copy of Stalwart for Sesame Mail. Nobody independent has
reviewed the changes made here. If you find a way to read, change, send or lose
someone else's mail, please tell us before anyone else.

## Reporting a vulnerability

**Do not open a public issue, discussion or pull request for a security
problem.** A public report reaches attackers before it reaches the people whose
mail is at risk.

Open the repository's **Security** tab and choose **Report a vulnerability**. Only
the maintainers can see what you send.

If you can't use GitHub, open a request on the
[support page](https://usesesame.app/support) and ask for a security contact.
Leave the details out of that first message, because more people read it.

If the problem also happens in Stalwart without the Sesame changes, report it to
Stalwart Labs through
[their security policy](https://github.com/stalwartlabs/stalwart/blob/main/SECURITY.md)
too, so that everyone who runs Stalwart gets the fix.

### What to include

- What an attacker gains, in one sentence.
- The commit you tested.
- The steps to reproduce it, in order.
- Whether it needs an account, an app password or only a message from outside.
- Whether it also happens in Stalwart, if you know.

Never send real mail, a private key, a password or a log with addresses in it.
Use made-up data. If you can only show the problem with real data, say so and we
will find a safe way.

### What happens next

- We acknowledge within 5 working days.
- We give an assessment and a rough timeline within 10 working days.
- We tell you when a fix ships and credit you unless you prefer otherwise.

If you have not heard back in that time, send a follow-up.

## Supported versions

Check a finding against the latest commit on `sesame-mail-v1`.

## Scope

In scope:

- Signing in with a Sesame account or an app password.
- Addresses, aliases and storage limits taken from the account.
- Encrypting new mail with the person's key.
- The checks before a message is sent.
- Removing the mail of a deleted account.
- The Docker image and the setup in `deploy/compose/`.

Report problems with accounts in
[sesame-server](https://github.com/usesesame/sesame-server) and problems with the
web app in [sesame-mail](https://github.com/usesesame/sesame-mail). If a finding
crosses more than one, report it once and say so.

Out of scope:

- Stalwart features that this build leaves out.
- Missing hardening with no demonstrated effect, and scanner output with no way
  to exploit it.
- Spam, social engineering, physical attacks and denial of service through
  traffic volume.

## Safe harbour

We will not pursue or support legal action against research that:

- stays within the scope above,
- uses only your own accounts, mail and servers,
- avoids accessing, changing or keeping anyone else's data,
- avoids degrading the service for others, and
- gives us reasonable time to ship a fix before you publish.

If you are unsure whether something is allowed, report it and ask.
