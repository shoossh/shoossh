# shoossh

**SSH logins with Microsoft Entra ID instead of SSH keys. Your servers trust Entra, not the computers people connect from.**

People sign in with their normal work account, MFA included, when they log on to their computer. After that, `ssh`, PuTTY and WinSCP just work. Access follows the account: disable someone in Entra, or take away their role, and their SSH access ends with it.

## Why

SSH keys are easy to start with and hard to manage:

- **They never expire.** A key added to `authorized_keys` years ago still works today.
- **They get copied** to old laptops, backups and shared folders, and there's no way to tell.
- **Nobody knows who has access.** A key says little about whose it is, and on shared accounts like `root` you can't tell who logged in.
- **Leaving isn't the end.** Access lasts until somebody finds and removes every key, on every server.

Your organisation already manages people in Entra, with MFA, Conditional Access and joiner and leaver processes. shoossh puts SSH under that same control.

## How it works

<p align="center"><img src="docs/overview.svg" alt="Your computer signs in to Microsoft Entra ID once and gets a short-lived pass bound to its key. It connects to the Linux server with that pass. The server's OpenSSH asks the shoossh verifier, which trusts only Entra's signature and its own grants." width="860"></p>

1. **On your computer** (Windows or Linux), the shoossh agent signs you in to Entra once, and keeps a pass of about an hour renewed in the background. Entra ties the pass to a key that never leaves your computer.
2. **When you connect**, your SSH client presents the pass and proves it holds that key.
3. **On the server**, shoossh checks Entra's signature on the pass, that it belongs to this connection's key, the roles the server requires, and the server's own list of who may log in as which account. Then OpenSSH lets you in, or doesn't.

The only trust is between Entra and the server (the amber arrow). Nothing your computer says about itself counts: it can't grant itself access or extend its pass, and a stolen pass is useless without the key. There's no shoossh server, no SSH certificate authority and no secret on the server. Servers cache Entra's public keys, so logins keep working if Microsoft is briefly unreachable.

## What you get

- **Entra's sign-in rules apply:** MFA, compliant devices, sign-in frequency. Often there's no prompt at all, if Windows or the browser is already signed in.
- **Nothing long-lived to steal.** On Windows the key is made inside the computer's TPM chip and can't be copied off it.
- **Central control.** Disable an account or remove an app role, and new logins stop within the hour on every server. Roles can be time-limited with Privileged Identity Management.
- **Privileged access only when you mean it.** Logins to `root` and other powerful accounts can need a separate Entra role and your OK each time; see [Privileged access](#privileged-access).
- **A clear record.** Every login is logged with the person's Entra identity and where they came from, even when several people share `root`.
- **Nothing new to learn.** Both ends use standard OpenSSH. People keep typing `ssh root@server`, and PuTTY and WinSCP work as before.

## Granting access

Nobody can log in until a server has a grant for them. A grant names one person, by their permanent Entra identity rather than a name that could be reused, and the account they may use. Where the server's accounts come from a directory that records those identities, it can name a Unix group instead. `root` is an account like any other.

- **System-wide grants**, in files in `/etc/shoossh/authorized_identities.d/`, cover any account on the server. The administrator, packages and configuration tools can each keep their own file, apart from shoossh's configuration.
- **User-managed grants** let people manage access to their own account, as they do today with `~/.ssh/authorized_keys`. An administrator can turn these off.

A server can also require an Entra app role on top of any grant, and limit which accounts shoossh may reach. shoossh only adds checks: `sshd`'s own rules, such as `PermitRootLogin`, `AllowUsers` and `DenyGroups`, still apply. [Installing the server](docs/server_installation.md#3-grant-access) shows how. [SSH login paths](docs/login_paths.md) charts every way in over SSH, and which setting applies where.

## Privileged access

A grant says who may log in as which account. Privileged access is an extra step for the accounts that matter most, so that being granted `root` doesn't mean every login to it happens without a second thought.

**Which logins are privileged.** The server decides:

- `root` and other system accounts;
- accounts in groups that give root without a password, such as `docker` and `lxd`;
- accounts or grants the administrator marks as privileged;
- `sudo` without a password, when the server has the `shoossh-pam` package installed and the app registration has the `pam.login` scope.

Membership of `sudo`, `wheel` or `adm` doesn't count by default: what an account may do once logged in is for `sudoers` to decide, not shoossh.

**What a privileged request needs.**

- **An Entra app role**, such as `access.privileged`, as well as the grant. It's assigned per person, so it can be time-limited with Privileged Identity Management and withdrawn everywhere at once.
- **The person's OK.** Their shoossh asks with a pop-up for each request, such as *Log in as root on web1, with privileged access*. When there's a lot to do, they can switch privileged access on in the tray for 15 minutes, 1 hour or 4 hours, and it stops asking until then. Settings, or the organisation's policy, can instead make it always ask, or refuse privileged requests outright.

If shoossh can't approve a `sudo` request, `sudo` asks for the password as before, so installing it can't lock anyone out. [Installing the server](docs/server_installation.md) covers the server side, and [the shoossh tray](docs/shoossh-tray.md#privileged-access) the person's side. [sudo paths](docs/sudo_paths.md) charts how `sudo` decides.

## Setting it up

Download the Windows installer, Debian packages and Linux binaries from the [latest release](https://github.com/shoossh/shoossh/releases/latest).

1. **In Entra:** create one app registration, which people sign in with and which your servers accept. See [Registering shoossh](docs/idp_registration.md).
2. **On each computer:** [install the client](docs/client_installation.md).
   - On Windows, install the MSI. It needs no administrator rights. Settings can come from the installer, Group Policy, Intune, or a setup file you hand out.
   - On Linux, install the `shoossh` package. On a KDE or GNOME desktop (GNOME needs the AppIndicator extension) the tray app runs the agent; without a desktop, run `shoossh agent`.
   - [The shoossh tray](docs/shoossh-tray.md) is the user manual.
3. **On each Linux server:** [install the server package](docs/server_installation.md), then run `dpkg-reconfigure shoossh-verifier`: it asks a few questions and configures `sshd`. A test package runs shoossh on a separate port first, so you can't lock yourself out.
4. **Grant access**, as above.
5. **Close the side door.** `sshd` still accepts keys in `authorized_keys` until you turn them off. Once shoossh works, the package can do that, with a login banner telling people why their key isn't accepted.

[Technical details](docs/technical.md) covers the design, the security choices behind it, and every setting.

## Status

shoossh is a **working prototype**. The whole flow works with Microsoft Entra ID, from Windows and Linux computers to Linux servers. It has not had a security review, and no licence has been chosen yet.
