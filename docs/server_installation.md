# Installing shoossh on a Debian server

This guide sets up a Debian or Ubuntu server to accept shoossh logins. The server runs a small verifier, which `sshd` asks about each login. The verifier checks the user's pass from Microsoft Entra ID and the server's grants.

The steps:

1. [Set up Entra](#1-set-up-entra), once for your organisation.
2. [Install the package](#2-install-the-package) on the server.
3. [Grant access](#3-grant-access) to the people who should log in.
4. [Turn off `authorized_keys`](#4-turn-off-authorized_keys-optional), so shoossh is the only way in with a key.
5. [sudo without a password](#5-sudo-without-a-password-optional), using the same pass.

## 1. Set up Entra

Register shoossh in Microsoft Entra ID first, as described in [Registering shoossh with your identity provider](idp_registration.md). It's done once for the whole organisation. You need these values from it:

- the **directory (tenant) ID**;
- the **application (client) ID**;
- the **Application ID URI**, such as `api://<application-id>`;
- the names of any **app roles** you want this server to require.

## 2. Install the package

Download `shoossh-verifier_<version>_<arch>.deb` from the [latest release](https://github.com/shoossh/shoossh/releases/latest), with `SHA256SUMS` to check them (`sha256sum -c SHA256SUMS --ignore-missing`). To build it yourself instead, run `dpkg-buildpackage -us -uc -b` in the source on a Debian machine with its build dependencies (`debhelper`, `config-package-dev` and `golang-1.26-go` from trixie-backports). The packages are written to the folder above.

Copy it to the server and install it:

```
sudo apt install ./shoossh-verifier_<version>_amd64.deb
```

The install sets `sshd` up to ask shoossh about logins. shoossh accepts logins once it has your Entra IDs. To fill them in, run:

```
sudo dpkg-reconfigure shoossh-verifier
```

It asks about the server:

| Question | What to enter |
|---|---|
| Entra directory (tenant) ID | the tenant ID from step 1 |
| shoossh application (client) ID | the application ID: the server accepts only passes obtained by shoossh |
| API audiences | the default, `api://<application-id> <application-id>`, filled in from the application ID, accepts both v1 and v2 tokens. If you gave the API another Application ID URI, enter that instead, without `/ssh.login` |
| Let holders of access.tid_oid_match_only skip the UPN check? | **Yes** lets people holding that app role in on their tenant ID and object ID alone, for people who've been renamed, until their grants are updated. Default no |
| Only allow logins to accounts in this group | for example `shoossh-users`, so each account is opted in. Optional |
| Configure sshd to use the shoossh verifier? | **Yes**, the default. **No** is for setting `AuthorizedKeysCommand` yourself |

It then:

- creates the `shoossh` system user and the `shoossh-users` group;
- writes `/etc/shoossh/verifier.conf`, after checking it. Until then that file is an example that explains every setting (also in `/usr/share/shoossh-verifier/`);
- installs a sudo rule that lets the verifier read users' grant files as root, with a command that does only that;
- adds `/etc/ssh/sshd_config.d/shoossh.conf` and reloads `sshd`. If `sshd` already has an `AuthorizedKeysCommand`, it keeps that one and tells you.

To change the answers later:

```
sudo dpkg-reconfigure shoossh-verifier
```

You can also edit `/etc/shoossh/verifier.conf` by hand, instead of answering the questions: it takes effect at the next login. Your changes are kept, and `sudo shoossh-verifier verify --check-config` checks the file.

### Many servers

To configure many servers at install, without questions, preseed the answers. Put them in `answers.txt`:

```
shoossh-verifier shoossh-verifier/tenant string <tenant-id>
shoossh-verifier shoossh-verifier/clients string <application-id>
shoossh-verifier shoossh-verifier/audiences string api://<application-id> <application-id>
shoossh-verifier shoossh-verifier/login_groups string shoossh-users
shoossh-verifier shoossh-verifier/tid_oid_match_only boolean false
shoossh-verifier shoossh-verifier/configure_sshd boolean true
```

```
sudo debconf-set-selections answers.txt
sudo DEBIAN_FRONTEND=noninteractive apt install ./shoossh-verifier_<version>_amd64.deb
```

Keep `/etc/shoossh` and `verifier.conf` owned by root and writable only by root (modes 755 and 644), including when a configuration tool writes them: shoossh requires this before it approves any login or `sudo` request. `shoossh-verifier verify --check-config` says if anything is wrong.

## 3. Grant access

Each person needs a grant on the server to log in. A grant names one person, by their Entra identity, and the account they may use. Each person finds their identity with `shoossh status` on their own computer:

```
Identity:       <tenant-id>:<object-id> alice@example.com
```

There are two ways to grant access (see [Granting access](../README.md#granting-access)).

**Server-wide**, by the administrator, or by a package or a configuration tool such as Ansible or Puppet. Add an `allow` line for each person and account to `/etc/shoossh/authorized_identities.d/identities.conf`, which the package installs with the format explained in its comments, or to a file of your own in that folder. Only `*.conf` files are read, and they hold only `allow` lines. A file must be owned by root and writable only by root; otherwise it is skipped, and the log says why:

```
install -m 644 /dev/stdin /etc/shoossh/authorized_identities.d/ops-team.conf <<'EOF'
allow  root   <tenant-id>:<object-id> alice@example.com
allow  deploy <tenant-id>:<object-id> bob@example.com
EOF
shoossh-verifier verify --check-config
```

Each tool can keep its own file, such as `ops-team.conf`.

**Per account**, by the account's owner. Add the person's identity line to that account's `~/.shoossh/authorized_identities`. For root, as root:

```
install -d -m 700 /root/.shoossh
echo '<tenant-id>:<object-id> alice@example.com' >> /root/.shoossh/authorized_identities
```

The folder and the file must be owned by the account, or by root, and writable only by the owner; otherwise they're ignored.

**Requiring privileged access for a grant.** Put `privilege="required"` before the identity, in either place, and each use of that grant is a privileged request: the person's shoossh asks them with a pop-up, unless they've switched privileged access on. They also need the privileged role if the server sets one:

```
allow  deploy privilege="required" <tenant-id>:<object-id> bob@example.com
```

```
privilege="required" <tenant-id>:<object-id> alice@example.com
```

It applies to that person on that account, whichever of their grants lets them in.

**Granting access to a group.** Where each person has an account on the server whose GECOS field says who they are, such as with entra-ldap, a grant can name a Unix group instead of a person. It needs `gecos_identities yes` in `verifier.conf`. Write the group with `%`, as in sudoers, in either place:

```
allow  deploy %developers
allow  root   privilege="required" %server-admins
```

```
%developers
```

Everyone whose account is a member of the group can then log in to that account, as themselves: the log names the person and the group. Adding someone to the group is enough; removing them stops new logins, not sessions already open. `shoossh-verifier verify --check-config` lists who each group in the server-wide grants lets in, and why any member is left out.

Whoever can change the group decides who gets in. For `root`, use a group that only root can change, in `/etc/group`. Upgrade a server to 0.5.0 before adding these lines: older versions skip the whole file. [Technical details](technical.md) has the exact rules.

If you set a login group, add each account to it as well, root included if root should be reachable:

```
sudo usermod -aG shoossh-users root
```

Grants take effect at the next login.

## 4. Turn off `authorized_keys` (optional)

`sshd` checks `~/.ssh/authorized_keys` before it asks shoossh. While that's on, a key listed there logs in on `sshd`'s say-so alone, bypassing Entra, your grants and roles, and shoossh's log.

To make shoossh the only way to log in with a key, turn `authorized_keys` off in `sshd`'s configuration, by hand or with your configuration tool, for example in `/etc/ssh/sshd_config.d/10-authorized-keys.conf`:

```
AuthorizedKeysFile none
```

Then check and reload `sshd`. The last command should print `authorizedkeysfile none`:

```
sudo sshd -t && sudo systemctl reload ssh
sudo sshd -T | grep -i authorizedkeysfile
```

This applies to every account, root included. People who still try a key see only *Permission denied*, so tell them first.

**Make sure your own shoossh login works first,** and keep a session open while you change this.

## 5. sudo without a password (optional)

The `shoossh-pam` package lets sudo accept a shoossh pass instead of the account's password:

```
sudo apt install ./shoossh-pam_<version>_all.deb
```

When someone runs `sudo`, shoossh asks the SSH agent they're using (`SSH_AUTH_SOCK`), forwarded with `ssh -A` or local, for its shoossh certificate. If that isn't a shoossh agent, such as GNOME's keyring on a desktop, it asks their own shoossh agent on that computer, the tray. It approves only if all of these hold:

- the certificate passes every check an SSH login to the same account would: Entra's signature, tenant, audience, expiry, key binding and a grant;
- it's their privileged certificate, which lists `shoossh-privileged`;
- the Entra token holds `access.privileged`;
- the agent signs a fresh challenge with the certificate's key, so a certificate copied or recorded earlier is no use.

Each is a privileged request, so their shoossh asks with a pop-up, *Let alice run sudo on web1 without a password*, unless they've switched privileged access on in the tray.

Otherwise `sudo` asks for the password as before, after a line saying why when it's something they can fix. Who may use `sudo`, and for what, comes from `sudoers`. The usual 15-minute sudo timestamp still applies after either kind of approval.

Decisions go to `/var/log/shoossh.log` as `PAM ALLOW service=sudo …` and `PAM DENY service=sudo …`. The package displaces `/etc/pam.d/sudo` and `/etc/pam.d/sudo-i` (used by `sudo -i`) with its own, which try shoossh first and then include sudo's: dpkg moves sudo's files to `sudo.shoossh-orig` and `sudo-i.shoossh-orig`, and sudo's upgrades update them there. To change sudo's PAM rules, edit those. Removing the package puts sudo's files back.

### Other PAM services

The same check works for other PAM services that run as root and authenticate the person running them, as themselves. Add this line before the service's other `auth` lines in its `/etc/pam.d` file:

```
auth sufficient pam_exec.so quiet seteuid stdout /usr/bin/shoossh-verifier pam-auth
```

shoossh only ever answers for the person asking: the program PAM runs for must have been started by the account being authenticated. A service authenticating someone else's account, as `su` does with the target's password, gets no answer and asks for the password. Services that raise rights should be listed in `verifier.conf`, so they need the privileged certificate and role, like sudo:

```
privileged_service sudo
privileged_service sudo-i
privileged_service polkit-1
```

Listing any replaces the default, `sudo` and `sudo-i`, so keep those. Other services follow the same rules as an SSH login to the account. The pop-up names the service: *Let alice sign in to polkit-1 on web1 without a password*.

## Checking and troubleshooting

Every login decision is written to `/var/log/shoossh.log`:

- `ALLOW` names the person, the account, where they came from, and the grant that let them in;
- `DENY` gives the reason, such as no grant, an expired pass, or a missing role. When Entra's signature on the token checked out, it adds what the token held: `tid`, `oid`, `upn`, `aud`, `client`, `scp` (its scopes) and `roles`, so a wrong audience, client or scope shows at a glance.

`sshd`'s own view is in `journalctl -u ssh`.

| Symptom | Likely cause |
|---|---|
| `Permission denied (publickey)`, and `DENY ... no grant lets ...` in the log | the person has no grant for that account |
| `DENY ... the token's UPN is ...` | the person was renamed: update the grant, or assign them the UPN-change role meanwhile |
| `DENY` naming a role | the person lacks a role the server requires; assign it in Entra, and it applies within the hour |
| nothing in `shoossh.log` | `sshd` may be set to ask something else: check `/etc/ssh/sshd_config.d/shoossh.conf`, and `sudo sshd -T \| grep authorizedkeyscommand` |
| a key in `authorized_keys` still works | that's expected unless step 4 is done |
| `sudo` still asks for a password, with `PAM DENY` in the log | the reason is given: usually the role is missing, or the person refused it in the pop-up |
| `sudo` still asks for a password, with nothing in the log | `sudo` found no agent: connect with `ssh -A`, or on a desktop, start the shoossh tray there |
| the same, with `the SSH agent isn't shoossh` in the log | the agent `sudo` found belongs to another program: start the shoossh tray, or connect with `ssh -A` from a computer running it |

## Removing it

```
sudo apt remove shoossh-pam                   # sudo asks for passwords only again
sudo apt remove shoossh-verifier              # stops sshd asking shoossh; keeps the configuration
sudo apt purge shoossh-verifier                # also removes the configuration, cache and log
```

More detail on every setting is in [Technical details](technical.md).
