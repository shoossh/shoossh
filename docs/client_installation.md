# Installing the shoossh client

The shoossh client runs on the computer you connect from. It has two parts:

- **The agent**, which signs you in to Microsoft Entra ID, keeps a short-lived pass up to date, and acts as your SSH agent, so `ssh` and PuTTY can use it.
- **The tray app**, which runs the agent, shows its state, and lets you sign in, sign out and change settings. Its [user manual](shoossh-tray.md) explains how to use it.

There is a client for **Windows** and for **Linux**.

## Before you start

Your administrator gives you three values, from the shoossh app registration in Entra (see [Registering shoossh with your identity provider](idp_registration.md)):

| Setting | Looks like |
|---|---|
| Tenant ID | `aaaaaaaa-1111-4111-8111-111111111111` |
| Client ID | `bbbbbbbb-2222-4222-8222-222222222222` |
| API scope | `api://bbbbbbbb-2222-4222-8222-222222222222/ssh.login` |

On Windows, your organisation may already have set these for you.

## Windows

### Install

1. Download the installer, `shoossh-<version>-x64.msi`, from the [latest release](https://github.com/shoossh/shoossh/releases/latest). To build it yourself instead, use `packaging/windows/build.sh`, which needs `wixl` from msitools (`apt install wixl` on Debian).
2. Run it. It installs for your account only, so it doesn't need administrator rights. The MSI isn't code-signed yet, so Windows SmartScreen warns first; choose **More info**, then **Run anyway**.

The installer:

- puts `shoossh.exe` and `shoossh-tray.exe` in `%LOCALAPPDATA%\Programs\shoossh`;
- starts the tray app now, and every time you log on to Windows;
- adds **shoossh** to the Start menu.

### Set up and sign in

The first time the tray app starts, it opens its **Settings** window. Enter the tenant ID, client ID and API scope, then choose **Save and sign in**. Microsoft's sign-in page opens: sign in with your work account.

If your administrator gave you a [setup file](#setup-file), choose **Import…** and open it instead of typing the values. If they sent its text in an email or a chat, copy all of it and paste it into any of the three boxes. Either way, the boxes are filled in for you to check before you choose **Save and sign in**.

The shoossh icon in the notification area turns green when you're signed in and have a current pass. Right-click it to see who you're signed in as, open **Settings…**, **Sign in…** or **Sign out**, or open the log.

### Connect

- **OpenSSH** (`ssh` in Windows Terminal or PowerShell): the tray app points `SSH_AUTH_SOCK` at the agent when it starts. Open a new terminal window, then `ssh <account>@<server>`.
- **PuTTY and WinSCP:** they find the shoossh agent the way they find Pageant, with no setup. PuTTY needs version 0.78 or later. If Pageant itself is running, close it.

### ssh: links

Clicking a link such as `ssh://alice@web1.example.com:2222` opens an OpenSSH connection through shoossh, in a new console window (your default terminal app, such as Windows Terminal).

- **Asks first:** a link can come from any web page, so shoossh always asks "Connect?" before it connects.
- **Only account, host and port:** shoossh takes these three from the link. It refuses any link with anything else: a path, a query, a password, `;fingerprint=` parameters, percent escapes, or a user or host name with unusual characters. So a link can't pass ssh an option or a command.
- **Needs OpenSSH Client:** shoossh runs Windows' own `ssh.exe`. If it's missing, add **OpenSSH Client** in **Settings → System → Optional features**.
- **Who opens them:** the installer makes shoossh open `ssh:` links for your account, unless another program already does. `shoossh status` shows which program opens them. `shoossh ssh-links on` takes them over, `shoossh ssh-links off` gives them up. Removing shoossh gives them up too.

### For administrators: rolling it out

To install with the settings already filled in, pass them to the installer. They become defaults that users can still change:

```
msiexec /i shoossh-<version>-x64.msi /qn TENANT=<tenant-id> CLIENT_ID=<client-id> API_SCOPE=api://<application-id>/ssh.login
```

Or send people a [setup file](#setup-file) to import in Settings.

Add `SSH_URL_HANDLER=0` to leave `ssh:` links alone.

To set values users can't change, use Group Policy or Intune instead. Set the string values `TenantId`, `ClientId` and `ApiScope` under `HKEY_LOCAL_MACHINE\SOFTWARE\Policies\shoossh`; the Settings page then shows them as read-only. `ConfirmLogins` (`all`, `forwarded-or-unspecified`, `forwarded` or `none`) makes everyone [confirm logins](#confirming-logins), and `LockedRequests` (`deny` or `allow`) sets what happens [while the computer is locked](#while-the-computer-is-locked).

To set them with a registry file, edit [`shoossh-policy.reg`](../packaging/windows/shoossh-policy.reg): put in your IDs, and choose from the optional settings its comments explain. Then import it as an administrator with `reg import shoossh-policy.reg`, and restart the tray. [`shoossh-policy-remove.reg`](../packaging/windows/shoossh-policy-remove.reg) removes the whole policy.

### Upgrade and remove

Install a newer MSI over the old one: it stops the tray, upgrades, and starts it again, keeping your settings. Removing shoossh, in **Settings → Apps**, keeps your settings folder, `%APPDATA%\shoossh`, and with it your key.

## Linux

### Install

On Debian or Ubuntu, download `shoossh_<version>_amd64.deb`, or `_arm64.deb`, from the [latest release](https://github.com/shoossh/shoossh/releases/latest) and install it:

```
sudo apt install ./shoossh_<version>_amd64.deb
```

On other distributions, download `shoossh-<version>-linux-amd64`, or `-arm64`, and copy it onto your `PATH`:

```
sudo install -m 755 shoossh-<version>-linux-amd64 /usr/local/bin/shoossh
```

The release's `SHA256SUMS` lists each file's checksum: `sha256sum -c SHA256SUMS --ignore-missing` checks the ones you downloaded. To build shoossh yourself instead, run `dpkg-buildpackage -us -uc -b` for the packages (see [the technical notes](technical.md)), or `go build ./cmd/shoossh`.

### On a desktop: the tray app

The `shoossh` package starts the tray app every time someone logs in to a desktop session on the computer, through `/etc/xdg/autostart/shoossh-tray.desktop`. Log out and back in after installing, or start it now from your applications list, or with:

```
shoossh tray
```

It works on desktops that support tray icons through StatusNotifierItem: KDE, and GNOME with the AppIndicator extension. On Debian and Ubuntu, install that with `sudo apt install gnome-shell-extension-appindicator`, log out and back in, then run `gnome-extensions enable ubuntu-appindicators@ubuntu.com`. Elsewhere the agent still runs, but there's no icon to click; `shoossh tray` says so when you start it by hand.

Started at login, the tray stays quiet until shoossh is set up, so people on the computer who don't use shoossh aren't bothered by it. To set it up, click the shoossh icon and choose **Settings…**. Enter the three values, then choose **Save and sign in**. From then on, it signs you in by itself at each login. Started by hand with `shoossh tray`, it opens Settings by itself, as on Windows. If an administrator has set the values in `/etc/shoossh/client.json`, there's nothing to set up, and it signs in by itself.

To stop it starting for you, turn it off in your desktop's startup or autostart settings. That writes a copy in `~/.config/autostart` that hides the system-wide entry for you only. To turn it off yourself, create `~/.config/autostart/shoossh-tray.desktop` containing:

```
[Desktop Entry]
Hidden=true
```

If you built shoossh yourself instead of installing the package, create that file with this content instead, so it starts the tray:

```
[Desktop Entry]
Type=Application
Name=shoossh
Exec=shoossh tray
```

### Without a desktop

Run the agent on its own, for example as a systemd user service. Create `~/.config/systemd/user/shoossh-agent.service`:

```
[Unit]
Description=shoossh agent

[Service]
ExecStart=/usr/bin/shoossh agent
Restart=on-failure

[Install]
WantedBy=default.target
```

Then `systemctl --user enable --now shoossh-agent`. If you installed shoossh in `/usr/local/bin`, change the path.

Then sign in. The sign-in is handed to the running agent:

```
shoossh login --tenant <tenant-id> --client-id <client-id> --api-scope api://<application-id>/ssh.login
```

If the browser is on another computer, forward a port to this one and sign in through it:

```
ssh -L 8400:localhost:8400 <this-computer>     # from the computer with the browser
shoossh login --no-browser --redirect-port 8400 ...
```

`shoossh login` prints a link: open it in that browser.

### Settings

Instead of the Settings page (it opens in your browser on Linux) or command-line options, the three values can come from:

- environment variables: `SHOOSSH_TENANT`, `SHOOSSH_CLIENT_ID`, `SHOOSSH_API_SCOPE`, `SHOOSSH_CONFIRM_LOGINS` and `SHOOSSH_LOCKED_REQUESTS`;
- `/etc/shoossh/client.json`, for every user of the computer, set by an administrator. Users can't change these values:

```json
{
  "tenant_id": "<tenant-id>",
  "client_id": "<client-id>",
  "api_scope": "api://<application-id>/ssh.login",
  "confirm_logins": "forwarded"
}
```

Keep `/etc/shoossh` and `client.json` owned by root and not writable by anyone else (modes 755 and 644). Otherwise nobody on the computer can use shoossh until it's fixed, and the tray's menu says why. Your own `settings.json` must not be writable by anyone else either.

On the **Directory** tab in Settings, **Import** fills the boxes in from a [setup file](#setup-file), and so does pasting its text into one of them.

### Connect

Point `ssh` at the agent. Add this to `~/.profile` or your shell's startup file:

```
export SSH_AUTH_SOCK=~/.config/shoossh/agent.sock
```

Then `ssh <account>@<server>`.

## Setup file

To save people typing three long IDs, an administrator can hand out a small setup file, `shoossh.json`, by email, chat or a shared folder:

```json
{
  "tenant_id": "<tenant-id>",
  "client_id": "<client-id>",
  "api_scope": "api://<application-id>/ssh.login"
}
```

It can also suggest `confirm_logins`, `privileged_requests`, `locked_requests` and `silent_sign_in`, with the values described under [Confirming logins](#confirming-logins), [Privileged access](#privileged-access) and [While the computer is locked](#while-the-computer-is-locked). It's the same form as `/etc/shoossh/client.json`.

In **Settings**, on the **Directory** tab, **Import…** (Windows) or **Import** (Linux) opens the file, or the person pastes its text into any of the three boxes. shoossh checks every value, fills the boxes in, and saves nothing until the person chooses **Save** or **Save and sign in**. Values set by your organisation's policy stay as they are. A misspelt name or a malformed ID is refused, with the reason, rather than half-used.

To make one from a computer that's already set up, choose **Export…** (**Export** on Linux) on the **Directory** tab in Settings. It writes the values on the form, saved or not; where a box is empty, it uses what's in effect instead: your organisation's policy, or the installer's or the environment's value. Options left at their defaults aren't included.

The file holds no secrets: the IDs only say which tenant and app to sign in to, and anyone in your organisation could find them. It's safe to email.

## Check that it works

```
shoossh status
```

This shows who you're signed in as, the agent's state and when the pass is renewed. It also shows your **identity**, the line a server needs in order to grant you access:

```
Identity:       <tenant-id>:<object-id> you@example.com
```

Send that line to the server's administrator, or add it to an account's `~/.shoossh/authorized_identities` yourself (see [Granting access](../README.md#granting-access)). Until a server has a grant for you, it refuses your logins.

## Privileged access

Servers can treat root and root-equivalent accounts as needing privileged access, and can let you `sudo` with shoossh. Those are privileged requests, and need the `access.privileged` role. By default shoossh asks about each with a pop-up; **Yes** allows that one request only.

If you have the role, the tray shows **Privileged access**: switch it on for **15 minutes**, **1 hour** or **4 hours**, and shoossh stops asking until then. The tray's status lines show *Privileged access on until* and the time, and **Privileged access → Switch off** ends it early. It switches itself off when the time is up, or when you sign out. Without a desktop:

```
shoossh privileged 1h
shoossh privileged off
```

While it's on, shoossh still asks about requests forwarded from a server, such as sudo there, so that no server can use your rights without you knowing. To stop it asking for a while, choose **Yes, for 1 hour** in the pop-up, which covers only that server. It also still asks about whatever **Ask before each SSH login** covers.

Without the role, you won't see the menu item. **Privileged requests** in Settings can also make shoossh always ask (`ask`), or refuse them all (`deny`); the default is `ask-when-off`. Administrators can set it with the `PrivilegedRequests` policy value on Windows, or `privileged_requests` in `/etc/shoossh/client.json` on Linux.

## Confirming logins

shoossh can ask you with a pop-up before it signs each SSH login. Choose under **Ask before each SSH login** in Settings:

- **Never.**
- **Only for requests forwarded from a server.** If you log in with agent forwarding (`ssh -A`), the server can ask your agent to sign logins to other servers. With this choice you see each one, and your own logins aren't interrupted. OpenSSH 8.9 and later say when a request is forwarded.
- **For forwarded or unspecified requests**, the default. PuTTY, WinSCP, OpenSSH before 8.9 (including Windows 10's built-in ssh) and some other SSH tools don't specify whether a request is forwarded. This choice asks about theirs too, as otherwise a server you forward your agent to from PuTTY could use it without you knowing. So each login from these tools asks. If you never forward your agent from them, you can choose the one above instead.
- **For every login.**

The pop-up names the account, and the server when your `~/.ssh/known_hosts` names it, or else its host key fingerprint. **No** is the default button, and no answer within 30 seconds counts as no. Tools that open many connections at once, such as WinSCP or Ansible, ask once per connection.

The pop-up shows the account and the server in bold. On Linux it uses `zenity` when it's installed, and otherwise the standard `ssh-askpass` dialog, in plain text: install the `zenity` or `ssh-askpass` package. Setting `SSH_ASKPASS`, to `ksshaskpass` for example, picks that program instead. Without either, or without a desktop, logins that need confirming are refused. Every request to sign goes in the agent's log, whether or not you were asked: the account, the server, and whether it was signed. `shoossh agent --confirm all` sets it on the command line. Where your organisation sets it, the Settings page shows it read-only; otherwise the stricter of the setting and `--confirm` applies.

## While the computer is locked

While your screen is locked, shoossh offers no keys and signs nothing: not your shoossh pass, not keys added with `ssh-add`, and not sudo requests from servers. SSH sessions already open carry on, and you stay signed in, so everything works again once you unlock.

This is on by default. If you need logins to work while you're away, such as a long Ansible run or a scheduled backup, set **While this computer is locked** in Settings to **Carry on as usual**. Administrators can set it with the `LockedRequests` policy value on Windows, or `locked_requests` in `/etc/shoossh/client.json` on Linux: `deny` (the default) or `allow`.

- **Windows:** a disconnected Remote Desktop session, or one left by switching user, counts as locked too.
- **Linux:** shoossh asks `systemd-logind`, which GNOME and KDE tell when they lock. Simple screen lockers such as `i3lock` don't, so shoossh can't see those. If you're logged in to a desktop that's locked, shoossh refuses requests from your SSH sessions to that computer as well. Without a desktop, as on a server, nothing counts as locked.

## sudo and other PAM requests

For these, the agent gets a second pass, for the `pam.login` scope on the same API, when it gets the SSH one; you don't sign in twice. If your organisation hasn't set up that scope, `shoossh status` and the tray say *PAM unavailable*, and SSH logins work as usual. To use another scope, set `SHOOSSH_PAM_SCOPE` to it in full, such as `api://<application-id>/pam.login`.

When a server's sudo (or another PAM service set up for shoossh) asks for your shoossh pass, the pop-up says so: *Let alice run sudo on web1 (SHA256:…) without a password*. The server signs each request with its SSH host key, so shoossh knows which server is asking by that key, not by the name it gives itself. When it can be sure the request comes straight from that server, the pop-up offers more answers:

- **Yes, for 1 hour** and **Yes, for 8 hours**: requests from that server, by its host key, go ahead without asking for that long. Given to sudo, it covers sudo too; given to a request that raises no rights, only those. It's kept in memory, so restarting the agent or signing out forgets it. The tray's **Allowed hosts** menu lists these, and choosing one forgets it.
- **Always on this host**: only for requests that raise no rights, never for sudo. It's kept in `allowed_hosts` in shoossh's folder.

`shoossh hosts` lists both kinds, and `shoossh hosts forget <fingerprint>` (or `forget all`) stops allowing them.

SSH logins get the same two timed buttons when OpenSSH's session binding proves the server; see [Allowing a host for a while](shoossh-tray.md#allowing-a-host-for-a-while).

shoossh is sure when the request comes through agent forwarding from the same server (OpenSSH 8.9 or later), or from a program on your own computer, checked against its own host keys. If a request names one server but comes through another, as a relay would, the pop-up warns you and offers only Yes and No; that's also what you see for a sudo two hops away. With PuTTY or an older OpenSSH, it can't tell, so it offers only Yes and No. With **Privileged requests** set to `ask`, sudo is never allowed for a while.

## Signing in through Windows

If your Windows computer is joined to your organisation, or has your work account added (**Settings → Accounts → Access work or school**), shoossh signs in with that, both at the start and for each new pass. The browser doesn't open, and shoossh holds no refresh token that someone could steal.

Sometimes Microsoft needs something from you, such as MFA. shoossh then shows a notification and opens the browser. If the computer is locked, it waits until you unlock it.

The browser is also used if Windows is signed in with a different account from the one you last used in shoossh. To change account, choose **Sign in with another account…** in the tray.

If the browser opens at nearly every renewal, about once an hour, your organisation's sign-in rules want more than Windows can show them. Switch this off: set **Signing in** in Settings to **Always use the browser**. Administrators can set the policy value `SilentSignIn` to `off` (or `on`), and a setup file can have `"silent_sign_in": "off"`.

## Good to know

- **On Windows, shoossh uses your Windows sign-in** if it can, so it needs no browser and keeps no lasting sign-in of its own (see [Signing in through Windows](#signing-in-through-windows)).
- **Your sign-in isn't saved to disk.** Otherwise, after you restart the computer, or quit the tray app, you sign in again. The tray app does this by itself when it starts, often without a prompt if your browser is still signed in to Microsoft.
- **Sign out** in the tray, or `shoossh logout`, ends your sign-in straight away. New SSH logins then need a new sign-in.
- **Your other SSH keys can go in shoossh too.** Add them with `ssh-add`; they're kept in memory only, and offered after your shoossh pass (see the [tray manual](shoossh-tray.md#your-other-ssh-keys)).
- **Your key stays on your computer.** On Windows it's created in the TPM chip and can't be copied off. On Linux it's a file in `~/.config/shoossh` that only you can read.
- How to use the tray is in its [user manual](shoossh-tray.md), and more detail in [Technical details](technical.md).
