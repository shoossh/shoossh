# shoossh tray: user manual

The shoossh tray app keeps you signed in for SSH. It sits in the notification area on Windows, or your desktop's tray on Linux. It signs you in to Microsoft Entra ID, keeps a short-lived pass up to date in the background, and hands it to your SSH programs when you connect. A green icon means you're ready to log in.

To install it, see [Installing the client](client_installation.md).

## Starting it

- **Windows:** the installer starts the tray straight away, and again every time you log on. It's also in the Start menu as **shoossh**.
- **Linux:** the `shoossh` package starts it at each desktop login. Until it's set up, it stays quiet in the tray. Start it by hand from your applications list, where it's **shoossh**, or with `shoossh tray`.

Only one tray runs at a time. On Linux, starting it again tells you it's already running.

**No icon on Linux?** GNOME shows tray icons only with the AppIndicator extension. On Debian and Ubuntu, install `gnome-shell-extension-appindicator`, log out and back in, then run `gnome-extensions enable ubuntu-appindicators@ubuntu.com`. If you start shoossh by hand where its icon can't be shown, it tells you, and says what to do; at login it says so only in its log.

If the tray stops unexpectedly, it starts again by itself after 5 seconds. Like any start, it then signs you in again, in your browser unless Windows can do it, and you add your `ssh-add` keys again. If it stops 5 times within 10 minutes, it stays stopped: start it from the Start menu once you've looked at the log. In Task Manager you'll see two `shoossh-tray.exe`: the tray, and a small one that starts it again.

## The first time

1. Open **Settings…**. On Windows it opens by itself the first time.
2. Enter the three values your administrator gave you: the **Directory (tenant) ID**, the **Application (client) ID** and the **API scope**. If your organisation has already set them, they're filled in and read-only.
3. Choose **Save and sign in**. Microsoft's sign-in page opens in your browser. Sign in with your work account, including any MFA.
4. The browser says *You're signed in*, with the shoossh version, and the icon turns green.

From then on, the tray signs you in by itself each time it starts. On Windows it uses your Windows sign-in if it can, without the browser. Otherwise it opens the browser, which often finishes without a prompt if it's still signed in to Microsoft.

## The icon

| Icon | Meaning |
|---|---|
| Green swoosh | Ready: you're signed in and have a current pass |
| Blue swoosh | Working on it: starting, or a renewal failed but the pass is still valid and it's retrying |
| Orange **!** | Needs you: sign in again, or renewal keeps failing and the pass has expired |
| Grey swoosh | Not running, or signed out |
| Dark grey padlock | Locked by you: every SSH login and sudo request is rejected |

Hover over the icon for a summary: how long the pass is valid, privileged access if it's on, and who you're signed in as when there's room, or else what needs doing. Right-click it, or click it on Linux, for the menu.

## The menu

The top of the menu shows the state, each line with a coloured dot:

- **Who you're signed in as**, such as *Signed in as alice@example.com*.
- **The pass:** *Certificate valid until 11:40 am, renews at 11:25 am*. The pass lasts about an hour and renews by itself before it runs out.
- **Privileged access on until 2:15 pm (1:23 remaining)**, with an orange dot, only while you've switched privileged access on (see below).
- A line saying what's happening, such as *Signing in: finish in your browser*, or what went wrong.

Below that, in two groups: what you do with shoossh, then, from **About** down, shoossh itself:

| Item | What it does |
|---|---|
| **Sign in…** / **Sign in again…** | Signs you in, through Windows if it can, or else on Microsoft's sign-in page in your browser. Use it after signing out, or when the icon is orange. If nothing is set up yet, it opens Settings first |
| **Sign out** | Forgets your sign-in straight away. New SSH logins stop working until you sign in again. Sessions already open stay open |
| **Lock** / **Unlock** | Rejects every request until you unlock (see [Locking shoossh](#locking-shoossh)) |
| **Renew now** | Gets a fresh pass now, rather than waiting. Useful after an administrator changes your roles |
| **Privileged access** | Only shown if you're allowed privileged access (see below) |
| **Added keys (2)** | Only shown when you've added other keys with `ssh-add` (see below). Choosing a key removes it from shoossh; **Remove all** removes them all. Your shoossh pass stays |
| **Allowed hosts (1)** | Only shown while you've allowed a host for a while in the pop-up (see below), such as *Logins to web1, until 6:30 pm (7:59 remaining)*. Choosing one makes shoossh ask again for that host; **Forget all** does so for every host |
| **About** | Shows the shoossh version, and where the program, your settings and the log are |
| **Settings…** | Opens Settings (see below) |
| **Open log** | Opens the tray's log, `tray.log`, which says what it did and why |
| **Quit** | Stops the tray. SSH logins with shoossh stop working until it starts again |

## Connecting

With the icon green, connect:

- **ssh** (OpenSSH): `ssh account@server`. On Windows, open a new terminal window after the tray first starts. On Linux, `SSH_AUTH_SOCK` must point at the shoossh agent (see [Installing the client](client_installation.md#connect-1)).
- **PuTTY and WinSCP** (Windows): they find shoossh the way they find Pageant. Close Pageant if it's running, and add the keys you kept in it to shoossh instead (below).

The server decides which accounts you may use. If a login is rejected, ask the server's administrator, or check the server's shoossh log.

## Your other SSH keys

shoossh can also hold your other SSH keys, such as the one you use for GitHub. Add them with `ssh-add`:

```
ssh-add ~/.ssh/id_ed25519          # add a key
ssh-add -t 4h ~/.ssh/id_ed25519    # add it for 4 hours only
ssh-add -c ~/.ssh/id_ed25519       # ask with a pop-up before each use
ssh-add -l                         # list: your shoossh pass first, then your keys
ssh-add -d ~/.ssh/id_ed25519       # remove one
ssh-add -D                         # remove all you added
```

- **They're kept only in memory.** After you quit the tray or restart, add them again.
- **Your shoossh pass is offered first**, then your keys in the order you added them. Servers allow about six tries per login, so keep the number of keys small.
- **Asking before logins** covers these keys too: the pop-up names the key.
- `ssh-add -x` locks the agent with a password: until `ssh-add -X` unlocks it, nothing is offered or signed, your shoossh pass included. The tray's menu says when it's locked.
- PuTTY keys (`.ppk`) need converting first: in PuTTYgen, load the key and choose **Conversions → Export OpenSSH key**.
- Keys limited to particular servers (`ssh-add -h`) and security-key keys (`-sk`) are rejected, and `ssh-add` says so.

## Settings

On Windows, Settings is a window. On Linux it opens as a page in your browser.

It has two tabs. It opens on **Directory** until shoossh is set up, and on **General** after that.

**General:**

- **Ask before each SSH login:** when shoossh should ask you before it lets a login go ahead (see the next section).
- **Privileged requests:** what to do with privileged requests (see [Privileged access](#privileged-access)).
- **While this computer is locked:** by default shoossh rejects every login and hides its keys until you unlock. **Publish certificates and sign challenges** answers requests while it's locked too.
- **Signing in** (Windows only): by default shoossh uses your Windows sign-in, and the browser only when Microsoft needs something from you. Choose **Always use the browser** to turn that off. See [Signing in through Windows](client_installation.md#signing-in-through-windows).

**Directory:**

- **Directory (tenant) ID**, **Application (client) ID**, **API scope:** where to sign in. Leave a box empty to use the value shown in grey, which comes from the installer or the environment.
- **Import** and **Export:** read or write a setup file (see below).

Values your organisation sets are read-only. **Save** keeps your changes. **Save and sign in** also signs you in. If something isn't valid, it says what in red, under that box, and nothing is saved.

**Setting up another computer:** on the **Directory** tab, choose **Export…** (**Export** on Linux) to save these settings as a small file, `shoossh.json`. Copy it to the other computer, and choose **Import…** on the same tab there. You sign in on the other computer, and it makes its own key.

## Being asked before a login

shoossh can show a pop-up before it signs a login:

> **Allow this SSH login?**
> Account: **root**
> Server: **web1**, SHA256:…

Choose **Yes** to let it go ahead, or **No** to refuse. **No** is the default button, and the answer after 30 seconds. On Windows, the pop-up counts the seconds down, and shows a warning sign for a forwarded request or anything else to be careful of. From the keyboard, press Alt+Y for **Yes**, or Escape for **No**.

When it asks depends on **Ask before each SSH login** in Settings:

| Choice | Asks about |
|---|---|
| Never | nothing |
| Only for requests forwarded from a server | logins a server you're connected to asks for through agent forwarding (`ssh -A`) |
| For forwarded or unspecified requests (the default) | those, and logins from PuTTY, WinSCP and older ssh, which leave out whether they're forwarded |
| For every login | every login |

### Allowing a host for a while

When shoossh can prove which server a login is for, the pop-up can also stop asking about logins to that server for 1 hour or 8 hours. On Windows, tick **Don't ask again for this server**, choose how long, then choose **Yes**. On Linux with `zenity`, choose **Yes, for 1 hour** or **Yes, for 8 hours**.

- **Proved by session binding.** OpenSSH 8.9 and later tell shoossh which server each connection is for, signed by that server's host key; shoossh checks that the login is for that same connection. For PuTTY, WinSCP and older ssh, the pop-up offers only Yes and No.
- **Per server, and per path.** A server is known by its host key. Allowing logins to web1 straight from your computer covers only those, and allowing them through jump1 covers only logins through jump1.
- **Privileged logins need their own.** Allowing an ordinary login covers only ordinary ones; allowing a privileged login, such as root, covers both. With **Privileged requests** set to always ask, the pop-up for privileged logins offers only Yes and No.
- **Only for your shoossh pass.** Keys added with `ssh-add` get Yes and No.

sudo pop-ups offer the same, for sudo from that host.

The tray's **Allowed hosts** menu lists what you've allowed, and choosing one forgets it. So do `shoossh hosts` and `shoossh hosts forget <fingerprint>`. Signing out, quitting the tray or restarting the agent forgets them all.

The tray's log, `tray.log`, records each session binding, such as *session-bind: logging in to web1 (SHA256:…)*, and says for each login whether the server was proved by it.

**A forwarded request you didn't start is a warning sign:** someone on that server may be using your connection to log in elsewhere as you. Refuse it, and tell your administrator.

On Linux, the pop-up needs a desktop and `zenity` or `ssh-askpass`. Without them, logins that need asking are rejected.

## Privileged access

Some servers treat powerful accounts, such as `root`, as needing privileged access, and some let you `sudo` with shoossh instead of a password. These are **privileged requests**, and they need the `access.privileged` role from your organisation. The menu item below appears once you have it.

By default, shoossh asks you about each one:

> Log in as root on web1, with privileged access: the server requires it for this account.

or

> Run sudo as alice on web1, without a password.

Choose **Yes** to allow that one request, or **No** to refuse it.

To stop it asking for a while, switch privileged access on:

1. Choose **Privileged access →** **For 15 minutes**, **For 1 hour** or **For 4 hours**.
2. The menu shows *Privileged access on until …* with the time left, and the icon's tooltip says so too.
3. When you're done, choose **Privileged access → Switch off**, or let it run out.

It switches itself off when the time is up, when you sign out, or if your organisation removes the role.

**Privileged requests** in Settings changes this:

| Choice | Switched on | Switched off |
|---|---|---|
| Ask, unless privileged access is switched on (the default) | no pop-up for your own logins; pop-up for requests from servers, such as sudo | pop-up for each |
| Always ask | pop-up for each | pop-up for each |
| Reject them | rejected | rejected |

Requests from servers ask even while it's switched on. So do any that **Ask before each SSH login** covers, such as logins from PuTTY. Allowing the server for a while in the pop-up stops it asking for that server.

With **Reject them**, the Privileged access menu item is hidden, and `sudo` asks for your password. Ordinary logins follow **Ask before each SSH login**.

## Locking shoossh

Choose **Lock** in the menu to stop shoossh answering. Until you choose **Unlock**:

- it offers no keys or certificates, and rejects every SSH login and sudo request, including those forwarded from servers;
- keys you added with `ssh-add` are held back too;
- `shoossh token` and `shoossh ssh-cert` are rejected.

You stay signed in, and SSH sessions already open stay open. It stays locked when you quit the tray or restart the computer. The log records each rejected request.

`shoossh lock` and `shoossh unlock` do the same from a terminal. shoossh also holds back by itself [while your screen is locked](client_installation.md#while-the-computer-is-locked).

## Your sign-in and your key

- **Your sign-in is kept only in the running tray.** After a restart, or after you quit the tray, you sign in again; the tray does that by itself. Signed in through Windows, it keeps only the current pass.
- **Your key never leaves your computer.** On Windows it's made inside the computer's TPM chip, if it has one, and can't be copied off. Servers see only a pass that lasts about an hour.
- **Signing out** stops new logins at once. On Windows you stay signed out, even after a restart, until you choose **Sign in…**. A pass already handed out expires within the hour.

## When something's wrong

| You see | Try |
|---|---|
| Orange icon, *Sign-in required* | **Sign in…** |
| A notification, *shoossh needs you to sign in* | Finish signing in in the browser. If it comes about every hour, see [Signing in through Windows](client_installation.md#signing-in-through-windows) |
| *Sign-in failed: …* | Check the message; often the browser was closed early. **Sign in…** again |
| *Sign in… (set up first)* | Open **Settings…** and fill in the three values |
| Blue icon, *Renewal failed, retrying at …* | Usually a network problem; it retries by itself. Your pass still works until the time shown |
| Grey icon, *The shoossh agent isn't running* | The tray restarts it by itself. If it stays grey, **Open log** to see why |
| Padlock icon, and every login rejected | You locked shoossh. Choose **Unlock** |
| Login rejected although the icon is green | The server hasn't granted you that account, or it needs privileged access and you chose **No** in the pop-up, lack the role, or have **Privileged requests** set to reject. The server's administrator can see why in its log |
| The icon disappeared, or the tray asked you to sign in out of the blue | The tray stopped and was started again. **Open log**: the report of why it stopped is just before *the tray stopped unexpectedly*. Send that part to whoever looks after shoossh |
| A pop-up you didn't expect | Choose **No**. If it says the request was forwarded, tell your administrator |

For anything else, **Open log** shows what the tray did.
