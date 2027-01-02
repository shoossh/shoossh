# shoossh: technical details

This page covers how shoossh works and how to set it up. For what shoossh is for, start with the [project overview](../README.md). For step-by-step setup, see [Registering shoossh with your identity provider](idp_registration.md), [Installing the client](client_installation.md) and [Installing the server](server_installation.md).

**SSH sign-in with short-lived, proof-of-possession access tokens, backed by a TPM key on Windows.**

A Windows SSH agent signs you in once, renews short-lived proof-of-possession (PoP) access tokens in the background, and presents them to the SSH host inside an SSH certificate. One TPM-backed key both binds the access tokens and signs the SSH login, and the private key never leaves the TPM.

Client and server both keep stock OpenSSH. shoossh adds two components:

- **A TPM-aware Windows SSH agent**
- **A server-side token verifier**

Both are one command-line program, `shoossh`.

## Status

**Working prototype.** Every component in the design is built, and the whole flow works end to end with Microsoft Entra ID: sign-in, key-bound tokens, SSH certificates, the renewing agent, the tray and the host verifier. On Windows, the MSI, the tray, a TPM key, OpenSSH and PuTTY logins have all worked against a Linux host running the verifier package.

| Component | Command | State |
|-----------|---------|-------|
| Sign-in and PoP tokens | `shoossh login`, `shoossh token` | Works against Entra. SHR binds access tokens to the key; Entra ignores DPoP |
| SSH certificate | `shoossh ssh-cert` | Works with stock OpenSSH |
| Host verifier | `shoossh-verifier verify` | Works with stock `sshd`. Grants are explicit: an Entra user, by tenant ID and object ID, per Unix account, in the host's `authorized_identities.d` or the user's `~/.shoossh/authorized_identities`. Root is allowed like any other account (unit-tested; the end-to-end test logged in as an ordinary user). The sudo helper for private home folders is untested with sudo |
| sudo (and other PAM services) with a shoossh pass | `shoossh-verifier pam-auth` | Packaged as `shoossh-pam`, through `pam_exec`. sudo is a privileged request: needs the privileged role, and the person's OK |
| Renewing SSH agent | `shoossh agent` | Works on Linux and Windows, including PuTTY through Pageant's pipe |
| Tray app | `shoossh tray` | Works on Windows and Linux (StatusNotifierItem); not built for macOS |
| TPM key | `shoossh login --key-store` | Works on Windows. Falls back to a software key elsewhere |
| Refresh token | | Kept only in the agent's memory, never on disk. Encrypted in memory with CryptProtectMemory on Windows; the agent is non-dumpable on Linux |

Known gaps:

- **Entra doesn't bind the refresh token to the key.** A stolen refresh token can mint tokens for another key. Keeping it only in the agent's memory means there's no file to copy, but malware running as you can still ask the agent for access tokens. See [step 3](#3-get-and-renew-the-api-access-token).
- **`authorized_keys` still works alongside shoossh.** `sshd` checks `~/.ssh/authorized_keys` before it asks the verifier, so a key there logs in without shoossh's grants, roles or log. To make shoossh the only way in, set `AuthorizedKeysFile none`: the `shoossh-verifier` package offers to (see [step 4](#trying-it-the-shoossh-sign-in-tool)), but by default leaves `authorized_keys` on.
- **Packaging:** Debian packages for the verifier (see [step 4](#trying-it-the-shoossh-sign-in-tool)), and an unsigned Windows MSI. Nothing yet for other Linux distributions, and no code signing. No licence has been chosen yet.

## Flow

```mermaid
sequenceDiagram
    participant A as Windows SSH agent
    participant T as Windows CNG and TPM
    participant I as Identity provider
    participant C as OpenSSH client
    participant H as SSH host and token verifier

    rect rgb(232, 240, 252)
        Note over A,I: Initial sign-in
        A->>T: Create a non-exportable signing key
        T-->>A: Public key and key handle
        A->>I: Open browser for user sign-in
        I-->>A: Return authorization code via browser redirect
        A->>I: Exchange authorization code, naming the key (req_cnf)
        I-->>A: ID token and refresh token
        Note over A: Use ID token for sign-in details and keep refresh token in memory only
    end

    rect rgb(236, 246, 238)
        Note over A,I: Background renewal before expiry
        A->>I: Send refresh token and API scope, naming the key (req_cnf)
        I-->>A: PoP access token bound to the key, and replacement refresh token
        A->>A: Update SSH certificate with the new access token
    end

    rect rgb(250, 241, 230)
        Note over C,H: Each new SSH connection
        C<<->>H: Exchange keys and establish SSH session ID
        C->>A: List available SSH identities
        A-->>C: SSH certificate containing current PoP access token
        opt Public-key probe
            C->>H: Offer the certificate
            H-->>C: PK_OK if the certificate is acceptable
        end
        C->>A: Request signature over session ID and login request
        A->>T: Sign with the same TPM key
        T-->>A: SSH signature
        A-->>C: SSH signature
        C->>H: Send certificate and signed login request
        H->>H: Check token audience, expiry, SSH scope, and account policy
        H->>H: Match token thumbprint to certificate key and verify SSH signature
        H-->>C: Accept or reject login
    end
```

## How it works

The identity provider is Microsoft Entra ID. shoossh uses one app registration, which does two jobs: it's the public client the agent signs in with, so there's no client secret, and it exposes the API, with an `ssh.login` scope, that SSH hosts accept tokens for.

### 1. Create the key

The agent uses Windows CNG and the Microsoft Platform Crypto Provider to create a non-exportable, TPM-backed key. Windows performs signing for the agent, and the TPM protects the private key.
([CNG key storage providers](https://learn.microsoft.com/en-us/windows/win32/seccertenroll/cng-key-storage-providers))

`shoossh login` creates the key in the TPM when there is one (`--key-store auto`, the default), as an ECDSA P-256 key stored per user. Without a TPM, or on Linux and macOS, it falls back to a software key in a file only you can read. `--key-store tpm` insists on the TPM, and `--key-store software` avoids it. If you already have a software key, the next `shoossh login` on a computer with a TPM replaces it with a TPM key and deletes the old key file. `shoossh status` shows where the key is.

### 2. Sign in once

The agent opens the browser for an Entra sign-in: the OIDC authorization code flow with PKCE and a `http://localhost` redirect. It asks for `openid profile email offline_access`.

When the agent exchanges the authorization code at Entra's token endpoint, it names the key, as described in step 3. Entra returns:

- an **ID token**, signed evidence of who authenticated. The agent uses it to show account details in its interface.
- a **refresh token**, which the agent keeps in memory for step 3. It is never written to disk.

The agent keeps the rest of the sign-in in memory too: the tenant, app and scopes, and the key's thumbprint. The one thing saved is the account last used, its name and Entra's `sub`, in `last-account.json`: the next sign-in suggests that account to Entra, and says so if a different one signs in. Before 0.3.11 a `session.json` held the rest; the agent deletes it.

Entra also returns an access token for Microsoft Graph, which the agent doesn't use.

([Microsoft identity platform and the authorization code flow](https://learn.microsoft.com/en-us/entra/identity-platform/v2-oauth2-auth-code-flow), [ID tokens](https://learn.microsoft.com/en-us/entra/identity-platform/id-tokens))

### 3. Get and renew the API access token

The agent sends the refresh token back to the token endpoint with the API's scope, for example `api://shoossh-ssh/ssh.login`. An Entra refresh token can get access tokens for any API the app registration has permission to call, so this is how a public client exchanges its sign-in for an API token. (RFC 8693 token exchange and on-behalf-of need a confidential client.)

Each request asks for the access token to be bound to the key. shoossh supports two proof-of-possession schemes:

| Scheme | What the token request carries | Token returned |
|--------|--------------------------------|----------------|
| **SHR** (signed HTTP request), Entra's scheme used by MSAL. **The default.** | `token_type=pop` and `req_cnf`, which names the key's thumbprint | `token_type` `pop`, with `cnf.kid` set to the key's thumbprint |
| **DPoP** ([RFC 9449](https://datatracker.ietf.org/doc/html/rfc9449)) | A `DPoP` header: a proof JWT signed by the key | `token_type` `DPoP`, with `cnf.jkt` set to the key's thumbprint |

The agent checks every access token it gets. If the token type or `cnf` claim doesn't match the key, the agent rejects the token rather than use a bearer token in its place.

Access tokens are short-lived. Before each one expires, the agent refreshes again and updates the SSH certificate it offers. When Entra rotates the refresh token, the agent keeps the new one. The tray app shows credential status, and prompts you to sign in again when silent renewal stops working.

**How Entra handles the schemes:**

- **SHR works.** Entra returns the API access token as `token_type` `pop`, with `cnf.kid` equal to the key's thumbprint.
- **Entra ignores DPoP.** For a public client it issues plain bearer tokens.
- **The refresh token is not bound to the key.** With SHR, the token request only names the key, and nothing in it is signed by the key. Entra accepts the refresh token with a request naming a different key, and issues an access token bound to that key.

#### With a refresh token: Linux, and Windows when it can't vouch for you

A stolen access token is useless without the key, but a stolen **refresh token** is enough to get access tokens for a key of the thief's own, and to log in. An Entra refresh token lasts up to 90 days, and each use returns a new one with 90 days of its own, without cancelling the old one. So a thief could keep a stolen token going for as long as Entra allows. That is why shoossh never writes the refresh token to disk. Only the running agent (or the tray, which runs it) holds it, in memory:

- `shoossh login` and the tray's **Sign in…** hand the new refresh token to the agent over its pipe or socket, which only your account can open. Other commands, such as `shoossh token` and `shoossh ssh-cert`, ask the agent for an access token. No request ever returns the refresh token itself.
- It's **only ever sent to the address it came from**, the token endpoint that issued it. Nothing about that address is built in, so the rule is the same for any identity provider. The token and its address are one sealed value (`internal/entra/refresh.go`), in memory and when `shoossh login` hands it to the agent, and the code that sends it takes no other address. It doesn't follow redirects, the agent takes only an `https` address, and checks each request's address once more just before it goes out. A replacement token is tied to the same address.
- On Windows the token is encrypted in memory with `CryptProtectMemory`, decrypted only while a request is sent, so it doesn't appear in crash dumps, the page file or the hibernation file. On Linux the agent marks itself non-dumpable, so other programs running as you can't attach a debugger or read its memory (root still can), and it writes no core dumps.
- When the agent stops, or the computer restarts, the token is gone, and you sign in again. The tray does that by itself when it starts. It doesn't force the account picker, so if the browser is still signed in to Microsoft, the sign-in usually finishes without a prompt.

This leaves nothing on disk for someone to copy: other users, someone reading the disk offline, or malware that only reads files. It doesn't stop malware running as you from asking the agent for access tokens, just as it can ask the agent to sign SSH logins. On Windows, silent sign-in (below) does away with the refresh token.

**If a refresh token may have been stolen,** have an Entra administrator open the user and choose **Revoke sessions**. Signing out of shoossh isn't enough: it only makes the agent forget its own copy. Access tokens already issued keep working until they expire, usually within about an hour; to block logins to a server at once, remove the person's grants there. To limit how long a stolen token can be used at all, set a sign-in frequency with [Conditional Access](idp_registration.md#7-conditional-access-recommended): an app can't ask Entra for a shorter refresh token.

#### Without one: silent sign-in on Windows

On a Windows computer joined to Entra, or with a work account added, the agent signs in afresh for every pass and **never asks for a refresh token** (`internal/entra/silent.go`, `cmd/shoossh/silent.go`). Windows holds the lasting sign-in, its primary refresh token, tied to the computer's TPM where it has one.

1. The agent starts an ordinary authorization code sign-in, with PKCE, `prompt=none`, the last account as `login_hint`, and no `offline_access`. It makes the request itself: no browser opens.
2. For each address it asks at, it gets proof of the Windows sign-in from `IProofOfPossessionCookieInfoManager`, the interface Edge uses, and sends it as the headers `x-ms-RefreshTokenCredential` and `x-ms-DeviceCredential`. A proof is a credential for a few minutes. It goes only to the scheme and host of the sign-in endpoint; a redirect anywhere else ends the attempt. If Entra wants its own nonce in the proof, the agent gets one and tries once more.
3. It reads the code from Entra's redirect to `http://localhost/login-callback`, without opening that address, and exchanges it for an access token bound to shoossh's key. It does the same again for the `pam.login` scope.

It does this when it starts and at each renewal, 15 minutes before a pass expires.

- **If Entra declines,** such as for MFA, the tray shows a notification and opens the browser, once the screen is unlocked. That sign-in asks for no refresh token either: it gets an access token, and a second for PAM if the agent has had one before, and the agent tries silently again at the next renewal. If nobody signs in, the agent asks Entra again every 15 minutes.
- **If Entra can't be reached,** or answers with a server error, the agent retries, and doesn't open the browser.
- **The account never changes by itself.** The ID token's `sub` must be that of the current sign-in or, when starting, of the last account used. If Windows is signed in as someone else, the agent doesn't switch: the browser opens instead.
- **Signing out lasts** until you choose **Sign in…**, even if the computer restarts.
- **A refresh token is used as above** when Windows has no work account to vouch for, when you sign in with an account that isn't Windows', with the `dpop` scheme, or with `silent_sign_in` set to `off`. If Windows turns out to be able to sign in that same account, the agent drops the refresh token.

This takes away what a thief could carry off and use for months. It doesn't stop malware running as you: it can ask Windows for the same proofs, with or without shoossh, or ask the agent.

([MSAL: proof-of-possession tokens](https://learn.microsoft.com/en-us/entra/msal/dotnet/advanced/proof-of-possession-tokens))

### 4. Connect with stock OpenSSH

The agent gives the SSH client a certificate that contains the current PoP access token. On the host, the verifier runs through `AuthorizedKeysCommand` and:

1. checks the token's signature against Entra's published keys, and its issuer (`https://login.microsoftonline.com/<tenant-id>/v2.0`), tenant (`tid`), audience (the API's application ID) and expiry
2. checks that the `scp` claim includes `ssh.login`
3. checks that the key thumbprint in the token's `cnf` claim (`cnf.kid` for SHR) matches the certificate's public key
4. checks that the user, named by tenant ID (`tid`) and object ID (`oid`), has been granted a login as the requested Unix account

For the issuer and audience to look like this, the app registration must issue v2 access tokens: set `api.requestedAccessTokenVersion` to `2` in its manifest (`accessTokenAcceptedVersion` in the older manifest format). Without it, Entra issues v1 tokens, with issuer `https://sts.windows.net/<tenant-id>/` and the Application ID URI as the audience.

OpenSSH then checks the normal login signature, which proves possession of that same key for this specific connection.
([opkssh](https://github.com/openpubkey/opkssh) is prior art for this approach.)

**Confirming signatures.** The agent can ask before signing, with `confirm_logins` set to `all`, `forwarded-or-unspecified` (the default), `forwarded` or `none` (see [confirming logins](client_installation.md#confirming-logins)). It tells forwarded requests apart with OpenSSH's `session-bind@openssh.com` extension. From OpenSSH 8.9, `ssh` binds each agent connection to the server it's for, with the server's signature over the session ID, which the agent checks. It also marks a connection it opens to relay a forwarded request as forwarding. A server on the far end can add binds of its own but can't remove that mark, so a forwarded request can't pass as a local one. Connections that send no bind, from PuTTY or older clients, are unspecified: `forwarded` doesn't ask about them, and `forwarded-or-unspecified` does. Pageant window messages each count as a connection of their own. The pop-up reads the account from the login request: method `publickey`, or OpenSSH's `publickey-hostbound-v00@openssh.com`. A request whose account name has line breaks or other characters that don't show is refused, as a server could use them to add words to the pop-up or the log; the comment of an added key with any isn't shown. It names servers from `~/.ssh/known_hosts` entries that aren't hashed. It shows the account and the servers' names in bold. On Windows it's a small window of shoossh's own (a message box if that can't open), with **No** as the default. Elsewhere it's `zenity`, with the text in Pango markup and every name escaped, since a PAM challenge carries the host's own name and service; or, when `SSH_ASKPASS` is set or there's no `zenity`, `ssh-askpass` with `SSH_ASKPASS_PROMPT=confirm`, as `ssh-add -c` uses, in plain text. One question is shown at a time, and anything but a clear yes refuses. The agent logs every request to sign, asked about or not, in one line: the account, the server and the server it was forwarded from, named as in the pop-up, and the outcome, such as `login as root on web1 (SHA256:…): signed, approved in the pop-up`. A refusal says why: `denied in the pop-up` (No, Escape or the window closed), `no answer in the pop-up in time`, `the pop-up couldn't be shown`, or a setting, such as `privileged requests are set to deny`. Signing is the answer to the server's challenge. Whether the server then let the login in is in its own log. Each `session-bind@openssh.com` goes in the log too, as `session-bind: logging in to web1 (SHA256:…)` or `forwarding the agent to …`, with its hop on the connection, and a refused one with the reason; each login line says whether the server was `proved by session-bind`, `not named by a session-bind`, or `not proved`, and an unbound one says `not session-bound`.

**Allowing logins to a server for a while.** A login's server is proved, as OpenSSH's own agent checks, when the connection's last bind isn't forwarding, the login request's session ID is that bind's, and a `publickey-hostbound-v00@openssh.com` request names that bind's host key; every earlier bind must be forwarding. The path is then the bound host keys in order: the first bind comes from the person's own `ssh`, so a server they forward to can only make paths that start with itself. For such a login the pop-up offers **Yes, for 1 hour** and **Yes, for 8 hours**, keyed by the path's SHA256 fingerprints: the same server straight, or through other servers, is another key. A server allowed through a forwarding server lets that server log in there silently for the time chosen, which is what the person allowed. An ordinary login's allowance doesn't cover privileged ones; a privileged one's covers both; `privileged_requests = ask` never offers it for privileged ones. Added keys never get it. Allowances are in the agent's memory only; signing out forgets them. `TestOpenSSHForwarding` checks this against the installed `ssh` and `sshd`.

**While the screen is locked.** With `locked_requests` set to `deny`, the default, the agent checks the screen lock on every request. While locked, `List` is empty, and signatures and the PAM certificates are refused, for added keys too, without asking; the log says `refused: this computer is locked`. `ssh` lists keys before it asks for a signature, so most logins stop there: each listing goes in the log as `keys requested while this computer is locked: none offered`, and each request for the PAM certificates likewise. The tray's own listing, every 5 seconds for its menu, uses the control socket and isn't logged. Locking and unlocking are logged when a request, such as the tray's, first finds the change. Renewal and the control socket, including `access-token@shoossh.org` and signing out, carry on. On Windows it reads the session's state with `WTSQuerySessionInformation` (`WTSSessionInfoEx`): locked or disconnected, except in session 0. On Linux it reads `LockedHint` from `systemd-logind`: locked when the user has graphical sessions and all of them are. On macOS it isn't implemented. If the state can't be read, the computer counts as unlocked, and the log says so. `allow` turns the check off.

## Trying it: the `shoossh` sign-in tool

`shoossh` is a command-line tool that runs the whole flow against Microsoft Entra ID. On Windows the key lives in the TPM; elsewhere it's a software key.

```
go build ./cmd/shoossh
```

`shoossh` keeps its key, session and logs in `~/.config/shoossh` (`%AppData%\shoossh` on Windows), or in `--dir` / `SHOOSSH_DIR`. The tenant, client ID, API scope, scheme and key store can be given as `SHOOSSH_TENANT`, `SHOOSSH_CLIENT_ID`, `SHOOSSH_API_SCOPE`, `SHOOSSH_SCHEME` and `SHOOSSH_KEY_STORE` instead of flags.

**Entra app registration.** One app registration does both jobs:

1. **The API.** In its *Expose an API* page, set an Application ID URI (the suggested `api://<application-id>`, or a name such as `api://shoossh-ssh`) and add a scope named `ssh.login`.
2. **The client.** Add a *Mobile and desktop applications* platform with the redirect URI `http://localhost/login-callback`. Entra ignores the port of a `localhost` redirect URI, so `shoossh login` can use any free port: it lets the system pick one each time. Set *Allow public client flows* to **Yes**. Under *API permissions*, add its own `ssh.login` scope, from *My APIs*.

The client ID shoossh signs in with is then the same application ID that hosts accept as an audience. A separate registration for the client also works, if you'd rather keep them apart.

**Step 1: start the agent and sign in.** The refresh token is kept only in the agent's memory, so start the agent first: the tray app (see below), or `shoossh agent` in another terminal. Then sign in. This opens the browser, saves the key under your user config directory, and hands the sign-in to the agent:

```
shoossh agent &
shoossh login --tenant <directory-tenant-id> --client-id <client-app-id> --api-scope api://shoossh-ssh/ssh.login
```

The sign-in callback listens on `localhost`, on any free port. If your browser is on another computer, forward a port over SSH and name it, for example `ssh -L 8400:localhost:8400 <host>` and then `shoossh login --redirect-port 8400` (or set `SHOOSSH_REDIRECT_PORT`, which the tray also uses). Entra ignores the port, so the registered redirect URI doesn't change.

The sign-in URL carries a random secret, for example `http://localhost:3000/login/<secret>`, and any other path on the port gets a 404. Without it, anyone else who can reach the port, such as another user of the same computer, could start the waiting sign-in, sign in as themselves, and leave their refresh token in your agent. `login` also warns when you sign in as a different account from last time.

Without a running agent, `login` refuses, because the sign-in would be lost straight away. The exception is `login --api-scope`, which still prints an access token, for trying out a tenant; it says that the sign-in isn't kept. After a restart, sign in again.

**Step 2: get a PoP access token for the API.** This asks the agent; the token is printed on stdout:

```
shoossh token --api-scope api://shoossh-ssh/ssh.login
```

`shoossh status` shows who is signed in, the key's thumbprint and the agent's state. It asks the running agent; without one, it shows only the account last used.

`shoossh logout`, or **Sign out** in the tray, makes the agent forget the refresh token and stop offering its certificate, so new SSH logins need a new sign-in. The key and saved settings stay. Access tokens already issued can't be recalled, so a certificate copied elsewhere stays usable until its token expires, within about an hour, and open SSH sessions stay open. Your browser stays signed in to Microsoft, so the next sign-in asks which account to use rather than signing straight back in.

**Step 3: get an SSH certificate.** This gets a fresh access token from the agent and writes `~/.ssh/id_shoossh`, `id_shoossh.pub` and `id_shoossh-cert.pub`:

```
shoossh ssh-cert
```

The certificate is signed by the shoossh key itself, and carries the access token in a `pop-token@shoossh.org` extension. It doesn't list the accounts it may log in as: since it's self-signed, such a list would be your own choice and prove nothing. Every certificate lists the one principal `shoossh`, and the verifier on each host decides which accounts your identity may use, so the same certificate works for `ssh root@host` and `ssh alice@host` alike, as far as that host's grants allow. It expires when the token does, after about an hour, so run the command again for a new one. `ssh -i ~/.ssh/id_shoossh <unix-user>@<host>` presents it, but a host only accepts it once the token verifier is installed there.

`shoossh` remembers the API scope from the last `login` or `token`, so `--api-scope` can usually be left out.

A TPM key can't be written to a file, so with one `ssh-cert` refuses and you use the agent instead.

**Or let the agent do it.** Instead of running `ssh-cert` every hour, point `ssh` at the shoossh agent from step 1, which is also an SSH agent:

```
shoossh agent
```

The agent offers the current certificate to `ssh`, and signs each login itself, so the key never leaves it and no key file is written. It gets a fresh token and certificate 15 minutes before each one expires (`--renew-before` changes that). It checks that deadline every 15 seconds, so a computer waking from sleep renews straight away. Network errors are retried with backoff, from 30 seconds up to 5 minutes. If Entra refuses the refresh token, the agent forgets it, reports *sign-in required* and stops asking Entra. A new `shoossh login` takes effect at once, without a restart. A newly started agent also reports *sign-in required* until you sign in. If that sign-in created a new key, such as moving to the TPM, the agent switches to it. `shoossh status` shows the agent's state, the certificate's expiry and the next renewal.

Point `ssh` at the agent:

- **Windows:** the agent listens on a named pipe for your account, `\\.\pipe\shoossh-agent-<your SID>`, which only your account (and SYSTEM) can open. Pipe names are shared across the machine, so naming it for you lets each user on a shared computer have their own. It's separate from the Windows ssh-agent service's pipe, so the two can run side by side. shoossh checks that the pipe it connects to is served by a process running as you, so another user can't pose as your agent by taking the name first. The tray sets `SSH_AUTH_SOCK` for your account to the pipe when it starts, if it's unset or still names the old shared pipe; windows opened after that use it. If you've pointed `SSH_AUTH_SOCK` somewhere else, the tray leaves it and says so in its log. On Windows, run the agent through the tray app (below) rather than on its own.
- **PuTTY, WinSCP and other PuTTY-based programs (Windows):** these don't use `SSH_AUTH_SOCK`; they ask Pageant. The shoossh agent also answers on Pageant's named pipe (`\\.\pipe\pageant.<user>.<hash>`), so they log in with the shoossh certificate with no setup. PuTTY needs 0.78 or later to use certificates, and checks that the pipe belongs to you before using it; only your account can open it. If a real Pageant is running, it has the pipe and shoossh leaves it alone, noting it in the log. `shoossh status` shows the pipe name; `--pageant=false` turns this off. Pageant's older window interface, which any program on your desktop could pose as, is off unless you pass `--pageant-window`.
- **Linux and macOS:** the agent prints its socket path, `~/.config/shoossh/agent.sock` by default. `export SSH_AUTH_SOCK=` that path.

**The control socket.** shoossh's own commands and the tray reach the agent's controls on a second address: `~/.config/shoossh/control.sock` on Linux and macOS, `\\.\pipe\shoossh-control-<your SID>` on Windows, with the same protections as the agent's pipe. The controls are agent protocol extensions: handing over a new sign-in (`sign-in@shoossh.org`), saying who is signed in (`session@shoossh.org`), signing out (`sign-out@shoossh.org`), switching privileged access on (`privileged@shoossh.org`), listing and forgetting hosts allowed for a while (`host-grants@shoossh.org`) and getting an access token (`access-token@shoossh.org`). They're answered only there. The address `ssh` uses, which `ssh -A` and PuTTY forward to servers, answers only what a server may ask for: keys, signatures, `session-bind@openssh.com` and the PAM certificates (`pam-certificates@shoossh.org`). So a server you forward your agent to can't switch privileged access on, sign you in as someone else, take tokens or sign you out. Never point `SSH_AUTH_SOCK` at the control socket.

**Other keys.** The agent also holds keys added with `ssh-add` (or a Pageant client), so it can stand in for `ssh-agent` or Pageant. They're kept only in memory, each private key encrypted there as the refresh token is (`CryptProtectMemory` on Windows; the agent is non-dumpable on Linux), and opened only for each signature. `List` offers the shoossh certificates first, then the added keys in the order added; at most 64. Lifetimes (`ssh-add -t`) are honoured, and each key is destroyed when its time is up. `ssh-add -c` makes each use of that key ask with the same pop-up as `confirm_logins`, which also covers added keys. Constraint extensions, such as `ssh-add -h`'s destination restrictions, are refused rather than ignored, as are DSA keys and FIDO (`-sk`) keys. `ssh-add -d` and `-D` remove added keys only: the shoossh key can't be removed, so sign out instead. `ssh-add -x` locks the whole agent, as OpenSSH's does: nothing is listed or signed, the shoossh certificate included, and its own extensions are refused except signing out; a wrong passphrase costs a second. Privileged requests concern only the shoossh certificates. The agent never hands out private keys. Additions, removals, expiries, locking and unlocking go to the agent's log. `TestOpenSSHAdd` checks this against the installed `ssh-add`.

**The tray app.** `shoossh tray` puts a shoossh icon in the notification area and runs the agent itself, so it's the one thing to start when you log on. It takes the same flags as `shoossh agent`. The icon shows the state at a glance:

| Icon | Meaning |
|------|---------|
| Green swoosh | A current certificate. The menu shows who you're signed in as, when it expires and when it renews |
| Blue swoosh | Starting, or a renewal failed while the certificate is still valid; it is retrying |
| Orange **!** | No usable certificate: sign-in required, or renewal failing after the certificate expired |
| Grey swoosh | No agent is running |

The first two lines show the state, each with a coloured dot: green when signed in and when the certificate is valid, blue while renewal is being retried, orange-red when you need to act, grey when signed out or stopped. The menu has **Sign in…**, which signs in again in your browser with the tenant, app and API scope from Settings and the same key, then renews straight away. When the tray starts and its agent holds no refresh token, it does this once by itself. It also has **Sign out** (see `shoossh logout`), after which it stays signed out until you choose **Sign in…**, **Renew now**, **Open log** (`tray.log` in the `shoossh` settings folder) and **Quit**, which stops the tray and its agent. If an agent is already running, for example `shoossh agent` started separately, the tray shows that agent's state instead, and starts its own if that one stops. **Settings…** opens a page in your browser for the tenant ID, client ID and API scope. On first run, with nothing set up, it opens by itself, and **Save and sign in** goes straight on to the Microsoft sign-in. The page is served only on `127.0.0.1`, at an address with a fresh secret in it, so another program or user on the computer can't change your settings through it. It also checks the request's host and origin, so a web page can't post to it. It closes after 15 minutes without use.

**Settings** is a native window on Windows. On Linux, which has no GUI toolkit shoossh could use without a large dependency, it's a page in the browser, served on the loopback address at a URL with a fresh secret while it's open. Windows falls back to that page if the window can't open. Both share the same fields and checks, on two tabs: **Directory**, for where to sign in and setup files, and **General**, for the options. They open on General unless there isn't enough to sign in with. The page's tabs are radio buttons and CSS, as its content policy allows no scripts. Saving always saves both tabs, and a mistake on the hidden one brings it to the front.

Both can also be filled in from a **setup file** an administrator hands out: JSON in the same form as `client.json` (`internal/settings/setup.go`). **Import…** opens one, with the Windows Open dialog or a file box on the page, and pasting text that starts with `{` into a text box does the same; on Windows, where a one-line box keeps only the first line of a paste, the whole text is read from the clipboard. Every value is checked as when saving, and unknown names are refused, so a misspelling isn't silently dropped. The form is filled in but not saved, and fields under policy are left alone. Files are limited to 64 KB; UTF-8, with or without a byte-order mark, and UTF-16 (Notepad's "Unicode") are accepted.

**Export…** writes one (`cmd/shoossh/settingsexport.go`), with the Windows Save As dialog or as a download from the page. It takes the form's values, then those in effect from policy, the installer and the environment. It checks the form as saving does, saves nothing, and refuses to write a file without all three sign-in values.

**Where settings come from.** Each value is taken from the first of these that sets it:

1. **Your organisation's policy**, shown read-only in Settings. On Windows, string values `TenantId`, `ClientId`, `ApiScope`, `ConfirmLogins`, `PrivilegedRequests`, `LockedRequests` and `SilentSignIn` under `HKEY_LOCAL_MACHINE\SOFTWARE\Policies\shoossh`, set by Group Policy or Intune. Elsewhere, `/etc/shoossh/client.json`, in the same form as the user's file.
2. **Your own settings**, from Settings, in `settings.json` in the shoossh settings folder. An empty box means "use the value below", and the page shows what that is.
3. **The installer's defaults** (Windows): the same values under `HKEY_CURRENT_USER\SOFTWARE\shoossh`.
4. **Environment variables**: `SHOOSSH_TENANT`, `SHOOSSH_CLIENT_ID`, `SHOOSSH_API_SCOPE`, `SHOOSSH_CONFIRM_LOGINS`, `SHOOSSH_PRIVILEGED_REQUESTS`, `SHOOSSH_LOCKED_REQUESTS` and `SHOOSSH_SILENT_SIGN_IN`.

On Linux, shoossh stops if someone else could change these files, as `ssh` does for `~/.ssh/config`. `client.json` and its folder must be owned by root, not be writable by group or others, and not be symlinks. Your `settings.json` must be owned by you or root, and not be writable by group or others. Otherwise shoossh doesn't sign in, renew, save settings or offer any keys, including those added with `ssh-add`. It says which file is at fault in the tray's menu, in Settings and in the log, and doesn't change it. Going on without the file would drop whatever it restricts. The agent checks every 5 seconds, so it carries on once the file is fixed. On Windows, the policy is in a part of the registry only administrators can change, and your settings are in your profile.

`shoossh login` uses the same settings when `--tenant` and `--client-id` aren't given. There's no setting for which accounts to log in as: you name the account in `ssh <account>@<host>`, and the host's verifier decides whether you may use it.

**Installing on Windows.** `packaging/windows/build.sh` builds `dist/shoossh-<version>-x64.msi` with `wixl` from msitools (`apt install wixl` on Debian). The MSI installs for the current user only, so it needs no administrator rights. It:

- puts `shoossh.exe` and `shoossh-tray.exe` in `%LOCALAPPDATA%\Programs\shoossh`;
- starts the tray at logon (a `Run` entry under `HKEY_CURRENT_USER`) and straight after installing;
- adds **shoossh** to the Start menu;
- stops a running tray before an upgrade or removal, and starts the new one after an upgrade.

The tray then sets `SSH_AUTH_SOCK` and opens Settings for anything not yet set up. To roll it out with the settings filled in, pass them as properties, which become the installer's defaults:

```
msiexec /i shoossh-<version>-x64.msi /qn TENANT=<tenant-id> CLIENT_ID=<client-id> API_SCOPE=api://<app-id>/ssh.login
```

An upgrade without those properties keeps the ones from before. To lock values so users can't change them, set them by policy instead (see above). Removing shoossh keeps your settings folder (`%APPDATA%\shoossh`), and with it your key. The MSI isn't code-signed yet, so Windows SmartScreen warns before installing it.

The tray started at logon is a watchdog: it holds the one-per-session lock and runs the real tray as a child process (the same program and arguments, with `SHOOSSH_TRAY_CHILD=1`). When the child exits with code 0 (**Quit**, or the session ending), the watchdog exits too. Otherwise it logs the exit code and starts the child again after 5 seconds, giving up after 5 unexpected exits within 10 minutes. The 5 seconds also let the installer's `taskkill /F /IM shoossh-tray.exe` stop the watchdog before it could restart a tray mid-upgrade. The child sends Go's report of a fatal error (a panic or deadlock) to the end of `tray.log` with `debug.SetCrashOutput`; a GUI program has no stderr, so otherwise a crash would leave no trace.

A binary named `shoossh-tray` runs the tray when it's started without a command, as the installer's does. Built by hand, make it a GUI program so no console window opens: `go build -ldflags -H=windowsgui -o shoossh-tray.exe ./cmd/shoossh`. The tray also runs on Linux desktops that support StatusNotifierItem, such as KDE, and GNOME with the AppIndicator extension. The `shoossh` Debian package starts it at each desktop login, through `/etc/xdg/autostart/shoossh-tray.desktop`; the entry is skipped once the program is removed. It starts the tray with `--quiet-until-set-up`, so for someone who hasn't set shoossh up, the tray doesn't open Settings by itself; it waits for **Settings…** or **Sign in…** to be chosen. The package also adds **shoossh** to the applications list, which starts the tray without that option.

On Linux, one tray runs per user and shoossh directory: it holds a lock on `/run/user/<uid>/shoossh-tray-<hash>.lock`, or `tray.lock` in the shoossh directory if there's no runtime directory. A second one started by hand shows a desktop notification and stops. If nothing on the session bus owns `org.kde.StatusNotifierWatcher`, the desktop can't show tray icons, and the tray logs how to fix it: after 30 seconds at login, or after 3 seconds and with a notification when it's started by hand. The icon appears by itself once the desktop supports it.

It isn't built for macOS.

**Step 4: install the verifier on the SSH host.** The verifier is a program of its own, with none of the client's code, run by `sshd` as `shoossh-verifier verify --connection %C %u %k %t`.

*On Debian and Ubuntu*, build the packages from the `debian/` directory and install them on the host. `dpkg-buildpackage` writes them to the parent folder, versioned from `debian/changelog`. It needs debhelper, config-package-dev and Go 1.26.12 or later (`golang-1.26-go` from trixie-backports), but not root. Add `-B -aarm64` to cross-build. `./build.sh` builds everything a release has (the packages, the Windows installer and Linux binaries) into `dist/`, as the release workflow does:

```
sudo apt install debhelper config-package-dev golang-1.26-go/trixie-backports
dpkg-buildpackage -us -uc -b
sudo apt install ../shoossh-verifier_<version>_amd64.deb
```

`shoossh-verifier` installs `/usr/bin/shoossh-verifier`, which has the two commands a server needs, `verify` for `sshd` and `pam-auth` for PAM. It doesn't need the `shoossh` package, which is only the client.

**From before 0.5.0,** when both were in `/usr/bin/shoossh`: the packages update the `sshd` and `sudo` settings they manage. `shoossh verify` and `shoossh pam-auth` still work, by running the `shoossh-verifier` beside them, so settings you wrote yourself keep working while `shoossh` stays installed. The package names any it finds, in `/var/log/shoossh.log` too, but doesn't change them. Once they name `shoossh-verifier`, you can remove `shoossh` from a server that nobody signs in from: `sudo apt remove shoossh`.

It installs without asking anything, and changes nothing until it is configured. `dpkg-reconfigure shoossh-verifier` asks about the host: the Entra tenant ID, the shoossh application (client) ID, the API's audiences (by default `api://<app-id>` and the ID itself, from the application ID), any required app roles, the role that relaxes the UPN check, the login group, the role privileged accounts need, and whether to keep accepting keys in `authorized_keys`. It doesn't ask who may log in: that's up to each account's `~/.shoossh/authorized_identities`, or `allow` lines you add in `/etc/shoossh/authorized_identities.d/` (see below). It checks each answer and asks again if one is invalid. Then it:

- creates the `shoossh` system user, the `shoossh-users` group, `/var/cache/shoossh` and `/var/log/shoossh.log` (rotated weekly);
- installs `/etc/sudoers.d/shoossh`, which lets the verifier run its `read-identities` command as root, for users' `authorized_identities` files (see below);
- writes `/etc/shoossh/verifier.conf`, in place of the example the package puts there, which explains every setting and turns nothing on, checked with `shoossh-verifier verify --check-config` first. If the check fails, it leaves the file as it was and says which line to fix. If you edit the file by hand, your changes are kept: a later upgrade asks before replacing them, and reconfiguring starts from what's in the file;
- adds `/etc/ssh/sshd_config.d/shoossh.conf` (the `AuthorizedKeysCommand`, and `PermitUserEnvironment` for the `SHOOSSH_*` variables) and reloads `sshd`, if you agree. It doesn't add it if `sshd` already has another `AuthorizedKeysCommand`, because `sshd` uses only the first one and this would silently replace it. It removes it again if `sshd -t` rejects the result. Removing the package takes it out.
- if you choose not to keep `authorized_keys`, adds `AuthorizedKeysFile none` to that file, for every account including root, so shoossh is the only way to log in with a key. `sshd` checks `authorized_keys` before it asks shoossh, so while it's on, a key there gets in without Entra, grants, roles or a log entry. It also adds a login `Banner` saying keys in `authorized_keys` aren't used here, because `sshd` can't explain a refused key itself: the banner is the only text a client sees before logging in. The text is in `/etc/shoossh/sshd-banner`, which you can edit; a banner `sshd` already shows is kept instead. `sshd` uses the first `AuthorizedKeysFile` it reads, so the package checks with `sshd -T` afterwards and says so if another setting still wins. Passwords and other login methods aren't changed. Test shoossh logins first, for example with `shoossh-sshd-test` below, so you don't lock yourself out.

Run `sudo dpkg-reconfigure shoossh-verifier` to change the answers. To set up many hosts without questions, preseed the answers before installing:

```
shoossh-verifier shoossh-verifier/tenant string <directory-tenant-id>
shoossh-verifier shoossh-verifier/clients string <client-application-id>
shoossh-verifier shoossh-verifier/audiences string api://shoossh-ssh <api-application-id>
shoossh-verifier shoossh-verifier/tid_oid_match_only boolean false
shoossh-verifier shoossh-verifier/login_groups string shoossh-users
shoossh-verifier shoossh-verifier/configure_sshd boolean true
shoossh-verifier shoossh-verifier/authorized_keys boolean false
```

```
sudo debconf-set-selections answers.txt
sudo DEBIAN_FRONTEND=noninteractive apt install ./dist/shoossh-verifier_<version>_amd64.deb
```

For central grants on every host, install a file of `allow` lines in `/etc/shoossh/authorized_identities.d/`, from your configuration tool or a package of your own. Without a tenant ID, the package installs but configures nothing, and says so. An existing `verifier.conf` takes precedence over preseeded answers. Purging the package removes its configuration, cache and log, but keeps the `shoossh` user, as Debian packages usually do.

**Trying it without risking your access.** `shoossh-sshd-test` runs a second sshd on port 2222 that accepts only shoossh logins, and leaves the main sshd on port 22 alone. Install it alongside `shoossh-verifier`, and answer **No** to "Configure sshd to use the shoossh verifier?", so port 22 isn't changed either:

```
sudo apt install ./dist/shoossh-verifier_<version>_amd64.deb ./dist/shoossh-sshd-test_<version>_all.deb
ssh -p 2222 <account>@<host>
journalctl -u shoossh-sshd-test        # sshd's side of each login
```

It runs as the `shoossh-sshd-test` service, with its own `/etc/shoossh/sshd-test.conf`, and reuses the host's SSH host keys. It doesn't read `sshd_config.d`. `authorized_keys` and passwords are off, so a login on port 2222 can only have come through shoossh, and the verifier's log says which rule allowed it. Open port 2222 in the host's firewall if there is one. Once shoossh works, remove `shoossh-sshd-test` and `dpkg-reconfigure shoossh-verifier` to configure the main sshd.

*By hand, on other systems:* `sshd` only runs an `AuthorizedKeysCommand` that root owns, so install it root-owned. Use the release's `shoossh-verifier-<version>-linux-<arch>`, or `go build ./cmd/shoossh-verifier`:

```
sudo install -o root -g root -m 755 shoossh-verifier-<version>-linux-amd64 /usr/local/bin/shoossh-verifier
sudo useradd --system --no-create-home --shell /usr/sbin/nologin shoossh
sudo install -d -o shoossh -m 750 /var/cache/shoossh
sudo install -d -m 755 /etc/shoossh
sudo install -o shoossh -m 640 /dev/null /var/log/shoossh.log
```

Create `/etc/shoossh/verifier.conf`. It and its folder must be owned by root, not be writable by group or others, and not be symlinks. The one exception is a symlink to another file in `/etc/shoossh`, which is checked in the same way, so a package of your own built with `config-package-dev` can displace the configuration. `dpkg-reconfigure shoossh-verifier` then only asks about sshd. Otherwise shoossh refuses every login and `sudo` approval, and says why in `/var/log/shoossh.log`, because whoever can change this file decides whose tokens are trusted. `shoossh-verifier verify --check-config` checks this too, and the package warns about it on upgrade. Neither changes the owner or permissions: that is left to the administrator. The saved signing keys in the `cache` folder are only used if the folder and file belong to `shoossh` or root, aren't writable by anyone else and aren't symlinks; otherwise shoossh downloads the keys each time and logs why. The package deletes `/var/cache/shoossh` and creates it again each time it is installed, upgraded or reconfigured, so the next login needs to reach Entra. To try out a file elsewhere with `--config`, it and its folder may belong to you instead of root:

```
tenant   <directory-tenant-id>
audience api://shoossh-ssh                  # the API's Application ID URI (v1 tokens)
audience <api-application-id>              # the API's application ID (v2 tokens)
client   <client-application-id>           # optional: only accept tokens issued to shoossh
scope    ssh.login                         # the default: the scope for SSH logins
pam_scope pam.login                        # the default: the scope for PAM (shoossh-pam)

# grants go in /etc/shoossh/authorized_identities.d/*.conf, not here (see below)

# optional: tokens holding access.tid_oid_match_only may log in with a changed UPN
tid_oid_match_only no                      # the default

# optional: only accounts in this group
login_group     shoossh-users

log      /var/log/shoossh.log
cache    /var/cache/shoossh
```

For users' own `authorized_identities` files, install the sudo rule from `debian/sudoers.d/shoossh`, with the path you installed the program to:

```
sed 's,/usr/bin/,/usr/local/bin/,' debian/sudoers.d/shoossh > shoossh.sudoers
visudo -cf shoossh.sudoers
sudo install -o root -g root -m 440 shoossh.sudoers /etc/sudoers.d/shoossh
```

Then add to `/etc/ssh/sshd_config` and reload `sshd`:

```
AuthorizedKeysCommand /usr/local/bin/shoossh-verifier verify --connection %C %u %k %t
AuthorizedKeysCommandUser shoossh
PermitUserEnvironment SHOOSSH_TID,SHOOSSH_OID,SHOOSSH_UPN,SHOOSSH_GRANT,SHOOSSH_UPN_CHANGED
```

`--connection %C` is optional: it lets the log say where each login came from, as `from=<address>:<port>`. It needs OpenSSH 9.4 or later. Leave it out on older servers, such as Debian 12 and Ubuntu 22.04: their `sshd` doesn't know `%C`, and fails every login that offers a key, although `sshd -t` accepts it. The package does this by itself. The last line is optional too: it lets the session know who logged in (see below).

For each login, the verifier checks the token's Entra signature, issuer, tenant, audience, expiry and `ssh.login` scope. It also checks that the token is bound to the certificate's key, and that the user has been granted a login as the requested account. If all of that passes, it answers `sshd` with `cert-authority,principals="shoossh" <certificate key>`. `sshd` then checks the certificate and the login signature itself. The verifier runs for the account the login asks for, so this answer applies to that login only; `principals="shoossh"` matches the fixed principal every shoossh certificate lists, leaving the choice of account to the verifier's grants. Keys that aren't shoossh certificates get no answer, so `authorized_keys` keeps working alongside it, unless it's turned off. Each decision is logged as `ALLOW`, naming the grant that matched (the `allow` line, or the file and line), or `DENY` with the reason. Logging in as root needs nothing special: it's a grant like any other, and `sshd`'s default `PermitRootLogin prohibit-password` already permits certificate logins.

**Who logged in, in the session.** The verifier's answer also asks `sshd` to set these in the session's environment:

| Variable | Value |
|---|---|
| `SHOOSSH_TID`, `SHOOSSH_OID` | the person's tenant ID and object ID |
| `SHOOSSH_UPN` | the UPN in their token, which is current even if a grant isn't |
| `SHOOSSH_GRANT` | the grant that let them in, as file and line, such as `/home/alice/.shoossh/authorized_identities:3` |
| `SHOOSSH_UPN_CHANGED` | `1` if the UPN didn't match that grant and `tid_oid_match_only` let them in |

That helps on shared accounts, where several people log in as `root` or `deploy`, and after a rename: a user let in by `tid_oid_match_only` sees their new UPN and which line to update. `sshd` sets them only if `PermitUserEnvironment` lists them, as the package's drop-in does; that names only these variables, not `PATH` or `LD_PRELOAD`. They're labels, not proof: a user can change them once logged in. The log, which they can't change, is the record. A value that can't be passed safely, such as a UPN with a quote in it, is left out.

**Grants are explicit.** Each grant names one Entra user by tenant ID and object ID, the only identifiers that are unique and never reassigned, and the Unix account they may log in as. Names can't grant a login: a UPN or email address can be renamed or given to someone else later, and a B2B guest's token carries your tenant's `tid`. App roles can't grant a login either, but they can restrict one (see below). The `tenant` line still limits which tenant's tokens a host accepts at all, and an `allow` line must name that tenant. `shoossh status` shows your identity, as a line ready to paste:

```
Identity:       <tenant-id>:<object-id> you@example.com
```

**The UPN is checked too.** Each grant also names the user's UPN, and the token's UPN must match it, ignoring case. The object ID is what grants the login; the UPN is a second check, so if an account is renamed, its grants stop working until someone updates them, and the log says exactly why. For the case where a rename is expected, `tid_oid_match_only yes` (default no) lets a token holding the Entra app role `access.tid_oid_match_only` log in on its tenant ID and object ID alone, with a UPN that doesn't match. So when someone's UPN changes, assign them that role in Entra, and they can log in everywhere straight away, with each such login logged as a `NOTE`. Fix their grants, then remove the role. The role never lets anyone in by itself. v1 access tokens carry `upn`; for v2 tokens, the verifier uses `preferred_username` unless you add the `upn` optional claim to the API's token configuration.

**The server's grants.** Grants for any account go in `allow` lines, in `/etc/shoossh/authorized_identities.d/`, which `shoossh-verifier` creates, with an example `identities.conf` whose comments explain the format. It is a conffile: your lines in it are kept on upgrade. Administrators, packages and configuration tools can each keep their own file, so none overwrites another's grants, and none touches `verifier.conf`.

```
# /etc/shoossh/authorized_identities.d/identities.conf
# allow <unix-user> [privilege="required"] <tenant-id>:<object-id> <upn>; 'shoossh status' shows a user's
allow root   <tenant-id>:<your-object-id> you@example.com
allow deploy <tenant-id>:<object-id> bob@example.com
allow root privilege="required" <tenant-id>:<object-id> alice@example.com
```

Only files named `*.conf` are read, in name order; names starting with a dot are skipped, and so are dpkg's leftovers such as `identities.conf.dpkg-old`. The files hold `allow` lines only, and must name the verifier's tenant. The folder and each file must be owned by root and not writable by group or others, and neither may be a symlink. A file that breaks a rule or has an invalid line is skipped whole, and the rest still count: a bad drop-in can't stop logins that other grants allow, and never leaves a grant half read. The log says why on each login, and `shoossh-verifier verify --check-config` lists the drop-in grants and the warnings. The log and `SHOOSSH_GRANT` name a drop-in grant by its file and line. `identities_dir <folder>` in `verifier.conf` reads another folder, and `identities_dir none` turns these grants off.

**Users' own grants.** Like `authorized_keys`, a user can list who may log in as them in `~/.shoossh/authorized_identities` on the host, one identity and UPN per line, with an optional comment after them:

```
# who may log in as me
<tenant-id>:<object-id> you@example.com my laptop
```

**Grant options.** As in `authorized_keys`, options go before the identity, in `name="value"` form separated by commas. There's one so far: `privilege="required"`. Both kinds of grant accept it, with the option after the account name in an `allow` line:

```
privilege="required" <tenant-id>:<object-id> you@example.com
allow deploy privilege="required" <tenant-id>:<object-id> bob@example.com
```

A login through such a grant counts as privileged whatever the account (`privileged="the grant requires privileged access"` in the log). It needs the privileged certificate, as every privileged login does. It also needs the `access.privileged` role. If any of a person's grants for an account has the option, it applies whichever grant lets them in, so a second, plain grant can't get round it. Options only narrow a grant. An unknown option or value makes the line invalid: the file in `authorized_identities.d` is skipped whole, and a line in `authorized_identities` is skipped, so a typo never leaves a grant wider than meant.

The rules are those of `sshd`'s `StrictModes`: the home folder, `.shoossh` and the file must be owned by the user or root and not writable by group or others, and `.shoossh` and the file can't be symlinks. Otherwise the file is ignored, and the log says why. Lines that aren't identities are skipped and reported by line number, without their contents. `authorized_identities no` in `verifier.conf` turns these files off.

The verifier never runs as root; it refuses to. Home folders are often private (`/root` always is), so it reads these files by running one command of its own as root, `shoossh-verifier read-identities <user>`, which `/etc/sudoers.d/shoossh` lets the `shoossh` user do. The command runs before the rest of the program, without reading the configuration. It takes only a user name, looks the user up with `getent`, opens each folder with `O_NOFOLLOW` and checks it on the open file, so nothing can be swapped in between the check and the read, and prints only the valid identity and UPN pairs. It never handles tokens, keys or the network, and the verifier checks its output again. The verifier only runs it, and only looks up the account's uid and groups, once the token has passed every check that needs nothing from the host: its signature, issuer, tenant, audience, expiry, scope and key binding, and any required role. So a certificate carrying a junk token never makes the host run sudo or look anyone up. Without sudo, the verifier reads the file itself, which works when the `shoossh` user can.

**Grants from the directory (GECOS).** Where accounts come from a directory that publishes Entra users as POSIX accounts, such as entra-ldap, the account itself can say whose it is. With `gecos_identities yes` in `verifier.conf` (off by default), the verifier reads the account's passwd entry with `getent passwd <account>`, and takes a grant from the fifth, "other", subfield of its GECOS field:

```
alice:x:1001:1001:Alice Example,,,,tid=<tenant-id> oid=<object-id> upn=alice@example.com:/home/alice:/bin/bash
```

The three words can come in any order, among others, which are ignored. Like any grant it needs the identity and the UPN, and the token's UPN must match unless `tid_oid_match_only` lets it off. A mapping that lacks one of them, names one twice, or names another tenant grants nothing, and the log says why. The log and `SHOOSSH_GRANT` name it as `GECOS of alice`. Whoever writes the directory decides who may log in, so turn it on only on hosts that trust it. Only root can change a local account's other subfield (`chfn -o`), and `dpkg-reconfigure shoossh-verifier` keeps these settings. As with the files above, the verifier looks the account up only once the token has passed.

GECOS grants only count for accounts whose uid is in `gecos_uid_range`. By default that's the server's range for ordinary users, `UID_MIN` to `UID_MAX` from `/etc/login.defs` (1000-60000 on Debian), or 1000-59999 where the file doesn't say. So the directory can't grant root, a system account or `nobody`, even if an entry for one carries a mapping. Set the range to the uids the directory hands out to narrow it further, such as `gecos_uid_range 100000-199999`, or `gecos_uid_range 100000-` for no upper limit. An account outside the range keeps its other grants; only the GECOS one is ignored, and the log says so.

**Grants to a group.** With `gecos_identities yes`, a grant can name a Unix group as `%<group>`, in place of the identity and UPN, in an `allow` line or in a user's `authorized_identities`. Options go before it as usual:

```
allow deploy %developers
allow root privilege="required" %server-admins
```

At each login, once the token has passed, the verifier asks `getent group` for the group's members and `getent passwd` for their accounts, and treats each member's GECOS mapping as a grant to the account being logged in to. Everything else is as for a grant that names the person: the UPN is checked, and the strictest option among their grants applies.

- A member counts only if their own GECOS grant would: a complete mapping, for this tenant, and a uid in `gecos_uid_range`. That range is about the members' accounts, not the one being logged in to, so a group can be granted root. Root then still needs the privileged certificate and the `access.privileged` role.
- Only accounts the group lists count, not those that have it only as their primary group. Where SSSD has `ignore_group_members` set, groups look empty.
- Whoever can change the group, or the members' GECOS, decides who may log in. Locking a member's local account doesn't stop them; taking them out of the group does, from the next login, or once a cache such as SSSD's has expired.
- If the group doesn't exist or can't be looked up, its grant is ignored, options included, and the log says why. The person's other grants still count.
- The log and `SHOOSSH_GRANT` name the file and line, the group and the member, such as `/etc/shoossh/authorized_identities.d/team.conf:3 %developers (alice)`.
- shoossh before 0.5.0 doesn't know group grants: it skips the whole file in `authorized_identities.d`, or the line in `authorized_identities`.

**Limiting which accounts shoossh can reach.** Two optional settings apply before any grant counts, so a grant alone can't reach an account the host hasn't opened up:

- `login_group <group>`: shoossh may only log in to accounts in one of these groups, as primary or supplementary group. The package creates `shoossh-users` for this. Root is reachable only if root is in the group (`usermod -aG shoossh-users root`), a deliberate step on each host.
- Logging in to a privileged account always needs the token to hold the Entra app role `access.privileged`. Its name is fixed, like the principal below. Because it's assigned per person in Entra, it can be time-limited with PIM and withdrawn everywhere at once. Privileged means:
  - root, or any account with uid 0;
  - a system account: uid below `UID_MIN` from `/etc/login.defs`, usually 1000 (`privileged_uid_below` overrides it);
  - a member of a group that gives root without a password: `root docker lxd libvirt disk shadow staff`. `staff` is there for systems where `/usr/local` is still `root:staff` and group-writable, as older Debian made it: root's `PATH` searches it first. Current installs leave `/usr/local` to root, so the group is harmless but normally empty. `privileged_group`, repeatable, replaces that list;
  - not, by default, a member of `sudo`, `wheel`, `admin` or `adm`. shoossh decides who may log in to which account; what the account may do afterwards is for sudoers. Counting them would make admins switch on privileged access just to use their own accounts. To count them anyway, add `privileged_group sudo` along with the default groups you want to keep, or list `NOPASSWD` accounts with `privileged_user`;
  - an account listed with `privileged_user`. Use this for accounts that get sudo through a `sudoers` line naming them directly, which the verifier can't read.

The verifier looks up the account's uid and groups through NSS (`getent`, `id`), so LDAP and SSSD accounts work, and no root is needed. If the lookup fails, the login is refused. Each `ALLOW` of a privileged account logs why it counts as privileged.

- Logging in to a privileged account always needs the privileged certificate, which lists `shoossh-privileged`. The name is fixed, a contract between the client and the verifier, not a host setting. The certificate is signed with the person's own key, so it narrows what they can do but proves nothing to the host by itself: a changed client could list the principal anyway. What a host relies on is the `access.privileged` role, which Entra signs into the token.

  When the token holds `access.privileged`, the agent holds two certificates for the same key and token: an ordinary one, and a privileged one that also lists `shoossh-privileged`. It offers the ordinary one first. For a privileged account the host refuses it, logging a `NOTE` rather than a `DENY`, and `ssh` goes on to the privileged one. So a request to sign with the privileged certificate means a host asked for a privileged account: that's a **privileged request**, as is a PAM challenge for a privileged service such as sudo. The person's `privileged_requests` setting decides what happens:

  | `privileged_requests` | Switched on | Switched off |
  |---|---|---|
  | `ask-when-off` (default) | signed, but pop-up if forwarded or if `confirm_logins` asks about it | pop-up |
  | `ask` | pop-up | pop-up |
  | `deny` | refused | refused; the privileged certificate isn't offered |

  **Yes** in the pop-up allows that one request; it doesn't switch anything on. The switch is the tray's **Privileged access** menu (15 minutes, 1 hour or 4 hours), or `shoossh privileged 1h`, for at most 8 hours. It switches off by itself when the time is up, when the person signs out, or when a renewed token no longer holds the role. Ordinary requests follow `confirm_logins` as before.

  The certificate is self-signed, so the person chooses the principal: the host uses it only to refuse, never to allow. It narrows a person's own access, guarding against mistakes and scripts that run as them, and with the pop-up, against a server they forward their agent to. It doesn't stop software that controls their computer; for a time limit Entra enforces, use PIM on the role. `ALLOW` lines record `elevated=yes` for the privileged certificate.

The agent makes the privileged certificate only when the token holds `access.privileged`, and the host checks the role too, rather than trust the client. So with `login_group` on as well, logging in as root takes a grant, root in `shoossh-users` on that host, the `access.privileged` role in Entra, and the person's OK: a pop-up, or for their own logins, privileged access switched on.

**App roles.** To be able to withdraw access centrally in Entra, on top of the hosts' grants, define app roles on the app registration (*App roles*, allowed member types *Users/Groups*). shoossh knows two, by fixed names, as hosts and the client look for them by name: `access.privileged`, for privileged accounts and privileged PAM services, and `access.tid_oid_match_only`, for hosts with `tid_oid_match_only yes`. Assign users or groups to them under its *Enterprise application* → *Users and groups*. Assigning groups needs Entra ID P1. Entra puts the assigned roles in the access token's `roles` claim, in v1 and v2 tokens alike. Neither lets anyone in by itself: a user needs a grant as well.

Role values are matched exactly, case included, as Entra issues them. Role changes take effect on the next access token, so within about an hour, or straight away after **Renew now** in the tray. A role removed in Entra stops working when the current token expires.

**Proof-of-possession schemes.** `--scheme shr` (the default) uses Entra's signed-HTTP-request PoP (`token_type=pop`, `req_cnf`), the scheme MSAL uses. `--scheme dpop` uses standard DPoP (RFC 9449), which Entra ignores. `shoossh` checks that each API token comes back with the expected `token_type`, and with a `cnf` claim naming the key. If Entra issues a plain bearer token instead, `shoossh` refuses it and says why. `--allow-unbound` prints the token anyway, which helps when diagnosing app setup.

## PAM: sudo and other services

**PAM certificates.** Besides the SSH certificates, the agent holds PAM certificates, for the same key, carrying a second token: for the API's `pam.login` scope, which it asks Entra for with the same refresh token (on the same Application ID URI as the SSH scope, or `SHOOSSH_PAM_SCOPE`). They're kept apart:

- The ordinary key list, which `ssh` and sshd see, never includes them, so they're never offered to an SSH server. A PAM helper asks for them by name, with the extension request `pam-certificates@shoossh.org` (an `SSH_AGENTC_EXTENSION` with no contents; the reply, after `SSH_AGENT_SUCCESS`, is a sequence of SSH strings, each a certificate, ordinary first). Extensions pass through `ssh -A` and PuTTY's forwarding unchanged, so sudo on a server you've forwarded your agent to works.
- The agent signs a PAM challenge only with a PAM certificate, and a PAM certificate signs nothing else. A host requires the PAM scope for PAM and the SSH scope for logins, so a changed client can't use one token for the other.
- Without the scope, or without consent for it, the agent simply has no PAM certificates: SSH logins carry on, `shoossh status` and the tray say why PAM is unavailable, and every host refuses PAM. Leaving the scope out of the app registration switches PAM off for the whole organisation. Entra refuses an unconsented scope with the same error as a dead refresh token, so for the PAM token the agent never forgets the refresh token on an error.

`shoossh-verifier pam-auth` answers PAM's `auth` step for a service, through `pam_exec`: the person authenticates as themselves with their shoossh pass instead of a password. `shoossh-pam` sets it up for sudo. It displaces `/etc/pam.d/sudo` and `/etc/pam.d/sudo-i` with config-package-dev: dpkg diverts sudo's files to `*.shoossh-orig`, and the names become links to the package's `sudo.shoossh` and `sudo-i.shoossh`. Each has `auth sufficient pam_exec.so quiet seteuid stdout /usr/bin/shoossh-verifier pam-auth`, then `@include`s sudo's original, so sudo's own rules, and their changes in sudo's upgrades or on Ubuntu, still apply. Other services that run as root can have the same line. `pam-auth` then:

1. **As root,** reads `SSH_AUTH_SOCK` from the environment of the program that ran it. `pam_exec` passes only PAM's environment, so it reads `/proc/<ppid>/environ`, after checking that the program was started by `PAM_USER` (its real uid). So it only ever answers for the person asking: a service authenticating another account, as `su` does, gets no answer, and PAM goes on to the password.
2. **As the user,** connects to that socket. The path is the user's choice, so root doesn't open it for them.
3. **As the `shoossh` user,** for good, asks the agent for its PAM certificates, with the agent protocol extension `pam-certificates@shoossh.org`, and does with each what `shoossh-verifier verify` does for a login as `PAM_USER`, with `verifier.conf`, except that the token must hold the PAM scope (`pam_scope`, by default `pam.login`) rather than the SSH one. A service that raises rights, `privileged_service` (by default `sudo` and `sudo-i`), also needs the privileged certificate, listing `shoossh-privileged`, and a token holding `access.privileged`, whatever the account, unlike for logins. For it, the ordinary certificate isn't even checked. Other services follow the login rules.
4. Asks the agent to sign a fresh challenge with the certificate's key: SSH strings `pam-auth-v1@shoossh.org`, the host name, the PAM service and the account, a boolean saying whether the request is privileged, 32 random bytes, the host's SSH public keys (`/etc/ssh/ssh_host_{ed25519,ecdsa,rsa}_key`, as a string of strings), and the first key's signature over all of that (SHA-2 for RSA). The helper reads the keys and signs, two challenges of each kind, while it is still root, before dropping to the `shoossh` user, so the host key isn't needed after that. Without a readable host key, the challenge lists none, and the agent can't tell which host asks. The data can't be mistaken for an SSH login request, which starts with a session ID. The agent recognises it, so its pop-up can say what it's for: "Let alice run sudo on web1 without a password", or for another service, "Let alice sign in to polkit-1 on web1 without a password, with privileged access". The privileged flag is in the signed data because both certificates share one key: a signature asked for with the ordinary certificate would verify for the privileged one too, so the agent goes by the flag, not by which certificate is named. The flag is set for a privileged service and whenever the privileged certificate answers. Only a present agent holding the key can answer, so a certificate copied from a log or an earlier login is no use.

It exits 0 to approve, and 1 otherwise, so PAM falls through to the password. The whole check is limited to 45 seconds, a pop-up included.

**Allowing on the host.** The agent accepts a challenge listing host keys only if the first key's signature verifies; the challenge's type tag keeps that signature apart from anything SSH signs with the host key. It is then sure which host asks when the request comes straight from it: forwarded, the first server bound on the connection, which the person's own `ssh` names with `session-bind@openssh.com`, must be one of the listed keys; not bound, as from a program on the same computer, the signing key must be one of that computer's `/etc/ssh/ssh_host_*_key.pub`. Later binds aren't used: they come from servers, and a server with an account elsewhere could bind a real session there and pass that host's challenge on. Only then does the pop-up offer **Yes, for 1 hour**, **Yes, for 8 hours** and, for requests that aren't privileged, **Always on this host**, all keyed by the signing key's SHA256 fingerprint. A forwarded request naming a host other than the first bound is marked as a possible relay: the pop-up warns, and offers only Yes and No. The timed allowances are in the agent's memory and, given to a privileged request, cover privileged ones too; always is in `allowed_hosts` in the settings folder, read on every request, listed and forgotten with `shoossh hosts`. `privileged_requests = ask` turns allowing for a while off for privileged requests, and `deny` still refuses them. The agent's log says `signed, as this host is allowed` for a request it didn't ask about. Decisions go to the log as `PAM ALLOW service=… user=…` and `PAM DENY service=… user=…`.

## Token roles

| Token         | Bound to TPM key | Goes to        | Purpose                                         |
|---------------|------------------|----------------|-------------------------------------------------|
| ID token      | –                | Agent          | Sign-in and account details in the agent UI     |
| Access token  | Yes (SHR)        | SSH host       | Short-lived authorization, carried in SSH cert  |
| Refresh token | No               | Agent's memory | Silent renewal; never written to disk           |

## Why one key for token binding and SSH

Because the access token is bound to the same key that signs the SSH login:

- The verifier can confirm that the token belongs to the key in the certificate, through the thumbprint match.
- Stock OpenSSH supplies the per-connection proof of possession, through the login signature.
- No changes to the OpenSSH client or server are needed. The verifier plugs in through `AuthorizedKeysCommand`.

## Components

| Component      | Runs on   | Responsibility                                                                   |
|----------------|-----------|----------------------------------------------------------------------------------|
| Agent          | Windows   | TPM key, OIDC sign-in, PoP token renewal, refresh token held only in memory, SSH certificate, SSH agent, tray status UI |
| Token verifier | SSH host  | Token validation, key-thumbprint binding, Unix-account mapping                   |
