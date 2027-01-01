# Registering shoossh with your identity provider

shoossh uses **Microsoft Entra ID** as its identity provider. This page sets up Entra for shoossh. You do it once for your organisation, before installing [clients](client_installation.md) or [servers](server_installation.md).

You need one **app registration**. It does two jobs:

- **The client.** It's what the shoossh agent signs in with. It's a public client, so there's no client secret to protect.
- **The API.** It's what servers accept passes for. Each pass is an access token tied to the user's key: for the `ssh.login` scope, for SSH logins, or for the `pam.login` scope, for sudo and other PAM services on servers with `shoossh-pam`.

You need to be able to create app registrations in Entra, and, for app roles and Conditional Access, an Entra admin role such as Cloud Application Administrator.

## 1. Create the app registration

In the [Entra admin centre](https://entra.microsoft.com), go to **Identity → Applications → App registrations → New registration**:

- **Name:** `shoossh`, or any name your users will recognise on the sign-in page.
- **Supported account types:** *Accounts in this organizational directory only*.
- **Redirect URI:** leave it empty for now.

Choose **Register**.

To show shoossh's icon on Microsoft's sign-in and consent pages, and in My Apps, open **Branding & properties** and upload [`images/shoossh-logo.png`](images/shoossh-logo.png) as the logo. It's 240×240 pixels and 5 KB, within Entra's limits. It's optional: it only changes what people see.

## 2. Expose the API

Under **Expose an API**:

1. Next to **Application ID URI**, choose **Add**. The suggested `api://<application-id>` is fine.
2. Choose **Add a scope**:
   - **Scope name:** `ssh.login`
   - **Who can consent:** *Admins only*
   - **Admin consent display name:** `Log in to SSH servers`
   - **Admin consent description:** `Lets shoossh log you in to SSH servers that trust this app.`
3. Choose **Add a scope** again, for sudo and other PAM services:
   - **Scope name:** `pam.login`
   - **Who can consent:** *Admins only*
   - **Admin consent display name:** `Authenticate to PAM services on servers`
   - **Admin consent description:** `Lets shoossh answer sudo and other PAM services on servers that trust this app, without a password.`

   It's optional. Without it, or without consent for it, SSH logins work as usual, and no server accepts shoossh for PAM: leaving it out switches PAM off for the whole organisation. Who may use it, and for which accounts, is still up to each server's grants and the `access.privileged` role.

## 3. Let shoossh sign in

Under **Authentication**:

1. **Add a platform → Mobile and desktop applications**, with the custom redirect URI `http://localhost/login-callback`. Entra ignores the port of a `localhost` redirect URI, so shoossh can use any free port.
2. Under **Advanced settings**, set **Allow public client flows** to **Yes**.

Under **API permissions**:

1. **Add a permission → My APIs → shoossh**, and select the `ssh.login` scope, and `pam.login` if you added it.
2. Choose **Grant admin consent for <your organisation>**, so users aren't asked to consent.

## 4. Use v2 access tokens (recommended)

Under **Manifest**, set `api.requestedAccessTokenVersion` to `2`. In the older manifest format, the setting is `accessTokenAcceptedVersion`. Servers can accept v1 tokens too, but v2 tokens are the current format.

v2 tokens don't carry the user's UPN by default. Under **Token configuration → Add optional claim → Access**, add `upn`, so the UPN check in grants uses the real UPN.

## 5. Note the values

From the app's **Overview** page, note these values. You need them when you install clients and servers:

| Value | Where it's used |
|---|---|
| **Directory (tenant) ID** | clients and servers |
| **Application (client) ID** | clients, as the client ID; servers, as an audience and the allowed client |
| **Application ID URI**, such as `api://<application-id>` | clients, as the API scope `api://<application-id>/ssh.login` (the agent asks for `…/pam.login` on the same URI by itself); servers, as an audience |

These IDs identify your organisation and app; they aren't secrets. shoossh has no client secret.

## 6. App roles

App roles let you control SSH access centrally, on top of each server's grants. Servers can require them:

- a role for any login at all, which you define and name yourself, and set on the servers that require it;
- a role for privileged accounts, `access.privileged`, for root and root-equivalent accounts;
- a role whose holders are matched on tenant ID and object ID alone, without the UPN check: `access.tid_oid_match_only`, for people who've been renamed, until their grants are updated.

Servers require `access.privileged` for privileged accounts, and accept `access.tid_oid_match_only`, by default, so define both, with these values. Until someone holds `access.privileged`, nobody can log in to root on a server with the default answers.

To define one, go to **App roles → Create app role**: allowed member types *Users/Groups*, and the value. Values are matched exactly, case included.

To assign one, go to **Identity → Applications → Enterprise applications → shoossh → Users and groups → Add user/group**. Assigning groups needs Entra ID P1. With Privileged Identity Management, which needs Entra ID P2, roles can be time-limited and approved on request.

A role change applies to each user's next pass, so within about an hour.

## 7. Conditional Access (recommended)

Conditional Access needs Entra ID P1. Under **Protection → Conditional Access → Create new policy**:

- **Target resources:** the shoossh app.
- **Grant:** *Require multifactor authentication*. Authenticator push with number matching works well.
- **Session → Sign-in frequency:** for example 8 to 12 hours, so people approve one MFA prompt per working day.

When the sign-in frequency runs out, Entra refuses to renew the pass, and the shoossh tray app asks the user to sign in again. Windows computers that are joined, or have the work account added, sign in through Windows for each pass, and the browser opens only when that isn't enough for your policies. Sign-in frequency is also the way to limit how long a sign-in lasts: Entra no longer lets you set refresh token lifetimes directly.

## Next

- [Install the client](client_installation.md) on Windows and Linux computers.
- [Install the server](server_installation.md) on Debian and Ubuntu servers.
