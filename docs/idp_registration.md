# Registering shoossh with your identity provider

shoossh uses **Microsoft Entra ID** as its identity provider. This page sets up Entra for shoossh. You do it once for your organisation, before installing [clients](client_installation.md) or [servers](server_installation.md).

You need one **app registration**. It does two jobs:

- **The client.** It's what the shoossh agent signs in with. It's a public client, so there's no client secret to protect.
- **The API.** It's what servers accept passes for. Each pass is an access token for its `ssh.login` scope, tied to the user's key.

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

## 3. Let shoossh sign in

Under **Authentication**:

1. **Add a platform → Mobile and desktop applications**, with the custom redirect URI `http://localhost/login-callback`. Entra ignores the port of a `localhost` redirect URI, so shoossh can use any free port.
2. Under **Advanced settings**, set **Allow public client flows** to **Yes**.

Under **API permissions**:

1. **Add a permission → My APIs → shoossh**, and select the `ssh.login` scope.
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
| **Application ID URI**, such as `api://<application-id>` | clients, as the API scope `api://<application-id>/ssh.login`; servers, as an audience |

These IDs identify your organisation and app; they aren't secrets. shoossh has no client secret.

## 6. App roles

App roles let you control SSH access centrally, on top of each server's grants. Servers can require them:

- a role for any login at all, such as `SSH.Prod` on production servers;
- a role for privileged accounts, `SSH.Privileged`, for root and root-equivalent accounts;
- a role that lets renamed people in while their grants are updated, `SSH.UPNChange`.

Servers require `SSH.Privileged` for privileged accounts, and accept `SSH.UPNChange`, by default, so define both, with these values. Until someone holds `SSH.Privileged`, nobody can log in to root on a server with the default answers.

To define one, go to **App roles → Create app role**: allowed member types *Users/Groups*, and a value such as `SSH.Prod`. Values are matched exactly, case included.

To assign one, go to **Identity → Applications → Enterprise applications → shoossh → Users and groups → Add user/group**. Assigning groups needs Entra ID P1. With Privileged Identity Management, which needs Entra ID P2, roles can be time-limited and approved on request.

A role change applies to each user's next pass, so within about an hour.

## 7. Conditional Access (recommended)

Conditional Access needs Entra ID P1. Under **Protection → Conditional Access → Create new policy**:

- **Target resources:** the shoossh app.
- **Grant:** *Require multifactor authentication*. Authenticator push with number matching works well.
- **Session → Sign-in frequency:** for example 8 to 12 hours, so people approve one MFA prompt per working day.

When the sign-in frequency runs out, Entra refuses to renew the pass, and the shoossh tray app asks the user to sign in again. Sign-in frequency is also the way to limit how long a sign-in lasts: Entra no longer lets you set refresh token lifetimes directly.

## Next

- [Install the client](client_installation.md) on Windows and Linux computers.
- [Install the server](server_installation.md) on Debian and Ubuntu servers.
