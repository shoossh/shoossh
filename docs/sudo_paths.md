# sudo paths and where each check applies

This page shows how `sudo` decides on a server with the `shoossh-sudo` package, and which settings apply at each step. SSH logins are on their own page: [SSH login paths](login_paths.md).

In the chart, **green** arrows are the ways through that shoossh approves, **red** ones can only end in a refusal, and **orange** ones are ways in that don't go through shoossh at all. Grey arrows hand over to `sudo`'s password prompt, which may still let the person in.

With `shoossh-sudo` installed, `sudo` asks shoossh before it asks for the password. If shoossh can't approve, `sudo` asks for the password as before, so it can never lock anyone out.

```mermaid
flowchart TD
    start(["sudo command, as alice"]) --> sudoers{"sudoers: may alice<br/>run this at all?"}
    sudoers -- "yes, needs authentication" --> pam["sudo asks shoossh first"]

    subgraph shoossh ["shoossh: the same checks as an SSH login as alice"]
        pam --> agent{"alice's shoossh offers a<br/>certificate, locally or through<br/>a forwarded agent?"}
        agent -- yes --> st{"Token valid and bound to<br/>the certificate's key?<br/>require_role"}
        st -- pass --> sg{"Is this Entra user mapped<br/>to alice's own account?<br/>UPN matches, or upn_change_role"}
        sg -- yes --> sa{"login_group:<br/>alice in one?"}
        sa -- "yes, or not set" --> s1{"The privileged certificate?<br/>(lists privileged_principal,<br/>default shoossh-privileged)"}
        s1 -- yes --> s2{"Token holds privileged_role<br/>(default SSH.Privileged)?"}
        s2 -- yes --> s3{"alice's shoossh approves this sudo?<br/>client: privileged_requests<br/>and its pop-up"}
    end

    s3 -- yes --> run2(["Runs without a password"])

    %% Ways in that don't go through shoossh.
    sudoers -- "yes, NOPASSWD" --> run(["Runs: no password, no shoossh"])
    pw{"sudo's own rules:<br/>the password"} -- right --> run2

    %% shoossh can't approve: sudo asks for the password as before.
    agent -- no --> pw
    st -- fail --> pw
    sg -- no --> pw
    sa -- no --> pw
    s1 -- no --> pw
    s2 -- no --> pw
    s3 -- no --> pw

    %% Refusals.
    sudoers -- no --> deny(["Refused"])
    pw -- wrong --> deny

    classDef stop fill:#fde8e8,stroke:#c53030,color:#000
    classDef go fill:#e6f4ea,stroke:#2f855a,color:#000
    classDef warn fill:#fff4e5,stroke:#c05621,color:#000
    class deny stop
    class run2 go
    class run warn
    linkStyle 0,1,2,3,4,5,6,7,8,9 stroke:#2f855a,stroke-width:3px
    linkStyle 10,11 stroke:#c05621,stroke-width:3px
    linkStyle 19,20 stroke:#c53030,stroke-width:3px
```

The grant checked is for alice's own account, not root: `sudo` decides what alice may run, and shoossh only stands in for her password.

## Where each setting applies

| Setting | Where | Applies to `sudo` | Default |
|---|---|---|---|
| `tenant`, `audience`, `client`, `scope` | `verifier.conf` | as for an SSH login as the person's own account | `scope ssh.login` |
| `require_role` | `verifier.conf` | as for an SSH login as the person's own account | none |
| `allow` lines | `authorized_identities.d/*.conf` | as for an SSH login as the person's own account | none |
| `authorized_identities` | `verifier.conf` | as for an SSH login as the person's own account | on |
| `gecos_identities`, `gecos_uid_range` | `verifier.conf` | as for an SSH login as the person's own account | off; `UID_MIN`–`UID_MAX` |
| `upn_change_role` | `verifier.conf` | as for an SSH login as the person's own account | none |
| `login_group` | `verifier.conf` | as for an SSH login as the person's own account | none |
| `privileged_principal` | `verifier.conf` | the privileged certificate is always needed | `shoossh-privileged` |
| `privileged_role` | `verifier.conf` | the role is always needed | `SSH.Privileged` |
| `privileged_requests` | client, or policy | pop-up or refusal for each privileged PAM challenge, such as sudo | `ask-when-off` |
| `sudoers` | `/etc/sudoers` | before shoossh | sudo's |
