# SSH login paths and where each check applies

This page shows every route by which a person can log in to an account on a shoossh server over SSH, and which settings can stop them at each step. Settings are in `code`.

In the charts, **green** arrows are the ways through that shoossh approves, **red** ones are refusals, and **orange** ones are ways in that don't go through shoossh at all. When shoossh refuses a certificate, only that key fails: sshd moves on to the person's next key, then to its other methods, such as a password, if the server allows them. The login itself is refused only by sshd's own rules, or when nothing is left to try.

shoossh only adds checks. `sshd`'s own rules apply before it, so nothing here can let in someone they would refuse. For `sudo`, see [sudo paths](sudo_paths.md).

## 1. An SSH login

```mermaid
flowchart TD
    start(["ssh alice@server"]) --> sshd{"sshd's own rules:<br/>AllowUsers, DenyUsers, AllowGroups,<br/>DenyGroups, PermitRootLogin"}
    sshd -- passes --> each[["sshd: for each key or certificate<br/>the client offers"]]
    each --> ak{"sshd's own authorized_keys check:<br/>is the key in ~/.ssh/authorized_keys<br/>or a system-wide file such as<br/>/etc/ssh/authorized_keys/%u?<br/>(AuthorizedKeysFile; only while it's on)"}
    ak -- no --> verify["sshd asks shoossh"]

    subgraph token ["shoossh: token checks, which need nothing from the server"]
        verify --> cert{"Is it a shoossh certificate,<br/>carrying an Entra token?"}
        cert -- yes --> t1{"Token issued by Entra, for this<br/>tenant and this server, and<br/>not expired?"}
        t1 -- pass --> t2{"Token bound to the<br/>certificate's key?"}
        t2 -- yes --> t3{"require_role:<br/>token holds one?"}
    end

    subgraph grantbox ["Authentication"]
        g1{"Does a grant match the account<br/>being logged in to with the<br/>token's Entra identity (tenant ID<br/>and object ID)? Grants are in:<br/>authorized_identities.d/*.conf,<br/>the account's ~/.shoossh/authorized_identities,<br/>its GECOS field, if gecos_identities is on<br/>and its uid is in gecos_uid_range"}
        g1 -- yes --> gu{"Must the UPN match?<br/>Yes, unless the token holds<br/>an upn_change_role"}
        gu -- yes --> g2{"Does the grant's UPN<br/>match the token's?"}
    end

    subgraph account ["Authorization"]
        acct{"login_group:<br/>account in one?"} -- "yes, or not set" --> priv{"Privileged?<br/>uid 0, uid below UID_MIN,<br/>privileged_group, privileged_user,<br/>or a grant with privilege=required"}
        priv -- yes --> p1{"privileged_principal set,<br/>or privilege=required?"}
        p1 -- yes --> p2{"Certificate is the<br/>privileged one?"}
        p2 -- yes --> p3{"privileged_role:<br/>token holds one?"}
        p1 -- no --> p3
    end

    t3 -- "yes, or not set" --> g1
    g2 -- yes --> acct
    gu -- no --> acct
    priv -- no --> ok
    p3 -- "yes, or not set" --> ok
    ok["shoossh validates the certificate"] --> final{"sshd checks the client<br/>holds the private key"}
    final -- pass --> loggedin(["Logged in"])

    %% Ways out that don't go through shoossh.
    ak -- "yes: sshd lets them in itself" --> inAK(["Logged in by SSH's own authorized_keys files,<br/>NOT by shoossh:<br/>no Entra, no grants, no roles,<br/>no shoossh log"])

    %% This key gets no further: sshd moves on.
    cert -- "no: shoossh doesn't validate it" --> next(["This key doesn't log them in:<br/>sshd moves on to the next key,<br/>such as the privileged certificate,<br/>then its other methods, such as<br/>a password, if enabled"])
    p2 -- no --> next
    t1 -- fail --> next
    t2 -- no --> next
    t3 -- no --> next
    g1 -- no --> next
    g2 -- no --> next
    acct -- no --> next
    p3 -- "no (when set)" --> next
    final -- fail --> next

    %% Refusals.
    sshd -- refused --> deny(["Refused"])
    next -- "no keys or methods left" --> deny

    classDef stop fill:#fde8e8,stroke:#c53030,color:#000
    classDef go fill:#e6f4ea,stroke:#2f855a,color:#000
    classDef warn fill:#fff4e5,stroke:#c05621,color:#000
    classDef note fill:#f0f4f8,stroke:#4a5568,color:#000
    class deny stop
    class loggedin go
    class inAK warn
    class next note
    linkStyle 0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17,18,19,20,21 stroke:#2f855a,stroke-width:3px
    linkStyle 22 stroke:#c05621,stroke-width:3px
    linkStyle 24,25,26,27,28,29,30,31,32,33,34 stroke:#c53030,stroke-width:3px
```

Notes:

- **SSH's own `authorized_keys` files come first.** sshd checks every file its `AuthorizedKeysFile` setting lists, before it ever asks shoossh: each user's `~/.ssh/authorized_keys`, and any system-wide file, such as `/etc/ssh/authorized_keys/%u`, that the server adds. While any are on, a key listed in one logs in on sshd's say-so alone: shoossh isn't consulted, so none of its checks apply and nothing reaches its log. Answering **No** to keeping `authorized_keys` in `dpkg-reconfigure shoossh-verifier` sets `AuthorizedKeysFile none`, which turns off all of them, the system-wide ones included, for every account ([server installation, step 5](server_installation.md#5-turn-off-authorized_keys-optional)).
- **A refusal by shoossh ends that key, not the login.** If the server still accepts passwords or other keys, the person can get in that way, and shoossh's checks don't apply to it. Turning `authorized_keys` off, and passwords in `sshd_config`, leaves shoossh as the only way in.
- **Nothing on the server is looked up until the token has passed.** A certificate with a junk token never makes the server read home folders or ask the directory anything.

## 2. Where the identity mappings come from

A grant maps an Entra identity to a local account. Every source is read on every login, and all the grants found count together. None stops the others being read, so that `privilege="required"` on any of a person's grants for an account applies whichever grant lets them in.

```mermaid
flowchart LR
    subgraph host ["Written by root"]
        dropin["/etc/shoossh/authorized_identities.d/*.conf<br/>allow lines only<br/>(identities_dir; on by default)"]
    end
    subgraph user ["Written by the account's owner"]
        home["~/.shoossh/authorized_identities<br/>(authorized_identities; on by default)"]
    end
    subgraph dir ["Written by the directory"]
        gecos["The account's GECOS other field<br/>(gecos_identities; off by default)"]
    end

    dropin -- "ignored unless only root can<br/>write to them; a bad file is<br/>skipped whole" --> all["All Entra identities mapped<br/>to the account"]
    home -- "ignored if anyone but the<br/>owner can write to it" --> all
    gecos -- "only for uids in gecos_uid_range<br/>(default UID_MIN to UID_MAX)" --> all
    all --> match["Each grant names: account, tenant ID,<br/>object ID and UPN; options such as<br/>privilege=required only narrow it"]
```

## Where each setting applies

| Setting | Where | Applies to an SSH login | Default |
|---|---|---|---|
| `AllowUsers`, `PermitRootLogin` and the rest | `sshd_config` | before shoossh | sshd's |
| `AuthorizedKeysFile`: `~/.ssh/authorized_keys` and any system-wide files | `sshd_config`; `dpkg-reconfigure shoossh-verifier` can set it to `none` | bypasses shoossh while on | on |
| `tenant`, `audience`, `client`, `scope` | `verifier.conf` | token checks | `scope ssh.login` |
| `require_role` | `verifier.conf` | token checks | none |
| `allow` lines | `authorized_identities.d/*.conf` (ignored in `verifier.conf`) | grants | none |
| `authorized_identities` | `verifier.conf` | grants from `~/.shoossh` | on |
| `gecos_identities`, `gecos_uid_range` | `verifier.conf` | grants from the directory | off; `UID_MIN`–`UID_MAX` |
| `upn_change_role` | `verifier.conf` | lets a renamed UPN through | none |
| `privilege="required"` | on a grant | makes the login privileged | – |
| `login_group` | `verifier.conf` | account restriction | none |
| `privileged_group`, `privileged_user`, `privileged_uid_below` | `verifier.conf` | what counts as privileged | root-equivalent groups, `UID_MIN` |
| `privileged_principal` | `verifier.conf` | privileged accounts need the privileged certificate | off |
| `privileged_role` | `verifier.conf` | privileged accounts need the role | none |

`sudo` with `shoossh-sudo` has its own page: [sudo paths](sudo_paths.md).
