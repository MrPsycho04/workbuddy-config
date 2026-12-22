---
name: bbhunt-active-directory
description: "Active Directory and Windows domain attack methodology: enumeration and attack-path mapping, Kerberos abuse (AS-REP/Kerberoast/delegation/tickets), ADCS ESC misconfigurations, ACL and ACE abuse, NTLM relay and coercion, credential extraction, and lateral movement. Use on internal/assumed-breach engagements where a domain controller is in scope. For authorized security testing only."
agent_created: true
---

# Active Directory attack methodology

AD is not a list of exploits — it is a **graph**. Almost every real domain compromise is a path through relationships (group membership, ACLs, delegation, certificate templates), not a single bug. Hunt the graph, not the CVEs.

**Scope note:** AD work is internal-network or assumed-breach territory. It is rarely in a web bug-bounty scope. Confirm the engagement permits internal testing, credential use, and lateral movement *before* the first query — these actions are loud and often out of bounds on a pure external program.

## 0. Non-negotiables

- **Written authorization for internal scope, credential use, and lateral movement.** AD testing generates authentication events, lockouts, and Kerberos ticket requests that blue teams see. On a program that only authorizes external web testing, this skill does not apply.
- **Do not lock out accounts.** Password spraying and brute force must respect the domain lockout policy — read it first (`Get-ADDefaultDomainPasswordPolicy` / `net accounts /domain`). One wrong spray wipes a production domain.
- **Never run DCSync, Golden Ticket, or Skeleton Key against production** without explicit written permission and a rollback plan. These are domain-destructive.
- **Evidence is sanitized.** Ticket hashes, NT hashes, and passwords never leave in cleartext; cite `{user}` / `{domain}` placeholders in the report.

## 1. Enumeration — build the graph before attacking

The order matters: **unauthenticated → authenticated as user → authenticated as admin**. Each stage unlocks the next.

### 1.1 Unauthenticated (pre-credential)

| Target | What to get | Method |
|---|---|---|
| Domain controllers | DC hostnames/IPs | DNS SRV: `_ldap._tcp.dc._msdcs.<domain>`, `nltest /dsgetdc:<domain>` |
| Domain name / SID | Domain SID, functional level | Anonymous LDAP rootDSE, `rpcclient -U '' -N <dc>` |
| Users | Valid usernames via kerbrute | `kerbrute userenum --dc <dc> -d <domain> users.txt` — **respect lockout, this is pre-auth and does not lock accounts** |
| AS-REP roastable | Users with no pre-auth | `GetNPUsers.py <domain>/ -dc-ip <dc> -usersfile users.txt -no-pass -format hashcat` |
| Null session | Shares, users, groups | `enum4linux-ng -A <dc>`, `rpcclient -U '' -N` |

> **AS-REP roasting does not lock accounts** — it is a pre-auth request. Password spraying does. Know the difference before you fire either.

### 1.2 Authenticated as a low-privilege user

This is where the graph gets built.

| Tool | Purpose | Note |
|---|---|---|
| `bloodhound-python` / SharpHound | Collect users, groups, computers, sessions, ACLs, delegation, GPOs | Best single investment; run both `-c All` and `-c DCOnly` if collection is restricted |
| `PowerView` | Fine-grained LDAP queries | `Get-DomainUser`, `Get-DomainGroupMember`, `Get-DomainObjectAcl` |
| `ldapsearch` / `ldeep` | Raw LDAP when tooling is blocked | Works from Linux, low noise |
| `adidnsdump` | DNS record enumeration | Reveals internal hostnames and stale records |
| `Certipy find` | ADCS enumeration | **Run this early** — ESC misconfigs are the most common modern domain takeover |

### 1.3 Read the graph, not the list

BloodHound's value is shortest-path queries. Ask these before attacking anything:

- Shortest path from my user to Domain Admins
- Shortest path from my computer to Domain Admins (local admin sessions matter)
- Users/computers with DCSync rights
- Kerberoastable users with a path to DA
- AS-REP roastable users with a path to DA
- Principals with `GenericAll` / `WriteDacl` / `WriteOwner` on high-value objects
- Unconstrained delegation hosts (a compromised one is a domain-wide credential trap)

**Kill criterion:** if the shortest path requires an action outside written scope (e.g. modifying a production GPO), stop and escalate to the engagement owner. Do not "just try it".

## 2. Kerberos abuse

Kerberos is the main authentication protocol and the richest abuse surface. Each attack below maps to a specific misconfiguration.

### 2.1 Credential extraction from Kerberos

| Attack | Precondition | Request | Crack |
|---|---|---|---|
| **AS-REP roasting** | Account has "Do not require Kerberos preauthentication" | `GetNPUsers.py <domain>/ -request -user <user>` | Hashcat `-m 18200` |
| **Kerberoasting** | Account has an SPN and a crackable password | `GetUserSPNs.py <domain>/<user>:<pass> -request` | Hashcat `-m 13100` |
| **Targeted Kerberoast** | Any user with `GenericWrite`/`GenericAll` on a target | Set a temporary SPN, roast, then remove the SPN | `-m 13100` |

**Validation bar:** a cracked Kerberoast hash is a *credential*, not yet a finding. The finding is the privilege that credential unlocks — show the path. An uncracked hash is a hardening note about service-account password strength (often rejected as informational).

> **Cleanup:** targeted Kerberoast modifies the target object. Remove the SPN you added, and record that you did. Leaving a rogue SPN is a real change to production.

### 2.2 Delegation abuse

| Type | Meaning | Abuse |
|---|---|---|
| **Unconstrained** | Host can delegate to *any* service | Compromise host → coerce a DC to authenticate → capture DC TGT from memory → DCSync |
| **Constrained** | Host can delegate to *specific* services | `S4U2Self` + `S4U2Proxy` to impersonate any user to those services |
| **RBCD** (resource-based) | Target controls who may delegate to it | If you can write `msDS-AllowedToActOnBehalfOfOtherIdentity` on a computer, add yourself and impersonate |

```bash
# Unconstrained: find hosts, then coerce
Get-DomainComputer -Unconstrained
# then PrinterBug / PetitPotam / DFSCoerce against the DC from that host
# RBCD: needs write on the target's msDS-AllowedToActOnBehalfOfOtherIdentity
```

### 2.3 Ticket attacks (post-compromise, high impact)

| Attack | Requires | Impact |
|---|---|---|
| **Golden Ticket** | `krbtgt` NT hash | Forge TGT for any user — domain-wide, survives password resets until krbtgt is rotated twice |
| **Silver Ticket** | Service account NT hash | Forge TGS for one service — no DC contact, stealthier |
| **Diamond / Sapphire** | krbtgt hash + ADCS | Stealthier variants of Golden |
| **Overpass-the-Hash** | NT hash or AES key | Convert hash → Kerberos ticket without cracking |

> **These are domain-destructive and persist beyond the engagement.** Golden Ticket requires krbtgt rotation (twice) to remediate. Only with explicit written authorization and a documented cleanup plan.

## 3. ADCS — certificate services (highest-yield modern surface)

Misconfigured certificate templates routinely grant Domain Admin from a plain user. **Run `Certipy find -u <user>@<domain> -p <pass> -dc-ip <dc> -vulnerable` on every engagement.** It is the single highest-value enumeration step in modern AD.

| ESC | Misconfiguration | Exploit shape |
|---|---|---|
| **ESC1** | Template allows requester-supplied SAN + client-auth EKU + low-priv enroll | Request cert with `SAN=administrator` → authenticate as DA |
| **ESC2** | Template has "Any Purpose" EKU or no EKU | Use cert for any purpose including client auth |
| **ESC3** | Enrollment agent template available to low-priv | Enroll as agent, then request on behalf of DA |
| **ESC4** | Low-priv user has write access to a template object | Modify template to add ESC1 conditions, then exploit |
| **ESC5** | Weak ACL on PKI objects (CA server, containers) | Take control of the CA |
| **ESC6** | `EDITF_ATTRIBUTESUBJECTALTNAME2` set on the CA | Supply SAN in *any* request, regardless of template |
| **ESC7** | Low-priv holds CA officer/manage-CA rights | Approve your own pending request |
| **ESC8** | HTTP enrollment endpoint without EPA/auth | NTLM relay to the CA → cert for DA |
| **ESC9/10** | Missing security extension / weak mapping | Mapping bypass to impersonate |
| **ESC11** | ICPR RPC without encryption | Relay to the RPC enrollment interface |
| **ESC13/14/15** | Issuance policy group links / altPrincipal / schema-v1 SAN | Newer variants — check `Certipy` output for current coverage |

**Validation bar:** a vulnerable template is a **lead**. The finding requires an actual issued certificate that authenticates as a higher-privileged principal. Prove it with `certipy auth -pfx <cert>.pfx` and show the resulting access.

## 4. ACL / ACE abuse

An ACE that grants a low-privilege principal rights over a high-value object is a privilege escalation, and it is invisible to vulnerability scanners.

| ACE | Abuse |
|---|---|
| `GenericAll` | Full control — reset password, add to group, set SPN, write RBCD |
| `GenericWrite` | Write non-protected attributes — set SPN (targeted Kerberoast), add RBCD |
| `WriteDacl` | Grant yourself `GenericAll`, then exploit |
| `WriteOwner` | Take ownership, then grant yourself `WriteDacl` |
| `ForceChangePassword` | Reset the target's password without knowing the old one |
| `AddMember` | Add yourself to the target group |
| `AllExtendedRights` | Includes ForceChangePassword and DCSync |
| `DCSync` (`DS-Replication-Get-Changes*`) | Replicate password hashes from the DC |

```powershell
# Find the interesting ones
Get-DomainObjectAcl -ResolveGUIDs | Where-Object {
  $_.ActiveDirectoryRights -match 'GenericAll|WriteDacl|WriteOwner|GenericWrite' -and
  $_.SecurityIdentifier -match '<your-user-sid>'
}
```

**Chain shape:** `WriteOwner` → take ownership → `WriteDacl` → grant `GenericAll` → `ForceChangePassword` on a DA → done. Each hop is a separate step you must actually execute, and each is a separate evidence item.

## 5. NTLM relay and coercion

Relay works when authentication can be forced and the target does not enforce signing.

| Precondition | Check |
|---|---|
| SMB signing disabled on target | `nmap --script smb2-security-mode`, `cme smb <range>` |
| LDAP signing/channel binding not required | `cme ldap <dc>` — look for "signing:None" |
| HTTP enrollment endpoint (ESC8) | `certipy find` |

**Coercion primitives** (force a machine to authenticate to you):

| Primitive | Protocol | Patched? |
|---|---|---|
| PetitPotam | MS-EFSRPC | Patched on updated DCs; still works on unpatched |
| PrinterBug (SpoolSample) | MS-RPRN | Often still enabled |
| DFSCoerce | MS-DFSNM | Often still enabled |
| ShadowCoerce | MS-FSRVP | Varies |

**Chain:** coerce DC → relay to a service that accepts the DC's machine account → escalate (e.g. relay to LDAP for RBCD, or to ADCS HTTP for a DC certificate).

**Kill criterion:** relay requires an active listener and a coerced authentication. On a production network this is disruptive. Confirm scope covers coercion; if not, report the *conditions* (signing disabled, coercion primitive reachable) as the finding without executing the relay.

## 6. Credential access on hosts

Only after you have a foothold on a host, and only within scope.

| Source | Technique |
|---|---|
| LSASS memory | `mimikatz sekurlsa::logonpasswords`, `pypykatz`, `procdump` + offline parse |
| SAM / LSA secrets | `secretsdump.py -sam -security -system` |
| DPAPI | User and machine secrets, browser credentials, scheduled task creds |
| GPP `cpassword` | `gpp-decrypt` — AES key is public, so this is a *finding on its own* |
| Unattended install files | `Unattend.xml`, `sysprep.inf` — plaintext or base64 admin creds |
| LAPS | Readable by users with the right extended right — check `ms-Mcs-AdmPwd` ACL |
| gMSA | `msDS-ManagedPassword` readable by permitted principals |
| Config files | Web.config, appsettings.json, connection strings, service account creds |
| Credential Manager | `cmdkey /list`, `vaultcmd` |

> **LSASS access is loud and often flagged by EDR.** On a monitored engagement it may burn the foothold. Decide deliberately, and note in the report that it was executed.

## 7. Lateral movement

| Method | Ports | Note |
|---|---|---|
| WinRM | 5985/5986 | `evil-winrm`, quiet, script-friendly |
| SMB / PsExec | 445 | Loud — drops a service binary |
| WMI | 135 + RPC | `wmiexec`, semi-quiet |
| Scheduled task | 445/135 | `atexec` — no service install, quieter |
| DCOM | 135 | `dcomexec` — varied execution |
| RDP | 3389 | Interactive; leaves session artifacts |
| Pass-the-Hash | 445/5985 | Needs NT hash, not plaintext |
| Pass-the-Ticket | — | Inject `.kirbi` / ccache, no password needed |

## 8. Validation bar — what counts as a finding

| Observation | Verdict |
|---|---|
| BloodHound path exists from user to DA | **Lead.** Path must be *executed* to be a finding |
| Kerberoastable service account | **Hardening note** unless cracked *and* the account has privilege |
| AS-REP roastable account | Finding if it grants access to something; otherwise informational |
| Vulnerable ADCS template | **Lead.** Finding requires an issued cert authenticating as a higher principal |
| WriteDacl on a DA group | **Finding** — demonstrate the escalation with a read-only action where possible |
| GPP cpassword in SYSVOL | **Finding** — decrypt and show the credential, then stop |
| Unconstrained delegation host | Finding if you demonstrate DC coercion capture, else a hardening note |
| SMB signing disabled | Hardening note alone; finding when chained to a successful relay |

**Never** use "the tool said it's vulnerable" as the finding. Every AD finding is a demonstrated escalation with the identity, the object, and the resulting access.

## 9. Remediation notes worth including

- Tiered admin model; DA accounts never log into workstations
- LAPS on all machines; gMSA for service accounts
- Disable pre-auth-less accounts; rotate service account passwords >25 chars
- Remove unconstrained delegation; audit constrained/RBCD
- Enforce SMB and LDAP signing and channel binding
- Patch coercion primitives; disable MS-RPRN/EFSRPC where unused
- Audit ADCS templates against ESC1–ESC15; remove `EDITF_ATTRIBUTESUBJECTALTNAME2`
- krbtgt rotation (twice) after any Golden Ticket exposure
- Monitor: 4768/4769 anomalies, 4662 (DCSync), 4765/4766, ADCS request logs

## Related skills

- `bbhunt-ldap` — raw LDAP query construction
- `bbhunt-cloud-iam-deep` — Entra ID / hybrid identity
- `bbhunt-m365-entra-attack` — cloud-side identity attacks
- `bbhunt-ntlm-info` — NTLM information disclosure
- `bbhunt-redteam-mindset` — engagement discipline
- `bbhunt-methodology` — orchestrator and ledger
