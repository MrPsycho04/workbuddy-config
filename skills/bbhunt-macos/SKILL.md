---
name: bbhunt-macos
description: "macOS application and host security assessment: security model (SIP, TCC, Gatekeeper, hardened runtime, entitlements, sandbox), Mach-O analysis, dylib hijacking, TCC bypass, keychain extraction, XPC and launchd persistence, and client-app review for bounty programs. Use when a macOS app, Electron client, or Mac host is in scope. For authorized security testing only."
agent_created: true
---

# macOS security assessment

macOS is a real bounty surface now: many programs ship macOS clients, and Electron apps bundle the same JS on every platform. Most testers skip macOS because the security model is unfamiliar — that is exactly why findings survive here.

**The key mental model:** macOS security is a stack of *consent and signature* checks, not permissions. SIP restricts root, TCC gates user data behind consent, Gatekeeper and notarization gate execution, and entitlements declare what a signed binary may do. Almost every macOS bug is one of those checks being absent, bypassable, or wrongly granted.

## 0. Non-negotiables

- **TCC and SIP bypasses modify system state.** Prefer demonstrating the *gap* over exploiting it on a production machine.
- **Do not disable SIP** on a machine you do not own. If a step requires it, say so and stop.
- **Client apps are usually the in-scope artifact** — extracting a hardcoded secret or a broken auth check from a shipped app is a valid finding; local privilege escalation on your own test Mac usually is not.
- **Anonymize** hostnames and usernames in reports.

## 1. The security model — know what you are up against

| Layer | What it does | Why it matters to you |
|---|---|---|
| **SIP** (System Integrity Protection) | Root cannot modify protected paths (`/System`, `/usr`, signed system binaries) | Blocks the classic "root = game over". Root is *not* enough on macOS. |
| **TCC** (Transparency, Consent, Control) | Gates access to user data: camera, mic, screen recording, full disk, contacts, calendar, location, Downloads/Desktop/Documents | The real privacy boundary. TCC bypass = data theft without consent. |
| **Gatekeeper** | Blocks unsigned/unnotarized apps from launching via quarantine attribute | Bypass = running unsigned code on a victim |
| **Notarization** | Apple scans and staples approval to a signed app | A notarized malicious app is a supply-chain finding |
| **Hardened runtime** | Blocks `DYLD_INSERT_LIBRARIES`, unsigned memory, debugging unless entitled | Blocks most injection; the interesting bugs are entitlement gaps |
| **Entitlements** | Declare what a signed binary may do (`com.apple.security.*`) | Over-broad entitlements are findings |
| **App Sandbox** | Restricts file/network access for App Store apps | Sandbox escape is high severity |
| **Codesign** | Signature over the whole bundle | Tampering detection; check for ad-hoc or missing signatures |

```bash
# Baseline posture
csrutil status                    # SIP on/off
spctl --status                    # Gatekeeper
system_profiler SPSoftwareDataType | head -20
```

## 2. Mach-O and app bundle analysis

A macOS app is a directory (`.app`) containing a `Contents/` tree. The bundle is the attack surface, not just the binary.

```bash
# Structure
find /Applications/Target.app -maxdepth 3 -type f | head -40

# Signature and entitlements — the highest-value single command
codesign -dv --verbose=4 /Applications/Target.app
codesign -d --entitlements - /Applications/Target.app

# Hardened runtime and notarization
codesign -d --verbose=4 /Applications/Target.app 2>&1 | grep -i "flags\|runtime"
spctl -a -vvv /Applications/Target.app

# Architecture and linkage
file Contents/MacOS/Target
otool -L Contents/MacOS/Target        # linked libraries — look for @rpath
otool -l Contents/MacOS/Target | grep -A3 LC_RPATH

# Hardcoded secrets and endpoints (fast, high yield)
strings -a Contents/MacOS/Target | grep -iE "https?://|api[_-]?key|secret|token|password"
```

**Read the entitlements carefully.** These are the interesting ones:

| Entitlement | Risk |
|---|---|
| `com.apple.security.cs.disable-library-validation` | Allows loading unsigned dylibs → **code injection** |
| `com.apple.security.cs.allow-dyld-environment-variables` | `DYLD_INSERT_LIBRARIES` works → injection |
| `com.apple.security.cs.allow-unsigned-executable-memory` | JIT/unpacking → shellcode |
| `com.apple.security.cs.debugger` | Can attach to other processes |
| `com.apple.security.get-task-allow` | Debuggable — **must not be present in a release build** |
| `com.apple.security.app-sandbox` | Absent = no sandbox (common for direct-download apps) |
| `com.apple.security.network.client` | Outbound network |
| `com.apple.private.*` | Apple-private — a third-party app holding one is a red flag |

> `get-task-allow` in a shipped build is a legitimate, easily-verified finding. Check every nested binary, not just the main one.

**Also check the helper binaries** — `Contents/Library/LaunchServices/`, `Contents/Frameworks/`, `Contents/XPCServices/`, and any embedded `.app`. Helpers often have weaker signing or broader entitlements than the parent.

## 3. Dylib hijacking

macOS resolves `@rpath` and `@loader_path` at load time. If any resolved location is writable by a lower-privileged user, you get code execution in that process's context.

```bash
# Find weak or missing library references
otool -L Contents/MacOS/Target | grep -E "@rpath|@loader_path"

# Find rpath entries and check writability
otool -l Contents/MacOS/Target | grep -A2 LC_RPATH | grep path

# Missing libraries (candidates for planting)
# Run the app and watch for "Library not loaded" errors
```

**Attack conditions:**
1. A referenced dylib does not exist, **and** one of its search paths is writable, or
2. A dylib exists in a world-writable location, or
3. The binary lacks library validation (`disable-library-validation`) — then `DYLD_INSERT_LIBRARIES` works directly.

```bash
# Injection when library validation is disabled
DYLD_INSERT_LIBRARIES=/tmp/evil.dylib /Applications/Target.app/Contents/MacOS/Target
```

**Weak-dylib hijack in a privileged context** (an app with an XPC helper or a launch daemon) is the high-severity version — the injected code runs as that privileged process.

## 4. TCC — the real privacy boundary

TCC protects user data behind per-app consent. `~/Library/Application Support/com.apple.TCC/TCC.db` is protected by SIP **and** TCC itself.

**What TCC gates:** Camera, Microphone, Screen Recording, Full Disk Access, Accessibility, Automation (AppleEvents), Contacts, Calendar, Reminders, Photos, Location, Desktop/Documents/Downloads folders.

### 4.1 Legitimate checks (no bypass needed)

```bash
# What has been granted — needs Full Disk Access to read
sqlite3 ~/Library/Application\ Support/com.apple.TCC/TCC.db \
  "select service, client, auth_value from access;"
```

`auth_value`: `0` denied, `2` allowed. A third-party app with **Full Disk Access** or **Accessibility** is worth scrutinizing — that is a lot of trust.

### 4.2 Common TCC bypass patterns

| Pattern | Condition |
|---|---|
| **User-writable TCC.db** | Older macOS, or a misconfigured backup/sync path |
| **Automation via AppleEvents** | A signed app with `com.apple.security.automation.apple-events` can drive other apps; the consent prompt is per-target-app and often blindly accepted |
| **Entitlement-based access** | An app holding a private Apple entitlement inherits access without a prompt |
| **Symlink / path confusion in a helper** | A privileged helper reads a user-controlled path |
| **Screen Recording via deprecated APIs** | Older APIs bypassed the prompt on some versions |
| **TCC.db restore via backup** | Restoring a crafted backup can plant grants on unpatched versions |

**Kill criterion:** TCC bypasses are version-specific and patched aggressively. Verify the macOS version, state it in the report, and do not generalize a bypass across versions.

> A TCC bypass is only a finding if it yields **data the user did not consent to share**. Demonstrate the read (one file), not a bulk harvest.

## 5. Keychain and credential access

| Source | Access |
|---|---|
| Login keychain | `security dump-keychain` — prompts per item, needs the user's password |
| Generic passwords | `security find-generic-password -s <service> -w` |
| Internet passwords | `security find-internet-password -s <host> -w` |
| Keychain file | `~/Library/Keychains/login.keychain-db` — offline cracking possible |
| App-specific stores | Chrome `Login Data` (Keychain-wrapped), Safari, Slack, VS Code |
| Environment / config | `~/.aws/credentials`, `~/.ssh/`, `.env`, `~/Library/Application Support/<app>/` |

**For a client-app review**, the interesting question is: *does the app store a secret in a place another process can read?* A token in `~/Library/Application Support/<app>/token.json` with `0644` permissions is a local-information-disclosure finding if another user or an unprivileged process can read it.

## 6. XPC and IPC

XPC is macOS's IPC. A privileged helper exposed over XPC with insufficient validation is the macOS equivalent of a local privilege escalation.

```bash
# Enumerate XPC services
ls -la Contents/XPCServices/
launchctl list | grep -i <vendor>

# Find the Mach service names
strings -a Contents/MacOS/Target | grep -i "com.apple.xpc\|MachServices"
```

**Look for:**
- An XPC service that validates the client by bundle ID **only** (spoofable)
- No code-signing requirement on the client (`audit_token` checks missing)
- A privileged helper performing file operations on a client-supplied path (path traversal → root file write)
- `shouldAcceptNewConnection` returning YES without validation

**This is where macOS privilege escalation actually lives.** A privileged helper with a path-traversal bug is a clean, high-severity finding.

## 7. Persistence and launchd

```bash
# All persistence locations
ls -la ~/Library/LaunchAgents/          # user, no root needed
ls -la /Library/LaunchAgents/           # all users, needs admin
ls -la /Library/LaunchDaemons/          # root at boot
ls -la /System/Library/LaunchDaemons/   # SIP-protected
launchctl list                          # loaded jobs
```

| Mechanism | Note |
|---|---|
| LaunchAgent (user) | Writable by the user — the easiest persistence |
| LaunchDaemon (root) | Needs admin; runs as root at boot |
| Login item | `System Events` login items, modern `SMAppService` |
| Cron | Still works, often overlooked |
| Periodic scripts | `/etc/periodic/` |
| Configuration profile (MDM) | Powerful, requires enrollment |

**For a review:** a launch daemon whose plist or target binary is writable by a non-admin user is a root escalation. Check permissions on both.

## 8. Gatekeeper bypass

Gatekeeper blocks apps with the `com.apple.quarantine` attribute unless signed and notarized.

```bash
# Check quarantine
xattr -l /Applications/Target.app

# How a downloaded app gets flagged
xattr -w com.apple.quarantine "0081;00000000;Safari;" Target.app
```

**Bypass classes:** quarantine attribute stripping (requires user action or another bug), archive formats that lose the attribute, apps launched from within an already-approved app, and `spctl` disabled states. **Most "Gatekeeper bypass" claims are actually user-assisted** — be precise about what the user must do.

## 9. Client-app review checklist (the bounty-relevant path)

For a shipped macOS app, this order finds the most value fastest:

- [ ] `codesign -d --entitlements -` on the main binary **and every nested binary**
- [ ] `get-task-allow` present anywhere → debuggable release build
- [ ] `disable-library-validation` → injection surface
- [ ] `strings` for hardcoded API keys, endpoints, staging hosts, internal URLs
- [ ] App Sandbox absent → unrestricted file access
- [ ] Keychain items with weak accessibility (`kSecAttrAccessibleAlways`)
- [ ] Token/credential files in `~/Library/Application Support/` with loose permissions
- [ ] XPC helpers with weak client validation
- [ ] Launch daemons with writable plists or binaries
- [ ] Update mechanism: unsigned update, HTTP download, no signature verification → **supply-chain finding**
- [ ] Electron apps: check `app.asar` for the same JS issues as the web app, and `nodeIntegration` enabled

**Electron note:** unpack with `npx asar extract app.asar out/`, then treat it as a web app — `bbhunt-spa-api` applies directly, and the same API surface is exposed.

## 10. Validation bar

| Observation | Verdict |
|---|---|
| `get-task-allow` in a release build | **Finding** — low/medium, easily verified |
| `disable-library-validation` + working injection | **Finding** — code execution in app context |
| Hardcoded production API key in the binary | **Finding** — verify it works before reporting |
| XPC helper with path traversal to root write | **Finding** — high severity |
| Launch daemon with writable binary | **Finding** — root escalation |
| TCC bypass on a specific macOS version | **Finding** — state the version; demonstrate one file read |
| Gatekeeper bypass requiring user clicks | **Hardening note** unless the flow is silent |
| App Sandbox absent | **Context**, not a finding on its own |
| SIP disabled on the test machine | **Not a finding** — it's your machine |
| Unsigned update mechanism | **Finding** — supply-chain impact |

**Never** claim a TCC or SIP bypass without naming the exact macOS build. These are patched per-release and a version-agnostic claim is unverifiable.

## 11. Tooling

| Tool | Purpose |
|---|---|
| `codesign`, `spctl`, `csrutil` | Signature, Gatekeeper, SIP posture |
| `otool`, `nm`, `strings` | Mach-O inspection |
| `Hopper` / `Ghidra` / `IDA` | Disassembly and decompilation (see `bbhunt-mobile` for the Ghidra workflow) |
| `lldb` | Debugging (needs `get-task-allow` or SIP off) |
| `frida` | Dynamic instrumentation, hooking Objective-C methods |
| `objection` | Frida-based runtime exploration |
| `Pacifist` / `pkgutil` | Installer (.pkg) inspection |
| `KnockKnock`, `BlockBlock` | Persistence enumeration |
| `nuclei` macOS templates | Quick posture checks |

```bash
# Frida on a macOS app: hook an Objective-C method
frida -f /Applications/Target.app/Contents/MacOS/Target \
  -e 'Interceptor.attach(ObjC.classes.NSURLSession["- dataTaskWithURL:"].implementation, {onEnter(args){console.log(args[2])}})'
```

## Related skills

- `bbhunt-mobile` — iOS and native binary triage (Ghidra workflow applies here)
- `bbhunt-spa-api` — Electron/asar apps expose the same JS API surface
- `bbhunt-crypto-and-secrets` — validating extracted secrets
- `bbhunt-linux-privesc` — comparable host-escalation methodology
- `bbhunt-methodology` — orchestrator and ledger
