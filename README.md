# sophos-cli

Headless client for a Sophos SSL VPN whose login is password plus a 6-digit TOTP code. The `sophos` binary runs the stock OpenVPN 2.6 client through its management interface, logs in by itself, reconnects, and routes only GitHub traffic through the tunnel by default. It was built to reach a GitHub org that only accepts the company's egress IP.

The TOTP seed can stay out of plaintext. `sophos totp import` reads your Google Authenticator QR and wraps the seed with this machine's Secure Enclave, TPM or AWS KMS, so a copied disk cannot produce codes. If you do not want the seed on the machine at all, skip the import and type codes from your phone when the VPN asks.

**Status:** unit and integration tests pass on macOS. A live Sophos connection on one Mac worked using a system LaunchDaemon in the logged-in user's security session, as described below. Automatic startup after a reboot, sleep/wake and lock/unlock, the TPM and AWS backends, and other macOS versions have not been verified. See [TASKS.md](TASKS.md).

## What you need

- VPN username and password.
- The firewall's IP or hostname (the VPN portal and gateway).
- Your TOTP key, in any of these forms:
  - A Google Authenticator export QR (Transfer accounts, Export accounts), as a screenshot or photo (PNG or JPEG).
  - The original setup QR, or its `otpauth://totp/...` URI.
  - The base32 setup key (for example `JBSW Y3DP EHPK 3PXP`).
  - A current 6-digit code is not a key. With only that, use [manual codes](#connect-without-storing-the-totp-key).
- Linux or macOS with root access, Rust, and OpenVPN 2.6.
- Your organisation's approval to automate MFA from this machine.

## Install

```bash
# macOS
brew install openvpn
# Debian / Ubuntu
sudo apt install openvpn

git clone https://github.com/zemse/sophos-cli && cd sophos-cli
cargo install --path crates/sophos-cli --locked   # installs `sophos`
cargo install --path crates/authn-cli --locked    # optional: standalone `authn`
```

The Secure Enclave backend compiles a small Swift shim, so macOS builds need the Xcode command line tools.

## Onboarding

Everything lives in one private directory: `~/.config/sophos-cli/` for a foreground daemon, or with `--system` the root-owned service directory (`/etc/sophos-cli/` on Linux, `/Library/Application Support/sophos-cli/` on macOS). Pick one mode and use it for every step. For a service, use `--system` and run onboarding steps with `sudo`. On macOS the Secure Enclave service described below depends on a logged-in user's session; it is not a verified pre-login boot service.

| File | Written by | Contents |
| --- | --- | --- |
| `client.ovpn` | `sophos profile fetch` or `setup --profile` | OpenVPN profile, including your client private key |
| `totp.envelope` | `sophos totp import` | TOTP parameters and the wrapped seed, never the seed itself (except `plain`) |
| `config.json` | `sophos setup` | Paths, gateway, routing, optionally the stored login |

All are mode `0600` in a `0700` directory. The daemon refuses anything looser.

### 1. Get the OpenVPN profile

Download it from the Sophos VPN portal (SFOS 20+). You are prompted for username, password and a one-time code:

```bash
sophos profile fetch --gateway 203.0.113.10
# or, for the boot service:
sudo sophos --system profile fetch --gateway 203.0.113.10
```

Add `--portal-host vpn.example.com` (the name on the portal certificate) to verify TLS; without it the certificate is not checked, because it never matches a bare IP. If you already imported the TOTP key, the code is generated for you. If you already have an `.ovpn` file, skip this and pass it to `setup --profile` in step 3.

### 2. Load the TOTP key (optional)

Skip this step to [connect with manual codes](#connect-without-storing-the-totp-key).

```bash
# Image on this machine
sophos totp import ~/Downloads/authenticator.png

# Google Authenticator export with several accounts: list, then pick one
sophos totp import export.png --list
sophos totp import export.png --account 2

# otpauth URI or base32 key, read from stdin so it stays out of shell history
pbpaste | sophos totp import -
```

Load a QR that is on your laptop onto a remote server without the image ever touching the server's disk:

```bash
ssh server 'sudo sophos --system totp import -' < authenticator.png
```

Import must run on the machine that will connect, because the envelope only unwraps there. For a system service, import into the system directory and check it using the same mode:

```bash
sudo sophos --system totp import /path/to/authenticator.png
sudo sophos --system totp code    # compare privately with your authenticator app
```

For foreground mode use `sophos totp code` instead. Don't share QR images, setup keys, URIs or codes; anyone with the seed can generate future codes. Rotate the seed with your VPN administrator if it has been exposed. Delete the local image or URI after import: it still contains the seed.

Backends, chosen with `--provider`:

| id | Where | How the seed is kept |
| --- | --- | --- |
| `enclave` | macOS (default there) | Encrypted to a non-exportable Secure Enclave key of this Mac |
| `tpm` | Linux with TPM 2.0 or AWS NitroTPM | Sealed with `systemd-creds` (tpm2-tools fallback) |
| `aws` | EC2 with an instance role | KMS envelope encryption or Secrets Manager, chosen by environment (see below) |
| `secrets` | macOS, per user | The `secrets` CLI store; not reachable by the root daemon |
| `plain` | anywhere | Unencrypted in the envelope; file permissions only |

The `aws` backend reads its settings from the environment on every use, at import and at each login. Set `SPO_AWS_KMS_KEY_ID` (or `SPO_AWS_MODE=secretsmanager` and `SPO_AWS_SECRET_NAME`) plus `AWS_REGION`. Pass them through `sudo` (`sudo env AWS_REGION=... SPO_AWS_KMS_KEY_ID=... sophos --system totp import ...`). Add the same values as `Environment=` lines in the systemd unit.

`auto` (the default on Linux) picks `tpm`, then `aws`. `sophos totp providers` shows what this host supports. Only the QR's one selected account is stored. SHA1, SHA256 and SHA512, 6 or 8 digits and any period are supported.

### 3. Write the config

```bash
sophos setup --gateway 203.0.113.10
# boot service: also store the login so it can connect unattended
sudo sophos --system setup --gateway 203.0.113.10 --save-login
# Or use a downloaded profile (retains the remote endpoints in the profile):
sudo sophos --system setup --profile /path/to/client.ovpn --save-login
```

`setup` checks the profile, finds OpenVPN, and records `totp.envelope` if step 2 created one; otherwise it configures manual codes. Useful flags:

- `--profile PATH` copies an existing `.ovpn` in.
- `--save-login` prompts for username and password and stores them, so the daemon connects without you.
- `--route-mode github|full|pushed` (default `github`).
- `--manual-otp` ignores the envelope.
- `--operator-uid` sets who may control the root daemon (default: the `sudo` caller).
- `--force` replaces an existing config.

It validates the written config with the same loader the daemon uses. Import the envelope **before** `setup`, or the config will select manual OTP. If you imported it afterward, rerun `sudo sophos --system setup --force --save-login` (or the corresponding foreground command); you will be prompted for the login again. `--force` replaces the config; omit `--profile` to keep the profile already copied in. The saved password is plaintext in the private root-owned config, not in a keychain or the `secrets` CLI.

### 4. Run it

Foreground, in two terminals:

```bash
sudo sophos daemon         # terminal 1, keeps running
sophos connect             # terminal 2: prompts for missing credentials and waits for the tunnel
sophos status              # JSON: state, tunnel IP, reconnects, last error
```

As a boot service on Linux:

```bash
sudo install -m 755 ~/.cargo/bin/sophos /usr/local/bin/sophos
sudo install -m 644 crates/sophos-cli/examples/sophos.service /etc/systemd/system/sophos.service
sudo systemctl daemon-reload && sudo systemctl enable --now sophos.service
sophos --system status
```

### macOS: system service in your login session

The stock example plist starts in launchd's system security session. On one Mac it could not unwrap the Secure Enclave TOTP key there, even though `sudo sophos --system totp code` worked interactively. A synthetic test and a live VPN connection worked when the root daemon adopted the logged-in user's launch context with `launchctl asuser`. This is a **post-login workaround**, not a guarantee of connection at boot or before first unlock. Test it on your macOS version and obtain your organisation's approval before automating MFA.

First complete system onboarding above, including the envelope import before `setup --save-login`. Open a terminal **as the user who will log in**, not a root shell, and run from the repository directory:

```bash
SOPHOS_UID="$(id -u)"   # the login user's numeric UID, not root's UID
sudo install -d -o root -g wheel -m 755 /usr/local/bin
sudo install -o root -g wheel -m 755 ~/.cargo/bin/sophos /usr/local/bin/sophos
sudo install -o root -g wheel -m 644 crates/sophos-cli/examples/in.soham.sophos.plist /Library/LaunchDaemons/in.soham.sophos.plist

PLIST=/Library/LaunchDaemons/in.soham.sophos.plist
sudo /usr/libexec/PlistBuddy -c 'Set :ProgramArguments:0 /bin/launchctl' "$PLIST"
sudo /usr/libexec/PlistBuddy -c 'Add :ProgramArguments:1 string asuser' "$PLIST"
sudo /usr/libexec/PlistBuddy -c "Add :ProgramArguments:2 string $SOPHOS_UID" "$PLIST"
sudo /usr/libexec/PlistBuddy -c 'Add :ProgramArguments:3 string /usr/local/bin/sophos' "$PLIST"
plutil -lint "$PLIST"
sudo launchctl bootstrap system "$PLIST"
sophos --system status
```

These commands overwrite the installed plist. If this service is already loaded, first stop it with `sudo launchctl bootout system /Library/LaunchDaemons/in.soham.sophos.plist`; stop any foreground daemon too. Installing the stock plist again removes the `asuser` change. To uninstall, boot out the service and remove that plist.

The service still runs as **root**; `asuser` adopts the selected user's bootstrap/audit context, not their Unix UID. Use a trusted local account, understand that this exposes the root process to that user's launch context, and review this trade-off against your security policy. Keep the plist, binary, OpenVPN executable, config and their parent directories protected from untrusted writes. The UID is fixed at installation: reinstall/reconfigure the plist if the login account changes, and ensure system setup's `--operator-uid` identifies the account that may control the daemon (normally the `sudo` caller). A user session and the Secure Enclave key must be available; the key is configured `WhenUnlockedThisDeviceOnly`. The service may retry while the user session is unavailable, but behavior before login, after reboot, logout/login, during lock, after sleep and with no network has not been verified. Verify `status` after a restart/unlock rather than assuming a connection. There is no kill switch: traffic may use the normal route while disconnected.

`needs_otp` with an enclave unwrap error means the daemon could not use the key in its current context. Confirm the user is logged in and unlocked, the installed plist has the correct `asuser` UID (`launchctl print system/in.soham.sophos`), and the system envelope was imported using `sudo`. While authentication remains pending the daemon retries backend unwrap failures after 30 seconds; this does not guarantee the VPN session remains pending indefinitely. A manual code can also be entered at the `sophos --system otp` prompt. Do not paste codes into logs or chat. If `status` cannot find the daemon, check the service with `launchctl print system/in.soham.sophos` and `/var/log/sophos-cli.log`. To use the foreground fallback, first boot out the service, then run `sudo /usr/local/bin/sophos --system daemon` in a logged-in terminal; it stops when that process exits.

The service manager may restart an exited daemon, but it does not fix a running daemon stuck in `needs_otp`. Three rejected logins trigger `auth_locked`; after the 15-minute window, use `sophos --system connect` or `reconnect`. Avoid restart loops: the failure counter is held in memory and resets when the daemon restarts, potentially defeating the local lockout safeguard.

On Linux, with the login stored and a TOTP envelope, the service is intended to connect at boot and reconnect unattended. On either platform, otherwise run `sophos --system connect` for missing credentials or codes. Logs: `journalctl -u sophos` or `/var/log/sophos-cli.log`.

Control commands: `connect`, `otp`, `status`, `reconnect`, `disconnect` (stop and forget prompted credentials), `stop` (exit the daemon; a service manager restarts it). Use `--system` with each when talking to the service.

## Connect without storing the TOTP key

Leave out step 2 (or pass `setup --manual-otp`). The daemon then holds no seed, and each login waits for a code from you:

```bash
sophos connect             # prompts for missing username/password, then the current code
sophos status              # "state": "needs_otp" whenever the VPN wants a new code
sophos otp                 # enter the code at the prompt; avoids shell history
```

- A code is used for one login and expires after 60 seconds, so type it right before connecting.
- In manual mode the daemon does not start OpenVPN until it has a code.
- Each new VPN login needs a new code: the first connect, a reconnect after the tunnel drops, and a daemon restart.
- The client never renegotiates TLS (`reneg-sec 0`). If the firewall renegotiates on its own schedule (OpenVPN servers default to hourly), the VPN asks again and manual mode needs a code within about a minute, unless the firewall issues an OpenVPN auth token. This has not been observed against a real Sophos firewall yet.
- With `--save-login` you only ever type the code.
- Watch for `needs_otp` from a cron job or monitor and notify yourself.

`sophos otp` also works with an envelope configured. A supplied code is used first, and if the backend fails to unwrap (for example a locked Mac at boot) the daemon waits in `needs_otp` for one.

## Route additional destinations

In `github` route mode, the operator may add selected IPv4 destinations to GitHub's routes. Create `~/.sophos/config` in the home directory of the configured operator UID (the `sudo` caller by default), for example:

```json
{
  "routes": ["203.0.113.7", "198.51.100.0/24"]
}
```

An address without a prefix is a single `/32` host. Up to 256 addresses or CIDRs with prefixes `/1` through `/32` are accepted; `/0`, hostnames, IPv6 and malformed values are rejected. The directory must be owned by the operator and mode `0700`; the regular file must be operator-owned and mode `0600`, without symlinks. For a new file, create the directory with `mkdir -m 700 ~/.sophos`, create the JSON file, then run `chmod 600 ~/.sophos/config`. The file contains no credentials. The daemon identifies the operator's home from the OS account database, not from `$HOME` in the root service environment.

The selected routes are read at each VPN connection attempt, so run `sophos --system reconnect` after editing (use `sophos reconnect` for a foreground daemon). Reconnecting briefly interrupts the tunnel; wait for `connected` in `sophos --system status`. A missing file means no extra routes; an invalid or insecure file prevents a new connection until fixed. The file is ignored in `full` and `pushed` modes.

Routes apply **system-wide to the destination**, not just to SSH or a particular port. Only add addresses and networks you trust: this delegates host-wide route selection to the configured operator, and a broad or overlapping CIDR can redirect unrelated traffic or interfere with the VPN gateway. DNS names may resolve to different or IPv6 addresses; those are not automatically routed. These routes do not provide a kill switch and traffic can use its usual route while the VPN is down. OpenVPN normally removes its routes when the session stops; verify the route after reconnecting and inspect it if an abnormal exit or conflict leaves stale routes. On macOS, `route -n get 203.0.113.7` shows the selected interface and gateway.

## Behaviour

- OpenVPN pings every 10 seconds and restarts after 30 seconds of silence. If OpenVPN exits, the daemon restarts it with backoff capped at 30 seconds.
- Codes are made when OpenVPN asks for credentials. An already-used time step and the last 3 seconds of a step are skipped.
- The portal and the VPN each consume a code, so after `profile fetch` the first VPN login may wait for the next step.
- Three rejected logins in 15 minutes stop retries until the window passes and you run `connect`. This avoids locking the firewall account.
- `github` routing sends GitHub's published web, API and git IPv4 ranges through the tunnel and leaves everything else alone.
  - `full` sends all IPv4 traffic, which can cut off a remote SSH session.
  - `pushed` takes the firewall's routes.
- There is no kill switch and no IPv6 isolation: during an outage, traffic can fall back to the normal route.
- Profiles may contain only plain client directives. Scripts, plugins and extra config files are refused, because OpenVPN runs as root.
- `status` never contains credentials, seeds or codes.

## Security model

| Threat | Covered? |
| --- | --- |
| Disk, snapshot or backup copied to another machine | Yes with `enclave`, `tpm` or `aws`: the envelope cannot be unwrapped elsewhere. Not with `plain` or `totp_seed`. |
| Reading the seed from files at rest | Yes, except `plain`. |
| Someone with root on the running machine | No. Root can run `sophos totp code` or read daemon memory. Use manual codes if that matters. |

`--save-login` stores the password next to the profile's private key, so a copied disk then holds two of the three factors. The TOTP backend keeps the third. Manual mode keeps the TOTP factor on your phone.

## Other tools in this repo

- `authn` is a standalone TOTP printer using the same envelopes and backends: `authn import qr.png --store seed.envelope`, then `authn --store seed.envelope`. See [crates/authn-cli](crates/authn-cli).
- `ghvpn-tui` is an interactive harness that fetches the profile, connects, and probes a GitHub repo before and after the tunnel. Run it with `cargo run -p ghvpn-tui -- --gateway 203.0.113.10 --repo https://github.com/<org>/<repo>`.
- [SPEC.md](SPEC.md) describes a planned EC2 variant using a network namespace and a SOCKS proxy.

## Layout

- `crates/sophos-cli`: the `sophos` daemon and CLI.
- `crates/totp-core`: RFC 6238 codes, the `KeyProvider` trait, the envelope format.
- `crates/provider-{enclave,tpm,aws,secrets}`: TOTP backends.
- `crates/authn-cli`: QR/URI/key import and backend selection (library), and the `authn` binary.
- `crates/ghvpn-mgmt`: OpenVPN management-interface parser.
- `crates/ghvpn-tui`: the TUI harness.

## References

- [OpenVPN management interface](https://github.com/OpenVPN/openvpn/blob/master/doc/management-notes.txt)
- [TOTP, RFC 6238](https://www.rfc-editor.org/rfc/rfc6238)
- [Google Authenticator key URI format](https://github.com/google/google-authenticator/wiki/Key-Uri-Format)
- [Reconstructed Google Authenticator export schema](https://github.com/qistoph/otp_export/blob/master/OtpMigration.proto)
- [rqrr QR decoder](https://github.com/WanzenBug/rqrr)
