# PiHole for Windows

This project blocks some network destinations by changing Windows routing. It resolves listed domains to IPv4 addresses and installs persistent routes for those addresses. It does not run a Pi-hole DNS server.

**Blocking one address can break several unrelated sites.** A domain can also move to a new address, use IPv6 or follow another route. Check the [limits](#limits) and the removal options in [Parameters](#parameters) before applying a list.

## How it works

Every domain on a blocklist is resolved to its IPv4 addresses. Each address becomes a persistent route to gateway `0.0.0.0`, so packets to it go nowhere. Only clients using this resolver see these changes.

Routes are stored in `HKLM\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\PersistentRoutes` (the same place `route add -p` writes). Windows loads them at boot.

Each value has the form `"<network>,<mask>,<gateway>,<metric>"=""`, for example:

```
"203.0.113.7,255.255.255.255,0.0.0.0,1"=""
```

## Files

| File | Purpose |
|---|---|
| `Pihole.ps1` | The only script. Builds, applies and removes routes. |
| `PiholeLite.reg` | Ready-made Lite route set (about 400 routes). |
| `PiHole.reg` | Ready-made Full route set (tens of thousands of routes, about 3 MB). |

## Lite and Full

| | Lite | Full |
|---|---|---|
| Source | Ceprkac browser blocklist (~340 domains, embedded in the script) | EasyList, EasyPrivacy, AdGuard Base, plus malware/botnet IP feeds |
| Routes | a few hundred | tens of thousands |
| Build time | seconds | many minutes (one DNS lookup per domain) |
| Activation | immediate | after reboot |
| Risk of breaking sites | low | higher |

Threat feeds in Full: Spamhaus DROP, Emerging Threats, Feodo Tracker, CINS Army, FireHOL Level 3. CIDR ranges keep their real netmask.

## Quick start

### Option 1: import a .reg file (no script)

1. Double-click `PiholeLite.reg` or `PiHole.reg` (or run `regedit /s PiholeLite.reg` as Administrator).
2. Reboot.

To undo, run `Pihole.ps1 -Remove`.

### Option 2: run the script (resolve addresses at run time)

Run in an elevated PowerShell:

```powershell
powershell -ExecutionPolicy Bypass -File .\Pihole.ps1                        # Lite, applied immediately
powershell -ExecutionPolicy Bypass -File .\Pihole.ps1 -Mode Full -Schedule   # Full + daily refresh at 3 AM
powershell -ExecutionPolicy Bypass -File .\Pihole.ps1 -Remove                # remove everything
```

Rebuild the `.reg` files without touching the system (no Administrator needed):

```powershell
.\Pihole.ps1 -GenerateReg                # writes PiholeLite.reg
.\Pihole.ps1 -Mode Full -GenerateReg     # writes PiHole.reg
```

## Parameters

| Parameter | Default | Description |
|---|---|---|
| `-Mode Lite\|Full` | `Lite` | Which list to use. |
| `-GenerateReg` | off | Write a `.reg` file instead of changing the system. |
| `-Remove` | off | Delete all PiHole routes and the scheduled task. |
| `-Schedule` | off | Register a daily 3 AM task running the script in the chosen mode. |
| `-MaxDomains N` | `0` (all) | Full mode: resolve only the first N domains (quick test). |
| `-Blocklist <file>` | embedded list | Lite mode: use your own domain list, one per line. |
| `-IncludeSharedCdn` | off | Do not skip Cloudflare, Google and Fastly ranges. |

The script is additive: re-running it adds new routes and leaves existing ones alone. Routes for IPs that a domain no longer uses stay until you run `-Remove` and start again.

## Updating the Lite list

The embedded list is a copy of `Ceprkac\blocklist.txt`. After Ceprkac's list changes, either replace the text inside `$EmbeddedBlocklist` in `Pihole.ps1`, or pass the file directly:

```powershell
.\Pihole.ps1 -Blocklist ..\Ceprkac\blocklist.txt -GenerateReg
```

## Shared-IP protection

Many ad domains sit behind Cloudflare, Google or Fastly, on the same IPs as normal websites. Blocking such an IP also blocks every legitimate site that uses it. The script therefore skips these ranges, plus private, loopback, link-local and multicast addresses. Use `-IncludeSharedCdn` to disable this, and expect broken sites.

## Limits

- **IPv4 only.** Windows has no clean registry-based persistent IPv6 null route, so IPv6 addresses are not blocked.
- **IP blocking is coarse.** An ad server that shares an IP with a real site takes that site down with it. Domains that move IPs are only blocked at the IPs that were resolved at build time.
- **No URL or element filtering.** Ads served from the same host as the content (for example YouTube video ads) are not affected. Ceprkac handles those inside the browser.
- **Full mode is slow the first time** and gives different results from run to run, because CDNs return different IPs.

## Troubleshooting

| Problem | Fix |
|---|---|
| A site stopped working | Run `-Remove`, then reinstall Lite. Check `route print` for the site's IP. |
| Remove one route | `route delete <ip>` and delete the matching value in the `PersistentRoutes` key. |
| Routes missing after import | Reboot. Windows reads the registry key only at boot. |
| Check what is active | `route print -4` in an elevated prompt. |
| Script says to run as Administrator | Start PowerShell with Run as administrator (not needed for `-GenerateReg`). |

The log is in `%TEMP%\PiHole.log`.

## Disclaimer

For authorized administrative and personal use on systems you own or manage. Blocked IPs can include legitimate services, and threat feeds can contain false positives. Provided as is, without warranty. Not affiliated with Pi-hole, Spamhaus, Cisco Talos, abuse.ch or any other third party.

Built by Gorstak.
