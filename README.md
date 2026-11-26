# DHCP Scout

A small Windows desktop app that finds **every DHCP server on your network** and shows exactly what each one hands out. It's built for network troubleshooting, for example spotting a rogue DHCP server or checking which subnet, gateway and DNS a VLAN gets.

## What it does

- Lists the PC's network connections with IP, MAC and brand, VLAN tag (when Windows knows it), current DHCP server, lease expiry, gateway and DNS.
- Sends a standard DHCP **DISCOVER** on each ticked connection and listens for every answer. It never requests or keeps a lease.
- For every DHCP server that answers it shows:
  - server IP and reverse-DNS name
  - MAC address and **brand** of the device that answered (via ARP + MAC vendor lookup)
  - relay agent / forwarding router, and VLAN + switch port from option 82 when present
  - offered address, **scope/subnet**, mask, gateway, DNS, domain, lease / renewal / rebinding times
  - PXE / TFTP boot settings
  - **every DHCP option** decoded (classless routes, domain search, WPAD, NTP, CAPWAP, vendor info…) plus the raw packet
- Flags problems:
  - more than one DHCP server on the same connection (**rogue risk**)
  - no answer at all
  - gateway outside the offered subnet
  - no gateway or DNS offered
  - very short leases
  - NAKs
- Also lists answers it **overhears** for other devices during the scan.
- **Random client MAC** option, to act like a brand-new device.
- Built-in list of common network makers, plus a one-click download of the full IEEE vendor registry (cached locally).
- Copy the report to the clipboard, or save it as a text report and a CSV spreadsheet (in `Documents\DHCP Scout`).

## Download / run

The release build is a single `.exe` with nothing to install. It runs on 64-bit Windows 10 and 11.

- Windows Firewall may ask to allow the app the first time you scan. Allow it, or answers from DHCP servers can be blocked.
- Administrator rights are not normally needed.
- Managed switches with DHCP snooping may block answers from untrusted servers.

## Building from source

1. Install Rust from <https://rustup.rs> (the default Microsoft (MSVC) toolchain is fine).
2. In this folder run:

   ```
   cargo build --release
   ```

3. The app is `target\release\dhcp_scout.exe`. Rename it to `DHCP Scout.exe` if you like.

The icon is drawn in code by `build.rs` and embedded in the `.exe`.

**GNU toolchain (`x86_64-pc-windows-gnu`):** MinGW-w64 must be on `PATH`, because its `dlltool`, `as` and `windres` are needed. For example, run `scoop install mingw`.

GitHub Actions (`.github/workflows/build.yml`) builds and tests the app on every push and attaches the `.exe` as a build artifact.

### Useful options

| Option | What it does |
| --- | --- |
| `--screenshot file.png` | Opens the window, draws ~120 frames, saves a picture and exits |
| `DHCP_SCOUT_AUTOSCAN=1` (environment variable) | Starts a scan as soon as the connections are loaded |
| `cargo test live_scan -- --ignored --nocapture` | Runs a real scan from the command line and prints every reply |

## Project layout

| File | Contents |
| --- | --- |
| `src/main.rs` | Start-up, window options, `--screenshot` |
| `src/app.rs` | The user interface, warnings and reports |
| `src/scan.rs` | Sending DISCOVERs and collecting replies (one thread per connection) |
| `src/dhcp.rs` | DHCP packet building, parsing and option decoding |
| `src/sys.rs` | Windows helpers: adapter list (PowerShell/CIM), ARP, reverse DNS, downloads |
| `src/oui.rs` | MAC address → manufacturer lookup |
| `build.rs` | Draws the icon and embeds it into the `.exe` |

## Limits

- From an ordinary (access) switch port you only see DHCP servers on that port's VLAN. To test other VLANs, use a trunk port with VLAN adapters configured in Windows; each one shows up as its own connection.
- Detailed adapter info (VLAN, lease, link speed) is Windows-only. Other systems get a basic fallback.
