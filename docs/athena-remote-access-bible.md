# Athena remote access: reference ("the bible")

Status: agreed by Jonart 2026-12-16 as the reference for backend work. Items marked UNVERIFIED must be tested before relying on them.

## Goal
From school or work, open the Athena site (hosted on the Raspberry Pi 5), wake the Windows PC with Wake on LAN, reach the Windows login screen, and remote-control the PC in the browser with low latency. Everything self-hosted, no Windows Pro.

## Hardware (from Jonart's screenshot)
- Windows 11 Home 64-bit, AMD Ryzen 7 (Granite Ridge), 32 GB RAM
- MSI MAG B850 TOMAHAWK MAX WIFI (MS-7E62), LAN is a Realtek 8126 5 Gbps controller
- NVIDIA GeForce RTX 5070 Ti (has NVENC with H.264, HEVC, AV1), monitor 2560x1440 @ 144 Hz
- Pi 5 4 GB (not bought yet at time of writing)

## Chosen stack
- Stream host on the PC: Sunshine (GPU encode via NVENC), installed from the official LizardByte docs. Runs as a Windows service so it is up at the login screen.
- Browser client: moonlight-web-stream (MrCreativ3001), run on the PC itself, not on the Pi, to avoid an extra video hop.
- Athena (Pi): login-protected site with a Wake button (magic packet from the Pi) and a link or iframe to the stream page. Iframe embedding is UNVERIFIED. It needs HTTPS or the browser falls back to a slower video path.
- Rejected: Guacamole+VNC (laggy), MeshCentral (image frames, no GPU encoding, but it embeds well), RustDesk (self-hosted web client needs paid Server Pro), Parsec web (Chrome only, cloud, not embeddable), AnyDesk (not embeddable).
- Candidate to trial later: MoonlightWeb (linckosz), newer and claims under 20 ms. Less vetted.

## Latency expectations
About 30 ms click-to-photon on a LAN was measured by the MoonlightWeb author on a Sunshine host. No independent figure exists for moonlight-web-stream. Measure ourselves.

## Wake on LAN checklist for this board
Source: MSI WoL guide (msi.com/support/technical_details/MB_Wake_On_LAN) and MSI forum FAQ.
1. PC must be on wired Ethernet. Wi-Fi will not wake it.
2. BIOS (Delete at boot), Advanced, Settings, Advanced, Power Management Setup: set "ErP Ready" to Disabled (may be called EuP 2013).
3. BIOS, Wake Up Event Setup, "Resume By PCI-E/Networking Device": Enabled.
4. Install the Realtek 8126 LAN driver from msi.com. MSI warns the generic Windows driver does not always do WoL, especially from shutdown (S5).
5. Windows: disable Fast Startup. Device Manager, the Ethernet adapter, enable Magic Packet and "Allow this device to wake the computer".
6. Test with a sender on another machine and the Depicus WoL Monitor on the PC. Test sleep (S3) first, then full shutdown (S5).
UNVERIFIED: whether the Realtek 8126 wakes reliably from S5 on Windows 11. The MSI guide covers the motherboard family, not this chip specifically. Treat sleep as the fallback if shutdown wake fails.
If the monitor is off or unplugged at boot, the GPU may not render the login screen. A cheap HDMI dummy plug is the fix. UNVERIFIED for this setup.

## Login screen
Sunshine's service mode can capture the login and UAC screens (Sunshine PR 4066, merged). UNVERIFIED on a cold boot, so test first. You type the Windows password through the stream, so the Windows account password is the last line of defense.

## Network access
- Preferred: Tailscale (no inbound ports). School networks may block it.
- Alternative: Cloudflare Tunnel (already in use for the Gmail MCP) on port 443. It carries HTTP only, so the stream uses moonlight-web-stream's WebSocket (TCP) mode, which is higher latency. Also pair once over the LAN because Cloudflare buffers the pairing response (GitHub issue 78 on moonlight-web-stream). Whether Cloudflare's terms allow video streaming through a tunnel is UNVERIFIED.
- Never port-forward on the router.

## Security rules (priority order)
1. No port forwarding. Pi and PC make outbound connections only.
2. Cloudflare Access or Tailscale with MFA in front of Athena and the stream URL.
3. Athena's own login: hashed password (argon2), TOTP or passkey, rate limiting, secure cookies, CSRF protection. The wake endpoint is POST only and authenticated.
4. Windows: strong unique password, account lockout policy, BitLocker or device encryption on, daily use on a standard account, Windows and GPU drivers updated.
5. Sunshine: auto-update (15 advisories so far, 2 critical, all patched). Keep its web UI (port 47990) on localhost. Bind moonlight-web-stream to the Tailscale or LAN address only. Use its reverse-proxy header auth when behind a proxy.
6. Pi: SSH keys only, password login off, ufw default deny, unattended-upgrades, Docker services as non-root, Pi-hole admin on LAN only, no secrets in the GitHub repo (env files outside it).
7. Tailscale ACLs so the Pi reaches only the PC's wake and stream ports.
8. Phone notification when a wake or stream session starts, and a kill switch that disables the tunnel.

## Open items
- Test WoL from S5 and S3 on the real PC.
- Test Sunshine at the login screen after a cold boot.
- Test iframe embedding of moonlight-web-stream in Athena.
- Confirm Sunshine on driver versions newer than 591.44 encodes H.264 and HEVC (a Dec 2025 report said only AV1 worked, later SDK changes probably fixed it).
- Decide Tailscale vs Cloudflare Tunnel after testing from the school network.
