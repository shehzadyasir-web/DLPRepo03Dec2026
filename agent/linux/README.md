# Linux endpoint agent packaging

Builds `../dist/dlp-agent-linux` from this repository's Go sources (stdlib only, no CGO).

## Build

```bash
VERSION=1.2.0 ./build-linux.sh
```

Produces `agent/dist/dlp-agent-linux` and appends its SHA-256 to `agent/dist/SHA256SUMS`.

## Install (manual)

1. Copy the binary to `/usr/local/bin/dlp-agent` (or `/opt/dlp/bin/dlp-agent`).
2. Install the unit: `sudo cp ../../deploy/agent/linux/dlp-agent.service /etc/systemd/system/`
3. Create config under `/var/lib/dlp-agent` (see `dlp-agent console` on a dev host).
4. `sudo systemctl daemon-reload && sudo systemctl enable --now dlp-agent.service`

The unit runs `dlp-agent run` as root so nftables isolation commands can be applied when the server queues them.

## Debian / RPM packages

Unsigned packages for lab use:

```bash
VERSION=1.2.0 ./make-deb.sh
VERSION=1.2.0 ./make-rpm.sh
```

Artifacts land in `agent/dist/` (`dlp-agent_<version>_amd64.deb`, `dlp-agent-<version>.x86_64.rpm`).

## USB identity

`usb_udev.go` parses `udevadm info` output for VID/PID/serial. Production agents still need a platform-specific `listRemovable` (udev listener or `/media` polling); the simulation layer on non-Windows dev hosts uses `DLPAGENT_SIM_DRIVES`.