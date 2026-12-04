# macOS endpoint agent packaging

Cross-compile unsigned macOS binaries from Linux or macOS (no CGO, no Apple signing certificate).

## Build

```bash
VERSION=1.2.0 ./build-darwin.sh
```

Outputs:

- `../dist/dlp-agent-darwin-amd64`
- `../dist/dlp-agent-darwin-arm64`

FSEvents is not linked when cross-compiling; the agent uses directory polling on macOS (`watch_darwin.go`).

## Install (manual)

1. Copy the binary for your CPU to `/usr/local/bin/dlp-agent`.
2. Install the launchd plist:

   ```bash
   sudo cp ../../deploy/agent/darwin/com.example.dlp-agent.plist /Library/LaunchDaemons/
   sudo launchctl bootstrap system /Library/LaunchDaemons/com.example.dlp-agent.plist
   ```

3. Create `/var/lib/dlp-agent` with enrollment config.

## Unsigned .pkg

```bash
VERSION=1.2.0 ARCH=arm64 ./build-pkg.sh
```

This builds a **unsigned** installer package for lab hosts. Gatekeeper will block it until the admin allows the binary or you sign/notarize with your own Apple Developer ID (not included in this repo).