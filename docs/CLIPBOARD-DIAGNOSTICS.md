# Clipboard policy status in the Windows log

Clipguard prints the policy version from its Go native host even when the host sends a JSON number. A rejected policy fetch now logs the host's error as an unavailable policy. Use the version and endpoint mode to verify which signed policy the clipboard helper can read before testing clipboard events.

Run the native component's `selftest` after building. Then check the log during an interactive Windows pilot, where clipboard event delivery and coaching dialogs can be verified. To roll back, restore the prior clipboard binary through the existing signed agent rollback. This change requires no server or database migration.
