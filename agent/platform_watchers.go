package main

// PlatformWatcher runs optional OS-specific hooks for the agent lifetime (USB hotplug, inbox wake, etc.).
type PlatformWatcher interface {
	Stop()
}
