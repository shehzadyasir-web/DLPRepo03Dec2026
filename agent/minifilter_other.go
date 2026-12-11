//go:build !windows

package main

import "os"

func currentProcessID() uint32 { return 0 }

func (a *Agent) startMinifilterWorker() {
	if a.mf == nil {
		a.mf = newMinifilterRuntime()
	}
	if os.Getenv("DLPAGENT_SIM_MINIFILTER") == "connected" {
		a.mf.setState(minifilterStateConnected)
		a.pushMinifilterPolicy()
		return
	}
	a.mf.setState(minifilterStateNotInstalled)
}

func (a *Agent) mfSendConfig(_ uint32, _ minifilterConfig) error { return nil }

func (a *Agent) mfSendDeviceList(_ uint32, _ []minifilterDeviceRule) error { return nil }

func (a *Agent) mfListenLoop() error { return errMinifilterNotInstalled }
