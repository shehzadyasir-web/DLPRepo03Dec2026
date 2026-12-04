package main

import "fmt"

type commandAck struct {
	ID     int64  `json:"id"`
	Status string `json:"status"`
	Detail string `json:"detail,omitempty"`
}

func (a *Agent) takeCommandAcks() []commandAck {
	a.mu.Lock()
	defer a.mu.Unlock()
	if len(a.commandAcks) == 0 {
		return nil
	}
	out := append([]commandAck(nil), a.commandAcks...)
	a.commandAcks = nil
	return out
}

func (a *Agent) queueCommandAck(id int64, status, detail string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.commandAcks = append(a.commandAcks, commandAck{ID: id, Status: status, Detail: detail})
}

func (a *Agent) applyCommands(cmds []RemoteCommand) {
	for _, c := range cmds {
		a.applyOneCommand(c)
	}
}

func (a *Agent) applyOneCommand(c RemoteCommand) {
	kind := c.Kind
	a.log.Printf("server command id=%d kind=%s", c.ID, kind)
	var err error
	switch kind {
	case "isolate", "network_isolate":
		label := fmt.Sprintf("cmd-%d", c.ID)
		if inc, ok := c.Payload["incident_id"]; ok {
			label = fmt.Sprintf("%v", inc)
		}
		err = networkIsolate(c.ServerAllowHosts, label)
	case "unisolate", "network_unisolate", "release":
		err = networkUnisolate()
	default:
		a.queueCommandAck(c.ID, "failed", "unknown command kind "+kind)
		a.addTamper("other", "unknown server command kind: "+kind, "", "")
		return
	}
	if err != nil {
		a.queueCommandAck(c.ID, "failed", err.Error())
		a.log.Printf("command %d failed: %v", c.ID, err)
		return
	}
	a.queueCommandAck(c.ID, "applied", "")
}
