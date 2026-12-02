package main

import (
	"strconv"
	"strings"
)

// Security descriptors (SDDL) applied by the agent on Windows. Platform-independent so the logic is unit
// tested everywhere. Trusted principals: SYSTEM (SY) and the authorized IT group SIDs given at install.
// Everyone else - including the local Administrators group - gets read/query rights only.

func groupACEs(rights, inherit string, sids []string) string {
	var b strings.Builder
	for _, s := range sids {
		b.WriteString("(A;" + inherit + ";" + rights + ";;;" + s + ")")
	}
	return b.String()
}

// Service object: SYSTEM + authorized groups full control; Administrators may query and START (so a stopped
// agent can always be started again) but not stop, pause, reconfigure, delete or change permissions.
// serviceFull includes DC (SERVICE_CHANGE_CONFIG). It was missing until the Hyper-V pilot showed that `dlp-agent
// upgrade` (Intune/SCCM redeploy) then failed for SYSTEM and the IT group alike, after stopping the service.
const serviceFull = "CCDCLCSWRPWPDTLOCRSDRCWDWO"

func serviceSDDL(sids []string) string {
	return "D:(A;;" + serviceFull + ";;;SY)" + groupACEs(serviceFull, "", sids) +
		"(A;;CCLCSWRPLOCRRC;;;BA)(A;;CCLCSWLOCRRC;;;IU)(A;;CCLCSWLOCRRC;;;SU)"
}

// Windows default service DACL (what an uninstall restores before deleting the service).
const serviceSDDLRelaxed = "D:(A;;CCLCSWRPWPDTLOCRRC;;;SY)(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;BA)(A;;CCLCSWLOCRRC;;;IU)(A;;CCLCSWLOCRRC;;;SU)"

// Program folder: everyone may run the agent, only SYSTEM/IT groups may change or delete it.
func programDirSDDL(sids []string) string {
	return "D:PAI(A;OICI;FA;;;SY)" + groupACEs("FA", "OICI", sids) + "(A;OICI;0x1200a9;;;BA)(A;OICI;0x1200a9;;;BU)"
}

// Data folder (config, spool, logs): no access for users; administrators read-only.
func dataDirSDDL(sids []string) string {
	return "D:PAI(A;OICI;FA;;;SY)" + groupACEs("FA", "OICI", sids) + "(A;OICI;0x1200a9;;;BA)"
}

// Requests folder: administrators may only CREATE request files (FILE_ADD_FILE on the folder itself).
func requestsDirSDDL(sids []string) string {
	return "D:PAI(A;OICI;FA;;;SY)" + groupACEs("FA", "OICI", sids) + "(A;OICI;0x1200a9;;;BA)(A;;0x100002;;;BA)"
}

// Quarantine: contains sensitive files - SYSTEM and IT groups only.
func quarantineDirSDDL(sids []string) string {
	return "D:PAI(A;OICI;FA;;;SY)" + groupACEs("FA", "OICI", sids)
}

// Public folder: signed policy copy and signing public key, readable by everyone, writable by SYSTEM/IT only.
func publicDirSDDL(sids []string) string {
	return "D:PAI(A;OICI;FA;;;SY)" + groupACEs("FA", "OICI", sids) + "(A;OICI;0x1200a9;;;BA)(A;OICI;0x1200a9;;;BU)"
}

// Inbox: users may create event files (FILE_ADD_FILE on the folder); only SYSTEM reads and removes them.
func inboxDirSDDL(sids []string) string {
	return "D:PAI(A;OICI;FA;;;SY)" + groupACEs("FA", "OICI", sids) + "(A;;0x100002;;;BU)(A;;0x100002;;;BA)"
}

func relaxedDirSDDL() string { return "D:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1200a9;;;BU)" }

// Service registry key: Administrators read-only so ImagePath/Start type cannot be changed.
func serviceKeySDDL(sids []string) string {
	return "D:P(A;CI;KA;;;SY)" + groupACEs("KA", "CI", sids) + "(A;CI;KR;;;BA)(A;CI;KR;;;BU)"
}

const serviceKeySDDLRelaxed = "D:P(A;CI;KA;;;SY)(A;CI;KA;;;BA)(A;CI;KR;;;BU)"

// ---------------------------------------------------------------------------- verification
var rightLetters = map[string]uint32{
	"CC": 0x1, "DC": 0x2, "LC": 0x4, "SW": 0x8, "RP": 0x10, "WP": 0x20, "DT": 0x40, "LO": 0x80, "CR": 0x100,
	"SD": 0x10000, "RC": 0x20000, "WD": 0x40000, "WO": 0x80000,
	"GA": 0x10000000, "GX": 0x20000000, "GW": 0x40000000, "GR": 0x80000000,
	"FA": 0x1F01FF, "FR": 0x120089, "FW": 0x120116, "FX": 0x1200A0,
	"KA": 0xF003F, "KR": 0x20019, "KW": 0x20006, "KX": 0x20019,
}

const (
	dangerService = 0x2 | 0x20 | 0x40 | 0x10000 | 0x40000 | 0x80000 | 0x10000000 | 0x40000000
	dangerFile    = 0x2 | 0x4 | 0x10 | 0x40 | 0x100 | 0x10000 | 0x40000 | 0x80000 | 0x10000000 | 0x40000000
	dangerKey     = 0x2 | 0x4 | 0x20 | 0x10000 | 0x40000 | 0x80000 | 0x10000000 | 0x40000000
)

// untrusted trustees: anyone who is not SYSTEM / an authorized IT group
var untrusted = map[string]bool{"BA": true, "BU": true, "AU": true, "WD": true, "IU": true, "PU": true, "SU": true,
	"NU": true, "BG": true, "S-1-5-32-544": true, "S-1-5-32-545": true, "S-1-5-11": true, "S-1-1-0": true,
	"S-1-5-4": true, "S-1-5-32-547": true, "S-1-5-6": true, "S-1-5-2": true, "S-1-5-32-546": true}

func parseRights(r string) uint32 {
	if strings.HasPrefix(strings.ToLower(r), "0x") {
		v, err := strconv.ParseUint(r[2:], 16, 32)
		if err != nil {
			return 0xFFFFFFFF
		}
		return uint32(v)
	}
	var m uint32
	for i := 0; i+1 < len(r); i += 2 {
		v, ok := rightLetters[r[i:i+2]]
		if !ok {
			return 0xFFFFFFFF // unknown -> treat as dangerous
		}
		m |= v
	}
	return m
}

// sddlProtected reports whether no untrusted trustee holds a dangerous right in an "allow" ACE of the DACL.
// An empty / NULL DACL ("D:" without ACEs or "D:NO_ACCESS_CONTROL") is unprotected.
func sddlProtected(sddl string, danger uint32) bool {
	i := strings.Index(sddl, "D:")
	if i < 0 {
		return false
	}
	d := sddl[i+2:]
	if j := strings.Index(d, "S:"); j >= 0 {
		d = d[:j]
	}
	if strings.Contains(d, "NO_ACCESS_CONTROL") || !strings.Contains(d, "(") {
		return false
	}
	for _, ace := range strings.Split(d, "(")[1:] {
		ace = strings.TrimSuffix(strings.TrimSpace(ace), ")")
		f := strings.Split(ace, ";")
		if len(f) < 6 {
			return false
		}
		typ, rights, trustee := f[0], f[2], f[5]
		if typ != "A" && typ != "OA" {
			continue
		}
		if untrusted[strings.ToUpper(trustee)] && parseRights(rights)&danger != 0 {
			return false
		}
	}
	return true
}
