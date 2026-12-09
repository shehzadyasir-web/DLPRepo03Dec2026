//go:build windows

package main

// Windows implementation using only the Go standard library (syscall + lazily loaded system DLLs), so the
// agent builds as one self-contained .exe for x86 (GOARCH=386) and x64 (GOARCH=amd64) with no runtime.

import (
	"context"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
	"unicode/utf16"
	"unsafe"
)

const (
	serviceName    = "DLPAgent"
	serviceDisplay = "DataWarden Endpoint Agent"
	serviceDesc    = "Company data loss prevention agent: monitors removable storage and reports to the DLP server. " +
		"Protected: stopping or removing it requires IT approval."
	uninstallKey = `SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\DLPAgent`
	serviceKey   = `SYSTEM\CurrentControlSet\Services\DLPAgent`
)

var (
	kernel32 = syscall.NewLazyDLL("kernel32.dll")
	advapi32 = syscall.NewLazyDLL("advapi32.dll")
	crypt32  = syscall.NewLazyDLL("crypt32.dll")
	wtsapi32 = syscall.NewLazyDLL("wtsapi32.dll")
	shell32  = syscall.NewLazyDLL("shell32.dll")
	secur32  = syscall.NewLazyDLL("secur32.dll")

	pGetLogicalDrives       = kernel32.NewProc("GetLogicalDrives")
	pGetDriveTypeW          = kernel32.NewProc("GetDriveTypeW")
	pGetVolumeInformationW  = kernel32.NewProc("GetVolumeInformationW")
	pWTSGetActiveConsoleSID = kernel32.NewProc("WTSGetActiveConsoleSessionId")
	pLocalFree              = kernel32.NewProc("LocalFree")
	pMoveFileExW            = kernel32.NewProc("MoveFileExW")

	pCryptProtectData   = crypt32.NewProc("CryptProtectData")
	pCryptUnprotectData = crypt32.NewProc("CryptUnprotectData")

	pWTSQuerySessionInformationW = wtsapi32.NewProc("WTSQuerySessionInformationW")
	pWTSEnumerateSessionsW       = wtsapi32.NewProc("WTSEnumerateSessionsW")
	pWTSFreeMemory               = wtsapi32.NewProc("WTSFreeMemory")
	pWTSSendMessageW             = wtsapi32.NewProc("WTSSendMessageW")
	pWTSQueryUserToken           = wtsapi32.NewProc("WTSQueryUserToken")

	userenv                  = syscall.NewLazyDLL("userenv.dll")
	pCreateEnvironmentBlock  = userenv.NewProc("CreateEnvironmentBlock")
	pDestroyEnvironmentBlock = userenv.NewProc("DestroyEnvironmentBlock")

	pShellExecuteW  = shell32.NewProc("ShellExecuteW")
	pGetUserNameExW = secur32.NewProc("GetUserNameExW")

	pOpenSCManagerW                = advapi32.NewProc("OpenSCManagerW")
	pCreateServiceW                = advapi32.NewProc("CreateServiceW")
	pOpenServiceW                  = advapi32.NewProc("OpenServiceW")
	pStartServiceW                 = advapi32.NewProc("StartServiceW")
	pControlService                = advapi32.NewProc("ControlService")
	pDeleteService                 = advapi32.NewProc("DeleteService")
	pCloseServiceHandle            = advapi32.NewProc("CloseServiceHandle")
	pQueryServiceStatus            = advapi32.NewProc("QueryServiceStatus")
	pChangeServiceConfigW          = advapi32.NewProc("ChangeServiceConfigW")
	pChangeServiceConfig2W         = advapi32.NewProc("ChangeServiceConfig2W")
	pSetServiceObjectSecurity      = advapi32.NewProc("SetServiceObjectSecurity")
	pQueryServiceObjectSecurity    = advapi32.NewProc("QueryServiceObjectSecurity")
	pStartServiceCtrlDispatcherW   = advapi32.NewProc("StartServiceCtrlDispatcherW")
	pRegisterServiceCtrlHandlerExW = advapi32.NewProc("RegisterServiceCtrlHandlerExW")
	pSetServiceStatus              = advapi32.NewProc("SetServiceStatus")
	pConvertStringSDToSD           = advapi32.NewProc("ConvertStringSecurityDescriptorToSecurityDescriptorW")
	pConvertSDToStringSD           = advapi32.NewProc("ConvertSecurityDescriptorToStringSecurityDescriptorW")
	pGetSecurityDescriptorDacl     = advapi32.NewProc("GetSecurityDescriptorDacl")
	pSetNamedSecurityInfoW         = advapi32.NewProc("SetNamedSecurityInfoW")
	pGetFileSecurityW              = advapi32.NewProc("GetFileSecurityW")
	pCheckTokenMembership          = advapi32.NewProc("CheckTokenMembership")
	pRegCreateKeyExW               = advapi32.NewProc("RegCreateKeyExW")
	pRegSetValueExW                = advapi32.NewProc("RegSetValueExW")
	pRegDeleteKeyExW               = advapi32.NewProc("RegDeleteKeyExW")
	pRegDeleteValueW               = advapi32.NewProc("RegDeleteValueW")
	pRegSetKeySecurity             = advapi32.NewProc("RegSetKeySecurity")
	pRegGetKeySecurity             = advapi32.NewProc("RegGetKeySecurity")
	pImpersonateLoggedOnUser       = advapi32.NewProc("ImpersonateLoggedOnUser")
	pRevertToSelf                  = advapi32.NewProc("RevertToSelf")
)

const (
	dACLSecurityInformation                 = 0x4
	protectedDACLSecurityInfo               = 0x80000000
	seFileObject                            = 1
	keyWow6464Key                           = 0x100
	scManagerAllAccess                      = 0xF003F
	scManagerConnect                        = 0x1
	serviceAllAccess                        = 0xF01FF
	serviceQueryStatus                      = 0x4
	serviceStop                             = 0x20
	serviceStart                            = 0x10
	readControl                             = 0x20000
	writeDAC                                = 0x40000
	deleteAccess                            = 0x10000
	serviceWin32OwnProcess                  = 0x10
	serviceAutoStart                        = 2
	serviceErrorNormal                      = 1
	serviceNoChange                         = 0xFFFFFFFF
	errServiceExists                        = 1073
	errServiceAlreadyRunning                = 1056
	errServiceNotActive                     = 1062
	errFailedServiceCtrlConnect             = 1063
	serviceStopped                          = 1
	serviceStartPending                     = 2
	serviceStopPending                      = 3
	serviceRunning                          = 4
	serviceAcceptStop                       = 1
	serviceAcceptShutdown                   = 4
	serviceControlStop                      = 1
	serviceControlInterrogate               = 4
	serviceControlShutdown                  = 5
	errorCallNotImplemented                 = 120
	cryptProtectUIForbidden                 = 0x1
	cryptProtectLocalMachine                = 0x4
	driveRemovable                          = 2
	driveFixed                              = 3
	driveCDROM                              = 5
	ioctlStorageQueryProperty               = 0x002D1400
	busUSB, bus1394, busSD, busMMC, busNVMe = 7, 4, 0xC, 0xD, 0x11
)

func u16(s string) *uint16 { p, _ := syscall.UTF16PtrFromString(s); return p }

func u16str(p *uint16) string {
	if p == nil {
		return ""
	}
	var s []uint16
	for ptr := unsafe.Pointer(p); ; ptr = unsafe.Add(ptr, 2) {
		c := *(*uint16)(ptr)
		if c == 0 {
			break
		}
		s = append(s, c)
		if len(s) > 32768 {
			break
		}
	}
	return string(utf16.Decode(s))
}

func dataDir() string { return filepath.Join(envOr("ProgramData", `C:\ProgramData`), "DLPAgent") }

// fileBirth is the file's creation time (part of inspectKey, F18).
func fileBirth(fi os.FileInfo) int64 {
	if d, ok := fi.Sys().(*syscall.Win32FileAttributeData); ok {
		return d.CreationTime.Nanoseconds()
	}
	return 0
}
func programDir() string {
	return filepath.Join(envOr("ProgramFiles", `C:\Program Files`), agentInstallDir)
}
func osName() string { return "windows" }

func envOr(k, d string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return d
}

func hostName() string {
	if h := os.Getenv("COMPUTERNAME"); h != "" {
		return strings.ToUpper(h)
	}
	h, _ := os.Hostname()
	return strings.ToUpper(h)
}

// ---------------------------------------------------------------------------- DPAPI (machine scope)
type dataBlob struct {
	cb uint32
	pb *byte
}

var dpapiEntropy = []byte("dlp-agent-v1")

func blobOf(b []byte) *dataBlob {
	if len(b) == 0 {
		return &dataBlob{}
	}
	return &dataBlob{uint32(len(b)), &b[0]}
}

func blobBytes(d *dataBlob) []byte {
	if d.pb == nil || d.cb == 0 {
		return nil
	}
	out := make([]byte, d.cb)
	copy(out, unsafe.Slice(d.pb, d.cb))
	pLocalFree.Call(uintptr(unsafe.Pointer(d.pb)))
	return out
}

func protectSecret(b []byte) ([]byte, error) {
	var out dataBlob
	r, _, err := pCryptProtectData.Call(uintptr(unsafe.Pointer(blobOf(b))), 0, uintptr(unsafe.Pointer(blobOf(dpapiEntropy))),
		0, 0, cryptProtectUIForbidden|cryptProtectLocalMachine, uintptr(unsafe.Pointer(&out)))
	if r == 0 {
		return nil, fmt.Errorf("CryptProtectData: %v", err)
	}
	return blobBytes(&out), nil
}

func unprotectSecret(b []byte) ([]byte, error) {
	var out dataBlob
	r, _, err := pCryptUnprotectData.Call(uintptr(unsafe.Pointer(blobOf(b))), 0, uintptr(unsafe.Pointer(blobOf(dpapiEntropy))),
		0, 0, cryptProtectUIForbidden, uintptr(unsafe.Pointer(&out)))
	if r == 0 {
		return nil, fmt.Errorf("CryptUnprotectData: %v", err)
	}
	return blobBytes(&out), nil
}

// ---------------------------------------------------------------------------- users and groups
var (
	userCacheMu sync.Mutex
	userCache   string
	userCacheAt time.Time
)

// consoleUser returns the signed-in console user, as a UPN (alice@acme.example) when available, else DOMAIN\user.
func consoleUser() string {
	userCacheMu.Lock()
	defer userCacheMu.Unlock()
	if time.Since(userCacheAt) < 60*time.Second {
		return userCache
	}
	userCacheAt = time.Now()
	sid, _, _ := pWTSGetActiveConsoleSID.Call()
	if uint32(sid) == 0xFFFFFFFF {
		userCache = ""
		return ""
	}
	if upn := sessionUPN(uint32(sid)); upn != "" {
		userCache = upn
		return upn
	}
	user, dom := wtsString(uint32(sid), 5), wtsString(uint32(sid), 7) // WTSUserName, WTSDomainName
	if user == "" {
		userCache = ""
	} else if dom != "" {
		userCache = dom + `\` + user
	} else {
		userCache = user
	}
	return userCache
}

func wtsString(session uint32, class uint32) string {
	var buf *uint16
	var n uint32
	r, _, _ := pWTSQuerySessionInformationW.Call(0, uintptr(session), uintptr(class), uintptr(unsafe.Pointer(&buf)), uintptr(unsafe.Pointer(&n)))
	if r == 0 || buf == nil {
		return ""
	}
	defer pWTSFreeMemory.Call(uintptr(unsafe.Pointer(buf)))
	return u16str(buf)
}

// sessionUPN impersonates the session user (the service runs as SYSTEM) to read their user principal name.
func sessionUPN(session uint32) string {
	var tok syscall.Token
	if r, _, _ := pWTSQueryUserToken.Call(uintptr(session), uintptr(unsafe.Pointer(&tok))); r == 0 {
		return ""
	}
	defer tok.Close()
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	if r, _, _ := pImpersonateLoggedOnUser.Call(uintptr(tok)); r == 0 {
		return ""
	}
	defer pRevertToSelf.Call()
	buf := make([]uint16, 512)
	n := uint32(len(buf))
	if r, _, _ := pGetUserNameExW.Call(8, uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&n))); r == 0 { // NameUserPrincipal
		return ""
	}
	return strings.ToLower(syscall.UTF16ToString(buf[:n]))
}

func currentUserName() string {
	t, err := syscall.OpenCurrentProcessToken()
	if err != nil {
		return ""
	}
	defer t.Close()
	tu, err := t.GetTokenUser()
	if err != nil {
		return ""
	}
	acc, dom, _, err := tu.User.Sid.LookupAccount("")
	if err != nil {
		return ""
	}
	return dom + `\` + acc
}

func isElevated() bool {
	t, err := syscall.OpenCurrentProcessToken()
	if err != nil {
		return false
	}
	defer t.Close()
	var elevated, n uint32
	if err := syscall.GetTokenInformation(t, 20 /*TokenElevation*/, (*byte)(unsafe.Pointer(&elevated)), 4, &n); err != nil {
		return false
	}
	return elevated != 0
}

func resolveGroups(names []string) ([]string, error) {
	var out []string
	for _, n := range names {
		if strings.HasPrefix(strings.ToUpper(n), "S-1-") {
			out = append(out, strings.ToUpper(n))
			continue
		}
		sid, _, _, err := syscall.LookupSID("", n)
		if err != nil {
			return nil, fmt.Errorf("%q: %w", n, err)
		}
		s, err := sid.String()
		if err != nil {
			return nil, err
		}
		out = append(out, s)
	}
	return out, nil
}

// callerAuthorized: the current token is SYSTEM or a member of one of the authorized IT groups.
func callerAuthorized(sids []string) bool {
	for _, s := range append([]string{"S-1-5-18"}, sids...) {
		sid, err := syscall.StringToSid(s)
		if err != nil {
			continue
		}
		var member int32
		if r, _, _ := pCheckTokenMembership.Call(0, uintptr(unsafe.Pointer(sid)), uintptr(unsafe.Pointer(&member))); r != 0 && member != 0 {
			return true
		}
	}
	return false
}

func relaunchElevated() bool {
	exe, err := os.Executable()
	if err != nil {
		return false
	}
	args := strings.Join(quoteArgs(os.Args[1:]), " ")
	r, _, _ := pShellExecuteW.Call(0, uintptr(unsafe.Pointer(u16("runas"))), uintptr(unsafe.Pointer(u16(exe))),
		uintptr(unsafe.Pointer(u16(args))), 0, 1)
	return r > 32
}

func quoteArgs(a []string) []string {
	out := make([]string, len(a))
	for i, s := range a {
		out[i] = syscall.EscapeArg(s)
	}
	return out
}

func notifyUser(title, msg string) {
	sid, _, _ := pWTSGetActiveConsoleSID.Call()
	if uint32(sid) == 0xFFFFFFFF {
		return
	}
	t, m := utf16.Encode([]rune(title)), utf16.Encode([]rune(msg))
	t, m = append(t, 0), append(m, 0)
	var resp uint32
	pWTSSendMessageW.Call(0, sid, uintptr(unsafe.Pointer(&t[0])), uintptr(len(t)*2), uintptr(unsafe.Pointer(&m[0])),
		uintptr(len(m)*2), 0x30 /*MB_ICONWARNING*/, 60, uintptr(unsafe.Pointer(&resp)), 0)
}

func waitInterrupt() {
	c := make(chan os.Signal, 1)
	signal.Notify(c, os.Interrupt)
	<-c
}

// ---------------------------------------------------------------------------- removable drives
type storagePropertyQuery struct {
	PropertyID uint32
	QueryType  uint32
	Extra      [4]byte
}

func listRemovable() ([]Drive, error) {
	mask, _, err := pGetLogicalDrives.Call()
	if mask == 0 {
		return nil, err
	}
	sys := strings.ToUpper(envOr("SystemDrive", "C:"))
	var out []Drive
	for i := 0; i < 26; i++ {
		if mask&(1<<uint(i)) == 0 {
			continue
		}
		letter := string(rune('A' + i))
		root := letter + `:\`
		if strings.HasPrefix(sys, letter+":") {
			continue
		}
		t, _, _ := pGetDriveTypeW.Call(uintptr(unsafe.Pointer(u16(root))))
		if t != driveRemovable && t != driveFixed && t != driveCDROM {
			continue // network, RAM disk, no root
		}
		if _, err := os.Stat(root); err != nil {
			continue // card reader / optical drive without media
		}
		dev, bus, _ := queryStorage(letter)
		switch {
		case t == driveCDROM:
			dev.Kind = "optical"
		case bus == busSD || bus == busMMC:
			dev.Kind = "sd_card"
		case bus == bus1394 || (bus == busNVMe && t == driveRemovable):
			dev.Kind = "thunderbolt_nvme"
		case bus == busUSB || t == driveRemovable:
			dev.Kind = "usb_mass_storage"
		default:
			continue // internal fixed disk
		}
		if t == driveFixed && bus != busUSB && bus != busSD && bus != busMMC && bus != bus1394 {
			continue // internal NVMe/SATA data disks are not removable media
		}
		if dev.Serial == "" {
			dev.Serial = fmt.Sprintf("VOL-%08X", volumeSerial(root))
		}
		if dev.VID == "" {
			dev.VID, dev.PID = usbIDsForSerial(dev.Serial)
		}
		out = append(out, Drive{Root: root, Device: dev})
	}
	return out, nil
}

func volumeSerial(root string) uint32 {
	var serial uint32
	pGetVolumeInformationW.Call(uintptr(unsafe.Pointer(u16(root))), 0, 0, uintptr(unsafe.Pointer(&serial)), 0, 0, 0, 0)
	return serial
}

func queryStorage(letter string) (Device, uint32, bool) {
	var dev Device
	h, err := syscall.CreateFile(u16(`\\.\`+letter+":"), 0, syscall.FILE_SHARE_READ|syscall.FILE_SHARE_WRITE, nil,
		syscall.OPEN_EXISTING, 0, 0)
	if err != nil {
		return dev, 0, false
	}
	defer syscall.CloseHandle(h)
	q := storagePropertyQuery{}
	buf := make([]byte, 1024)
	var n uint32
	if err := syscall.DeviceIoControl(h, ioctlStorageQueryProperty, (*byte)(unsafe.Pointer(&q)), uint32(unsafe.Sizeof(q)),
		&buf[0], uint32(len(buf)), &n, nil); err != nil || n < 32 {
		return dev, 0, false
	}
	le := func(o int) uint32 {
		return uint32(buf[o]) | uint32(buf[o+1])<<8 | uint32(buf[o+2])<<16 | uint32(buf[o+3])<<24
	}
	str := func(off uint32) string {
		if off == 0 || int(off) >= int(n) {
			return ""
		}
		e := int(off)
		for e < int(n) && buf[e] != 0 {
			e++
		}
		return strings.TrimSpace(string(buf[off:e]))
	}
	dev.Vendor, dev.Product, dev.Serial = str(le(12)), str(le(16)), str(le(24))
	return dev, le(28), true
}

// usbIDsForSerial finds VID/PID of a USB device by its serial number under HKLM\SYSTEM\CurrentControlSet\Enum\USB.
func usbIDsForSerial(serial string) (string, string) {
	if serial == "" || strings.HasPrefix(serial, "VOL-") {
		return "0000", "0000"
	}
	var k syscall.Handle
	if syscall.RegOpenKeyEx(syscall.HKEY_LOCAL_MACHINE, u16(`SYSTEM\CurrentControlSet\Enum\USB`), 0,
		syscall.KEY_READ|keyWow6464Key, &k) != nil {
		return "0000", "0000"
	}
	defer syscall.RegCloseKey(k)
	for _, vp := range regSubkeys(k) {
		up := strings.ToUpper(vp)
		if !strings.HasPrefix(up, "VID_") || !strings.Contains(up, "&PID_") {
			continue
		}
		var sk syscall.Handle
		if syscall.RegOpenKeyEx(k, u16(vp), 0, syscall.KEY_READ|keyWow6464Key, &sk) != nil {
			continue
		}
		for _, inst := range regSubkeys(sk) {
			if strings.EqualFold(inst, serial) {
				syscall.RegCloseKey(sk)
				return strings.ToLower(up[4:8]), strings.ToLower(up[strings.Index(up, "&PID_")+5:][:4])
			}
		}
		syscall.RegCloseKey(sk)
	}
	return "0000", "0000"
}

func regSubkeys(k syscall.Handle) []string {
	var out []string
	for i := uint32(0); i < 100000; i++ {
		buf := make([]uint16, 256)
		n := uint32(len(buf))
		if syscall.RegEnumKeyEx(k, i, &buf[0], &n, nil, nil, nil, nil) != nil {
			break
		}
		out = append(out, syscall.UTF16ToString(buf[:n]))
	}
	return out
}

// ---------------------------------------------------------------------------- security descriptors
func sdFromSDDL(s string) (uintptr, error) {
	var sd uintptr
	r, _, err := pConvertStringSDToSD.Call(uintptr(unsafe.Pointer(u16(s))), 1, uintptr(unsafe.Pointer(&sd)), 0)
	if r == 0 {
		return 0, fmt.Errorf("SDDL %q: %v", s, err)
	}
	return sd, nil
}

func sddlOf(sd uintptr) string {
	var p *uint16
	r, _, _ := pConvertSDToStringSD.Call(sd, 1, dACLSecurityInformation, uintptr(unsafe.Pointer(&p)), 0)
	if r == 0 {
		return ""
	}
	defer pLocalFree.Call(uintptr(unsafe.Pointer(p)))
	return u16str(p)
}

func setFileDACL(path, sddl string) error {
	sd, err := sdFromSDDL(sddl)
	if err != nil {
		return err
	}
	defer pLocalFree.Call(sd)
	var present, defaulted int32
	var dacl uintptr
	pGetSecurityDescriptorDacl.Call(sd, uintptr(unsafe.Pointer(&present)), uintptr(unsafe.Pointer(&dacl)), uintptr(unsafe.Pointer(&defaulted)))
	r, _, _ := pSetNamedSecurityInfoW.Call(uintptr(unsafe.Pointer(u16(path))), seFileObject,
		dACLSecurityInformation|protectedDACLSecurityInfo, 0, 0, dacl, 0)
	if r != 0 {
		return fmt.Errorf("SetNamedSecurityInfo %s: %v", path, syscall.Errno(r))
	}
	return nil
}

func fileSDDL(path string) string {
	buf := make([]byte, 8192)
	var need uint32
	r, _, _ := pGetFileSecurityW.Call(uintptr(unsafe.Pointer(u16(path))), dACLSecurityInformation,
		uintptr(unsafe.Pointer(&buf[0])), uintptr(len(buf)), uintptr(unsafe.Pointer(&need)))
	if r == 0 {
		return ""
	}
	return sddlOf(uintptr(unsafe.Pointer(&buf[0])))
}

func openService(access uint32) (uintptr, uintptr, error) {
	scm, _, err := pOpenSCManagerW.Call(0, 0, scManagerConnect)
	if scm == 0 {
		return 0, 0, fmt.Errorf("OpenSCManager: %w", err)
	}
	s, _, err := pOpenServiceW.Call(scm, uintptr(unsafe.Pointer(u16(serviceName))), uintptr(access))
	if s == 0 {
		pCloseServiceHandle.Call(scm)
		return 0, 0, fmt.Errorf("OpenService: %v", err)
	}
	return scm, s, nil
}

func closeService(scm, s uintptr) { pCloseServiceHandle.Call(s); pCloseServiceHandle.Call(scm) }

func setServiceDACL(sddl string) error {
	scm, s, err := openService(writeDAC | readControl)
	if err != nil {
		return err
	}
	defer closeService(scm, s)
	sd, err := sdFromSDDL(sddl)
	if err != nil {
		return err
	}
	defer pLocalFree.Call(sd)
	if r, _, err := pSetServiceObjectSecurity.Call(s, dACLSecurityInformation, sd); r == 0 {
		return fmt.Errorf("SetServiceObjectSecurity: %v", err)
	}
	return nil
}

// sddlUnknown: the DACL could not be read for a benign reason (Windows is shutting down). Not "weakened".
const sddlUnknown = "?"

func serviceSDDLNow() string {
	scm, s, err := openService(readControl)
	if err != nil {
		if errors.Is(err, syscall.Errno(1115)) { // ERROR_SHUTDOWN_IN_PROGRESS (seen on the pilot VM at reboot)
			return sddlUnknown
		}
		return ""
	}
	defer closeService(scm, s)
	buf := make([]byte, 8192)
	var need uint32
	if r, _, _ := pQueryServiceObjectSecurity.Call(s, dACLSecurityInformation, uintptr(unsafe.Pointer(&buf[0])),
		uintptr(len(buf)), uintptr(unsafe.Pointer(&need))); r == 0 {
		return ""
	}
	return sddlOf(uintptr(unsafe.Pointer(&buf[0])))
}

func setKeyDACL(path, sddl string) error {
	var k syscall.Handle
	if err := syscall.RegOpenKeyEx(syscall.HKEY_LOCAL_MACHINE, u16(path), 0, writeDAC|readControl|keyWow6464Key, &k); err != nil {
		return fmt.Errorf("open %s: %w", path, err)
	}
	defer syscall.RegCloseKey(k)
	sd, err := sdFromSDDL(sddl)
	if err != nil {
		return err
	}
	defer pLocalFree.Call(sd)
	if r, _, _ := pRegSetKeySecurity.Call(uintptr(k), dACLSecurityInformation, sd); r != 0 {
		return fmt.Errorf("RegSetKeySecurity: %v", syscall.Errno(r))
	}
	return nil
}

func keySDDL(path string) string {
	var k syscall.Handle
	if syscall.RegOpenKeyEx(syscall.HKEY_LOCAL_MACHINE, u16(path), 0, readControl|keyWow6464Key, &k) != nil {
		return ""
	}
	defer syscall.RegCloseKey(k)
	buf := make([]byte, 8192)
	n := uint32(len(buf))
	if r, _, _ := pRegGetKeySecurity.Call(uintptr(k), dACLSecurityInformation, uintptr(unsafe.Pointer(&buf[0])),
		uintptr(unsafe.Pointer(&n))); r != 0 {
		return ""
	}
	return sddlOf(uintptr(unsafe.Pointer(&buf[0])))
}

func prepareDataDir(cfg *Config, dir string) error {
	for _, s := range []string{"requests", "spool", "quarantine", "public", filepath.Join("public", "inbox")} {
		if err := os.MkdirAll(filepath.Join(dir, s), 0o700); err != nil {
			return err
		}
	}
	return applyFileProtection(cfg, dir)
}

func applyFileProtection(cfg *Config, dir string) error {
	var errs []string
	steps := [][2]string{
		{dir, dataDirSDDL(cfg.AuthorizedSIDs)},
		{filepath.Join(dir, "requests"), requestsDirSDDL(cfg.AuthorizedSIDs)},
		{filepath.Join(dir, "quarantine"), quarantineDirSDDL(cfg.AuthorizedSIDs)},
		// signed policy copy + signing key for the per-user native host / helper: users read, SYSTEM writes
		{filepath.Join(dir, "public"), publicDirSDDL(cfg.AuthorizedSIDs)},
		// users may only create event files here (no read/delete of other users' files)
		{filepath.Join(dir, "public", "inbox"), inboxDirSDDL(cfg.AuthorizedSIDs)},
	}
	if _, err := os.Stat(programDir()); err == nil {
		steps = append(steps, [2]string{programDir(), programDirSDDL(cfg.AuthorizedSIDs)})
	}
	for _, s := range steps {
		if err := setFileDACL(s[0], s[1]); err != nil {
			errs = append(errs, err.Error())
		}
	}
	if len(errs) > 0 {
		return errors.New(strings.Join(errs, "; "))
	}
	return nil
}

func applyProtection(cfg *Config, dir string) error {
	var errs []string
	if err := applyFileProtection(cfg, dir); err != nil {
		errs = append(errs, err.Error())
	}
	if err := setServiceDACL(serviceSDDL(cfg.AuthorizedSIDs)); err != nil {
		errs = append(errs, err.Error())
	}
	if err := setKeyDACL(serviceKey, serviceKeySDDL(cfg.AuthorizedSIDs)); err != nil {
		errs = append(errs, err.Error())
	}
	if len(errs) > 0 {
		return errors.New(strings.Join(errs, "; "))
	}
	return nil
}

func relaxProtection(cfg *Config, dir string) error {
	var errs []string
	for _, p := range []string{programDir(), dir, filepath.Join(dir, "requests"), filepath.Join(dir, "quarantine"),
		filepath.Join(dir, "public"), filepath.Join(dir, "public", "inbox")} {
		if _, err := os.Stat(p); err == nil {
			if err := setFileDACL(p, relaxedDirSDDL()); err != nil {
				errs = append(errs, err.Error())
			}
		}
	}
	if err := setKeyDACL(serviceKey, serviceKeySDDLRelaxed); err != nil {
		errs = append(errs, err.Error())
	}
	if err := setServiceDACL(serviceSDDLRelaxed); err != nil {
		errs = append(errs, err.Error())
	}
	if len(errs) > 0 {
		return errors.New(strings.Join(errs, "; "))
	}
	return nil
}

func protectionStatus(cfg *Config, dir string) map[string]bool {
	files := sddlProtected(fileSDDL(dir), dangerFile) && sddlProtected(fileSDDL(filepath.Join(dir, "quarantine")), dangerFile)
	if _, err := os.Stat(programDir()); err == nil {
		files = files && sddlProtected(fileSDDL(programDir()), dangerFile)
	}
	st := map[string]bool{
		"files_protected":  files,
		"config_protected": sddlProtected(keySDDL(serviceKey), dangerKey),
	}
	if svc := serviceSDDLNow(); svc != sddlUnknown { // unknown during shutdown: left out, not reported as weakened
		st["service_protected"] = sddlProtected(svc, dangerService)
	}
	return st
}

// ---------------------------------------------------------------------------- install / service control
func installBinary(exe string) (string, error) {
	dst := filepath.Join(programDir(), "dlp-agent.exe")
	if err := os.MkdirAll(programDir(), 0o755); err != nil {
		return "", err
	}
	if strings.EqualFold(filepath.Clean(exe), filepath.Clean(dst)) {
		return dst, nil
	}
	b, err := os.ReadFile(exe)
	if err != nil {
		return "", err
	}
	tmp := dst + ".new"
	if err := os.WriteFile(tmp, b, 0o755); err != nil {
		return "", err
	}
	if r, _, err := pMoveFileExW.Call(uintptr(unsafe.Pointer(u16(tmp))), uintptr(unsafe.Pointer(u16(dst))), 0x1|0x8); r == 0 {
		return "", fmt.Errorf("replace %s: %v", dst, err) // MOVEFILE_REPLACE_EXISTING|WRITE_THROUGH
	}
	installClipguard(filepath.Dir(exe))
	return dst, nil
}

// installClipguard copies the native C++ clipboard / RDP component (agent/native, dlp-clipguard-<arch>.exe)
// from the install package next to the agent. Optional: without it the clipboard channel is simply absent.
func installClipguard(srcDir string) {
	arch := clipguardArch() // arm64 uses the x64 build (emulated on Windows 11 on ARM)
	dst := filepath.Join(programDir(), "dlp-clipguard.exe")
	for _, name := range []string{"dlp-clipguard-" + arch + ".exe", "dlp-clipguard.exe"} {
		src := filepath.Join(srcDir, name)
		if strings.EqualFold(filepath.Clean(src), filepath.Clean(dst)) {
			return
		}
		b, err := os.ReadFile(src)
		if err != nil {
			continue
		}
		if os.WriteFile(dst+".new", b, 0o755) == nil {
			pMoveFileExW.Call(uintptr(unsafe.Pointer(u16(dst+".new"))), uintptr(unsafe.Pointer(u16(dst))), 0x1|0x8)
		}
		return
	}
}

type serviceDescription struct{ desc *uint16 }
type scAction struct{ typ, delay uint32 }
type serviceFailureActions struct {
	resetPeriod uint32
	rebootMsg   *uint16
	command     *uint16
	nActions    uint32
	actions     *scAction
}
type serviceFailureActionsFlag struct{ onNonCrash int32 }

func configureServiceRecovery(set func(uint32, unsafe.Pointer) error) error {
	actions := [...]scAction{{1, 5000}, {1, 15000}, {1, 30000}}
	recovery := serviceFailureActions{resetPeriod: 3600, nActions: uint32(len(actions)), actions: &actions[0]}
	if err := set(2, unsafe.Pointer(&recovery)); err != nil {
		return fmt.Errorf("configure service restart delays: %w", err)
	}
	flag := serviceFailureActionsFlag{onNonCrash: 1}
	if err := set(4, unsafe.Pointer(&flag)); err != nil {
		return fmt.Errorf("configure service recovery on reported failure: %w", err)
	}
	return nil
}

func installService(target string, cfg *Config, dir string) error {
	scm, _, err := pOpenSCManagerW.Call(0, 0, scManagerAllAccess)
	if scm == 0 {
		return fmt.Errorf("OpenSCManager (run elevated): %v", err)
	}
	defer pCloseServiceHandle.Call(scm)
	bin := `"` + target + `" run`
	s, _, err := pCreateServiceW.Call(scm, uintptr(unsafe.Pointer(u16(serviceName))), uintptr(unsafe.Pointer(u16(serviceDisplay))),
		serviceAllAccess, serviceWin32OwnProcess, serviceAutoStart, serviceErrorNormal, uintptr(unsafe.Pointer(u16(bin))),
		0, 0, 0, 0, 0)
	if s == 0 {
		if en, ok := err.(syscall.Errno); !ok || en != errServiceExists {
			return fmt.Errorf("CreateService: %v", err)
		}
		s, _, err = pOpenServiceW.Call(scm, uintptr(unsafe.Pointer(u16(serviceName))), serviceAllAccess)
		if s == 0 {
			return fmt.Errorf("OpenService (upgrade needs SYSTEM or an authorized IT group): %v", err)
		}
		if r, _, err := pChangeServiceConfigW.Call(s, serviceNoChange, serviceAutoStart, serviceNoChange,
			uintptr(unsafe.Pointer(u16(bin))), 0, 0, 0, 0, 0, 0); r == 0 {
			pCloseServiceHandle.Call(s)
			return fmt.Errorf("ChangeServiceConfig: %v", err)
		}
	}
	defer pCloseServiceHandle.Call(s)
	d := serviceDescription{u16(serviceDesc)}
	pChangeServiceConfig2W.Call(s, 1, uintptr(unsafe.Pointer(&d)))
	if err := writeUninstallEntry(target); err != nil {
		return err
	}
	if err := registerUserHelper(target, cfg.MonitorShares || cfg.MonitorSync); err != nil {
		return fmt.Errorf("register user-session components: %w", err)
	}
	if err := applyProtection(cfg, dir); err != nil {
		return fmt.Errorf("apply protection: %w", err)
	}
	// restart after 5 s, 15 s, then every 30 s; the failure count resets after 1 h. Pilot finding: with 5/30/60 s and a
	// 24 h reset, every exit after the first updates waited 60 s, so an automatic rollback (4 exits) left the PC
	// unprotected for about 5 minutes.
	if err := configureServiceRecovery(func(level uint32, config unsafe.Pointer) error {
		if ok, _, err := pChangeServiceConfig2W.Call(s, uintptr(level), uintptr(config)); ok == 0 {
			return err
		}
		return nil
	}); err != nil {
		return err
	}
	if r, _, err := pStartServiceW.Call(s, 0, 0); r == 0 {
		if en, ok := err.(syscall.Errno); !ok || en != errServiceAlreadyRunning {
			return fmt.Errorf("StartService: %v", err)
		}
	}
	return nil
}

func regSetString(k uintptr, name, val string) {
	v := utf16.Encode([]rune(val + "\x00"))
	pRegSetValueExW.Call(k, uintptr(unsafe.Pointer(u16(name))), 0, 1 /*REG_SZ*/, uintptr(unsafe.Pointer(&v[0])), uintptr(len(v)*2))
}

func regSetDword(k uintptr, name string, val uint32) {
	pRegSetValueExW.Call(k, uintptr(unsafe.Pointer(u16(name))), 0, 4 /*REG_DWORD*/, uintptr(unsafe.Pointer(&val)), 4)
}

// writeUninstallEntry: the agent is listed in "Apps & features / Programs and Features" - nothing is hidden.
// Its uninstall command asks for IT approval.
func writeUninstallEntry(target string) error {
	var k uintptr
	var disp uint32
	if r, _, _ := pRegCreateKeyExW.Call(uintptr(syscall.HKEY_LOCAL_MACHINE), uintptr(unsafe.Pointer(u16(uninstallKey))), 0, 0, 0,
		syscall.KEY_ALL_ACCESS|keyWow6464Key, 0, uintptr(unsafe.Pointer(&k)), uintptr(unsafe.Pointer(&disp))); r != 0 {
		return fmt.Errorf("create uninstall entry: %v", syscall.Errno(r))
	}
	defer syscall.RegCloseKey(syscall.Handle(k))
	regSetString(k, "DisplayName", serviceDisplay)
	regSetString(k, "DisplayVersion", Version)
	regSetString(k, "Publisher", "IT Security")
	regSetString(k, "DisplayIcon", target)
	regSetString(k, "InstallLocation", filepath.Dir(target))
	regSetString(k, "UninstallString", `"`+target+`" uninstall`)
	regSetDword(k, "NoModify", 1)
	regSetDword(k, "NoRepair", 1)
	return nil
}

// canManageService: the access an upgrade needs (installService opens the service with SERVICE_ALL_ACCESS).
func canManageService() error {
	scm, s, err := openService(serviceAllAccess)
	if err != nil {
		return err
	}
	closeService(scm, s)
	return nil
}

func startService() error {
	scm, s, err := openService(serviceStart)
	if err != nil {
		return err
	}
	defer closeService(scm, s)
	if r, _, err := pStartServiceW.Call(s, 0, 0); r == 0 {
		if en, ok := err.(syscall.Errno); !ok || en != errServiceAlreadyRunning {
			return fmt.Errorf("StartService: %v", err)
		}
	}
	return nil
}

func stopService() error {
	scm, s, err := openService(serviceStop | serviceQueryStatus)
	if err != nil {
		return err
	}
	defer closeService(scm, s)
	var st serviceStatus
	if r, _, err := pControlService.Call(s, serviceControlStop, uintptr(unsafe.Pointer(&st))); r == 0 {
		// Windows also rejects controls while an earlier stop is pending.
		if !errors.Is(err, syscall.Errno(errServiceNotActive)) && !errors.Is(err, syscall.Errno(1061)) {
			return err
		}
	}
	return waitForStoppedState(s)
}

func waitForApprovedStop() error {
	scm, s, err := openService(serviceQueryStatus)
	if err != nil {
		return err
	}
	defer closeService(scm, s)
	return waitForStoppedState(s)
}

func waitForStoppedState(s uintptr) error {
	var st serviceStatus
	for i := 0; i < 60; i++ {
		if ok, _, err := pQueryServiceStatus.Call(s, uintptr(unsafe.Pointer(&st))); ok == 0 {
			return err
		}
		if st.currentState == serviceStopped {
			return nil
		}
		time.Sleep(500 * time.Millisecond)
	}
	return errors.New("service did not stop within 30 s")
}

func serviceState() string {
	scm, s, err := openService(serviceQueryStatus)
	if err != nil {
		return "not installed"
	}
	defer closeService(scm, s)
	var st serviceStatus
	pQueryServiceStatus.Call(s, uintptr(unsafe.Pointer(&st)))
	return map[uint32]string{1: "stopped", 2: "starting", 3: "stopping", 4: "running"}[st.currentState]
}

func uninstallService(cfg *Config, dir string) error {
	_ = relaxProtection(cfg, dir) // already relaxed by the service when a code was used
	scm, s, err := openService(deleteAccess)
	if err != nil {
		return err
	}
	defer closeService(scm, s)
	if r, _, err := pDeleteService.Call(s); r == 0 {
		return fmt.Errorf("DeleteService: %v", err)
	}
	for _, k := range []string{uninstallKey, `SOFTWARE\Google\Chrome\NativeMessagingHosts\com.acme.dlp`,
		`SOFTWARE\Microsoft\Edge\NativeMessagingHosts\com.acme.dlp`} {
		pRegDeleteKeyExW.Call(uintptr(syscall.HKEY_LOCAL_MACHINE), uintptr(unsafe.Pointer(u16(k))), keyWow6464Key, 0)
	}
	var run syscall.Handle
	if syscall.RegOpenKeyEx(syscall.HKEY_LOCAL_MACHINE, u16(`SOFTWARE\Microsoft\Windows\CurrentVersion\Run`), 0,
		syscall.KEY_ALL_ACCESS|keyWow6464Key, &run) == nil {
		pRegDeleteValueW.Call(uintptr(run), uintptr(unsafe.Pointer(u16("DLPAgentHelper"))))
		pRegDeleteValueW.Call(uintptr(run), uintptr(unsafe.Pointer(u16("DLPClipGuard"))))
		syscall.RegCloseKey(run)
	}
	return nil
}

// stopUserComponents ends the agent's user-session processes (user helper, native hosts, dlp-clipguard) in every
// session before the files go. Pilot finding: after an approved uninstall they kept running from the removed
// installation and held the program folder open.
func stopUserComponents() {
	self := fmt.Sprint(os.Getpid())
	for _, image := range []string{"dlp-clipguard.exe", "dlp-agent.exe"} {
		cmd := exec.Command(filepath.Join(envOr("SystemRoot", `C:\Windows`), "System32", "taskkill.exe"),
			"/F", "/IM", image, "/FI", "PID ne "+self)
		cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: 0x08000000}
		_ = cmd.Run()
	}
	time.Sleep(500 * time.Millisecond)
}

// stopUserSessionImages ends clipguard and user-session dlp-agent.exe (helper / native host) in
// interactive sessions only. Session 0 (this service) is left running.
func stopUserSessionImages() {
	self := fmt.Sprint(os.Getpid())
	taskkill := filepath.Join(envOr("SystemRoot", `C:\Windows`), "System32", "taskkill.exe")
	run := func(args ...string) {
		cmd := exec.Command(taskkill, args...)
		cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: 0x08000000}
		_ = cmd.Run()
	}
	run("/F", "/IM", "dlp-clipguard.exe")
	run("/F", "/IM", "dlp-agent.exe", "/FI", "PID ne "+self, "/FI", "SESSION ne 0")
	time.Sleep(500 * time.Millisecond)
}

type wtsSessionInfo struct {
	SessionID      uint32
	WinStationName *uint16
	State          uint32
}

func listInteractiveSessions() []uint32 {
	var info *wtsSessionInfo
	var count uint32
	r, _, _ := pWTSEnumerateSessionsW.Call(0, 0, 1, uintptr(unsafe.Pointer(&info)), uintptr(unsafe.Pointer(&count)))
	if r == 0 || info == nil || count == 0 {
		return nil
	}
	defer pWTSFreeMemory.Call(uintptr(unsafe.Pointer(info)))
	var out []uint32
	for _, s := range unsafe.Slice(info, count) {
		if sessionWantsComponents(s.SessionID, s.State) {
			out = append(out, s.SessionID)
		}
	}
	return out
}

func startInSession(session uint32, app, cmdline, workdir string) error {
	var tok syscall.Token
	if r, _, err := pWTSQueryUserToken.Call(uintptr(session), uintptr(unsafe.Pointer(&tok))); r == 0 {
		return fmt.Errorf("WTSQueryUserToken session %d: %v", session, err)
	}
	defer tok.Close()
	var env *uint16
	if r, _, err := pCreateEnvironmentBlock.Call(uintptr(unsafe.Pointer(&env)), uintptr(tok), 0); r == 0 {
		return fmt.Errorf("CreateEnvironmentBlock session %d: %v", session, err)
	}
	defer pDestroyEnvironmentBlock.Call(uintptr(unsafe.Pointer(env)))
	si := syscall.StartupInfo{}
	si.Cb = uint32(unsafe.Sizeof(si))
	si.Flags = syscall.STARTF_USESHOWWINDOW
	si.ShowWindow = syscall.SW_HIDE
	si.Desktop = u16(`winsta0\default`)
	var pi syscall.ProcessInformation
	err := syscall.CreateProcessAsUser(tok, u16(app), u16(cmdline), nil, nil, false,
		syscall.CREATE_UNICODE_ENVIRONMENT|0x08000000, env, u16(workdir), &si, &pi)
	if err != nil {
		return err
	}
	_ = syscall.CloseHandle(pi.Process)
	_ = syscall.CloseHandle(pi.Thread)
	return nil
}

// restartUserSessionComponents stops the previous clipguard / user helper (they keep running a
// renamed image after a signed swap) and starts the current binaries in every interactive session.
// Next logon via the Run key is the fallback when WTSQueryUserToken fails (not SYSTEM, no session).
func restartUserSessionComponents(agentExe string, helper, clipguard bool) (sessions int, detail string) {
	ids := listInteractiveSessions()
	if len(ids) == 0 {
		// do not kill clipguard/helper if we cannot start replacements (session 0, WTS failed)
		return 0, "no interactive session to restart (Run key at next logon)"
	}
	stopUserSessionImages()
	var started, failed int
	for _, sid := range ids {
		if helper {
			app, cmd, dir := helperCmdLine(agentExe)
			if err := startInSession(sid, app, cmd, dir); err != nil {
				failed++
			} else {
				started++
			}
		}
		if clipguard && fileExists(clipguardPath(agentExe)) {
			app, cmd, dir := clipguardCmdLine(agentExe)
			if err := startInSession(sid, app, cmd, dir); err != nil {
				failed++
			} else {
				started++
			}
		}
	}
	return len(ids), fmt.Sprintf("started %d process(es) in %d session(s), %d failed", started, len(ids), failed)
}

func scheduleRemoval(data, prog string) {
	stopUserComponents()
	_ = os.RemoveAll(data)
	// whatever is still locked (our own running image, a process that refused to exit) goes at the next reboot
	_ = filepath.Walk(prog, func(p string, info os.FileInfo, err error) error {
		if err == nil && !info.IsDir() && os.Remove(p) != nil {
			pMoveFileExW.Call(uintptr(unsafe.Pointer(u16(p))), 0, 0x4) // MOVEFILE_DELAY_UNTIL_REBOOT
		}
		return nil
	})
	pMoveFileExW.Call(uintptr(unsafe.Pointer(u16(prog))), 0, 0x4)
	cmd := exec.Command("cmd.exe")
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: 0x00000008, // DETACHED_PROCESS
		CmdLine: fmt.Sprintf(`cmd.exe /c ping -n 4 127.0.0.1 >nul & rmdir /s /q "%s"`, prog)}
	_ = cmd.Start()
}

// ---------------------------------------------------------------------------- service main
type serviceStatus struct {
	serviceType, currentState, controlsAccepted, win32ExitCode, specificExitCode, checkPoint, waitHint uint32
}

type serviceTableEntry struct {
	name *uint16
	proc uintptr
}

var (
	svcHandle uintptr
	svcAgent  *Agent
	svcMu     sync.Mutex
)

func isService() bool { return false } // the service is started with the explicit "run" argument

func setStatus(state, accepts, exit uint32) {
	st := serviceStatus{serviceType: serviceWin32OwnProcess, currentState: state, controlsAccepted: accepts, win32ExitCode: exit}
	if state == serviceStartPending || state == serviceStopPending {
		st.waitHint = 30000
	}
	pSetServiceStatus.Call(svcHandle, uintptr(unsafe.Pointer(&st)))
}

func ctrlHandler(ctl, evType, evData, ctx uintptr) uintptr {
	switch uint32(ctl) {
	case serviceControlStop, serviceControlShutdown:
		setStatus(serviceStopPending, 0, 0)
		svcMu.Lock()
		a := svcAgent
		svcMu.Unlock()
		if a != nil {
			if uint32(ctl) == serviceControlStop {
				// the SCM does not say who sent the stop: report the signed-in user as context, not as the actor
				a.addTamper("service_stop", "service stop requested through the Service Control Manager "+
					"(only SYSTEM and authorized IT groups hold this right; the caller is not known - user shown is "+
					"whoever was signed in at the console)", consoleUser(), "")
			}
			a.Stop()
		}
		return 0
	case serviceControlInterrogate:
		return 0
	}
	return errorCallNotImplemented
}

func serviceMain(argc, argv uintptr) uintptr {
	h, _, _ := pRegisterServiceCtrlHandlerExW.Call(uintptr(unsafe.Pointer(u16(serviceName))), ctrlCallback, 0)
	svcHandle = h
	setStatus(serviceStartPending, 0, 0)
	if exe, err := os.Executable(); err == nil && preflightUpdate(dataDir(), exe, func(string, ...any) {}) {
		setStatus(serviceStopped, 0, 1066) // failure actions restart into the restored previous build
		return 0
	}
	a, err := newAgent(dataDir())
	if err != nil {
		_ = os.WriteFile(filepath.Join(dataDir(), "startup-error.txt"), []byte(err.Error()), 0o600)
		setStatus(serviceStopped, 0, 1066) // ERROR_SERVICE_SPECIFIC_ERROR -> failure actions restart it
		return 0
	}
	a.runMode = "installed-service"
	svcMu.Lock()
	svcAgent = a
	svcMu.Unlock()
	setStatus(serviceRunning, serviceAcceptStop|serviceAcceptShutdown, 0)
	a.Run()
	if a.RestartRequested() {
		setStatus(serviceStopped, 0, 1066) // verified update installed: SCM failure actions start the new binary
		return 0
	}
	setStatus(serviceStopped, 0, 0)
	return 0
}

var (
	ctrlCallback = syscall.NewCallback(ctrlHandler)
	mainCallback = syscall.NewCallback(serviceMain)
)

func runAsService() int {
	runtime.LockOSThread()
	table := []serviceTableEntry{{u16(serviceName), mainCallback}, {nil, 0}}
	r, _, err := pStartServiceCtrlDispatcherW.Call(uintptr(unsafe.Pointer(&table[0])))
	if r == 0 {
		if en, ok := err.(syscall.Errno); ok && en == errFailedServiceCtrlConnect {
			fmt.Fprintln(os.Stderr, "`run` is for the Windows service; use `dlp-agent console` to run in the foreground")
		} else {
			fmt.Fprintln(os.Stderr, "StartServiceCtrlDispatcher:", err)
		}
		return 1
	}
	return 0
}

// ---------------------------------------------------------------------------- user-session channels (helper / host)
var (
	mpr                   = syscall.NewLazyDLL("mpr.dll")
	user32                = syscall.NewLazyDLL("user32.dll")
	winspool              = syscall.NewLazyDLL("winspool.drv")
	pWNetGetConnectionW   = mpr.NewProc("WNetGetConnectionW")
	pMessageBoxW          = user32.NewProc("MessageBoxW")
	pRegisterClassW       = user32.NewProc("RegisterClassW")
	pCreateWindowExW      = user32.NewProc("CreateWindowExW")
	pDestroyWindow        = user32.NewProc("DestroyWindow")
	pShowWindow           = user32.NewProc("ShowWindow")
	pGetMessageW          = user32.NewProc("GetMessageW")
	pTranslateMessage     = user32.NewProc("TranslateMessage")
	pDispatchMessageW     = user32.NewProc("DispatchMessageW")
	pDefWindowProcW       = user32.NewProc("DefWindowProcW")
	pGetDlgItem           = user32.NewProc("GetDlgItem")
	pGetWindowTextW       = user32.NewProc("GetWindowTextW")
	pGetWindowTextLengthW = user32.NewProc("GetWindowTextLengthW")
	pSetFocus             = user32.NewProc("SetFocus")
	pSetForegroundWindow  = user32.NewProc("SetForegroundWindow")
	pSetTimer             = user32.NewProc("SetTimer")
	pIsDialogMessageW     = user32.NewProc("IsDialogMessageW")
	pGetSystemMetrics     = user32.NewProc("GetSystemMetrics")
	pGetModuleHandleW     = kernel32.NewProc("GetModuleHandleW")
	pEnumPrintersW        = winspool.NewProc("EnumPrintersW")
	pOpenPrinterW         = winspool.NewProc("OpenPrinterW")
	pClosePrinter         = winspool.NewProc("ClosePrinter")
	pEnumJobsW            = winspool.NewProc("EnumJobsW")
	pGetSecurityDescOwner = advapi32.NewProc("GetSecurityDescriptorOwner")
)

// listNetworkShares: mapped drives in the user's session (helper runs as the user).
func listNetworkShares() []Drive {
	mask, _, _ := pGetLogicalDrives.Call()
	var out []Drive
	for i := 0; i < 26; i++ {
		if mask&(1<<uint(i)) == 0 {
			continue
		}
		letter := string(rune('A' + i))
		root := letter + `:\`
		if t, _, _ := pGetDriveTypeW.Call(uintptr(unsafe.Pointer(u16(root)))); t != 4 { // DRIVE_REMOTE
			continue
		}
		buf := make([]uint16, 1024)
		n := uint32(len(buf))
		if r, _, _ := pWNetGetConnectionW.Call(uintptr(unsafe.Pointer(u16(letter+":"))), uintptr(unsafe.Pointer(&buf[0])),
			uintptr(unsafe.Pointer(&n))); r != 0 {
			continue
		}
		unc := strings.TrimPrefix(syscall.UTF16ToString(buf), `\\`)
		host := strings.ToLower(strings.SplitN(unc, `\`, 2)[0])
		out = append(out, Drive{Root: root, EventType: "network_share_copy", Destination: host})
	}
	return out
}

// listSyncFolders: cloud-sync roots in the user's profile.
func listSyncFolders() []Drive {
	home, err := os.UserHomeDir()
	if err != nil {
		return nil
	}
	var out []Drive
	add := func(root, dest string) {
		if st, err := os.Stat(root); err == nil && st.IsDir() {
			out = append(out, Drive{Root: root, EventType: "cloud_sync_copy", Destination: dest})
		}
	}
	entries, _ := os.ReadDir(home)
	for _, e := range entries {
		n := e.Name()
		switch {
		case strings.HasPrefix(n, "OneDrive - "):
			tenant := strings.ToLower(strings.ReplaceAll(strings.TrimPrefix(n, "OneDrive - "), " ", ""))
			add(filepath.Join(home, n), "sync:onedrive-business:"+tenant)
		case n == "OneDrive":
			add(filepath.Join(home, n), "sync:onedrive-personal")
		case n == "Dropbox" || strings.HasPrefix(n, "Dropbox ("):
			add(filepath.Join(home, n), "sync:dropbox")
		case n == "Box":
			add(filepath.Join(home, n), "sync:box")
		case n == "iCloudDrive":
			add(filepath.Join(home, n), "sync:icloud")
		}
	}
	return out
}

func removedDir() string {
	return filepath.Join(envOr("LOCALAPPDATA", os.TempDir()), "DLP", "Removed")
}

var (
	pReadDirectoryChangesW = kernel32.NewProc("ReadDirectoryChangesW")
	pCancelIoEx            = kernel32.NewProc("CancelIoEx")
	pCreateMutexW          = kernel32.NewProc("CreateMutexW")
)

// sessionLock takes a named mutex in the caller's logon session (Local\ namespace, like dlp-clipguard's).
// ok=false means another process in this session already holds it. Found on the pilot (F16): two user-helpers
// in one session (logon Run key + a second start) each watched the share, so every warning was asked and
// reported twice. The handle is kept for the life of the process; release closes it.
func sessionLock(name string) (release func(), ok bool) {
	n, err := syscall.UTF16PtrFromString(`Local\` + name)
	if err != nil {
		return func() {}, true
	}
	h, _, callErr := pCreateMutexW.Call(0, 1, uintptr(unsafe.Pointer(n)))
	if h == 0 {
		return func() {}, true // cannot tell; do not stop the helper over it
	}
	if callErr == syscall.Errno(183) { // ERROR_ALREADY_EXISTS
		_ = syscall.CloseHandle(syscall.Handle(h))
		return func() {}, false
	}
	return func() { _ = syscall.CloseHandle(syscall.Handle(h)) }, true
}

// watchChanges reports files created / written / renamed under root using ReadDirectoryChangesW. Used for sync
// folders and mapped shares (not removable volumes: an open directory handle would block eject). Found on the
// dev PC: polling a real OneDrive (2,600 files, cloud placeholders) took 5-14 s per walk, so removal came 8-30 s
// after the write. Returns an error when notifications are unavailable; the caller then falls back to polling.
func watchChanges(stop <-chan struct{}, root string, out chan<- string) error {
	const (
		fileListDirectory    = 0x1
		shareAll             = 0x7
		openExisting         = 3
		backupSemantics      = 0x02000000
		notifyFileName       = 0x1
		notifyDirName        = 0x2
		notifySize           = 0x8
		notifyLastWrite      = 0x10
		actionAdded          = 1
		actionRemoved        = 2
		actionModified       = 3
		actionRenamedOldName = 4
		actionRenamedNewName = 5
	)
	h, err := syscall.CreateFile(u16(root), fileListDirectory, shareAll, nil, openExisting, backupSemantics, 0)
	if err != nil {
		return err
	}
	done := make(chan struct{})
	defer close(done)
	go func() {
		select {
		case <-stop:
			_, _, _ = pCancelIoEx.Call(uintptr(h), 0) // unblocks the pending ReadDirectoryChangesW
		case <-done:
		}
	}()
	defer syscall.CloseHandle(h)
	buf := make([]uint32, 16<<10) // 64 KB, DWORD-aligned as the API requires
	since := time.Now()
	for {
		var n uint32
		r, _, e := pReadDirectoryChangesW.Call(uintptr(h), uintptr(unsafe.Pointer(&buf[0])), uintptr(len(buf)*4), 1,
			notifyFileName|notifyDirName|notifySize|notifyLastWrite, uintptr(unsafe.Pointer(&n)), 0, 0)
		select {
		case <-stop:
			return nil
		default:
		}
		if r == 0 {
			return e
		}
		now := time.Now()
		if n == 0 { // buffer overflow: too many changes at once - report everything written since the last read
			for p := range snapshot(root) {
				if st, err := os.Stat(p); err == nil && changedSince(st, since.Add(-2*time.Second)) {
					select {
					case out <- p:
					case <-stop:
						return nil
					}
				}
			}
			since = now
			continue
		}
		since = now
		b := unsafe.Slice((*byte)(unsafe.Pointer(&buf[0])), n)
		for off := uint32(0); off+12 <= n; {
			next := *(*uint32)(unsafe.Pointer(&b[off]))
			action := *(*uint32)(unsafe.Pointer(&b[off+4]))
			nameLen := *(*uint32)(unsafe.Pointer(&b[off+8]))
			if off+12+nameLen > n {
				break
			}
			// removals too (F18b): consumers stat the path; a missing file makes them forget it, so a copy that
			// comes back with the same size and times (NTFS creation-time tunneling) is inspected again
			if action == actionAdded || action == actionModified || action == actionRenamedNewName ||
				action == actionRemoved || action == actionRenamedOldName {
				name := unsafe.Slice((*uint16)(unsafe.Pointer(&b[off+12])), nameLen/2)
				select {
				case out <- filepath.Join(root, string(utf16.Decode(name))):
				case <-stop:
					return nil
				}
			}
			if next == 0 {
				break
			}
			off += next
		}
	}
}

func isSystem() bool {
	t, err := syscall.OpenCurrentProcessToken()
	if err != nil {
		return false
	}
	defer t.Close()
	tu, err := t.GetTokenUser()
	if err != nil {
		return false
	}
	s, _ := tu.User.Sid.String()
	return s == "S-1-5-18"
}

// simAskAnswer: DLPAGENT_SIM_ANSWER=yes|no (unset/other = timeout). Same contract as the Linux twin so
// Windows CI can run helper tests without a 120 s MessageBox (TestHelperJustifyYesNoWithoutTextIsNotOverride).
func simAskAnswer() (keep, answered bool) {
	switch os.Getenv("DLPAGENT_SIM_ANSWER") {
	case "yes":
		return true, true
	case "no":
		return false, true
	}
	return false, false
}

// askUser: from the service (session 0) via WTSSendMessage to the console session; from a user process via
// MessageBox. Returns (yes, answered). No answer within 120 s = not answered.
func askUser(title, msg string) (bool, bool) {
	if os.Getenv("DLPAGENT_SIM_ANSWER") != "" {
		return simAskAnswer()
	}
	if isSystem() {
		sid, _, _ := pWTSGetActiveConsoleSID.Call()
		if uint32(sid) == 0xFFFFFFFF {
			return false, false
		}
		t, m := utf16.Encode([]rune(title+"\x00")), utf16.Encode([]rune(msg+"\x00"))
		var resp uint32
		pWTSSendMessageW.Call(0, sid, uintptr(unsafe.Pointer(&t[0])), uintptr(len(t)*2), uintptr(unsafe.Pointer(&m[0])),
			uintptr(len(m)*2), 0x4|0x30|0x10000 /*MB_YESNO|MB_ICONWARNING|MB_SETFOREGROUND*/, 120, uintptr(unsafe.Pointer(&resp)), 1)
		switch resp {
		case 6:
			return true, true
		case 7:
			return false, true
		}
		return false, false
	}
	// Found on the pilot: plain MessageBox never times out, so one unanswered warning stopped the user helper from
	// handling any other file. MessageBoxTimeoutW (user32 export) returns 32000 when the time is up.
	const flags = 0x4 | 0x30 | 0x10000 | 0x40000 /*MB_YESNO|MB_ICONWARNING|MB_SETFOREGROUND|MB_TOPMOST*/
	var r uintptr
	if pMessageBoxTimeoutW.Find() == nil {
		r, _, _ = pMessageBoxTimeoutW.Call(0, uintptr(unsafe.Pointer(u16(msg))), uintptr(unsafe.Pointer(u16(title))), flags, 0,
			uintptr(askTimeout/time.Millisecond))
	} else {
		r, _, _ = pMessageBoxW.Call(0, uintptr(unsafe.Pointer(u16(msg))), uintptr(unsafe.Pointer(u16(title))), flags)
	}
	return r == 6, r == 6 || r == 7
}

var (
	pMessageBoxTimeoutW = user32.NewProc("MessageBoxTimeoutW")
	askTimeout          = 120 * time.Second // a test lowers it
	justifyWndProc      = syscall.NewCallback(justifyDialogProc)
	justifyClassOnce    sync.Once
	justifyMu           sync.Mutex
	justifyByHwnd       = map[uintptr]*justifyDlgState{}
)

const justifyEditID = 100

type justifyDlgState struct {
	done, accepted bool
	text           string
}

func justifyState(hwnd uintptr) *justifyDlgState {
	justifyMu.Lock()
	defer justifyMu.Unlock()
	return justifyByHwnd[hwnd]
}

func justifyDialogProc(hwnd, msg, wparam, lparam uintptr) uintptr {
	st := justifyState(hwnd)
	switch msg {
	case 0x0111: // WM_COMMAND
		if st != nil && (wparam&0xffff == 1 || wparam&0xffff == 2) { // IDOK / IDCANCEL
			st.accepted = wparam&0xffff == 1
			if ed, _, _ := pGetDlgItem.Call(hwnd, justifyEditID); ed != 0 {
				n, _, _ := pGetWindowTextLengthW.Call(ed)
				buf := make([]uint16, n+1)
				pGetWindowTextW.Call(ed, uintptr(unsafe.Pointer(&buf[0])), n+1)
				st.text = strings.TrimSpace(syscall.UTF16ToString(buf))
			}
			st.done = true
		}
		return 0
	case 0x0113, 0x0010: // WM_TIMER, WM_CLOSE
		if st != nil {
			st.accepted, st.done = false, true
		}
		return 0
	}
	r, _, _ := pDefWindowProcW.Call(hwnd, msg, wparam, lparam)
	return r
}

type wndClassW struct {
	style      uint32
	wndProc    uintptr
	clsExtra   int32
	wndExtra   int32
	instance   uintptr
	icon       uintptr
	cursor     uintptr
	background uintptr
	menuName   *uint16
	className  *uint16
}

type winMsg struct {
	hwnd    uintptr
	message uint32
	wparam  uintptr
	lparam  uintptr
	time    uint32
	ptX     int32
	ptY     int32
}

func createChild(parent uintptr, class, text string, style uint32, x, y, w, h, id int) uintptr {
	inst, _, _ := pGetModuleHandleW.Call(0)
	hwnd, _, _ := pCreateWindowExW.Call(0, uintptr(unsafe.Pointer(u16(class))), uintptr(unsafe.Pointer(u16(text))),
		uintptr(0x40000000|0x10000000)|uintptr(style), uintptr(x), uintptr(y), uintptr(w), uintptr(h),
		parent, uintptr(id), inst, 0)
	return hwnd
}

func justifyDialog(title, msg string) (text string, keep, answered bool) {
	justifyClassOnce.Do(func() {
		inst, _, _ := pGetModuleHandleW.Call(0)
		cls := wndClassW{wndProc: justifyWndProc, instance: inst, className: u16("DLPJustifyDialog"),
			background: 15 + 1, cursor: 0} // COLOR_BTNFACE+1
		pRegisterClassW.Call(uintptr(unsafe.Pointer(&cls)))
	})
	smCX, _, _ := pGetSystemMetrics.Call(0) // SM_CXSCREEN
	smCY, _, _ := pGetSystemMetrics.Call(1)
	const W, H = 520, 280
	x, y := (int(smCX)-W)/2, (int(smCY)-H)/2
	inst, _, _ := pGetModuleHandleW.Call(0)
	st := &justifyDlgState{}
	hwnd, _, _ := pCreateWindowExW.Call(0x00000008|0x00000001, uintptr(unsafe.Pointer(u16("DLPJustifyDialog"))),
		uintptr(unsafe.Pointer(u16(title))), 0x80000000|0x00C00000|0x00080000, // WS_POPUP|CAPTION|SYSMENU
		uintptr(x), uintptr(y), W, H, 0, 0, inst, 0)
	if hwnd == 0 {
		return "", false, false
	}
	defer func() {
		pDestroyWindow.Call(hwnd)
		justifyMu.Lock()
		delete(justifyByHwnd, hwnd)
		justifyMu.Unlock()
	}()
	justifyMu.Lock()
	justifyByHwnd[hwnd] = st
	justifyMu.Unlock()
	createChild(hwnd, "STATIC", msg, 0, 16, 14, W-48, 110, 101)
	createChild(hwnd, "STATIC", "Business justification (at least 10 characters):", 0, 16, 130, W-48, 20, 102)
	ed := createChild(hwnd, "EDIT", "", 0x00010000|0x0080, 16, 152, W-48, 26, justifyEditID) // WS_TABSTOP|ES_AUTOHSCROLL
	createChild(hwnd, "BUTTON", "Keep", 0x00010000|0x0001, W-270, H-84, 120, 30, 1)          // IDOK default
	createChild(hwnd, "BUTTON", "Remove", 0x00010000, W-142, H-84, 110, 30, 2)
	pSetTimer.Call(hwnd, 1, uintptr(askTimeout/time.Millisecond), 0)
	pShowWindow.Call(hwnd, 5) // SW_SHOW
	pSetForegroundWindow.Call(hwnd)
	if ed != 0 {
		pSetFocus.Call(ed)
	}
	var m winMsg
	for !st.done {
		r, _, _ := pGetMessageW.Call(uintptr(unsafe.Pointer(&m)), hwnd, 0, 0)
		if r == 0 || r == ^uintptr(0) {
			break
		}
		if d, _, _ := pIsDialogMessageW.Call(hwnd, uintptr(unsafe.Pointer(&m))); d == 0 {
			pTranslateMessage.Call(uintptr(unsafe.Pointer(&m)))
			pDispatchMessageW.Call(uintptr(unsafe.Pointer(&m)))
		}
	}
	runtime.KeepAlive(st)
	return st.text, st.accepted, st.done
}

// askUserJustify: user-session input dialog (clipguard/browser parity). Session 0 cannot collect text
// (WTSSendMessage is Yes/No only); Keep then has empty text and the caller refuses the override.
// Tests: DLPAGENT_SIM_ANSWER + DLPAGENT_SIM_JUSTIFICATION, same as the Linux simulation twin — never a dialog.
func askUserJustify(title, msg string) (text string, keep, answered bool) {
	if os.Getenv("DLPAGENT_SIM_ANSWER") != "" || os.Getenv("DLPAGENT_SIM_JUSTIFICATION") != "" {
		keep, answered = simAskAnswer()
		if !keep || !answered {
			return "", keep, answered
		}
		return strings.TrimSpace(os.Getenv("DLPAGENT_SIM_JUSTIFICATION")), true, true
	}
	if isSystem() {
		keep, answered = askUser(title, msg+"\n\nA business justification of at least 10 characters is required to keep this file. This service dialog cannot collect it; choose No to remove the file.")
		return "", keep, answered
	}
	return justifyDialog(title, msg)
}

func notifyUserLocal(title, msg string) {
	go pMessageBoxW.Call(0, uintptr(unsafe.Pointer(u16(msg))), uintptr(unsafe.Pointer(u16(title))), 0x40|0x40000)
}

func currentUserUPN() string {
	buf := make([]uint16, 512)
	n := uint32(len(buf))
	if r, _, _ := pGetUserNameExW.Call(8, uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&n))); r != 0 {
		return strings.ToLower(syscall.UTF16ToString(buf[:n]))
	}
	return currentUserName()
}

func consoleSAM() string {
	sid, _, _ := pWTSGetActiveConsoleSID.Call()
	if uint32(sid) == 0xFFFFFFFF {
		return ""
	}
	u, d := wtsString(uint32(sid), 5), wtsString(uint32(sid), 7)
	if u == "" {
		return ""
	}
	return d + `\` + u
}

// fileOwner: DOMAIN\user that owns (created) the file.
func fileOwner(path string) string {
	buf := make([]byte, 4096)
	var need uint32
	if r, _, _ := pGetFileSecurityW.Call(uintptr(unsafe.Pointer(u16(path))), 1 /*OWNER*/, uintptr(unsafe.Pointer(&buf[0])),
		uintptr(len(buf)), uintptr(unsafe.Pointer(&need))); r == 0 {
		return ""
	}
	var owner *syscall.SID
	var def int32
	if r, _, _ := pGetSecurityDescOwner.Call(uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&owner)),
		uintptr(unsafe.Pointer(&def))); r == 0 || owner == nil {
		return ""
	}
	acc, dom, _, err := owner.LookupAccount("")
	if err != nil {
		return ""
	}
	return dom + `\` + acc
}

var (
	groupsMu    sync.Mutex
	groupsCache []string
	groupsAt    time.Time
)

// userGroups: AD / local groups of the console user (service) or of the current user (helper / host).
func userGroups() []string {
	groupsMu.Lock()
	defer groupsMu.Unlock()
	if time.Since(groupsAt) < 5*time.Minute && groupsCache != nil {
		return groupsCache
	}
	groupsAt = time.Now()
	var tok syscall.Token
	if isSystem() {
		sid, _, _ := pWTSGetActiveConsoleSID.Call()
		if r, _, _ := pWTSQueryUserToken.Call(sid, uintptr(unsafe.Pointer(&tok))); r == 0 {
			groupsCache = []string{}
			return groupsCache
		}
	} else {
		t, err := syscall.OpenCurrentProcessToken()
		if err != nil {
			groupsCache = []string{}
			return groupsCache
		}
		tok = t
	}
	defer tok.Close()
	var n uint32
	_ = syscall.GetTokenInformation(tok, syscall.TokenGroups, nil, 0, &n)
	if n == 0 {
		groupsCache = []string{}
		return groupsCache
	}
	buf := make([]byte, n)
	if err := syscall.GetTokenInformation(tok, syscall.TokenGroups, &buf[0], n, &n); err != nil {
		groupsCache = []string{}
		return groupsCache
	}
	tg := (*tokenGroups)(unsafe.Pointer(&buf[0]))
	out := []string{}
	for _, g := range unsafe.Slice(&tg.Groups[0], tg.GroupCount) {
		acc, dom, typ, err := g.Sid.LookupAccount("")
		if err != nil || typ == syscall.SidTypeWellKnownGroup || strings.EqualFold(dom, "NT AUTHORITY") {
			continue
		}
		out = append(out, strings.ToLower(acc))
		if len(out) >= 64 {
			break
		}
	}
	groupsCache = out
	return out
}

type tokenGroups struct {
	GroupCount uint32
	Groups     [1]syscall.SIDAndAttributes
}

type jobInfo1 struct {
	JobID                                                             uint32
	PrinterName, MachineName, UserName, Document, Datatype, StatusStr *uint16
	Status, Priority, Position, TotalPages, PagesPrinted              uint32
	Submitted                                                         [8]uint16
}

type printerInfo4 struct {
	PrinterName, ServerName *uint16
	Attributes              uint32
}

// listPrintJobs: jobs queued on this PC's spooler (local printers and local queues). Jobs sent directly to
// a print server's shared queue are visible on that server, not here.
func listPrintJobs() ([]PrintJob, error) {
	var need, cnt uint32
	ok, _, err := pEnumPrintersW.Call(2|4, 0, 4, 0, 0, uintptr(unsafe.Pointer(&need)), uintptr(unsafe.Pointer(&cnt)))
	if need == 0 {
		if ok == 0 {
			return nil, err
		}
		return nil, nil
	}
	buf := make([]byte, need)
	if r, _, err := pEnumPrintersW.Call(2|4, 0, 4, uintptr(unsafe.Pointer(&buf[0])), uintptr(need),
		uintptr(unsafe.Pointer(&need)), uintptr(unsafe.Pointer(&cnt))); r == 0 {
		return nil, err
	}
	var out []PrintJob
	for _, p := range unsafe.Slice((*printerInfo4)(unsafe.Pointer(&buf[0])), cnt) {
		name := u16str(p.PrinterName)
		var h uintptr
		if r, _, _ := pOpenPrinterW.Call(uintptr(unsafe.Pointer(p.PrinterName)), uintptr(unsafe.Pointer(&h)), 0); r == 0 {
			continue
		}
		var jn, jc uint32
		pEnumJobsW.Call(h, 0, 100, 1, 0, 0, uintptr(unsafe.Pointer(&jn)), uintptr(unsafe.Pointer(&jc)))
		if jn > 0 {
			jb := make([]byte, jn)
			if r, _, _ := pEnumJobsW.Call(h, 0, 100, 1, uintptr(unsafe.Pointer(&jb[0])), uintptr(jn),
				uintptr(unsafe.Pointer(&jn)), uintptr(unsafe.Pointer(&jc))); r != 0 {
				for _, j := range unsafe.Slice((*jobInfo1)(unsafe.Pointer(&jb[0])), jc) {
					st := j.Submitted
					out = append(out, PrintJob{ID: j.JobID, Printer: name, Document: u16str(j.Document), User: u16str(j.UserName),
						Pages: int64(j.TotalPages), Submitted: fmt.Sprintf("%04d%02d%02d%02d%02d%02d", st[0], st[1], st[3], st[4], st[5], st[6])})
				}
			}
		}
		pClosePrinter.Call(h)
	}
	return out, nil
}

// ---------------------------------------------------------------------------- print audit from the event log
const printLog = "Microsoft-Windows-PrintService/Operational"

func boundedPrintCommand(timeout time.Duration, path string, args ...string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, path, args...)
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: 0x08000000} // CREATE_NO_WINDOW
	cmd.WaitDelay = time.Second
	out, err := cmd.Output()
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	return out, err
}

func printSnapshot() ([]PrintJob, error) {
	exe, err := os.Executable()
	if err != nil {
		return nil, err
	}
	out, err := boundedPrintCommand(5*time.Second, exe, "print-snapshot")
	if err != nil {
		return nil, err
	}
	var jobs []PrintJob
	err = json.Unmarshal(out, &jobs)
	return jobs, err
}

func wevtutil(args ...string) ([]byte, error) {
	return boundedPrintCommand(5*time.Second, filepath.Join(envOr("SystemRoot", `C:\Windows`), "System32", "wevtutil.exe"), args...)
}

// enablePrintLog turns on the PrintService/Operational log (off by default) so event 307 records every
// completed print job. Runs as SYSTEM at every start (idempotent).
func enablePrintLog() error {
	_, err := wevtutil("sl", printLog, "/e:true")
	return err
}

type printEvent struct {
	System struct {
		RecordID uint64 `xml:"EventRecordID"`
		Time     struct {
			At string `xml:"SystemTime,attr"`
		} `xml:"TimeCreated"`
	} `xml:"System"`
	Doc struct {
		JobID   string `xml:"Param1"`
		Name    string `xml:"Param2"`
		User    string `xml:"Param3"`
		Printer string `xml:"Param5"`
		Pages   string `xml:"Param8"`
	} `xml:"UserData>DocumentPrinted"`
}

// listPrintedEvents returns "document printed" events (307) newer than *after. The first call covers the last 10
// minutes (jobs printed while the service was restarting) and then continues by record id.
func listPrintedEvents(after *uint64) []PrintJob {
	return queryPrintedEvents(after, wevtutil)
}

func queryPrintedEvents(after *uint64, query func(...string) ([]byte, error)) []PrintJob {
	q := fmt.Sprintf("*[System[(EventID=307) and (EventRecordID>%d)]]", *after)
	if *after == 0 {
		q = "*[System[(EventID=307) and TimeCreated[timediff(@SystemTime) <= 600000]]]"
	}
	out, err := query("qe", printLog, "/q:"+q, "/f:xml", "/c:500")
	if err != nil {
		return nil // retry the same cursor; a failed first query cannot establish a baseline
	}
	if len(out) == 0 {
		if *after == 0 { // nothing recent: start after the newest record so history is not replayed
			if last, err := query("qe", printLog, "/rd:true", "/c:1", "/f:xml"); err == nil {
				var e struct {
					System struct {
						RecordID uint64 `xml:"EventRecordID"`
					} `xml:"System"`
				}
				if xml.Unmarshal(last, &e) == nil {
					*after = e.System.RecordID
				}
			}
		}
		return nil
	}
	var all struct {
		Events []printEvent `xml:"Event"`
	}
	if xml.Unmarshal(append(append([]byte("<Events>"), out...), []byte("</Events>")...), &all) != nil {
		return nil
	}
	var jobs []PrintJob
	for _, e := range all.Events {
		if e.System.RecordID > *after {
			*after = e.System.RecordID
		}
		id, _ := strconv.ParseUint(strings.TrimSpace(e.Doc.JobID), 10, 32)
		pages, _ := strconv.ParseInt(strings.TrimSpace(e.Doc.Pages), 10, 64)
		jobs = append(jobs, PrintJob{ID: uint32(id), Printer: e.Doc.Printer, Document: e.Doc.Name, User: e.Doc.User,
			Pages: pages, Submitted: e.System.Time.At, FromLog: true})
	}
	return jobs
}

// registerNativeHost: Chrome and Edge native-messaging host + the per-user helper started at logon.
func registerNativeHost(target, extID string) error {
	manifest := filepath.Join(filepath.Dir(target), "com.acme.dlp.json")
	b := fmt.Sprintf(`{"name":"com.acme.dlp","description":"DLP agent","path":%q,"type":"stdio","allowed_origins":["chrome-extension://%s/"]}`,
		target, extID)
	if err := os.WriteFile(manifest, []byte(b), 0o644); err != nil {
		return err
	}
	for _, key := range []string{`SOFTWARE\Google\Chrome\NativeMessagingHosts\com.acme.dlp`,
		`SOFTWARE\Microsoft\Edge\NativeMessagingHosts\com.acme.dlp`} {
		if err := regSetDefault(key, manifest); err != nil {
			return err
		}
	}
	return nil
}

// registerUserHelper writes HKLM Run entries. Clipguard is registered whenever the file is next to
// the agent (clipboard is independent of share/sync). The helper is registered only when those
// channels are on; an upgrade with both off removes the helper value so it does not come back at logon.
func registerUserHelper(target string, helper bool) error {
	var k uintptr
	var disp uint32
	if r, _, _ := pRegCreateKeyExW.Call(uintptr(syscall.HKEY_LOCAL_MACHINE), uintptr(unsafe.Pointer(u16(`SOFTWARE\Microsoft\Windows\CurrentVersion\Run`))),
		0, 0, 0, syscall.KEY_ALL_ACCESS|keyWow6464Key, 0, uintptr(unsafe.Pointer(&k)), uintptr(unsafe.Pointer(&disp))); r != 0 {
		return syscall.Errno(r)
	}
	defer syscall.RegCloseKey(syscall.Handle(k))
	if helper {
		regSetString(k, "DLPAgentHelper", `"`+target+`" user-helper`)
	} else {
		pRegDeleteValueW.Call(k, uintptr(unsafe.Pointer(u16("DLPAgentHelper"))))
	}
	if cg := filepath.Join(filepath.Dir(target), "dlp-clipguard.exe"); fileExists(cg) {
		regSetString(k, "DLPClipGuard", `"`+cg+`" run --agent "`+target+`"`)
	}
	return nil
}

func regSetDefault(key, val string) error {
	var k uintptr
	var disp uint32
	if r, _, _ := pRegCreateKeyExW.Call(uintptr(syscall.HKEY_LOCAL_MACHINE), uintptr(unsafe.Pointer(u16(key))), 0, 0, 0,
		syscall.KEY_ALL_ACCESS|keyWow6464Key, 0, uintptr(unsafe.Pointer(&k)), uintptr(unsafe.Pointer(&disp))); r != 0 {
		return syscall.Errno(r)
	}
	defer syscall.RegCloseKey(syscall.Handle(k))
	regSetString(k, "", val)
	return nil
}
