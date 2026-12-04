package linux

import "testing"

func TestParseUdevInfo(t *testing.T) {
	raw := `
ID_VENDOR_ID=0781
ID_MODEL_ID=5567
ID_SERIAL_SHORT=4C531001090514116774
ID_VENDOR=SanDisk
ID_MODEL=Cruzer
DEVNAME=sdb
`
	got := ParseUdevInfo(raw)
	if got.VID != "0781" || got.PID != "5567" || got.Serial != "4C531001090514116774" {
		t.Fatalf("ids: %+v", got)
	}
	if got.Vendor != "SanDisk" || got.Product != "Cruzer" || got.DevNode != "sdb" {
		t.Fatalf("names: %+v", got)
	}
}
