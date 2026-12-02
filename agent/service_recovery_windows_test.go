package main

import (
	"errors"
	"reflect"
	"syscall"
	"testing"
	"unsafe"
)

func TestServiceRecoveryConfiguration(t *testing.T) {
	for _, failure := range []uint32{0, 2, 4} {
		var calls []uint32
		err := configureServiceRecovery(func(level uint32, config unsafe.Pointer) error {
			calls = append(calls, level)
			switch level {
			case 2:
				r := (*serviceFailureActions)(config)
				want := []scAction{{1, 5000}, {1, 15000}, {1, 30000}}
				if r.resetPeriod != 3600 || r.nActions != 3 || !reflect.DeepEqual(unsafe.Slice(r.actions, 3), want) {
					t.Fatal("unexpected service restart schedule")
				}
			case 4:
				if (*serviceFailureActionsFlag)(config).onNonCrash != 1 {
					t.Fatal("reported failure recovery disabled")
				}
			}
			if level == failure {
				return syscall.ERROR_ACCESS_DENIED
			}
			return nil
		})
		wantCalls := []uint32{2, 4}
		if failure == 2 {
			wantCalls = []uint32{2}
		}
		if !reflect.DeepEqual(calls, wantCalls) || (failure == 0 && err != nil) ||
			(failure != 0 && !errors.Is(err, syscall.ERROR_ACCESS_DENIED)) {
			t.Fatalf("failure level %d: calls=%v err=%v", failure, calls, err)
		}
	}
}

func TestWaitForStoppedStateReportsQueryFailure(t *testing.T) {
	// An invalid handle exercises the real Windows query error without controlling a service.
	if err := waitForStoppedState(0); err == nil {
		t.Fatal("reported a confirmed stop without a valid service handle")
	}
}
