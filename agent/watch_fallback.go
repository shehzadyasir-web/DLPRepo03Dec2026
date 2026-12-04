//go:build !windows && !linux && !darwin

package main

import "errors"

func watchChanges(stop <-chan struct{}, root string, out chan<- string) error {
	return errors.New("change notifications not available")
}
