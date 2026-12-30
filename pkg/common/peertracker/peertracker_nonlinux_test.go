//go:build !linux

package peertracker

import "testing"

func TestExitDetection(t *testing.T) {
	testExitDetection(t, setupTest(t), false)
}
