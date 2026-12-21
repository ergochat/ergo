package utils

import (
	"sync/atomic"
	"testing"
	"time"
)

func TestOncePerInterval(t *testing.T) {
	var successCount atomic.Uint64
	oncePerInterval := OncePerInterval{
		// technically this is racey ;-)
		Window: 24 * 365 * time.Hour,
	}

	check := func() {
		if oncePerInterval.Allow() {
			successCount.Add(1)
		}
	}

	go check()
	check()

	assertEqual(successCount.Load(), uint64(1), t)

	for i := 0; i < 1024; i++ {
		check()
		assertEqual(successCount.Load(), uint64(1), t)
	}
}
