package utils

import (
	"sync/atomic"
	"time"
)

type OncePerInterval struct {
	Window      time.Duration
	lastAllowed atomic.Int64
}

func (o *OncePerInterval) Allow() bool {
	now := time.Now().UnixNano()
	lastAllowed := o.lastAllowed.Load()
	if time.Duration(now-lastAllowed) < o.Window {
		return false
	}
	return o.lastAllowed.CompareAndSwap(lastAllowed, now)
}
