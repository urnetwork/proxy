// Joins cancellation callbacks and goroutines before their owners release
// sockets, providers or loggers.
package proxy

import (
	"context"
	"sync"
)

// Stops a callback that has not begun, or waits for the running callback to finish.
// The callback must not invoke the returned join function or re-enter owner teardown.
func afterFuncAndJoin(ctx context.Context, callback func()) func() {
	done := make(chan struct{})
	stop := context.AfterFunc(ctx, func() {
		defer close(done)
		callback()
	})
	var once sync.Once
	return func() {
		once.Do(func() {
			if !stop() {
				<-done
			}
		})
	}
}

// The goroutines an owner has started, so that its close can join them all.
// Unlike sync.WaitGroup, a goroutine may start at any time, also from a
// goroutine of the group while another waits: Wait returns once none runs, so
// one started before then is joined, and one started after it has returned is
// not. Safe for concurrent use; the zero value is ready.
type goroutineGroup struct {
	stateLock sync.Mutex
	count     int
	// closed when count reaches zero; nil while no one waits
	idle chan struct{}
}

// Runs the function on a new goroutine of the group.
func (self *goroutineGroup) Go(f func()) {
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.count += 1
	}()
	go func() {
		defer self.done()
		f()
	}()
}

func (self *goroutineGroup) done() {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.count -= 1
	if self.count == 0 && self.idle != nil {
		close(self.idle)
		self.idle = nil
	}
}

// Waits until no goroutine of the group runs.
func (self *goroutineGroup) Wait() {
	idle := func() chan struct{} {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if self.count == 0 {
			return nil
		}
		if self.idle == nil {
			self.idle = make(chan struct{})
		}
		return self.idle
	}()
	if idle != nil {
		<-idle
	}
}
