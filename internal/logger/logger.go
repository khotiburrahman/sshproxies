package logger

import (
	"fmt"
	"sync"
	"time"
)

const maxLines = 250

var (
	mu      sync.RWMutex
	history []string
	subs    = make(map[chan string]struct{})
)

func Log(format string, args ...any) {
	ts := time.Now().Format("15:04:05")
	line := fmt.Sprintf("[%s] %s", ts, fmt.Sprintf(format, args...))

	mu.Lock()
	history = append(history, line)
	if len(history) > maxLines {
		history = history[len(history)-maxLines:]
	}
	for ch := range subs {
		select {
		case ch <- line:
		default:
		}
	}
	mu.Unlock()

	fmt.Println(line)
}

func History() []string {
	mu.RLock()
	defer mu.RUnlock()
	cp := make([]string, len(history))
	copy(cp, history)
	return cp
}

func Subscribe() (chan string, func()) {
	ch := make(chan string, 64)
	mu.Lock()
	subs[ch] = struct{}{}
	mu.Unlock()

	cancel := func() {
		mu.Lock()
		delete(subs, ch)
		close(ch)
		mu.Unlock()
	}
	return ch, cancel
}
