// Package browser provides a single shared headless-Chrome process with a
// bounded pool of tabs, reused across the JS-render crawler and the DOM XSS
// scanner. Previously each call spawned a fresh Chrome — slow and memory-heavy.
// One allocator now lives for the process lifetime; callers borrow a tab.
package browser

import (
	"context"
	"errors"
	"sync"
	"time"

	"github.com/chromedp/chromedp"
)

// ErrNoBrowser is returned when headless Chrome can't start.
var ErrNoBrowser = errors.New("browser: headless Chrome unavailable")

var (
	once        sync.Once
	allocCtx    context.Context
	allocCancel context.CancelFunc
	available   bool
	sem         chan struct{}
	// maxTabs controls how many Chrome tabs run simultaneously.
	// Raised from 4 → 8: tabs are memory-cheap (~30MB each); the bottleneck
	// is CPU/network, not tab count. Having more tabs unblocks the per-subdomain
	// render crawl and the LLM browser agent from competing for slots.
	maxTabs = 8
)

func ensure() {
	once.Do(func() {
		allocCtx, allocCancel = chromedp.NewExecAllocator(context.Background(),
			append(chromedp.DefaultExecAllocatorOptions[:],
				chromedp.DisableGPU,
				chromedp.NoSandbox,
				chromedp.Flag("headless", true),
				chromedp.Flag("disable-dev-shm-usage", true),
			)...)

		tabCtx, cancel := chromedp.NewContext(allocCtx)
		probe, cancelProbe := context.WithTimeout(tabCtx, 8*time.Second)
		available = chromedp.Run(probe, chromedp.Navigate("about:blank")) == nil
		cancelProbe()
		cancel()

		sem = make(chan struct{}, maxTabs)
	})
}

// Available reports whether a headless browser could be started.
func Available() bool {
	ensure()
	return available
}

// Shutdown stops the shared Chrome process (call on graceful exit; optional).
func Shutdown() {
	if allocCancel != nil {
		allocCancel()
	}
}

// WithTab borrows a tab from the pool, applies `timeout`, and runs fn against it.
// The tab is aborted if `parent` is cancelled (e.g. the job timed out).
func WithTab(parent context.Context, timeout time.Duration, fn func(tabCtx context.Context) error) error {
	if !Available() {
		return ErrNoBrowser
	}
	select {
	case sem <- struct{}{}:
	case <-parent.Done():
		return parent.Err()
	}
	defer func() { <-sem }()

	tabCtx, cancelTab := chromedp.NewContext(allocCtx)
	defer cancelTab()
	runCtx, cancelRun := context.WithTimeout(tabCtx, timeout)
	defer cancelRun()

	// Propagate parent cancellation to the borrowed tab.
	stop := make(chan struct{})
	defer close(stop)
	go func() {
		select {
		case <-parent.Done():
			cancelRun()
		case <-stop:
		}
	}()

	return fn(runCtx)
}
