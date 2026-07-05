// Package browser provides a headless-Chrome pool and an LLM-driven browser
// agent that reasons about UI elements to navigate SPAs intelligently.
// Unlike a link-following crawler, the agent uses an LLM to decide which
// interactive elements (buttons, forms, nav links) are most likely to reveal
// security-relevant application state.
package browser

import (
	"context"
	"fmt"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/chromedp/cdproto/network"
	"github.com/chromedp/cdproto/page"
	"github.com/chromedp/chromedp"

	"the_almighty/internal/logger"
)

// AgentResult holds URLs harvested by the LLM browser agent.
type AgentResult struct {
	// XHREndpoints are URLs intercepted from XHR/fetch during navigation.
	// These are real API calls the app makes — high-value injection targets.
	XHREndpoints []string
	// NavigatedPages are rendered page URLs the agent visited.
	NavigatedPages []string
	// Forms are POST/PUT endpoints discovered by rendering forms.
	Forms []AgentForm
}

// AgentForm represents a discovered form's injection surface.
type AgentForm struct {
	Action string
	Method string
	Fields []string
}

// LLMDecider is the function signature for asking an LLM which element to act on.
// It receives a text description of the current page and returns the CSS selector
// or ARIA label of the element to click/focus next, or "" to stop.
type LLMDecider func(ctx context.Context, pageText, pageURL string, visited []string) string

// NavigateSmart drives a headless tab using LLM-guided navigation.
// It starts at seed, renders each page, asks the LLM which element to interact
// with next, clicks it, and repeats up to maxSteps times.
// Returns all XHR endpoints, forms, and visited pages discovered.
// Returns an empty result (not an error) if the browser is unavailable.
func NavigateSmart(ctx context.Context, seed string, maxSteps int, decider LLMDecider) AgentResult {
	if !Available() {
		logger.Warn("browser/agent: headless Chrome unavailable — skipping LLM navigation")
		return AgentResult{}
	}
	if maxSteps <= 0 {
		maxSteps = 20
	}
	if decider == nil {
		decider = defaultDecider
	}

	seedParsed, err := url.Parse(seed)
	if err != nil || seedParsed.Host == "" {
		return AgentResult{}
	}
	scopeHost := rootDomain(seedParsed.Hostname())

	var mu sync.Mutex
	xhrSet := map[string]bool{}
	formSet := map[string]bool{}
	var forms []AgentForm

	addXHR := func(u string) {
		if !strings.HasPrefix(u, "http") {
			return
		}
		pu, err := url.Parse(u)
		if err != nil || rootDomain(pu.Hostname()) != scopeHost {
			return
		}
		mu.Lock()
		xhrSet[u] = true
		mu.Unlock()
	}

	visited := []string{}
	queue := []string{seed}
	visitedSet := map[string]bool{}

	for len(queue) > 0 && len(visited) < maxSteps {
		current := queue[0]
		queue = queue[1:]
		current = stripFragment(current)
		if visitedSet[current] {
			continue
		}
		visitedSet[current] = true
		visited = append(visited, current)

		stepCtx, stepCancel := context.WithTimeout(ctx, 25*time.Second)
		result := agentStep(stepCtx, current, addXHR)
		stepCancel()

		if result == nil {
			continue
		}

		// Harvest forms
		mu.Lock()
		for _, f := range result.forms {
			key := f.Method + ":" + f.Action
			if !formSet[key] {
				formSet[key] = true
				forms = append(forms, f)
			}
		}
		mu.Unlock()

		// Add in-scope links to queue
		for _, link := range result.links {
			link = stripFragment(link)
			if !visitedSet[link] && inScope(link, map[string]bool{scopeHost: true}) {
				queue = append(queue, link)
			}
		}

		// Ask LLM which element to act on next
		if decider != nil && result.pageText != "" {
			selector := decider(ctx, result.pageText, current, visited)
			if selector != "" && selector != "STOP" {
				// Try to click the LLM-suggested element and capture the resulting navigation
				navCtx, navCancel := context.WithTimeout(ctx, 15*time.Second)
				nextURL := clickElement(navCtx, current, selector, addXHR)
				navCancel()
				if nextURL != "" && !visitedSet[nextURL] && inScope(nextURL, map[string]bool{scopeHost: true}) {
					queue = append([]string{nextURL}, queue...) // prioritise LLM suggestions
				}
			}
		}
	}

	mu.Lock()
	var xhrList []string
	for u := range xhrSet {
		xhrList = append(xhrList, u)
	}
	mu.Unlock()

	logger.Info("browser/agent: visited %d pages, harvested %d XHR endpoints, %d forms for %s",
		len(visited), len(xhrList), len(forms), seed)

	return AgentResult{
		XHREndpoints:   xhrList,
		NavigatedPages: visited,
		Forms:          forms,
	}
}

// agentStepResult holds per-page harvested data.
type agentStepResult struct {
	links    []string
	forms    []AgentForm
	pageText string
}

// agentStep renders one page, intercepts XHR, and harvests links/forms/text.
func agentStep(ctx context.Context, pageURL string, addXHR func(string)) *agentStepResult {
	result := &agentStepResult{}
	var mu sync.Mutex

	err := WithTab(ctx, 20*time.Second, func(tabCtx context.Context) error {
		// Intercept all network requests so we catch XHR/fetch calls
		if err := chromedp.Run(tabCtx, network.Enable()); err != nil {
			return err
		}

		chromedp.ListenTarget(tabCtx, func(ev interface{}) {
			if req, ok := ev.(*network.EventRequestWillBeSent); ok {
				u := req.Request.URL
				if req.Type == network.ResourceTypeFetch || req.Type == network.ResourceTypeXHR {
					mu.Lock()
					addXHR(u)
					mu.Unlock()
				}
			}
		})

		var rawLinks []string
		var rawForms []map[string]string
		var bodyText string

		actions := []chromedp.Action{
			chromedp.Navigate(pageURL),
			chromedp.Sleep(1500 * time.Millisecond), // wait for JS to settle
			// Extract all <a href> links
			chromedp.Evaluate(`Array.from(document.querySelectorAll('a[href]')).map(a=>a.href)`, &rawLinks),
			// Extract all forms
			chromedp.Evaluate(`Array.from(document.querySelectorAll('form')).map(f=>({
				action: f.action || document.location.href,
				method: (f.method||'GET').toUpperCase(),
				fields: Array.from(f.elements).map(e=>e.name||e.id||e.type).filter(Boolean)
			}))`, &rawForms),
			// Extract visible text for LLM reasoning (limited to 2000 chars)
			chromedp.Evaluate(`(document.body.innerText||'').slice(0,2000)`, &bodyText),
		}

		// Set a page navigation timeout
		tCtx, cancel := context.WithTimeout(tabCtx, 18*time.Second)
		defer cancel()
		if err := chromedp.Run(tCtx, page.SetLifecycleEventsEnabled(true)); err == nil {
			chromedp.Run(tCtx, actions...)
		} else {
			chromedp.Run(tabCtx, actions...)
		}

		result.links = rawLinks
		result.pageText = bodyText
		for _, rf := range rawForms {
			result.forms = append(result.forms, AgentForm{
				Action: rf["action"],
				Method: rf["method"],
			})
		}
		return nil
	})
	if err != nil {
		return nil
	}
	return result
}

// clickElement clicks a CSS selector on the given page and returns the URL
// the tab navigated to (if any).
func clickElement(ctx context.Context, pageURL, selector string, addXHR func(string)) string {
	var navigatedTo string

	_ = WithTab(ctx, 12*time.Second, func(tabCtx context.Context) error {
		if err := chromedp.Run(tabCtx, network.Enable()); err != nil {
			return err
		}
		chromedp.ListenTarget(tabCtx, func(ev interface{}) {
			if req, ok := ev.(*network.EventRequestWillBeSent); ok {
				if req.Type == network.ResourceTypeFetch || req.Type == network.ResourceTypeXHR {
					addXHR(req.Request.URL)
				}
			}
		})

		var currentURL string
		err := chromedp.Run(tabCtx,
			chromedp.Navigate(pageURL),
			chromedp.Sleep(800*time.Millisecond),
			chromedp.Click(selector, chromedp.ByQuery),
			chromedp.Sleep(600*time.Millisecond),
			chromedp.Location(&currentURL),
		)
		if err == nil {
			navigatedTo = currentURL
		}
		return nil
	})
	return navigatedTo
}

// defaultDecider is a simple rule-based fallback when no LLM is available.
// It prioritises login forms, admin links, and API-like buttons.
func defaultDecider(_ context.Context, pageText, _ string, _ []string) string {
	lower := strings.ToLower(pageText)
	switch {
	case strings.Contains(lower, "login") || strings.Contains(lower, "sign in"):
		return "input[type=submit], button[type=submit]"
	case strings.Contains(lower, "admin") || strings.Contains(lower, "dashboard"):
		return "a[href*=admin], a[href*=dashboard]"
	case strings.Contains(lower, "api") || strings.Contains(lower, "endpoint"):
		return "a[href*=api], a[href*=v1], a[href*=v2]"
	}
	return "" // let crawler handle it
}

// BuildLLMDecider returns a decider backed by the local Ollama client.
// If the LLM is unavailable it falls back to defaultDecider.
func BuildLLMDecider(askFn func(ctx context.Context, prompt string) (string, error)) LLMDecider {
	return func(ctx context.Context, pageText, pageURL string, visited []string) string {
		if askFn == nil {
			return defaultDecider(ctx, pageText, pageURL, visited)
		}

		prompt := fmt.Sprintf(`You are a penetration tester navigating a web application.
Current page URL: %s
Already visited: %v
Page text (excerpt): %s

Which CSS selector or ARIA label on this page is most likely to reveal security-relevant functionality (login flows, admin panels, API calls, user data, payment forms)?
Reply with ONLY the CSS selector (e.g. "button.submit", "a[href*=admin]") or "STOP" if nothing interesting remains.
Do not explain. One line only.`, pageURL, visited, pageText)

		lctx, cancel := context.WithTimeout(ctx, 8*time.Second)
		defer cancel()
		reply, err := askFn(lctx, prompt)
		if err != nil || strings.TrimSpace(reply) == "" {
			return defaultDecider(ctx, pageText, pageURL, visited)
		}
		reply = strings.TrimSpace(reply)
		// Sanitise: only allow simple CSS-like replies
		if strings.Contains(reply, "\n") || len(reply) > 100 {
			return ""
		}
		return reply
	}
}

// rootDomain strips subdomains to a registrable domain for scope enforcement.
// e.g. "api.example.com" → "example.com".
func rootDomain(host string) string {
	// Remove port if present
	if i := strings.LastIndex(host, ":"); i > 0 {
		host = host[:i]
	}
	parts := strings.Split(host, ".")
	if len(parts) <= 2 {
		return host
	}
	return strings.Join(parts[len(parts)-2:], ".")
}

// inScope returns true if rawURL belongs to one of the scope hosts.
func inScope(rawURL string, scope map[string]bool) bool {
	u, err := url.Parse(rawURL)
	if err != nil || u.Host == "" {
		return false
	}
	return scope[rootDomain(u.Hostname())]
}

// stripFragment removes URL fragments.
func stripFragment(u string) string {
	if i := strings.Index(u, "#"); i >= 0 {
		return u[:i]
	}
	return u
}
