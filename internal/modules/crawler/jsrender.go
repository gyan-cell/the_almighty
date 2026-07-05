package crawler

import (
	"context"
	"net/url"
	"strings"
	"time"

	"github.com/chromedp/cdproto/network"
	"github.com/chromedp/cdproto/page"
	"github.com/chromedp/chromedp"

	"the_almighty/internal/browser"
	"the_almighty/internal/httpengine"
	"the_almighty/internal/logger"
)

// authHeadersAction injects the authenticated-scan headers into the browser so
// the headless crawl runs as the logged-in user.
func authHeadersAction(auth map[string]string) chromedp.Action {
	return chromedp.ActionFunc(func(c context.Context) error {
		if len(auth) == 0 {
			return nil
		}
		if err := network.Enable().Do(c); err != nil {
			return err
		}
		h := network.Headers{}
		for k, v := range auth {
			h[k] = v
		}
		return network.SetExtraHTTPHeaders(h).Do(c)
	})
}

// RenderCrawl drives a headless browser to crawl JS-rendered / SPA pages that
// static crawlers (katana/gau/gospider) miss. From each rendered page it
// harvests:
//   - anchor links (post-JS DOM)
//   - XHR/fetch resource URLs (real API endpoints the app calls)
//   - HTML forms, synthesized into `action?field=val` URLs so the webvuln
//     multi-surface engine fuzzes them across query/form/json.
//
// Returns a deduped, in-scope URL list ready to feed the scanners. Returns nil
// if a browser can't start (degrades gracefully).
func RenderCrawl(ctx context.Context, seeds []string, maxPages int) []string {
	if len(seeds) == 0 {
		return nil
	}
	if maxPages <= 0 {
		maxPages = 40
	}

	if !browser.Available() {
		logger.Warn("jsrender: headless Chrome unavailable — skipping JS-render crawl")
		return nil
	}

	scope := map[string]bool{}
	for _, s := range seeds {
		if u, err := url.Parse(s); err == nil && u.Host != "" {
			scope[rootDomain(u.Hostname())] = true
		}
	}

	auth := httpengine.AuthFromContext(ctx)

	visited := map[string]bool{}
	results := map[string]bool{}
	queue := append([]string(nil), seeds...)

	for len(queue) > 0 && len(visited) < maxPages {
		page := queue[0]
		queue = queue[1:]
		page = stripFragment(page)
		if visited[page] || !inScope(page, scope) {
			continue
		}
		visited[page] = true

		data := renderPage(ctx, page, auth)
		if data == nil {
			continue
		}

		for _, l := range data.Links {
			l = stripFragment(l)
			if l == "" || !inScope(l, scope) {
				continue
			}
			results[l] = true
			if !visited[l] {
				queue = append(queue, l)
			}
		}
		for _, x := range data.XHR {
			if inScope(x, scope) {
				results[x] = true
			}
		}
		// Hooked fetch/XHR URLs may be relative — resolve against the page.
		for _, c := range data.Caught {
			if abs := resolveURL(page, c); abs != "" && inScope(abs, scope) {
				results[abs] = true
			}
		}
		for _, f := range data.Forms {
			if su := synthesizeFormURL(f); su != "" && inScope(su, scope) {
				results[su] = true
			}
		}
	}

	out := make([]string, 0, len(results))
	for u := range results {
		out = append(out, u)
	}
	logger.Info("jsrender: crawled %d pages, discovered %d endpoints", len(visited), len(out))
	return out
}

type pageData struct {
	Links  []string `json:"links"`
	XHR    []string `json:"xhr"`
	Caught []string `json:"caught"`
	Forms  []struct {
		Action string   `json:"action"`
		Method string   `json:"method"`
		Inputs []string `json:"inputs"`
	} `json:"forms"`
}

// hookJS wraps fetch + XMLHttpRequest BEFORE page scripts run, recording every
// requested URL (including relative paths and POST endpoints) into window.__caught.
const hookJS = `window.__caught=[];(function(){
  var f=window.fetch;
  if(f){window.fetch=function(){try{window.__caught.push(''+(arguments[0].url||arguments[0]))}catch(e){}return f.apply(this,arguments)}}
  var O=XMLHttpRequest.prototype.open;
  XMLHttpRequest.prototype.open=function(m,u){try{window.__caught.push(''+u)}catch(e){}return O.apply(this,arguments)};
})();`

const extractJS = `(function(){
  return {
    links: [...document.querySelectorAll('a[href]')].map(a=>a.href),
    xhr: performance.getEntriesByType('resource')
          .filter(r=>r.initiatorType==='xmlhttprequest'||r.initiatorType==='fetch')
          .map(r=>r.name),
    caught: window.__caught || [],
    forms: [...document.forms].map(f=>({
      action: f.action || location.href,
      method: (f.getAttribute('method')||'get').toLowerCase(),
      inputs: [...f.elements].filter(e=>e.name).map(e=>e.name)
    }))
  };
})()`

func renderPage(ctx context.Context, target string, auth map[string]string) *pageData {
	var data pageData
	err := browser.WithTab(ctx, 15*time.Second, func(runCtx context.Context) error {
		return chromedp.Run(runCtx,
			authHeadersAction(auth),
			// Install the fetch/XHR hook before the page's own scripts execute.
			chromedp.ActionFunc(func(c context.Context) error {
				_, err := page.AddScriptToEvaluateOnNewDocument(hookJS).Do(c)
				return err
			}),
			chromedp.Navigate(target),
			chromedp.Sleep(1500*time.Millisecond), // let JS / XHR settle
			chromedp.Evaluate(extractJS, &data),
		)
	})
	if err != nil {
		return nil
	}
	return &data
}

// resolveURL resolves ref (possibly relative) against base.
func resolveURL(base, ref string) string {
	b, err := url.Parse(base)
	if err != nil {
		return ""
	}
	r, err := url.Parse(ref)
	if err != nil {
		return ""
	}
	return b.ResolveReference(r).String()
}

// synthesizeFormURL turns a form into `action?field1=1&field2=1` so downstream
// scanners treat each field as a fuzzable parameter on every surface.
func synthesizeFormURL(f struct {
	Action string   `json:"action"`
	Method string   `json:"method"`
	Inputs []string `json:"inputs"`
}) string {
	if f.Action == "" || len(f.Inputs) == 0 {
		return ""
	}
	u, err := url.Parse(f.Action)
	if err != nil {
		return ""
	}
	q := u.Query()
	for _, name := range f.Inputs {
		if name != "" {
			q.Set(name, "1")
		}
	}
	u.RawQuery = q.Encode()
	return u.String()
}

func stripFragment(raw string) string {
	if i := strings.Index(raw, "#"); i != -1 {
		return raw[:i]
	}
	return raw
}

func inScope(raw string, scope map[string]bool) bool {
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") {
		return false
	}
	return scope[rootDomain(u.Hostname())]
}

// rootDomain returns the last two labels (approx eTLD+1) for scope matching.
func rootDomain(host string) string {
	parts := strings.Split(host, ".")
	if len(parts) <= 2 {
		return host
	}
	return parts[len(parts)-2] + "." + parts[len(parts)-1]
}
