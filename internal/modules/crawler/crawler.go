package crawler

import (
	"bufio"
	"context"
	"os/exec"
	"strings"
	"sync"
	"the_almighty/internal/logger"
	"the_almighty/internal/types"
)

// Run executes a full crawl over the active target URLs using multiple tools
func Run(ctx context.Context, urls []string) []string {
	if len(urls) == 0 {
		return nil
	}

	var mu sync.Mutex
	urlSet := make(map[string]bool)

	addURLs := func(found []string) {
		mu.Lock()
		defer mu.Unlock()
		for _, u := range found {
			u = strings.TrimSpace(u)
			if u != "" && strings.HasPrefix(u, "http") {
				urlSet[u] = true
			}
		}
	}

	sem := make(chan struct{}, 5)
	var wg sync.WaitGroup

	for _, target := range urls {
		wg.Add(1)
		sem <- struct{}{}
		go func(t string) {
			defer wg.Done()
			defer func() { <-sem }()

			// 1. Gospider
			if found, err := runGospider(ctx, t); err == nil {
				addURLs(found)
			}

			// 2. Katana
			if found, err := runKatana(ctx, t); err == nil {
				addURLs(found)
			}

			// 3. Gau
			if found, err := runGau(ctx, t); err == nil {
				addURLs(found)
			}

			// 4. Waybackurls
			if found, err := runWaybackurls(ctx, t); err == nil {
				addURLs(found)
			}
		}(target)
	}

	wg.Wait()

	var allURLs []string
	for k := range urlSet {
		allURLs = append(allURLs, k)
	}
	return allURLs
}

func runGospider(ctx context.Context, target string) ([]string, error) {
	p := types.FindBinary("gospider")
	if p == "" {
		return nil, nil
	}
	logger.Info("crawler: running gospider on %s", target)
	cmd := exec.CommandContext(ctx, p, "-s", target, "-d", "3", "--js", "-q")
	return execToolLines(cmd, "gospider")
}

func runKatana(ctx context.Context, target string) ([]string, error) {
	p := types.FindBinary("katana")
	if p == "" {
		return nil, nil
	}
	logger.Info("crawler: running katana on %s", target)
	cmd := exec.CommandContext(ctx, p, "-u", target, "-js-crawl", "-depth", "3", "-silent", "-no-color")
	return execToolLines(cmd, "katana")
}

func runGau(ctx context.Context, target string) ([]string, error) {
	p := types.FindBinary("gau")
	if p == "" {
		return nil, nil
	}
	logger.Info("crawler: running gau on %s", target)
	cmd := exec.CommandContext(ctx, p, target)
	return execToolLines(cmd, "gau")
}

func runWaybackurls(ctx context.Context, target string) ([]string, error) {
	p := types.FindBinary("waybackurls")
	if p == "" {
		return nil, nil
	}
	logger.Info("crawler: running waybackurls on %s", target)
	cmd := exec.CommandContext(ctx, p, target)
	return execToolLines(cmd, "waybackurls")
}

func execToolLines(cmd *exec.Cmd, toolName string) ([]string, error) {
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return nil, err
	}
	if err := cmd.Start(); err != nil {
		return nil, err
	}

	var lines []string
	scanner := bufio.NewScanner(stdout)
	for scanner.Scan() {
		line := scanner.Text()
		lines = append(lines, line)
		logger.CrawlerLog(toolName, line)
	}

	_ = cmd.Wait()
	return lines, nil
}
