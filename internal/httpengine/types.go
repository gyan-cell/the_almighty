package httpengine

import "sync"

// JSONRequest describes an outbound HTTP request.
type JSONRequest struct {
	Method  string            `json:"method"`
	URL     string            `json:"url"`
	Headers map[string]string `json:"headers,omitempty"`
	Body    any               `json:"body,omitempty"`
	RawBody string            `json:"raw_body,omitempty"`
}

// Response holds a completed HTTP response.
type Response struct {
	Status      int
	Body        []byte
	Header      map[string][]string
	RawRequest  string
	RawResponse string
}

type HistoryEntry struct {
	Request  string
	Response string
}

var (
	historyMap = make(map[string]HistoryEntry)
	historyMax = 1000
	historyMu  sync.RWMutex
)

// AddHistory stores a raw request and response keying by URL/payload
func AddHistory(key string, req, resp string) {
	historyMu.Lock()
	defer historyMu.Unlock()
	if len(historyMap) >= historyMax {
		for k := range historyMap {
			delete(historyMap, k)
			if len(historyMap) < historyMax/2 {
				break
			}
		}
	}
	historyMap[key] = HistoryEntry{Request: req, Response: resp}
}

// GetHistory retrieves raw request and response for a cache key
func GetHistory(key string) (HistoryEntry, bool) {
	historyMu.RLock()
	defer historyMu.RUnlock()
	entry, ok := historyMap[key]
	return entry, ok
}
