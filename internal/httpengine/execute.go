package httpengine

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
)

// Execute sends a JSONRequest using the Default client with random headers.
func Execute(ctx context.Context, j JSONRequest) (*Response, error) {
	var bodyBytes []byte
	var err error
	if j.RawBody != "" {
		bodyBytes = []byte(j.RawBody)
	} else if j.Body != nil {
		bodyBytes, err = json.Marshal(j.Body)
		if err != nil {
			return nil, err
		}
	}
	if !inScope(ctx, j.URL) {
		return nil, ErrOutOfScope
	}
	req, err := http.NewRequestWithContext(ctx, j.Method, j.URL, bytes.NewReader(bodyBytes))
	if err != nil {
		return nil, err
	}
	SetRandomHeaders(req)
	for k, v := range j.Headers {
		req.Header.Set(k, v)
	}

	// Dump raw request
	var reqBuf bytes.Buffer
	reqBuf.WriteString(fmt.Sprintf("%s %s HTTP/1.1\r\nHost: %s\r\n", req.Method, req.URL.RequestURI(), req.URL.Host))
	for k, vv := range req.Header {
		for _, v := range vv {
			reqBuf.WriteString(fmt.Sprintf("%s: %s\r\n", k, v))
		}
	}
	reqBuf.WriteString("\r\n")
	reqBuf.Write(bodyBytes)
	rawReq := reqBuf.String()

	hl := limiterFor(req.URL.Host)
	if err := hl.acquire(ctx); err != nil {
		return nil, err
	}
	defer hl.release()
	resp, err := Default.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, err
	}
	hdr := make(map[string][]string)
	for k, v := range resp.Header {
		hdr[k] = v
	}

	// Dump raw response
	var respBuf bytes.Buffer
	respBuf.WriteString(fmt.Sprintf("%s %s\r\n", resp.Proto, resp.Status))
	for k, vv := range resp.Header {
		for _, v := range vv {
			respBuf.WriteString(fmt.Sprintf("%s: %s\r\n", k, v))
		}
	}
	respBuf.WriteString("\r\n")
	respBuf.Write(body)
	rawResp := respBuf.String()

	// Save to global history mapping (keying by URL + RawBody)
	cacheKey := j.URL
	if j.RawBody != "" {
		cacheKey += "|" + j.RawBody
	}
	AddHistory(cacheKey, rawReq, rawResp)

	return &Response{
		Status:      resp.StatusCode,
		Body:        body,
		Header:      hdr,
		RawRequest:  rawReq,
		RawResponse: rawResp,
	}, nil
}
