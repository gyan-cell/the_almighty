package httpengine

import "encoding/json"

// JSON unmarshals the response body into v.
func (r *Response) JSON(v any) error {
	return json.Unmarshal(r.Body, v)
}

// String returns the response body as a string.
func (r *Response) String() string {
	return string(r.Body)
}

// Get returns the first value for a header key.
func (r *Response) Get(key string) string {
	if vals, ok := r.Header[key]; ok && len(vals) > 0 {
		return vals[0]
	}
	return ""
}
