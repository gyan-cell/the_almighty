package params

import (
	"testing"
)

func TestExtract(t *testing.T) {
	urls := []string{
		"https://example.com",
		"https://example.com/api?id=123",
		"https://example.com/login?redirect=/home",
		"https://example.com/api?id=123", // Duplicate
		"invalid-url:|||/?",              // Should be ignored gracefully
	}

	extracted := Extract(urls)
	if len(extracted) != 2 {
		t.Fatalf("Expected 2 parameterized URLs, got %d", len(extracted))
	}
}

func TestGetHighRisk(t *testing.T) {
	urls := []string{
		"https://example.com/api?id=123",
		"https://example.com/login?redirect=/home",
		"https://example.com/search?q=test",
		"https://example.com/profile?user=admin",
		"https://example.com/profile?user=admin", // Duplicate
		"https://example.com/data?token=abc",
	}

	highRisk := GetHighRisk(urls)
	if len(highRisk) != 4 {
		t.Fatalf("Expected 4 high-risk parameterized URLs, got %d", len(highRisk))
	}
}
