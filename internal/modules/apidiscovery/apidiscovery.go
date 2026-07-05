// Package apidiscovery discovers API endpoints through multiple techniques:
// OpenAPI/Swagger files, common API paths, GraphQL introspection, and pattern-based detection.
package apidiscovery

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"

	"the_almighty/internal/logger"
)

type Finding struct {
	Type     string `json:"type"`
	URL      string `json:"url"`
	Detail   string `json:"detail"`
	Severity string `json:"severity"`
}

var client = &http.Client{
	Timeout: 10 * time.Second,
	Transport: &http.Transport{
		TLSClientConfig:     &tls.Config{InsecureSkipVerify: true},
		MaxIdleConnsPerHost: 10,
	},
	CheckRedirect: func(req *http.Request, via []*http.Request) error {
		if len(via) >= 3 {
			return http.ErrUseLastResponse
		}
		return nil
	},
}

// Common API documentation and spec paths
var apiDocPaths = []struct {
	path, typ, detail string
}{
	{"/swagger.json", "openapi_spec", "Swagger/OpenAPI JSON spec found"},
	{"/swagger.yaml", "openapi_spec", "Swagger/OpenAPI YAML spec found"},
	{"/openapi.json", "openapi_spec", "OpenAPI JSON spec found"},
	{"/openapi.yaml", "openapi_spec", "OpenAPI YAML spec found"},
	{"/swagger-ui/", "swagger_ui", "Swagger UI dashboard found"},
	{"/swagger-ui.html", "swagger_ui", "Swagger UI page found"},
	{"/api-docs", "api_docs", "API documentation endpoint found"},
	{"/api-docs/", "api_docs", "API documentation endpoint found"},
	{"/docs", "api_docs", "Documentation endpoint found"},
	{"/docs/", "api_docs", "Documentation endpoint found"},
	{"/redoc", "api_docs", "ReDoc API docs found"},
	{"/graphql", "graphql", "GraphQL endpoint found"},
	{"/graphiql", "graphql_ide", "GraphiQL IDE found"},
	{"/playground", "graphql_ide", "GraphQL Playground found"},
	{"/v1/", "api_version", "API v1 endpoint found"},
	{"/v2/", "api_version", "API v2 endpoint found"},
	{"/v3/", "api_version", "API v3 endpoint found"},
	{"/api/", "api_root", "API root endpoint found"},
	{"/api/v1/", "api_version", "API v1 root found"},
	{"/api/v2/", "api_version", "API v2 root found"},
	{"/rest/", "api_root", "REST API root found"},
	{"/_api/", "api_root", "Internal API root found"},
	{"/api/health", "api_health", "API health endpoint found"},
	{"/api/status", "api_health", "API status endpoint found"},
	{"/health", "api_health", "Health check endpoint found"},
	{"/healthz", "api_health", "K8s health probe found"},
	{"/readyz", "api_health", "K8s readiness probe found"},
	{"/metrics", "metrics", "Prometheus metrics endpoint found"},
	{"/actuator", "actuator", "Spring Boot Actuator found"},
	{"/actuator/health", "actuator", "Actuator health found"},
	{"/actuator/env", "actuator", "Actuator env — may leak config"},
	{"/actuator/beans", "actuator", "Actuator beans — app internals"},
	{"/.well-known/openid-configuration", "oidc", "OpenID Connect config found"},
	{"/oauth/token", "oauth", "OAuth token endpoint found"},
	{"/oauth/authorize", "oauth", "OAuth authorize endpoint found"},
	{"/api/auth/login", "auth_api", "Auth login API found"},
	{"/api/auth/register", "auth_api", "Auth register API found"},
	{"/api/users", "user_api", "Users API found"},
	{"/api/admin", "admin_api", "Admin API found"},
	{"/wp-json/wp/v2/", "wordpress_api", "WordPress REST API found"},
	{"/wp-json/", "wordpress_api", "WordPress JSON API found"},
}

func Run(ctx context.Context, targets []string) []Finding {
	var findings []Finding
	var mu sync.Mutex
	sem := make(chan struct{}, 15)
	var wg sync.WaitGroup

	for _, target := range targets {
		base := strings.TrimRight(target, "/")
		for _, ap := range apiDocPaths {
			wg.Add(1)
			sem <- struct{}{}
			go func(b string, p struct{ path, typ, detail string }) {
				defer wg.Done()
				defer func() { <-sem }()
				url := b + p.path
				code, body := fetchAPI(ctx, url)
				if code == 200 {
					f := Finding{Type: p.typ, URL: url, Detail: p.detail, Severity: "medium"}
					// Elevate severity for sensitive endpoints
					if p.typ == "actuator" || p.typ == "admin_api" {
						f.Severity = "high"
					}
					if p.typ == "openapi_spec" || p.typ == "swagger_ui" {
						f.Severity = "high"
						// Try to extract endpoints from spec
						if p.typ == "openapi_spec" {
							eps := extractOpenAPIEndpoints(body)
							if len(eps) > 0 {
								f.Detail += fmt.Sprintf(" — %d endpoints discovered", len(eps))
								// Add individual endpoints
								for _, ep := range eps {
									mu.Lock()
									findings = append(findings, Finding{
										Type:     "api_endpoint",
										URL:      url, // The spec URL
										Detail:   ep,  // The actual METHOD /path
										Severity: "info",
									})
									mu.Unlock()
								}
							}
						}
					}
					mu.Lock()
					findings = append(findings, f)
					mu.Unlock()
					logger.Info("apidiscovery: FOUND %s — %s", url, p.detail)
				}
			}(base, ap)
		}

		// GraphQL introspection attempt
		wg.Add(1)
		go func(b string) {
			defer wg.Done()
			if gqlFindings := tryGraphQLIntrospection(ctx, b); len(gqlFindings) > 0 {
				mu.Lock()
				findings = append(findings, gqlFindings...)
				mu.Unlock()
			}
		}(base)
	}
	wg.Wait()

	logger.Info("apidiscovery: %d API endpoints/specs found across %d targets", len(findings), len(targets))
	return findings
}

func fetchAPI(ctx context.Context, url string) (int, string) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return 0, ""
	}
	req.Header.Set("User-Agent", "Mozilla/5.0 (recon-engine)")
	req.Header.Set("Accept", "application/json, text/html, */*")
	resp, err := client.Do(req)
	if err != nil {
		return 0, ""
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 2*1024*1024))
	return resp.StatusCode, string(body)
}

func extractOpenAPIEndpoints(body string) []string {
	var spec map[string]any
	if err := json.Unmarshal([]byte(body), &spec); err != nil {
		return nil
	}
	paths, ok := spec["paths"].(map[string]any)
	if !ok {
		return nil
	}
	var eps []string
	for path, methodsMap := range paths {
		if methods, ok := methodsMap.(map[string]any); ok {
			for method := range methods {
				// E.g. GET /api/users
				eps = append(eps, strings.ToUpper(method)+" "+path)
			}
		} else {
			eps = append(eps, "ANY "+path)
		}
	}
	return eps
}

func tryGraphQLIntrospection(ctx context.Context, base string) []Finding {
	for _, path := range []string{"/graphql", "/graphiql", "/api/graphql"} {
		url := base + path
		query := `{"query":"{ __schema { queryType { name fields { name } } mutationType { name fields { name } } types { name kind } } }"}`
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, strings.NewReader(query))
		if err != nil {
			continue
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("User-Agent", "Mozilla/5.0 (recon-engine)")
		resp, err := client.Do(req)
		if err != nil {
			continue
		}
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 1*1024*1024))
		resp.Body.Close()
		if resp.StatusCode == 200 && strings.Contains(string(body), "__schema") {
			var result map[string]any
			if json.Unmarshal(body, &result) == nil {
				if data, ok := result["data"].(map[string]any); ok {
					if schema, ok := data["__schema"].(map[string]any); ok {
						types, _ := schema["types"].([]any)
						logger.Info("apidiscovery: GraphQL introspection SUCCESS at %s — %d types", url, len(types))

						var findings []Finding
						findings = append(findings, Finding{
							Type:     "graphql_introspection",
							URL:      url,
							Detail:   fmt.Sprintf("GraphQL introspection enabled — %d types exposed", len(types)),
							Severity: "high",
						})

						// Try to extract queries and mutations
						extractFields := func(node any, prefix string) {
							if nodeMap, ok := node.(map[string]any); ok {
								if fields, ok := nodeMap["fields"].([]any); ok {
									for _, field := range fields {
										if fieldMap, ok := field.(map[string]any); ok {
											if name, ok := fieldMap["name"].(string); ok {
												findings = append(findings, Finding{
													Type:     "api_endpoint",
													URL:      url,
													Detail:   prefix + ": " + name,
													Severity: "info",
												})
											}
										}
									}
								}
							}
						}
						extractFields(schema["queryType"], "GraphQL Query")
						extractFields(schema["mutationType"], "GraphQL Mutation")

						return findings
					}
				}
			}
		}
	}
	return nil
}
