package portscan

import (
	"context"
	"fmt"
	"net"
	"sort"
	"sync"
	"time"

	"the_almighty/internal/logger"
)

var CommonPorts = []int{
	21, 22, 23, 25, 53, 80, 81, 110, 111, 135, 139, 143,
	389, 443, 445, 465, 587, 636, 993, 995, 1080, 1433, 1521,
	1723, 2049, 2375, 2376, 3000, 3306, 3389, 4369, 4443,
	5000, 5432, 5601, 5900, 6379, 6443, 7001, 7443, 8000,
	8008, 8080, 8081, 8443, 8888, 9000, 9090, 9200, 9300,
	9418, 10250, 27017, 27018, 28017,
}

type OpenPort struct {
	Port    int    `json:"port"`
	Service string `json:"service"`
	Banner  string `json:"banner,omitempty"`
}

func Scan(ctx context.Context, host string, ports []int) []OpenPort {
	if len(ports) == 0 {
		ports = CommonPorts
	}
	logger.PortScanStart(host, len(ports))
	var mu sync.Mutex
	var open []OpenPort
	sem := make(chan struct{}, 20)
	var wg sync.WaitGroup
	for _, port := range ports {
		select {
		case <-ctx.Done():
			goto done
		default:
		}
		wg.Add(1)
		sem <- struct{}{}
		go func(p int) {
			defer wg.Done()
			defer func() { <-sem }()
			addr := net.JoinHostPort(host, fmt.Sprintf("%d", p))
			conn, err := net.DialTimeout("tcp", addr, 2*time.Second)
			if err != nil {
				return
			}
			banner := grabBanner(conn)
			conn.Close()
			svc := serviceName(p)
			logger.PortOpen(host, p, svc, banner)
			mu.Lock()
			open = append(open, OpenPort{Port: p, Service: svc, Banner: banner})
			mu.Unlock()
		}(port)
	}
done:
	wg.Wait()
	sort.Slice(open, func(i, j int) bool { return open[i].Port < open[j].Port })
	logger.Info("portscan: %d open ports on %s", len(open), host)
	return open
}

func grabBanner(conn net.Conn) string {
	conn.SetReadDeadline(time.Now().Add(time.Second))
	buf := make([]byte, 256)
	n, _ := conn.Read(buf)
	if n == 0 {
		return ""
	}
	out := make([]byte, 0, n)
	for _, b := range buf[:n] {
		if b >= 32 && b < 127 {
			out = append(out, b)
		}
	}
	if len(out) > 128 {
		out = out[:128]
	}
	return string(out)
}

func serviceName(port int) string {
	m := map[int]string{
		21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp", 53: "dns",
		80: "http", 110: "pop3", 111: "rpcbind", 135: "msrpc",
		139: "netbios", 143: "imap", 389: "ldap", 443: "https",
		445: "smb", 465: "smtps", 587: "submission", 636: "ldaps",
		993: "imaps", 995: "pop3s", 1433: "mssql", 1521: "oracle",
		2375: "docker", 2376: "docker-tls", 3000: "dev-server",
		3306: "mysql", 3389: "rdp", 4369: "erlang-epmd",
		5000: "flask", 5432: "postgresql", 5601: "kibana",
		5900: "vnc", 6379: "redis", 6443: "k8s-api", 7001: "weblogic",
		8000: "http-alt", 8080: "http-proxy", 8443: "https-alt",
		8888: "jupyter", 9000: "php-fpm", 9090: "prometheus",
		9200: "elasticsearch", 9300: "elasticsearch-cluster",
		10250: "kubelet", 27017: "mongodb", 28017: "mongodb-http",
	}
	if s, ok := m[port]; ok {
		return s
	}
	return "unknown"
}
