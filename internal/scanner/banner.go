package scanner

import (
	"net"
	"regexp"
	"strings"
	"time"
)

// defaultServiceByPort is a fallback service name guess keyed by port,
// used when no banner is received or no regex pattern matches.
var defaultServiceByPort = map[int]string{
	21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp", 53: "domain",
	80: "http", 88: "kerberos", 110: "pop3", 111: "rpcbind", 135: "msrpc",
	139: "netbios-ssn", 143: "imap", 389: "ldap", 443: "https",
	445: "microsoft-ds", 465: "smtps", 587: "submission", 631: "ipp",
	993: "imaps", 995: "pop3s", 1433: "ms-sql", 1723: "pptp",
	2049: "nfs", 3000: "http-alt", 3306: "mysql", 3389: "ms-wbt-server",
	5000: "http-alt", 5432: "postgresql", 5900: "vnc", 6379: "redis",
	8000: "http-alt", 8080: "http-proxy", 8443: "https-alt", 9090: "http-alt",
	9100: "jetdirect", 9999: "http-alt", 27017: "mongodb",
}

type bannerPattern struct {
	re      *regexp.Regexp
	service string
}

// bannerPatterns is a small curated set of regexes for common service
// banners, not an attempt to replicate nmap-service-probes' full DB.
var bannerPatterns = []bannerPattern{
	{regexp.MustCompile(`(?i)^SSH-`), "ssh"},
	{regexp.MustCompile(`(?i)^220.*FTP`), "ftp"},
	{regexp.MustCompile(`(?i)^220.*SMTP`), "smtp"},
	{regexp.MustCompile(`(?i)^220.*mail`), "smtp"},
	{regexp.MustCompile(`(?i)^\+OK.*POP3`), "pop3"},
	{regexp.MustCompile(`(?i)^\* OK.*IMAP`), "imap"},
	{regexp.MustCompile(`(?i)^HTTP/\d\.\d`), "http"},
	{regexp.MustCompile(`(?i)^220.*ProFTPD`), "ftp"},
	{regexp.MustCompile(`(?i)mysql`), "mysql"},
	{regexp.MustCompile(`(?i)^\x00.*mysql`), "mysql"},
	{regexp.MustCompile(`(?i)^redis`), "redis"},
	{regexp.MustCompile(`(?i)-ERR.*redis|^\+PONG`), "redis"},
	{regexp.MustCompile(`(?i)postgresql|pgsql`), "postgresql"},
	{regexp.MustCompile(`(?i)^220.*telnet`), "telnet"},
	{regexp.MustCompile(`(?i)^RFB `), "vnc"},
	{regexp.MustCompile(`(?i)samba|netbios`), "netbios-ssn"},
	{regexp.MustCompile(`(?i)^220.*(vsftpd|filezilla|pure-ftpd)`), "ftp"},
	{regexp.MustCompile(`(?i)openssh`), "ssh"},
	{regexp.MustCompile(`(?i)apache|nginx|iis`), "http"},
}

// httpTriggerPorts are ports for which we send a minimal HTTP request if
// the service doesn't speak first, since many HTTP servers wait for the
// client.
var httpTriggerPorts = map[int]bool{
	80: true, 81: true, 3000: true, 5000: true, 8000: true, 8008: true,
	8080: true, 8081: true, 8443: true, 8888: true, 9090: true,
}

const bannerReadLimit = 1024

// GrabBanner attempts to read a service banner from an already-connected
// TCP socket. For services that speak first (SSH, FTP, SMTP, ...) it just
// reads. For services that wait for a client (HTTP-like), it sends a
// minimal probe first. Returns the sanitized banner text and a best-effort
// service name guess.
func GrabBanner(conn net.Conn, port int, readTimeout time.Duration) (banner, service string) {
	buf := make([]byte, bannerReadLimit)

	conn.SetDeadline(time.Now().Add(readTimeout))
	n, err := conn.Read(buf)

	if (err != nil || n == 0) && httpTriggerPorts[port] {
		if _, werr := conn.Write([]byte("GET / HTTP/1.0\r\nHost: scan\r\n\r\n")); werr == nil {
			conn.SetDeadline(time.Now().Add(readTimeout))
			n, err = conn.Read(buf)
		}
	}

	if err != nil || n == 0 {
		return "", defaultServiceByPort[port]
	}

	banner = sanitize(buf[:n])
	service = guessService(banner)
	if service == "" {
		service = defaultServiceByPort[port]
	}
	return banner, service
}

func guessService(banner string) string {
	for _, p := range bannerPatterns {
		if p.re.MatchString(banner) {
			return p.service
		}
	}
	return ""
}

// sanitize trims a banner to a reasonable display length and strips
// non-printable bytes so it renders safely in the dashboard.
func sanitize(b []byte) string {
	var sb strings.Builder
	for _, r := range string(b) {
		if r == '\n' || r == '\t' || (r >= 0x20 && r < 0x7f) {
			sb.WriteRune(r)
		}
	}
	s := strings.TrimSpace(sb.String())
	const maxLen = 300
	if len(s) > maxLen {
		s = s[:maxLen] + "..."
	}
	return s
}
