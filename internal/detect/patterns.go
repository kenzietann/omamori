package detect

import (
	"net/url"
	"regexp"
	"strings"
)

// probePaths are files and pages that attack tools ask for and that a visitor's browser never does. Each one
// is matched in the decoded, lower-case path.
var probePaths = regexp.MustCompile(`(?s)(?:^|/)(?:` + strings.Join([]string{
	`\.env(?:\.[\w-]+)?`, `\.git(?:/.*)?`, `\.svn(?:/.*)?`, `\.hg(?:/.*)?`, `\.aws(?:/.*)?`, `\.ssh(?:/.*)?`, `\.docker(?:/.*)?`, `\.kube(?:/.*)?`,
	`\.htpasswd`, `\.htaccess`, `\.ds_store`, `\.npmrc`, `\.vscode/.*`, `\.idea/.*`, `id_rsa`, `\.bash_history`,
	`wp-login\.php`, `wp-config\.php.*`, `wp-admin(?:/.*)?`, `xmlrpc\.php`, `phpinfo\.php`, `info\.php`, `phpmyadmin(?:/.*)?`, `adminer(?:\.php)?`, `shell\.php`,
	`actuator(?:/.*)?`, `server-status`, `server-info`, `cgi-bin/.*`, `_ignition/.*`, `telescope/requests`, `solr/.*`, `jmx-console(?:/.*)?`, `manager/html`,
	`web\.config`, `docker-compose\.ya?ml`, `composer\.(?:json|lock)`, `backup\.(?:sql|zip|tar\.gz|tgz)`, `(?:db|dump|database)\.sql`, `config\.php\.bak`,
}, "|") + `)/?$`)

// attacks are texts that only an attack puts into an address. They are deliberately narrow: a search for
// "select a union" or a name like O'Brien must not match.
var attacks = []struct {
	name    string
	pattern *regexp.Regexp
}{
	{"SQL injection", regexp.MustCompile(`(?:\bunion\b(?:\s|/\*.*?\*/|\+)+(?:all(?:\s|\+)+)?select\b|['")]\s*(?:or|and)\s+['"(]?\w+['"]?\s*(?:=|like|<|>)\s*['"(]?\w|\bsleep\s*\(\s*\d|\bbenchmark\s*\(\s*\d|\bwaitfor\s+delay\b|\bpg_sleep\s*\(|information_schema\b|\bextractvalue\s*\(|\bupdatexml\s*\(|;\s*drop\s+table\b)`)},
	{"script injection", regexp.MustCompile(`(?:<\s*script\b|<\s*(?:img|svg|iframe|body|input|details)\b[^>]*\bon\w+\s*=|javascript:\s*\w+\s*\()`)},
	{"path traversal", regexp.MustCompile(`(?:(?:\.\.[/\\]){2,}|\.\.;/|/etc/(?:passwd|shadow|hosts)\b|\bwin\.ini\b|/proc/self/|php://(?:filter|input)|file:///)`)},
	{"command injection", regexp.MustCompile("(?:[;|&`]\\s*(?:id|whoami|uname|cat|curl|wget|nslookup|ping|bash|sh|nc|sleep)\\b(?:\\s|$|[;|&`])|\\$\\((?:id|whoami|uname|cat|curl|wget|nslookup|sleep)\\b)")},
	{"template injection", regexp.MustCompile(`(?:\{\{\s*\d+\s*\*\s*'?\d+'?\s*\}\}|\$\{\s*\d+\s*\*\s*\d+\s*\}|<%=\s*\d+\s*\*|\{\{.*?__class__)`)},
	{"Log4Shell", regexp.MustCompile(`\$\{(?:jndi:|\$?\{?(?:lower|upper|::-))`)},
	{"request to an internal address", regexp.MustCompile(`=(?:https?|gopher|dict)://(?:169\.254\.169\.254|metadata\.google\.internal|127\.0\.0\.1|localhost|\[::1\])`)},
}

// toolAgents are names that attack tools give themselves. Anybody can change them, so this is a weak hint.
var toolAgents = regexp.MustCompile(`(?i)(?:sqlmap|nuclei|\bffuf\b|fuzz faster|nikto|gobuster|feroxbuster|dirsearch|dirbuster|wpscan|\bhydra\b|masscan|nmap|\bzgrab|acunetix|nessus|\bartex\b|artex-|spa-api-recon|hexstrike|compatible exploit)`)

// loginPaths are where people sign in. Renewing a token is left out: a forgotten browser tab does that for hours.
var loginPaths = regexp.MustCompile(`(?:^|/)(?:log-?in|sign-?in|authenticate|sessions?|password|otp|2fa|mfa)(?:/|$)`)

var assets = regexp.MustCompile(`\.(?:js|mjs|css|map|png|jpe?g|gif|svg|ico|webp|avif|woff2?|ttf|mp[34]|webm|webmanifest)$`)

// decode undoes the encoding of an address, twice, because attacks encode twice to get past filters.
func decode(target string) (path, whole string) {
	path, query, _ := strings.Cut(target, "?")
	return undo(path, false), undo(path, false) + "?" + undo(query, true)
}

func undo(value string, query bool) string {
	for range 2 {
		next, err := url.PathUnescape(value)
		if query {
			next, err = url.QueryUnescape(value)
		}
		if err != nil || next == value {
			break
		}
		value = next
	}

	return strings.ToLower(value)
}
