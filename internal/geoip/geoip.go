package geoip

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/netip"
	"regexp"
	"strings"
	"sync"
	"time"
)

const (
	lookupTimeout = 4 * time.Second
	cacheTTL      = 24 * time.Hour
	cacheCapacity = 4096
)

type Result struct {
	CountryCode string
	Country     string
	ISP         string
}

type Options struct {
	// Endpoints use {ip} as a placeholder for an IPv4 or IPv6 address.
	IPWhoURL  string
	IPInfoURL string
	Transport http.RoundTripper
}

type cacheEntry struct {
	result  Result
	expires time.Time
}

type Resolver struct {
	client http.Client
	ipWho  string
	ipInfo string
	mu     sync.Mutex
	cache  map[netip.Addr]cacheEntry
}

func New(options Options) *Resolver {
	if options.IPWhoURL == "" {
		options.IPWhoURL = "https://ipwho.is/{ip}"
	}
	if options.IPInfoURL == "" {
		options.IPInfoURL = "https://ipinfo.io/{ip}/json"
	}
	return &Resolver{
		client: http.Client{Transport: options.Transport, Timeout: lookupTimeout},
		ipWho:  options.IPWhoURL, ipInfo: options.IPInfoURL,
		cache: make(map[netip.Addr]cacheEntry),
	}
}

var carrierNAT = netip.MustParsePrefix("100.64.0.0/10")

func PublicIP(raw string) netip.Addr {
	ip, err := netip.ParseAddr(strings.TrimSpace(raw))
	ip = ip.Unmap()
	if err != nil || ip.Zone() != "" || !ip.IsGlobalUnicast() || ip.IsPrivate() || carrierNAT.Contains(ip) {
		return netip.Addr{}
	}
	return ip
}

// Lookup tries public addresses in order and shares a four-second budget
// across the providers. A partial result is returned when possible.
func (r *Resolver) Lookup(ctx context.Context, addresses ...string) Result {
	ctx, cancel := context.WithTimeout(ctx, lookupTimeout)
	defer cancel()
	var ips []netip.Addr
	for _, raw := range addresses {
		if ip := PublicIP(raw); ip.IsValid() {
			ips = append(ips, ip)
		}
	}
	deadline, _ := ctx.Deadline()
	var partial Result
	for i, ip := range ips {
		ipCtx, cancel := context.WithTimeout(ctx, time.Until(deadline)/time.Duration(len(ips)-i))
		result := r.lookupIP(ipCtx, ip)
		cancel()
		if result.CountryCode != "" && result.ISP != "" {
			return result
		}
		if partial == (Result{}) {
			partial = result
		}
	}
	return partial
}

func (r *Resolver) lookupIP(ctx context.Context, ip netip.Addr) Result {
	now := time.Now()
	r.mu.Lock()
	cached, ok := r.cache[ip]
	r.mu.Unlock()
	if ok && now.Before(cached.expires) {
		return cached.result
	}

	deadline, _ := ctx.Deadline()
	primaryCtx, cancel := context.WithTimeout(ctx, time.Until(deadline)/2)
	result := r.lookupIPWho(primaryCtx, ip)
	cancel()
	if result.CountryCode == "" || result.ISP == "" {
		fallback := r.lookupIPInfo(ctx, ip)
		if result.CountryCode == "" {
			result.CountryCode, result.Country = fallback.CountryCode, fallback.Country
		}
		if result.ISP == "" && (fallback.CountryCode == "" || result.CountryCode == fallback.CountryCode) {
			result.ISP = fallback.ISP
		}
	}
	if result.CountryCode != "" && result.ISP != "" {
		r.mu.Lock()
		if len(r.cache) >= cacheCapacity {
			for key := range r.cache {
				delete(r.cache, key)
				break
			}
		}
		r.cache[ip] = cacheEntry{result: result, expires: time.Now().Add(cacheTTL)}
		r.mu.Unlock()
	}
	return result
}

func (r *Resolver) lookupIPWho(ctx context.Context, ip netip.Addr) Result {
	var data struct {
		Success     bool   `json:"success"`
		CountryCode string `json:"country_code"`
		Country     string `json:"country"`
		Connection  struct {
			ISP string `json:"isp"`
			Org string `json:"org"`
		} `json:"connection"`
	}
	if !r.get(ctx, r.ipWho, ip, &data) || !data.Success {
		return Result{}
	}
	isp := cleanISP(data.Connection.ISP)
	if isp == "" {
		isp = cleanISP(data.Connection.Org)
	}
	return Result{CountryCode: countryCode(data.CountryCode), Country: strings.TrimSpace(data.Country), ISP: isp}
}

func (r *Resolver) lookupIPInfo(ctx context.Context, ip netip.Addr) Result {
	var data struct {
		Country string `json:"country"`
		Org     string `json:"org"`
	}
	if !r.get(ctx, r.ipInfo, ip, &data) {
		return Result{}
	}
	code := countryCode(data.Country)
	return Result{CountryCode: code, Country: code, ISP: cleanISP(data.Org)}
}

func (r *Resolver) get(ctx context.Context, endpoint string, ip netip.Addr, dst any) bool {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, strings.ReplaceAll(endpoint, "{ip}", ip.String()), nil)
	if err != nil {
		return false
	}
	req.Header.Set("Accept", "application/json")
	res, err := r.client.Do(req)
	if err != nil {
		return false
	}
	defer res.Body.Close()
	return res.StatusCode == http.StatusOK && json.NewDecoder(io.LimitReader(res.Body, 16<<10)).Decode(dst) == nil
}

var (
	asPrefix  = regexp.MustCompile(`(?i)^AS[0-9]+(?:[[:space:]:,-]+|$)`)
	ispSuffix = regexp.MustCompile(`(?i)(^|[[:space:],]+)(?:incorporated|inc|corporation|corp|llc|ltd|limited|gmbh|co)\.?$`)
)

func cleanISP(name string) string {
	name = strings.Join(strings.Fields(name), " ")
	name = asPrefix.ReplaceAllString(name, "")
	for {
		short := ispSuffix.ReplaceAllString(name, "")
		if short == name {
			return short
		}
		name = short
	}
}

func countryCode(code string) string {
	code = strings.ToUpper(strings.TrimSpace(code))
	if len(code) != 2 || code[0] < 'A' || code[0] > 'Z' || code[1] < 'A' || code[1] > 'Z' {
		return ""
	}
	return code
}

func CountryFlag(code string) string {
	code = countryCode(code)
	if code == "" {
		return ""
	}
	const regionalA = '\U0001F1E6'
	return string([]rune{regionalA + rune(code[0]-'A'), regionalA + rune(code[1]-'A')})
}
