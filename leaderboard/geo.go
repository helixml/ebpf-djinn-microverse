package main

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/pocketbase/dbx"
	"github.com/pocketbase/pocketbase/core"
)

const collectionGeoCache = "geo_cache"

type geoInfo struct {
	CountryCode string
	CountryName string
	City        string
	ASNOrg      string
	Lat         float64
	Lon         float64
	HasCoords   bool
}

type geoResolver struct {
	app        core.App
	client     *http.Client
	disabled   bool
	lookupFunc func(ctx context.Context, ip string) (geoInfo, bool)

	mu    sync.RWMutex
	cache map[string]geoInfo
}

func newGeoResolver(app core.App) *geoResolver {
	disabled := strings.EqualFold(strings.TrimSpace(os.Getenv("DJINN_DISABLE_GEOIP")), "1") ||
		strings.EqualFold(strings.TrimSpace(os.Getenv("DJINN_DISABLE_GEOIP")), "true")
	r := &geoResolver{
		app:      app,
		client:   &http.Client{Timeout: 1800 * time.Millisecond},
		disabled: disabled,
		cache:    make(map[string]geoInfo),
	}
	r.lookupFunc = r.fetchRemoteGeo
	return r
}

func (g *geoResolver) Resolve(ctx context.Context, rawIP string) geoInfo {
	ipStr := strings.TrimSpace(rawIP)
	ip := net.ParseIP(ipStr)
	if ip == nil {
		return geoInfo{CountryCode: "UN", CountryName: "Unknown"}
	}
	if isPrivateOrLoopback(ip) {
		return geoInfo{
			CountryCode: "LOCAL",
			CountryName: "Local / Private",
			City:        "Loopback / LAN",
		}
	}

	canonical := ip.String()

	g.mu.RLock()
	if cached, ok := g.cache[canonical]; ok {
		g.mu.RUnlock()
		return cached
	}
	g.mu.RUnlock()

	if g.app != nil {
		if rec, err := g.app.FindFirstRecordByFilter(collectionGeoCache, "ip = {:ip}", dbx.Params{"ip": canonical}); err == nil && rec != nil {
			info := geoInfo{
				CountryCode: rec.GetString("country_code"),
				CountryName: rec.GetString("country_name"),
				City:        rec.GetString("city"),
				ASNOrg:      rec.GetString("asn_org"),
				Lat:         rec.GetFloat("lat"),
				Lon:         rec.GetFloat("lon"),
				HasCoords:   rec.GetBool("has_coords"),
			}
			if info.CountryCode != "" {
				g.mu.Lock()
				g.cache[canonical] = info
				g.mu.Unlock()
				return info
			}
		}
	}

	if g.disabled || g.lookupFunc == nil {
		return geoInfo{CountryCode: "UN", CountryName: "Unknown"}
	}

	info, ok := g.lookupFunc(ctx, canonical)
	if !ok || info.CountryCode == "" {
		return geoInfo{CountryCode: "UN", CountryName: "Unknown"}
	}

	g.mu.Lock()
	g.cache[canonical] = info
	g.mu.Unlock()

	g.saveCache(canonical, info)
	return info
}

func (g *geoResolver) saveCache(ip string, info geoInfo) {
	if g.app == nil {
		return
	}
	col, err := g.app.FindCollectionByNameOrId(collectionGeoCache)
	if err != nil {
		return
	}
	rec, err := g.app.FindFirstRecordByFilter(collectionGeoCache, "ip = {:ip}", dbx.Params{"ip": ip})
	if err != nil {
		if !errors.Is(err, sql.ErrNoRows) {
			return
		}
		rec = core.NewRecord(col)
		rec.Set("ip", ip)
	}
	rec.Set("country_code", clampString(info.CountryCode, 16))
	rec.Set("country_name", clampString(info.CountryName, 96))
	rec.Set("city", clampString(info.City, 96))
	rec.Set("asn_org", clampString(info.ASNOrg, 128))
	rec.Set("lat", info.Lat)
	rec.Set("lon", info.Lon)
	rec.Set("has_coords", info.HasCoords)
	_ = g.app.Save(rec)
}

func (g *geoResolver) fetchRemoteGeo(ctx context.Context, ip string) (geoInfo, bool) {
	if info, ok := g.fetchGeoJS(ctx, ip); ok {
		return info, true
	}
	if info, ok := g.fetchIPAPI(ctx, ip); ok {
		return info, true
	}
	return geoInfo{}, false
}

func (g *geoResolver) fetchGeoJS(ctx context.Context, ip string) (geoInfo, bool) {
	endpoint := "https://get.geojs.io/v1/ip/geo/" + url.PathEscape(ip) + ".json"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return geoInfo{}, false
	}
	req.Header.Set("User-Agent", "djinn-microverse-leaderboard/0.4")
	resp, err := g.client.Do(req)
	if err != nil {
		return geoInfo{}, false
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return geoInfo{}, false
	}
	var payload struct {
		Country          string `json:"country"`
		CountryCode      string `json:"country_code"`
		City             string `json:"city"`
		Region           string `json:"region"`
		Latitude         string `json:"latitude"`
		Longitude        string `json:"longitude"`
		Organization     string `json:"organization"`
		OrganizationName string `json:"organization_name"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&payload); err != nil {
		return geoInfo{}, false
	}
	cc := strings.ToUpper(strings.TrimSpace(payload.CountryCode))
	if cc == "" || cc == "NIL" || cc == "XX" {
		return geoInfo{}, false
	}
	lat, errLat := strconv.ParseFloat(strings.TrimSpace(payload.Latitude), 64)
	lon, errLon := strconv.ParseFloat(strings.TrimSpace(payload.Longitude), 64)
	hasCoords := errLat == nil && errLon == nil && (lat != 0 || lon != 0)
	org := strings.TrimSpace(payload.OrganizationName)
	if org == "" {
		org = strings.TrimSpace(payload.Organization)
	}
	city := strings.TrimSpace(payload.City)
	if city == "" {
		city = strings.TrimSpace(payload.Region)
	}
	name := strings.TrimSpace(payload.Country)
	if name == "" {
		name = cc
	}
	return geoInfo{
		CountryCode: cc,
		CountryName: name,
		City:        city,
		ASNOrg:      org,
		Lat:         lat,
		Lon:         lon,
		HasCoords:   hasCoords,
	}, true
}

func (g *geoResolver) fetchIPAPI(ctx context.Context, ip string) (geoInfo, bool) {
	endpoint := fmt.Sprintf("http://ip-api.com/json/%s?fields=status,country,countryCode,regionName,city,lat,lon,org,as", url.PathEscape(ip))
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return geoInfo{}, false
	}
	resp, err := g.client.Do(req)
	if err != nil {
		return geoInfo{}, false
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return geoInfo{}, false
	}
	var payload struct {
		Status      string  `json:"status"`
		Country     string  `json:"country"`
		CountryCode string  `json:"countryCode"`
		RegionName  string  `json:"regionName"`
		City        string  `json:"city"`
		Lat         float64 `json:"lat"`
		Lon         float64 `json:"lon"`
		Org         string  `json:"org"`
		AS          string  `json:"as"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&payload); err != nil {
		return geoInfo{}, false
	}
	if payload.Status != "success" || payload.CountryCode == "" {
		return geoInfo{}, false
	}
	city := strings.TrimSpace(payload.City)
	if city == "" {
		city = strings.TrimSpace(payload.RegionName)
	}
	org := strings.TrimSpace(payload.Org)
	if org == "" {
		org = strings.TrimSpace(payload.AS)
	}
	return geoInfo{
		CountryCode: strings.ToUpper(strings.TrimSpace(payload.CountryCode)),
		CountryName: strings.TrimSpace(payload.Country),
		City:        city,
		ASNOrg:      org,
		Lat:         payload.Lat,
		Lon:         payload.Lon,
		HasCoords:   payload.Lat != 0 || payload.Lon != 0,
	}, true
}

func isPrivateOrLoopback(ip net.IP) bool {
	if ip == nil {
		return true
	}
	if ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsUnspecified() {
		return true
	}
	// RFC 6598 CGNAT 100.64.0.0/10
	if v4 := ip.To4(); v4 != nil {
		if v4[0] == 100 && v4[1] >= 64 && v4[1] <= 127 {
			return true
		}
	}
	return false
}
