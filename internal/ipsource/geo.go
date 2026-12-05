package ipsource

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/netip"
	"net/url"
	"strings"
)

// RIPEstatHost serves RIPEstat's data API, whose geolocation comes from MaxMind's GeoLite data.
const RIPEstatHost = "stat.ripe.net"

// Location is where RIPEstat places an address. An unknown country or city is "".
type Location struct {
	Country, City string
}

// GeolocationURL is the RIPEstat request for the address's location.
func GeolocationURL(addr netip.Addr) string {
	return "https://" + RIPEstatHost + "/data/maxmind-geo-lite/data.json?" +
		url.Values{"resource": {addr.String()}, "sourceapp": {"nyx"}}.Encode()
}

// ParseGeolocation chooses RIPEstat's largest resource location, keeping the first tie. An empty
// body, or one with no locations, is no location. A country of "?" is unknown.
func ParseGeolocation(body []byte) (Location, error) {
	if len(bytes.TrimSpace(body)) == 0 {
		return Location{}, nil
	}
	var ans struct {
		Data struct {
			Located []struct {
				Locations []struct {
					Country string  `json:"country"`
					City    string  `json:"city"`
					Covered float64 `json:"covered_percentage"`
				} `json:"locations"`
			} `json:"located_resources"`
		} `json:"data"`
	}
	if err := json.Unmarshal(body, &ans); err != nil {
		return Location{}, fmt.Errorf("unreadable geolocation: %w", err)
	}
	if len(ans.Data.Located) == 0 {
		return Location{}, nil
	}
	best := -1
	locs := ans.Data.Located[0].Locations
	for i, l := range locs {
		if best < 0 || l.Covered > locs[best].Covered {
			best = i
		}
	}
	if best < 0 {
		return Location{}, nil
	}
	loc := Location{Country: strings.TrimSpace(locs[best].Country), City: strings.TrimSpace(locs[best].City)}
	if loc.Country == "?" {
		loc.Country = ""
	}
	return loc, nil
}
