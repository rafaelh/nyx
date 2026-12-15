package kinds

// ThreatFoxIOC records an indicator of compromise that ThreatFox lists for one of the engagement's
// own addresses or hostnames. Keys use "<asset>|<ioc id>". Only matched indicators are stored; the
// threatfox finding is derived from the current ones. It has no output file of its own, no
// summary category and no change label.
var ThreatFoxIOC = defineJoined(Kind{Name: "threatfox_ioc"},
	func(a *ThreatFoxIOCAttrs) []*string { return []*string{&a.Asset, &a.ID} })

// Asset types of a ThreatFoxIOC record.
const (
	ThreatFoxAssetIP       = "ip"
	ThreatFoxAssetHostname = "hostname"
)

// ThreatFoxIOCAttrs holds the asset (an address or a hostname) and its type, then ThreatFox's
// details of one indicator: its id, value, type (ip:port, domain or url), threat type code, printable
// malware name, confidence level, whether ThreatFox marks it as a compromised legitimate site,
// and the first-seen and last-seen dates as YYYY-MM-DD in UTC. LastSeen is empty when ThreatFox
// has none.
type ThreatFoxIOCAttrs struct {
	Asset         string `json:"asset"`
	AssetType     string `json:"asset_type"`
	ID            string `json:"id"`
	IOC           string `json:"ioc"`
	IOCType       string `json:"ioc_type"`
	ThreatType    string `json:"threat_type"`
	Malware       string `json:"malware"`
	Confidence    int    `json:"confidence_level"`
	IsCompromised bool   `json:"is_compromised"`
	FirstSeen     string `json:"first_seen"`
	LastSeen      string `json:"last_seen"`
}
