package main

import (
	"encoding/json"
	"fmt"
	"os"
	"sort"
	"strconv"
	"strings"

	"gopkg.in/yaml.v3"
)

const (
	bgpStateFile   = "/var/lib/floofctl/bgp-state.json"
	pathvectorFile = "/etc/pathvector.yml"
	bgpStateDir    = "/var/lib/floofctl"
)

type BGPConfig struct {
	Global    BGPGlobal           `json:"global"`
	Templates map[string]*BGPPeer `json:"templates"`
	Peers     map[string]*BGPPeer `json:"peers"`
}

type BGPGlobal struct {
	ASN                   int                 `json:"asn,omitempty" yaml:"asn,omitempty"`
	RouterID              string              `json:"router-id,omitempty" yaml:"router-id,omitempty"`
	Prefixes              []string            `json:"prefixes,omitempty" yaml:"prefixes,omitempty"`
	LocalCommunities      []string            `json:"local-communities,omitempty" yaml:"local-communities,omitempty"`
	OriginCommunities     []string            `json:"origin-communities,omitempty" yaml:"origin-communities,omitempty"`
	PrefixCommunities     map[string][]string `json:"prefix-communities,omitempty" yaml:"prefix-communities,omitempty"`
	Blocklist             []string            `json:"blocklist,omitempty" yaml:"blocklist,omitempty"`
	BlocklistURLs         []string            `json:"blocklist-urls,omitempty" yaml:"blocklist-urls,omitempty"`
	BlocklistFiles        []string            `json:"blocklist-files,omitempty" yaml:"blocklist-files,omitempty"`
	BogonASNs             []string            `json:"bogon-asns,omitempty" yaml:"bogon-asns,omitempty"`
	TransitASNs           []int               `json:"transit-asns,omitempty" yaml:"transit-asns,omitempty"`
	AuthorizedProviders   map[string][]int    `json:"authorized-providers,omitempty" yaml:"authorized-providers,omitempty"`
	RTRServer             string              `json:"rtr-server,omitempty" yaml:"rtr-server,omitempty"`
	IRRServer             string              `json:"irr-server,omitempty" yaml:"irr-server,omitempty"`
	IRRQueryTimeout       int                 `json:"irr-query-timeout,omitempty" yaml:"irr-query-timeout,omitempty"`
	BGPQArgs              string              `json:"bgpq-args,omitempty" yaml:"bgpq-args,omitempty"`
	PeeringDBAPIKey       string              `json:"peeringdb-api-key,omitempty" yaml:"peeringdb-api-key,omitempty"`
	PeeringDBURL          string              `json:"peeringdb-url,omitempty" yaml:"peeringdb-url,omitempty"`
	PeeringDBQueryTimeout int                 `json:"peeringdb-query-timeout,omitempty" yaml:"peeringdb-query-timeout,omitempty"`
	PeeringDBCache        *bool               `json:"peeringdb-cache,omitempty" yaml:"peeringdb-cache,omitempty"`
	AcceptDefault         *bool               `json:"accept-default,omitempty" yaml:"accept-default,omitempty"`
	DefaultRoute          *bool               `json:"default-route,omitempty" yaml:"default-route,omitempty"`
	MergePaths            *bool               `json:"merge-paths,omitempty" yaml:"merge-paths,omitempty"`
	KeepFiltered          *bool               `json:"keep-filtered,omitempty" yaml:"keep-filtered,omitempty"`
	RPKIEnable            *bool               `json:"rpki-enable,omitempty" yaml:"rpki-enable,omitempty"`
	BlackholeBogonASNs    *bool               `json:"blackhole-bogon-asns,omitempty" yaml:"blackhole-bogon-asns,omitempty"`
	NoAnnounce            *bool               `json:"no-announce,omitempty" yaml:"no-announce,omitempty"`
	NoAccept              *bool               `json:"no-accept,omitempty" yaml:"no-accept,omitempty"`
	Stun                  *bool               `json:"stun,omitempty" yaml:"stun,omitempty"`
	Source4               string              `json:"source4,omitempty" yaml:"source4,omitempty"`
	Source6               string              `json:"source6,omitempty" yaml:"source6,omitempty"`
	Confederation         int                 `json:"confederation,omitempty" yaml:"confederation,omitempty"`
	GlobalConfig          string              `json:"global-config,omitempty" yaml:"global-config,omitempty"`
	Bogons4               []string            `json:"bogons4,omitempty" yaml:"bogons4,omitempty"`
	Bogons6               []string            `json:"bogons6,omitempty" yaml:"bogons6,omitempty"`
	Kernel                *BGPKernel          `json:"kernel,omitempty" yaml:"kernel,omitempty"`
	MRT                   map[string]*BGPMRT  `json:"mrt,omitempty" yaml:"mrt,omitempty"`
	Optimizer             *BGPOptimizer       `json:"optimizer,omitempty" yaml:"optimizer,omitempty"`
	VRRP                  map[string]any      `json:"vrrp,omitempty" yaml:"vrrp,omitempty"`
	BFD                   map[string]any      `json:"bfd,omitempty" yaml:"bfd,omitempty"`
}

type BGPKernel struct {
	Learn           *bool             `json:"learn,omitempty" yaml:"learn,omitempty"`
	Export          *bool             `json:"export,omitempty" yaml:"export,omitempty"`
	Table           int               `json:"table,omitempty" yaml:"table,omitempty"`
	ScanTime        int               `json:"scan-time,omitempty" yaml:"scan-time,omitempty"`
	RejectConnected *bool             `json:"reject-connected,omitempty" yaml:"reject-connected,omitempty"`
	Accept4         []string          `json:"accept4,omitempty" yaml:"accept4,omitempty"`
	Accept6         []string          `json:"accept6,omitempty" yaml:"accept6,omitempty"`
	Reject4         []string          `json:"reject4,omitempty" yaml:"reject4,omitempty"`
	Reject6         []string          `json:"reject6,omitempty" yaml:"reject6,omitempty"`
	Statics         map[string]string `json:"statics,omitempty" yaml:"statics,omitempty"`
	SRDCommunities  []string          `json:"srd-communities,omitempty" yaml:"srd-communities,omitempty"`
}

type BGPMRT struct {
	File     string `json:"file,omitempty" yaml:"file,omitempty"`
	Interval int    `json:"interval,omitempty" yaml:"interval,omitempty"`
	Table    string `json:"table,omitempty" yaml:"table,omitempty"`
}

type BGPOptimizer struct {
	Targets             []string `json:"targets,omitempty" yaml:"targets,omitempty"`
	LatencyThreshold    int      `json:"latency-threshold,omitempty" yaml:"latency-threshold,omitempty"`
	PacketLossThreshold float64  `json:"packet-loss-threshold,omitempty" yaml:"packet-loss-threshold,omitempty"`
	Modifier            int      `json:"modifier,omitempty" yaml:"modifier,omitempty"`
	ProbeCount          int      `json:"probe-count,omitempty" yaml:"probe-count,omitempty"`
	ProbeTimeout        int      `json:"probe-timeout,omitempty" yaml:"probe-timeout,omitempty"`
	ProbeInterval       int      `json:"probe-interval,omitempty" yaml:"probe-interval,omitempty"`
	CacheSize           int      `json:"cache-size,omitempty" yaml:"cache-size,omitempty"`
	ProbeUDP            *bool    `json:"probe-udp,omitempty" yaml:"probe-udp,omitempty"`
	ExitOnCacheFull     *bool    `json:"exit-on-cache-full,omitempty" yaml:"exit-on-cache-full,omitempty"`
}

type BGPPeer struct {
	Template                   string              `json:"template,omitempty" yaml:"template,omitempty"`
	ASN                        int                 `json:"asn,omitempty" yaml:"asn,omitempty"`
	Neighbors                  []string            `json:"neighbors,omitempty" yaml:"neighbors,omitempty"`
	Description                string              `json:"description,omitempty" yaml:"description,omitempty"`
	Tags                       []string            `json:"tags,omitempty" yaml:"tags,omitempty"`
	Disabled                   *bool               `json:"disabled,omitempty" yaml:"disabled,omitempty"`
	Password                   string              `json:"password,omitempty" yaml:"password,omitempty"`
	Multihop                   *bool               `json:"multihop,omitempty" yaml:"multihop,omitempty"`
	Passive                    *bool               `json:"passive,omitempty" yaml:"passive,omitempty"`
	Direct                     *bool               `json:"direct,omitempty" yaml:"direct,omitempty"`
	Listen4                    string              `json:"listen4,omitempty" yaml:"listen4,omitempty"`
	Listen6                    string              `json:"listen6,omitempty" yaml:"listen6,omitempty"`
	LocalPort                  int                 `json:"local-port,omitempty" yaml:"local-port,omitempty"`
	NeighborPort               int                 `json:"neighbor-port,omitempty" yaml:"neighbor-port,omitempty"`
	BFD                        *bool               `json:"bfd,omitempty" yaml:"bfd,omitempty"`
	LocalPref                  int                 `json:"local-pref,omitempty" yaml:"local-pref,omitempty"`
	LocalPref4                 int                 `json:"local-pref4,omitempty" yaml:"local-pref4,omitempty"`
	LocalPref6                 int                 `json:"local-pref6,omitempty" yaml:"local-pref6,omitempty"`
	DefaultLocalPref           int                 `json:"default-local-pref,omitempty" yaml:"default-local-pref,omitempty"`
	AllowLocalAS               *bool               `json:"allow-local-as,omitempty" yaml:"allow-local-as,omitempty"`
	RemovePrivateASNs          *bool               `json:"remove-private-asns,omitempty" yaml:"remove-private-asns,omitempty"`
	PreferOlderRoutes          *bool               `json:"prefer-older-routes,omitempty" yaml:"prefer-older-routes,omitempty"`
	AnnounceDefault            *bool               `json:"announce-default,omitempty" yaml:"announce-default,omitempty"`
	AnnounceOriginated         *bool               `json:"announce-originated,omitempty" yaml:"announce-originated,omitempty"`
	AnnounceAll                *bool               `json:"announce-all,omitempty" yaml:"announce-all,omitempty"`
	NextHopSelf                *bool               `json:"next-hop-self,omitempty" yaml:"next-hop-self,omitempty"`
	NextHopSelfEBGP            *bool               `json:"next-hop-self-ebgp,omitempty" yaml:"next-hop-self-ebgp,omitempty"`
	NextHopSelfIBGP            *bool               `json:"next-hop-self-ibgp,omitempty" yaml:"next-hop-self-ibgp,omitempty"`
	Prepends                   int                 `json:"prepends,omitempty" yaml:"prepends,omitempty"`
	PrependPath                []int               `json:"prepend-path,omitempty" yaml:"prepend-path,omitempty"`
	ClearPath                  *bool               `json:"clear-path,omitempty" yaml:"clear-path,omitempty"`
	TransitLock                []string            `json:"transit-lock,omitempty" yaml:"transit-lock,omitempty"`
	ASPrefs                    map[int]int         `json:"as-prefs,omitempty" yaml:"as-prefs,omitempty"`
	ImportNextHop              string              `json:"import-next-hop,omitempty" yaml:"import-next-hop,omitempty"`
	ExportNextHop              string              `json:"export-next-hop,omitempty" yaml:"export-next-hop,omitempty"`
	SetLocalPref               *bool               `json:"set-local-pref,omitempty" yaml:"set-local-pref,omitempty"`
	AddOnImport                []string            `json:"add-on-import,omitempty" yaml:"add-on-import,omitempty"`
	AddOnExport                []string            `json:"add-on-export,omitempty" yaml:"add-on-export,omitempty"`
	Announce                   []string            `json:"announce,omitempty" yaml:"announce,omitempty"`
	RemoveCommunities          []string            `json:"remove-communities,omitempty" yaml:"remove-communities,omitempty"`
	RemoveAllCommunities       int                 `json:"remove-all-communities,omitempty" yaml:"remove-all-communities,omitempty"`
	PrefixCommunities          map[string][]string `json:"prefix-communities,omitempty" yaml:"prefix-communities,omitempty"`
	InterpretCommunities       *bool               `json:"interpret-communities,omitempty" yaml:"interpret-communities,omitempty"`
	AllowBlackholeCommunity    *bool               `json:"allow-blackhole-community,omitempty" yaml:"allow-blackhole-community,omitempty"`
	BlackholeIn                *bool               `json:"blackhole-in,omitempty" yaml:"blackhole-in,omitempty"`
	BlackholeOut               *bool               `json:"blackhole-out,omitempty" yaml:"blackhole-out,omitempty"`
	CommunityPrefs             map[string]int      `json:"community-prefs,omitempty" yaml:"community-prefs,omitempty"`
	FilterRPKI                 *bool               `json:"filter-rpki,omitempty" yaml:"filter-rpki,omitempty"`
	FilterIRR                  *bool               `json:"filter-irr,omitempty" yaml:"filter-irr,omitempty"`
	FilterBogonRoutes          *bool               `json:"filter-bogon-routes,omitempty" yaml:"filter-bogon-routes,omitempty"`
	FilterBogonASNs            *bool               `json:"filter-bogon-asns,omitempty" yaml:"filter-bogon-asns,omitempty"`
	FilterTransitASNs          *bool               `json:"filter-transit-asns,omitempty" yaml:"filter-transit-asns,omitempty"`
	FilterASSet                *bool               `json:"filter-as-set,omitempty" yaml:"filter-as-set,omitempty"`
	FilterBlocklist            *bool               `json:"filter-blocklist,omitempty" yaml:"filter-blocklist,omitempty"`
	FilterPrefixLength         *bool               `json:"filter-prefix-length,omitempty" yaml:"filter-prefix-length,omitempty"`
	FilterMaxPrefix            *bool               `json:"filter-max-prefix,omitempty" yaml:"filter-max-prefix,omitempty"`
	FilterNeverViaRouteServers *bool               `json:"filter-never-via-route-servers,omitempty" yaml:"filter-never-via-route-servers,omitempty"`
	FilterASPA                 *bool               `json:"filter-aspa,omitempty" yaml:"filter-aspa,omitempty"`
	StrictRPKI                 *bool               `json:"strict-rpki,omitempty" yaml:"strict-rpki,omitempty"`
	IRRAcceptChildPrefixes     *bool               `json:"irr-accept-child-prefixes,omitempty" yaml:"irr-accept-child-prefixes,omitempty"`
	DontAnnounce               []string            `json:"dont-announce,omitempty" yaml:"dont-announce,omitempty"`
	OnlyAnnounce               []string            `json:"only-announce,omitempty" yaml:"only-announce,omitempty"`
	Prefixes                   []string            `json:"prefixes,omitempty" yaml:"prefixes,omitempty"`
	ASSet                      string              `json:"as-set,omitempty" yaml:"as-set,omitempty"`
	ASSetMembers               []int               `json:"as-set-members,omitempty" yaml:"as-set-members,omitempty"`
	DontReceive                []string            `json:"dont-receive,omitempty" yaml:"-"`
	OnlyReceive                []string            `json:"only-receive,omitempty" yaml:"-"`
	ImportLimit4               int                 `json:"import-limit4,omitempty" yaml:"import-limit4,omitempty"`
	ImportLimit6               int                 `json:"import-limit6,omitempty" yaml:"import-limit6,omitempty"`
	ImportLimitViolation       string              `json:"import-limit-violation,omitempty" yaml:"import-limit-violation,omitempty"`
	ReceiveLimit4              int                 `json:"receive-limit4,omitempty" yaml:"receive-limit4,omitempty"`
	ReceiveLimit6              int                 `json:"receive-limit6,omitempty" yaml:"receive-limit6,omitempty"`
	ReceiveLimitViolation      string              `json:"receive-limit-violation,omitempty" yaml:"receive-limit-violation,omitempty"`
	ExportLimit4               int                 `json:"export-limit4,omitempty" yaml:"export-limit4,omitempty"`
	ExportLimit6               int                 `json:"export-limit6,omitempty" yaml:"export-limit6,omitempty"`
	ExportLimitViolation       string              `json:"export-limit-violation,omitempty" yaml:"export-limit-violation,omitempty"`
	AutoImportLimits           *bool               `json:"auto-import-limits,omitempty" yaml:"auto-import-limits,omitempty"`
	AutoASSet                  *bool               `json:"auto-as-set,omitempty" yaml:"auto-as-set,omitempty"`
	AutoASSetMembers           *bool               `json:"auto-as-set-members,omitempty" yaml:"auto-as-set-members,omitempty"`
	EnforceFirstAS             *bool               `json:"enforce-first-as,omitempty" yaml:"enforce-first-as,omitempty"`
	EnforcePeerNexthop         *bool               `json:"enforce-peer-nexthop,omitempty" yaml:"enforce-peer-nexthop,omitempty"`
	ForcePeerNexthop           *bool               `json:"force-peer-nexthop,omitempty" yaml:"force-peer-nexthop,omitempty"`
	TTLSecurity                *bool               `json:"ttl-security,omitempty" yaml:"ttl-security,omitempty"`
	RRClient                   *bool               `json:"rr-client,omitempty" yaml:"rr-client,omitempty"`
	RSClient                   *bool               `json:"rs-client,omitempty" yaml:"rs-client,omitempty"`
	ConfederationMember        *bool               `json:"confederation-member,omitempty" yaml:"confederation-member,omitempty"`
	Role                       string              `json:"role,omitempty" yaml:"role,omitempty"`
	RequireRoles               *bool               `json:"require-roles,omitempty" yaml:"require-roles,omitempty"`
	AddPathTX                  *bool               `json:"add-path-tx,omitempty" yaml:"add-path-tx,omitempty"`
	AddPathRX                  *bool               `json:"add-path-rx,omitempty" yaml:"add-path-rx,omitempty"`
	HonorGracefulShutdown      *bool               `json:"honor-graceful-shutdown,omitempty" yaml:"honor-graceful-shutdown,omitempty"`
	MPUnicast46                *bool               `json:"mp-unicast-46,omitempty" yaml:"mp-unicast-46,omitempty"`
	AdvertiseHostname          *bool               `json:"advertise-hostname,omitempty" yaml:"advertise-hostname,omitempty"`
	DisableAfterError          *bool               `json:"disable-after-error,omitempty" yaml:"disable-after-error,omitempty"`
	SessionGlobal              string              `json:"session-global,omitempty" yaml:"session-global,omitempty"`
	PreImportFilter            string              `json:"pre-import-filter,omitempty" yaml:"pre-import-filter,omitempty"`
	PostImportFilter           string              `json:"post-import-filter,omitempty" yaml:"post-import-filter,omitempty"`
	PreImportAccept            string              `json:"pre-import-accept,omitempty" yaml:"pre-import-accept,omitempty"`
	PreExport                  string              `json:"pre-export,omitempty" yaml:"pre-export,omitempty"`
	PreExportFinal             string              `json:"pre-export-final,omitempty" yaml:"pre-export-final,omitempty"`
}

var bgpConfig *BGPConfig

func initBGPConfig() {
	bgpConfig = &BGPConfig{
		Global:    BGPGlobal{},
		Templates: make(map[string]*BGPPeer),
		Peers:     make(map[string]*BGPPeer),
	}
}

func loadBGPState() error {
	if bgpConfig == nil {
		initBGPConfig()
	}

	if _, err := os.Stat(pathvectorFile); err == nil {
		return parsePathvectorYAML()
	}

	if _, err := os.Stat(bgpStateFile); err == nil {
		data, err := os.ReadFile(bgpStateFile)
		if err != nil {
			return err
		}
		return json.Unmarshal(data, bgpConfig)
	}

	return nil
}

func saveBGPState() error {
	if bgpConfig == nil {
		return nil
	}

	if err := os.MkdirAll(bgpStateDir, 0755); err != nil {
		return err
	}

	data, err := json.MarshalIndent(bgpConfig, "", "  ")
	if err != nil {
		return err
	}

	return os.WriteFile(bgpStateFile, data, 0644)
}

func parsePathvectorYAML() error {
	if bgpConfig == nil {
		initBGPConfig()
	}

	data, err := os.ReadFile(pathvectorFile)
	if err != nil {
		return err
	}

	var rawConfig map[string]any
	if err := yaml.Unmarshal(data, &rawConfig); err != nil {
		return err
	}

	parseGlobalFromYAML(rawConfig)
	parseTemplatesFromYAML(rawConfig)
	parsePeersFromYAML(rawConfig)

	return nil
}

func parseGlobalFromYAML(raw map[string]any) {
	if v, ok := raw["asn"].(int); ok {
		bgpConfig.Global.ASN = v
	}
	if v, ok := raw["router-id"].(string); ok {
		bgpConfig.Global.RouterID = v
	}
	if v, ok := raw["prefixes"].([]any); ok {
		bgpConfig.Global.Prefixes = toStringSlice(v)
	}
	if v, ok := raw["local-communities"].([]any); ok {
		bgpConfig.Global.LocalCommunities = toStringSlice(v)
	}
	if v, ok := raw["origin-communities"].([]any); ok {
		bgpConfig.Global.OriginCommunities = toStringSlice(v)
	}
	if v, ok := raw["blocklist"].([]any); ok {
		bgpConfig.Global.Blocklist = toStringSlice(v)
	}
	if v, ok := raw["blocklist-urls"].([]any); ok {
		bgpConfig.Global.BlocklistURLs = toStringSlice(v)
	}
	if v, ok := raw["blocklist-files"].([]any); ok {
		bgpConfig.Global.BlocklistFiles = toStringSlice(v)
	}
	if v, ok := raw["bogon-asns"].([]any); ok {
		bgpConfig.Global.BogonASNs = toStringSlice(v)
	}
	if v, ok := raw["transit-asns"].([]any); ok {
		bgpConfig.Global.TransitASNs = toIntSlice(v)
	}
	if v, ok := raw["rtr-server"].(string); ok {
		bgpConfig.Global.RTRServer = v
	}
	if v, ok := raw["irr-server"].(string); ok {
		bgpConfig.Global.IRRServer = v
	}
	if v, ok := raw["irr-query-timeout"].(int); ok {
		bgpConfig.Global.IRRQueryTimeout = v
	}
	if v, ok := raw["bgpq-args"].(string); ok {
		bgpConfig.Global.BGPQArgs = v
	}
	if v, ok := raw["peeringdb-api-key"].(string); ok {
		bgpConfig.Global.PeeringDBAPIKey = v
	}
	if v, ok := raw["peeringdb-url"].(string); ok {
		bgpConfig.Global.PeeringDBURL = v
	}
	if v, ok := raw["peeringdb-query-timeout"].(int); ok {
		bgpConfig.Global.PeeringDBQueryTimeout = v
	}
	if v, ok := raw["peeringdb-cache"].(bool); ok {
		bgpConfig.Global.PeeringDBCache = &v
	}
	if v, ok := raw["accept-default"].(bool); ok {
		bgpConfig.Global.AcceptDefault = &v
	}
	if v, ok := raw["default-route"].(bool); ok {
		bgpConfig.Global.DefaultRoute = &v
	}
	if v, ok := raw["merge-paths"].(bool); ok {
		bgpConfig.Global.MergePaths = &v
	}
	if v, ok := raw["keep-filtered"].(bool); ok {
		bgpConfig.Global.KeepFiltered = &v
	}
	if v, ok := raw["rpki-enable"].(bool); ok {
		bgpConfig.Global.RPKIEnable = &v
	}
	if v, ok := raw["blackhole-bogon-asns"].(bool); ok {
		bgpConfig.Global.BlackholeBogonASNs = &v
	}
	if v, ok := raw["no-announce"].(bool); ok {
		bgpConfig.Global.NoAnnounce = &v
	}
	if v, ok := raw["no-accept"].(bool); ok {
		bgpConfig.Global.NoAccept = &v
	}
	if v, ok := raw["stun"].(bool); ok {
		bgpConfig.Global.Stun = &v
	}
	if v, ok := raw["source4"].(string); ok {
		bgpConfig.Global.Source4 = v
	}
	if v, ok := raw["source6"].(string); ok {
		bgpConfig.Global.Source6 = v
	}
	if v, ok := raw["confederation"].(int); ok {
		bgpConfig.Global.Confederation = v
	}
	if v, ok := raw["global-config"].(string); ok {
		bgpConfig.Global.GlobalConfig = v
	}
	if v, ok := raw["bogons4"].([]any); ok {
		bgpConfig.Global.Bogons4 = toStringSlice(v)
	}
	if v, ok := raw["bogons6"].([]any); ok {
		bgpConfig.Global.Bogons6 = toStringSlice(v)
	}

	if kernel, ok := raw["kernel"].(map[string]any); ok {
		bgpConfig.Global.Kernel = parseKernelFromYAML(kernel)
	}

	if optimizer, ok := raw["optimizer"].(map[string]any); ok {
		bgpConfig.Global.Optimizer = parseOptimizerFromYAML(optimizer)
	}
}

func parseKernelFromYAML(raw map[string]any) *BGPKernel {
	k := &BGPKernel{}
	if v, ok := raw["learn"].(bool); ok {
		k.Learn = &v
	}
	if v, ok := raw["export"].(bool); ok {
		k.Export = &v
	}
	if v, ok := raw["table"].(int); ok {
		k.Table = v
	}
	if v, ok := raw["scan-time"].(int); ok {
		k.ScanTime = v
	}
	if v, ok := raw["reject-connected"].(bool); ok {
		k.RejectConnected = &v
	}
	if v, ok := raw["accept4"].([]any); ok {
		k.Accept4 = toStringSlice(v)
	}
	if v, ok := raw["accept6"].([]any); ok {
		k.Accept6 = toStringSlice(v)
	}
	if v, ok := raw["reject4"].([]any); ok {
		k.Reject4 = toStringSlice(v)
	}
	if v, ok := raw["reject6"].([]any); ok {
		k.Reject6 = toStringSlice(v)
	}
	if v, ok := raw["statics"].(map[string]any); ok {
		k.Statics = make(map[string]string)
		for key, val := range v {
			if s, ok := val.(string); ok {
				k.Statics[key] = s
			}
		}
	}
	if v, ok := raw["srd-communities"].([]any); ok {
		k.SRDCommunities = toStringSlice(v)
	}
	return k
}

func parseOptimizerFromYAML(raw map[string]any) *BGPOptimizer {
	o := &BGPOptimizer{}
	if v, ok := raw["targets"].([]any); ok {
		o.Targets = toStringSlice(v)
	}
	if v, ok := raw["latency-threshold"].(int); ok {
		o.LatencyThreshold = v
	}
	if v, ok := raw["packet-loss-threshold"].(float64); ok {
		o.PacketLossThreshold = v
	}
	if v, ok := raw["modifier"].(int); ok {
		o.Modifier = v
	}
	if v, ok := raw["probe-count"].(int); ok {
		o.ProbeCount = v
	}
	if v, ok := raw["probe-timeout"].(int); ok {
		o.ProbeTimeout = v
	}
	if v, ok := raw["probe-interval"].(int); ok {
		o.ProbeInterval = v
	}
	if v, ok := raw["cache-size"].(int); ok {
		o.CacheSize = v
	}
	if v, ok := raw["probe-udp"].(bool); ok {
		o.ProbeUDP = &v
	}
	if v, ok := raw["exit-on-cache-full"].(bool); ok {
		o.ExitOnCacheFull = &v
	}
	return o
}

func parseTemplatesFromYAML(raw map[string]any) {
	templates, ok := raw["templates"].(map[string]any)
	if !ok {
		return
	}
	for name, data := range templates {
		if peerData, ok := data.(map[string]any); ok {
			bgpConfig.Templates[name] = parsePeerFromYAML(peerData)
		}
	}
}

func parsePeersFromYAML(raw map[string]any) {
	peers, ok := raw["peers"].(map[string]any)
	if !ok {
		return
	}
	for name, data := range peers {
		if peerData, ok := data.(map[string]any); ok {
			bgpConfig.Peers[name] = parsePeerFromYAML(peerData)
		}
	}
}

func parsePeerFromYAML(raw map[string]any) *BGPPeer {
	p := &BGPPeer{}

	if v, ok := raw["template"].(string); ok {
		p.Template = v
	}
	if v, ok := raw["asn"].(int); ok {
		p.ASN = v
	}
	if v, ok := raw["neighbors"].([]any); ok {
		p.Neighbors = toStringSlice(v)
	}
	if v, ok := raw["description"].(string); ok {
		p.Description = v
	}
	if v, ok := raw["tags"].([]any); ok {
		p.Tags = toStringSlice(v)
	}
	if v, ok := raw["disabled"].(bool); ok {
		p.Disabled = &v
	}
	if v, ok := raw["password"].(string); ok {
		p.Password = v
	}
	if v, ok := raw["multihop"].(bool); ok {
		p.Multihop = &v
	}
	if v, ok := raw["passive"].(bool); ok {
		p.Passive = &v
	}
	if v, ok := raw["direct"].(bool); ok {
		p.Direct = &v
	}
	if v, ok := raw["listen4"].(string); ok {
		p.Listen4 = v
	}
	if v, ok := raw["listen6"].(string); ok {
		p.Listen6 = v
	}
	if v, ok := raw["local-port"].(int); ok {
		p.LocalPort = v
	}
	if v, ok := raw["neighbor-port"].(int); ok {
		p.NeighborPort = v
	}
	if v, ok := raw["bfd"].(bool); ok {
		p.BFD = &v
	}
	if v, ok := raw["local-pref"].(int); ok {
		p.LocalPref = v
	}
	if v, ok := raw["local-pref4"].(int); ok {
		p.LocalPref4 = v
	}
	if v, ok := raw["local-pref6"].(int); ok {
		p.LocalPref6 = v
	}
	if v, ok := raw["default-local-pref"].(int); ok {
		p.DefaultLocalPref = v
	}
	if v, ok := raw["allow-local-as"].(bool); ok {
		p.AllowLocalAS = &v
	}
	if v, ok := raw["remove-private-asns"].(bool); ok {
		p.RemovePrivateASNs = &v
	}
	if v, ok := raw["prefer-older-routes"].(bool); ok {
		p.PreferOlderRoutes = &v
	}
	if v, ok := raw["announce-default"].(bool); ok {
		p.AnnounceDefault = &v
	}
	if v, ok := raw["announce-originated"].(bool); ok {
		p.AnnounceOriginated = &v
	}
	if v, ok := raw["announce-all"].(bool); ok {
		p.AnnounceAll = &v
	}
	if v, ok := raw["next-hop-self"].(bool); ok {
		p.NextHopSelf = &v
	}
	if v, ok := raw["next-hop-self-ebgp"].(bool); ok {
		p.NextHopSelfEBGP = &v
	}
	if v, ok := raw["next-hop-self-ibgp"].(bool); ok {
		p.NextHopSelfIBGP = &v
	}
	if v, ok := raw["prepends"].(int); ok {
		p.Prepends = v
	}
	if v, ok := raw["prepend-path"].([]any); ok {
		p.PrependPath = toIntSlice(v)
	}
	if v, ok := raw["clear-path"].(bool); ok {
		p.ClearPath = &v
	}
	if v, ok := raw["transit-lock"].([]any); ok {
		p.TransitLock = toStringSlice(v)
	}
	if v, ok := raw["import-next-hop"].(string); ok {
		p.ImportNextHop = v
	}
	if v, ok := raw["export-next-hop"].(string); ok {
		p.ExportNextHop = v
	}
	if v, ok := raw["set-local-pref"].(bool); ok {
		p.SetLocalPref = &v
	}
	if v, ok := raw["add-on-import"].([]any); ok {
		p.AddOnImport = toStringSlice(v)
	}
	if v, ok := raw["add-on-export"].([]any); ok {
		p.AddOnExport = toStringSlice(v)
	}
	if v, ok := raw["announce"].([]any); ok {
		p.Announce = toStringSlice(v)
	}
	if v, ok := raw["remove-communities"].([]any); ok {
		p.RemoveCommunities = toStringSlice(v)
	}
	if v, ok := raw["remove-all-communities"].(int); ok {
		p.RemoveAllCommunities = v
	}
	if v, ok := raw["interpret-communities"].(bool); ok {
		p.InterpretCommunities = &v
	}
	if v, ok := raw["allow-blackhole-community"].(bool); ok {
		p.AllowBlackholeCommunity = &v
	}
	if v, ok := raw["blackhole-in"].(bool); ok {
		p.BlackholeIn = &v
	}
	if v, ok := raw["blackhole-out"].(bool); ok {
		p.BlackholeOut = &v
	}
	if v, ok := raw["filter-rpki"].(bool); ok {
		p.FilterRPKI = &v
	}
	if v, ok := raw["filter-irr"].(bool); ok {
		p.FilterIRR = &v
	}
	if v, ok := raw["filter-bogon-routes"].(bool); ok {
		p.FilterBogonRoutes = &v
	}
	if v, ok := raw["filter-bogon-asns"].(bool); ok {
		p.FilterBogonASNs = &v
	}
	if v, ok := raw["filter-transit-asns"].(bool); ok {
		p.FilterTransitASNs = &v
	}
	if v, ok := raw["filter-as-set"].(bool); ok {
		p.FilterASSet = &v
	}
	if v, ok := raw["filter-blocklist"].(bool); ok {
		p.FilterBlocklist = &v
	}
	if v, ok := raw["filter-prefix-length"].(bool); ok {
		p.FilterPrefixLength = &v
	}
	if v, ok := raw["filter-max-prefix"].(bool); ok {
		p.FilterMaxPrefix = &v
	}
	if v, ok := raw["filter-never-via-route-servers"].(bool); ok {
		p.FilterNeverViaRouteServers = &v
	}
	if v, ok := raw["filter-aspa"].(bool); ok {
		p.FilterASPA = &v
	}
	if v, ok := raw["strict-rpki"].(bool); ok {
		p.StrictRPKI = &v
	}
	if v, ok := raw["irr-accept-child-prefixes"].(bool); ok {
		p.IRRAcceptChildPrefixes = &v
	}
	if v, ok := raw["dont-announce"].([]any); ok {
		p.DontAnnounce = toStringSlice(v)
	}
	if v, ok := raw["only-announce"].([]any); ok {
		p.OnlyAnnounce = toStringSlice(v)
	}
	if v, ok := raw["prefixes"].([]any); ok {
		p.Prefixes = toStringSlice(v)
	}
	if v, ok := raw["as-set"].(string); ok {
		p.ASSet = v
	}
	if v, ok := raw["as-set-members"].([]any); ok {
		p.ASSetMembers = toIntSlice(v)
	}
	if v, ok := raw["import-limit4"].(int); ok {
		p.ImportLimit4 = v
	}
	if v, ok := raw["import-limit6"].(int); ok {
		p.ImportLimit6 = v
	}
	if v, ok := raw["import-limit-violation"].(string); ok {
		p.ImportLimitViolation = v
	}
	if v, ok := raw["receive-limit4"].(int); ok {
		p.ReceiveLimit4 = v
	}
	if v, ok := raw["receive-limit6"].(int); ok {
		p.ReceiveLimit6 = v
	}
	if v, ok := raw["receive-limit-violation"].(string); ok {
		p.ReceiveLimitViolation = v
	}
	if v, ok := raw["export-limit4"].(int); ok {
		p.ExportLimit4 = v
	}
	if v, ok := raw["export-limit6"].(int); ok {
		p.ExportLimit6 = v
	}
	if v, ok := raw["export-limit-violation"].(string); ok {
		p.ExportLimitViolation = v
	}
	if v, ok := raw["auto-import-limits"].(bool); ok {
		p.AutoImportLimits = &v
	}
	if v, ok := raw["auto-as-set"].(bool); ok {
		p.AutoASSet = &v
	}
	if v, ok := raw["auto-as-set-members"].(bool); ok {
		p.AutoASSetMembers = &v
	}
	if v, ok := raw["enforce-first-as"].(bool); ok {
		p.EnforceFirstAS = &v
	}
	if v, ok := raw["enforce-peer-nexthop"].(bool); ok {
		p.EnforcePeerNexthop = &v
	}
	if v, ok := raw["force-peer-nexthop"].(bool); ok {
		p.ForcePeerNexthop = &v
	}
	if v, ok := raw["ttl-security"].(bool); ok {
		p.TTLSecurity = &v
	}
	if v, ok := raw["rr-client"].(bool); ok {
		p.RRClient = &v
	}
	if v, ok := raw["rs-client"].(bool); ok {
		p.RSClient = &v
	}
	if v, ok := raw["confederation-member"].(bool); ok {
		p.ConfederationMember = &v
	}
	if v, ok := raw["role"].(string); ok {
		p.Role = v
	}
	if v, ok := raw["require-roles"].(bool); ok {
		p.RequireRoles = &v
	}
	if v, ok := raw["add-path-tx"].(bool); ok {
		p.AddPathTX = &v
	}
	if v, ok := raw["add-path-rx"].(bool); ok {
		p.AddPathRX = &v
	}
	if v, ok := raw["honor-graceful-shutdown"].(bool); ok {
		p.HonorGracefulShutdown = &v
	}
	if v, ok := raw["mp-unicast-46"].(bool); ok {
		p.MPUnicast46 = &v
	}
	if v, ok := raw["advertise-hostname"].(bool); ok {
		p.AdvertiseHostname = &v
	}
	if v, ok := raw["disable-after-error"].(bool); ok {
		p.DisableAfterError = &v
	}
	if v, ok := raw["session-global"].(string); ok {
		p.SessionGlobal = v
	}
	if v, ok := raw["pre-import-filter"].(string); ok {
		p.PreImportFilter = v
	}
	if v, ok := raw["post-import-filter"].(string); ok {
		p.PostImportFilter = v
	}
	if v, ok := raw["pre-import-accept"].(string); ok {
		p.PreImportAccept = v
	}
	if v, ok := raw["pre-export"].(string); ok {
		p.PreExport = v
	}
	if v, ok := raw["pre-export-final"].(string); ok {
		p.PreExportFinal = v
	}

	return p
}

func toStringSlice(v []any) []string {
	result := make([]string, 0, len(v))
	for _, item := range v {
		switch val := item.(type) {
		case string:
			result = append(result, val)
		case int:
			result = append(result, strconv.Itoa(val))
		case float64:
			result = append(result, strconv.FormatFloat(val, 'f', -1, 64))
		}
	}
	return result
}

func toIntSlice(v []any) []int {
	result := make([]int, 0, len(v))
	for _, item := range v {
		switch val := item.(type) {
		case int:
			result = append(result, val)
		case float64:
			result = append(result, int(val))
		case string:
			if i, err := strconv.Atoi(val); err == nil {
				result = append(result, i)
			}
		}
	}
	return result
}

func generatePathvectorYAML() (string, error) {
	if bgpConfig == nil {
		return "", fmt.Errorf("BGP config not initialized")
	}

	var sb strings.Builder

	g := bgpConfig.Global
	if g.ASN > 0 {
		sb.WriteString(fmt.Sprintf("asn: %d\n", g.ASN))
	}
	if g.RouterID != "" {
		sb.WriteString(fmt.Sprintf("router-id: %s\n", g.RouterID))
	}
	if g.BGPQArgs != "" {
		sb.WriteString(fmt.Sprintf("bgpq-args: %q\n", g.BGPQArgs))
	}
	if g.DefaultRoute != nil {
		sb.WriteString(fmt.Sprintf("default-route: %v\n", *g.DefaultRoute))
	}
	if g.AcceptDefault != nil {
		sb.WriteString(fmt.Sprintf("accept-default: %v\n", *g.AcceptDefault))
	}
	if g.IRRQueryTimeout > 0 {
		sb.WriteString(fmt.Sprintf("irr-query-timeout: %d\n", g.IRRQueryTimeout))
	}
	if g.IRRServer != "" {
		sb.WriteString(fmt.Sprintf("irr-server: %q\n", g.IRRServer))
	}
	if g.MergePaths != nil {
		sb.WriteString(fmt.Sprintf("merge-paths: %v\n", *g.MergePaths))
	}
	if g.PeeringDBAPIKey != "" {
		sb.WriteString(fmt.Sprintf("peeringdb-api-key: %q\n", g.PeeringDBAPIKey))
	}
	if g.PeeringDBQueryTimeout > 0 {
		sb.WriteString(fmt.Sprintf("peeringdb-query-timeout: %d\n", g.PeeringDBQueryTimeout))
	}
	if g.PeeringDBURL != "" {
		sb.WriteString(fmt.Sprintf("peeringdb-url: %q\n", g.PeeringDBURL))
	}
	if g.PeeringDBCache != nil {
		sb.WriteString(fmt.Sprintf("peeringdb-cache: %v\n", *g.PeeringDBCache))
	}
	if g.RTRServer != "" {
		sb.WriteString(fmt.Sprintf("rtr-server: %q\n", g.RTRServer))
	}
	if g.KeepFiltered != nil {
		sb.WriteString(fmt.Sprintf("keep-filtered: %v\n", *g.KeepFiltered))
	}
	if g.RPKIEnable != nil {
		sb.WriteString(fmt.Sprintf("rpki-enable: %v\n", *g.RPKIEnable))
	}
	if g.BlackholeBogonASNs != nil {
		sb.WriteString(fmt.Sprintf("blackhole-bogon-asns: %v\n", *g.BlackholeBogonASNs))
	}
	if g.NoAnnounce != nil {
		sb.WriteString(fmt.Sprintf("no-announce: %v\n", *g.NoAnnounce))
	}
	if g.NoAccept != nil {
		sb.WriteString(fmt.Sprintf("no-accept: %v\n", *g.NoAccept))
	}
	if g.Stun != nil {
		sb.WriteString(fmt.Sprintf("stun: %v\n", *g.Stun))
	}
	if g.Source4 != "" {
		sb.WriteString(fmt.Sprintf("source4: %q\n", g.Source4))
	}
	if g.Source6 != "" {
		sb.WriteString(fmt.Sprintf("source6: %q\n", g.Source6))
	}
	if g.Confederation > 0 {
		sb.WriteString(fmt.Sprintf("confederation: %d\n", g.Confederation))
	}

	if len(g.LocalCommunities) > 0 {
		sb.WriteString("local-communities:\n")
		for _, c := range g.LocalCommunities {
			sb.WriteString(fmt.Sprintf("  - %s\n", c))
		}
	}
	if len(g.OriginCommunities) > 0 {
		sb.WriteString("origin-communities:\n")
		for _, c := range g.OriginCommunities {
			sb.WriteString(fmt.Sprintf("  - %s\n", c))
		}
	}
	if len(g.PrefixCommunities) > 0 {
		sb.WriteString("prefix-communities:\n")
		for prefix, communities := range g.PrefixCommunities {
			sb.WriteString(fmt.Sprintf("  %q:\n", prefix))
			for _, comm := range communities {
				sb.WriteString(fmt.Sprintf("    - %q\n", comm))
			}
		}
	}
	if len(g.Prefixes) > 0 {
		sb.WriteString("prefixes:\n")
		for _, p := range g.Prefixes {
			sb.WriteString(fmt.Sprintf("  - %q\n", p))
		}
	}
	if len(g.Blocklist) > 0 {
		sb.WriteString("blocklist:\n")
		for _, b := range g.Blocklist {
			sb.WriteString(fmt.Sprintf("  - %q\n", b))
		}
	}
	if len(g.BlocklistURLs) > 0 {
		sb.WriteString("blocklist-urls:\n")
		for _, b := range g.BlocklistURLs {
			sb.WriteString(fmt.Sprintf("  - %q\n", b))
		}
	}
	if len(g.BlocklistFiles) > 0 {
		sb.WriteString("blocklist-files:\n")
		for _, b := range g.BlocklistFiles {
			sb.WriteString(fmt.Sprintf("  - %q\n", b))
		}
	}
	if len(g.BogonASNs) > 0 {
		sb.WriteString("bogon-asns:\n")
		for _, b := range g.BogonASNs {
			sb.WriteString(fmt.Sprintf("  - %q\n", b))
		}
	}
	if len(g.TransitASNs) > 0 {
		sb.WriteString("transit-asns:\n")
		for _, t := range g.TransitASNs {
			sb.WriteString(fmt.Sprintf("  - %d\n", t))
		}
	}
	if len(g.AuthorizedProviders) > 0 {
		sb.WriteString("authorized-providers:\n")
		for prefix, asns := range g.AuthorizedProviders {
			sb.WriteString(fmt.Sprintf("  %q:\n", prefix))
			for _, asn := range asns {
				sb.WriteString(fmt.Sprintf("    - %d\n", asn))
			}
		}
	}
	if len(g.Bogons4) > 0 {
		sb.WriteString("bogons4:\n")
		for _, b := range g.Bogons4 {
			sb.WriteString(fmt.Sprintf("  - %q\n", b))
		}
	}
	if len(g.Bogons6) > 0 {
		sb.WriteString("bogons6:\n")
		for _, b := range g.Bogons6 {
			sb.WriteString(fmt.Sprintf("  - %q\n", b))
		}
	}

	if g.GlobalConfig != "" {
		sb.WriteString("global-config: |\n")
		lines := strings.Split(g.GlobalConfig, "\n")
		for _, line := range lines {
			sb.WriteString(fmt.Sprintf("  %s\n", line))
		}
	}

	if g.Kernel != nil {
		sb.WriteString("\nkernel:\n")
		if g.Kernel.Learn != nil {
			sb.WriteString(fmt.Sprintf("  learn: %v\n", *g.Kernel.Learn))
		}
		if g.Kernel.Export != nil {
			sb.WriteString(fmt.Sprintf("  export: %v\n", *g.Kernel.Export))
		}
		if g.Kernel.Table > 0 {
			sb.WriteString(fmt.Sprintf("  table: %d\n", g.Kernel.Table))
		}
		if g.Kernel.ScanTime > 0 {
			sb.WriteString(fmt.Sprintf("  scan-time: %d\n", g.Kernel.ScanTime))
		}
		if g.Kernel.RejectConnected != nil {
			sb.WriteString(fmt.Sprintf("  reject-connected: %v\n", *g.Kernel.RejectConnected))
		}
		if len(g.Kernel.Accept4) > 0 {
			sb.WriteString("  accept4:\n")
			for _, a := range g.Kernel.Accept4 {
				sb.WriteString(fmt.Sprintf("    - %s\n", a))
			}
		}
		if len(g.Kernel.Accept6) > 0 {
			sb.WriteString("  accept6:\n")
			for _, a := range g.Kernel.Accept6 {
				sb.WriteString(fmt.Sprintf("    - %s\n", a))
			}
		}
		if len(g.Kernel.Reject4) > 0 {
			sb.WriteString("  reject4:\n")
			for _, r := range g.Kernel.Reject4 {
				sb.WriteString(fmt.Sprintf("    - %s\n", r))
			}
		}
		if len(g.Kernel.Reject6) > 0 {
			sb.WriteString("  reject6:\n")
			for _, r := range g.Kernel.Reject6 {
				sb.WriteString(fmt.Sprintf("    - %s\n", r))
			}
		}
		if len(g.Kernel.Statics) > 0 {
			sb.WriteString("  statics:\n")
			for net, gw := range g.Kernel.Statics {
				sb.WriteString(fmt.Sprintf("    %q: %q\n", net, gw))
			}
		}
		if len(g.Kernel.SRDCommunities) > 0 {
			sb.WriteString("  srd-communities:\n")
			for _, c := range g.Kernel.SRDCommunities {
				sb.WriteString(fmt.Sprintf("    - %s\n", c))
			}
		}
	}

	if g.Optimizer != nil {
		sb.WriteString("\noptimizer:\n")
		if len(g.Optimizer.Targets) > 0 {
			sb.WriteString("  targets:\n")
			for _, t := range g.Optimizer.Targets {
				sb.WriteString(fmt.Sprintf("    - %q\n", t))
			}
		}
		if g.Optimizer.LatencyThreshold > 0 {
			sb.WriteString(fmt.Sprintf("  latency-threshold: %d\n", g.Optimizer.LatencyThreshold))
		}
		if g.Optimizer.PacketLossThreshold > 0 {
			sb.WriteString(fmt.Sprintf("  packet-loss-threshold: %v\n", g.Optimizer.PacketLossThreshold))
		}
		if g.Optimizer.Modifier > 0 {
			sb.WriteString(fmt.Sprintf("  modifier: %d\n", g.Optimizer.Modifier))
		}
		if g.Optimizer.ProbeCount > 0 {
			sb.WriteString(fmt.Sprintf("  probe-count: %d\n", g.Optimizer.ProbeCount))
		}
		if g.Optimizer.ProbeTimeout > 0 {
			sb.WriteString(fmt.Sprintf("  probe-timeout: %d\n", g.Optimizer.ProbeTimeout))
		}
		if g.Optimizer.ProbeInterval > 0 {
			sb.WriteString(fmt.Sprintf("  probe-interval: %d\n", g.Optimizer.ProbeInterval))
		}
		if g.Optimizer.CacheSize > 0 {
			sb.WriteString(fmt.Sprintf("  cache-size: %d\n", g.Optimizer.CacheSize))
		}
		if g.Optimizer.ProbeUDP != nil {
			sb.WriteString(fmt.Sprintf("  probe-udp: %v\n", *g.Optimizer.ProbeUDP))
		}
		if g.Optimizer.ExitOnCacheFull != nil {
			sb.WriteString(fmt.Sprintf("  exit-on-cache-full: %v\n", *g.Optimizer.ExitOnCacheFull))
		}
	}

	if len(bgpConfig.Templates) > 0 {
		sb.WriteString("\ntemplates:\n")
		names := make([]string, 0, len(bgpConfig.Templates))
		for name := range bgpConfig.Templates {
			names = append(names, name)
		}
		sort.Strings(names)
		for _, name := range names {
			peer := bgpConfig.Templates[name]
			sb.WriteString(fmt.Sprintf("  %s:\n", name))
			writePeerYAML(&sb, peer, "    ")
		}
	}

	if len(bgpConfig.Peers) > 0 {
		sb.WriteString("\npeers:\n")
		names := make([]string, 0, len(bgpConfig.Peers))
		for name := range bgpConfig.Peers {
			names = append(names, name)
		}
		sort.Strings(names)
		for _, name := range names {
			peer := bgpConfig.Peers[name]
			sb.WriteString(fmt.Sprintf("  %s:\n", name))
			writePeerYAML(&sb, peer, "    ")
		}
	}

	return sb.String(), nil
}

func writePeerYAML(sb *strings.Builder, p *BGPPeer, indent string) {
	if p.Template != "" {
		sb.WriteString(fmt.Sprintf("%stemplate: %s\n", indent, p.Template))
	}
	if p.ASN > 0 {
		sb.WriteString(fmt.Sprintf("%sasn: %d\n", indent, p.ASN))
	}
	if p.Description != "" {
		sb.WriteString(fmt.Sprintf("%sdescription: %q\n", indent, p.Description))
	}
	if p.Disabled != nil && *p.Disabled {
		sb.WriteString(fmt.Sprintf("%sdisabled: true\n", indent))
	}
	if p.Listen4 != "" {
		sb.WriteString(fmt.Sprintf("%slisten4: %s\n", indent, p.Listen4))
	}
	if p.Listen6 != "" {
		sb.WriteString(fmt.Sprintf("%slisten6: %q\n", indent, p.Listen6))
	}
	if p.LocalPref > 0 {
		sb.WriteString(fmt.Sprintf("%slocal-pref: %d\n", indent, p.LocalPref))
	}
	if p.LocalPref4 > 0 {
		sb.WriteString(fmt.Sprintf("%slocal-pref4: %d\n", indent, p.LocalPref4))
	}
	if p.LocalPref6 > 0 {
		sb.WriteString(fmt.Sprintf("%slocal-pref6: %d\n", indent, p.LocalPref6))
	}
	if p.DefaultLocalPref > 0 {
		sb.WriteString(fmt.Sprintf("%sdefault-local-pref: %d\n", indent, p.DefaultLocalPref))
	}
	if p.LocalPort > 0 && p.LocalPort != 179 {
		sb.WriteString(fmt.Sprintf("%slocal-port: %d\n", indent, p.LocalPort))
	}
	if p.NeighborPort > 0 && p.NeighborPort != 179 {
		sb.WriteString(fmt.Sprintf("%sneighbor-port: %d\n", indent, p.NeighborPort))
	}
	if p.Password != "" {
		sb.WriteString(fmt.Sprintf("%spassword: %q\n", indent, p.Password))
	}
	if p.Prepends > 0 {
		sb.WriteString(fmt.Sprintf("%sprepends: %d\n", indent, p.Prepends))
	}
	if p.RemoveAllCommunities > 0 {
		sb.WriteString(fmt.Sprintf("%sremove-all-communities: %d\n", indent, p.RemoveAllCommunities))
	}
	if p.ImportLimit4 > 0 {
		sb.WriteString(fmt.Sprintf("%simport-limit4: %d\n", indent, p.ImportLimit4))
	}
	if p.ImportLimit6 > 0 {
		sb.WriteString(fmt.Sprintf("%simport-limit6: %d\n", indent, p.ImportLimit6))
	}
	if p.ImportLimitViolation != "" && p.ImportLimitViolation != "disable" {
		sb.WriteString(fmt.Sprintf("%simport-limit-violation: %s\n", indent, p.ImportLimitViolation))
	}
	if p.ReceiveLimit4 > 0 {
		sb.WriteString(fmt.Sprintf("%sreceive-limit4: %d\n", indent, p.ReceiveLimit4))
	}
	if p.ReceiveLimit6 > 0 {
		sb.WriteString(fmt.Sprintf("%sreceive-limit6: %d\n", indent, p.ReceiveLimit6))
	}
	if p.ExportLimit4 > 0 {
		sb.WriteString(fmt.Sprintf("%sexport-limit4: %d\n", indent, p.ExportLimit4))
	}
	if p.ExportLimit6 > 0 {
		sb.WriteString(fmt.Sprintf("%sexport-limit6: %d\n", indent, p.ExportLimit6))
	}
	if p.ReceiveLimitViolation != "" && p.ReceiveLimitViolation != "disable" {
		sb.WriteString(fmt.Sprintf("%sreceive-limit-violation: %s\n", indent, p.ReceiveLimitViolation))
	}
	if p.ExportLimitViolation != "" && p.ExportLimitViolation != "disable" {
		sb.WriteString(fmt.Sprintf("%sexport-limit-violation: %s\n", indent, p.ExportLimitViolation))
	}
	if p.ASSet != "" {
		sb.WriteString(fmt.Sprintf("%sas-set: %q\n", indent, p.ASSet))
	}
	if p.Role != "" {
		sb.WriteString(fmt.Sprintf("%srole: %s\n", indent, p.Role))
	}
	if p.ImportNextHop != "" {
		sb.WriteString(fmt.Sprintf("%simport-next-hop: %s\n", indent, p.ImportNextHop))
	}
	if p.ExportNextHop != "" {
		sb.WriteString(fmt.Sprintf("%sexport-next-hop: %s\n", indent, p.ExportNextHop))
	}
	if p.SessionGlobal != "" {
		sb.WriteString(fmt.Sprintf("%ssession-global: %q\n", indent, p.SessionGlobal))
	}

	writeBoolField(sb, indent, "multihop", p.Multihop)
	writeBoolField(sb, indent, "passive", p.Passive)
	writeBoolField(sb, indent, "direct", p.Direct)
	writeBoolField(sb, indent, "bfd", p.BFD)
	writeBoolField(sb, indent, "allow-local-as", p.AllowLocalAS)
	writeBoolField(sb, indent, "remove-private-asns", p.RemovePrivateASNs)
	writeBoolField(sb, indent, "prefer-older-routes", p.PreferOlderRoutes)
	writeBoolField(sb, indent, "announce-default", p.AnnounceDefault)
	writeBoolField(sb, indent, "announce-originated", p.AnnounceOriginated)
	writeBoolField(sb, indent, "announce-all", p.AnnounceAll)
	writeBoolField(sb, indent, "next-hop-self", p.NextHopSelf)
	writeBoolField(sb, indent, "next-hop-self-ebgp", p.NextHopSelfEBGP)
	writeBoolField(sb, indent, "next-hop-self-ibgp", p.NextHopSelfIBGP)
	writeBoolField(sb, indent, "clear-path", p.ClearPath)
	writeBoolField(sb, indent, "set-local-pref", p.SetLocalPref)
	writeBoolField(sb, indent, "interpret-communities", p.InterpretCommunities)
	writeBoolField(sb, indent, "allow-blackhole-community", p.AllowBlackholeCommunity)
	writeBoolField(sb, indent, "blackhole-in", p.BlackholeIn)
	writeBoolField(sb, indent, "blackhole-out", p.BlackholeOut)
	writeBoolField(sb, indent, "filter-rpki", p.FilterRPKI)
	writeBoolField(sb, indent, "filter-irr", p.FilterIRR)
	writeBoolField(sb, indent, "filter-bogon-routes", p.FilterBogonRoutes)
	writeBoolField(sb, indent, "filter-bogon-asns", p.FilterBogonASNs)
	writeBoolField(sb, indent, "filter-transit-asns", p.FilterTransitASNs)
	writeBoolField(sb, indent, "filter-as-set", p.FilterASSet)
	writeBoolField(sb, indent, "filter-blocklist", p.FilterBlocklist)
	writeBoolField(sb, indent, "filter-prefix-length", p.FilterPrefixLength)
	writeBoolField(sb, indent, "filter-max-prefix", p.FilterMaxPrefix)
	writeBoolField(sb, indent, "filter-never-via-route-servers", p.FilterNeverViaRouteServers)
	writeBoolField(sb, indent, "filter-aspa", p.FilterASPA)
	writeBoolField(sb, indent, "strict-rpki", p.StrictRPKI)
	writeBoolField(sb, indent, "irr-accept-child-prefixes", p.IRRAcceptChildPrefixes)
	writeBoolField(sb, indent, "auto-import-limits", p.AutoImportLimits)
	writeBoolField(sb, indent, "auto-as-set", p.AutoASSet)
	writeBoolField(sb, indent, "auto-as-set-members", p.AutoASSetMembers)
	writeBoolField(sb, indent, "enforce-first-as", p.EnforceFirstAS)
	writeBoolField(sb, indent, "enforce-peer-nexthop", p.EnforcePeerNexthop)
	writeBoolField(sb, indent, "force-peer-nexthop", p.ForcePeerNexthop)
	writeBoolField(sb, indent, "ttl-security", p.TTLSecurity)
	writeBoolField(sb, indent, "rr-client", p.RRClient)
	writeBoolField(sb, indent, "rs-client", p.RSClient)
	writeBoolField(sb, indent, "confederation-member", p.ConfederationMember)
	writeBoolField(sb, indent, "require-roles", p.RequireRoles)
	writeBoolField(sb, indent, "add-path-tx", p.AddPathTX)
	writeBoolField(sb, indent, "add-path-rx", p.AddPathRX)
	writeBoolField(sb, indent, "honor-graceful-shutdown", p.HonorGracefulShutdown)
	writeBoolField(sb, indent, "mp-unicast-46", p.MPUnicast46)
	writeBoolField(sb, indent, "advertise-hostname", p.AdvertiseHostname)
	writeBoolField(sb, indent, "disable-after-error", p.DisableAfterError)

	if len(p.Neighbors) > 0 {
		sb.WriteString(fmt.Sprintf("%sneighbors:\n", indent))
		for _, n := range p.Neighbors {
			sb.WriteString(fmt.Sprintf("%s  - %q\n", indent, n))
		}
	}
	if len(p.Tags) > 0 {
		sb.WriteString(fmt.Sprintf("%stags:\n", indent))
		for _, t := range p.Tags {
			sb.WriteString(fmt.Sprintf("%s  - %s\n", indent, t))
		}
	}
	if len(p.PrependPath) > 0 {
		sb.WriteString(fmt.Sprintf("%sprepend-path:\n", indent))
		for _, pp := range p.PrependPath {
			sb.WriteString(fmt.Sprintf("%s  - %d\n", indent, pp))
		}
	}
	if len(p.TransitLock) > 0 {
		sb.WriteString(fmt.Sprintf("%stransit-lock:\n", indent))
		for _, t := range p.TransitLock {
			sb.WriteString(fmt.Sprintf("%s  - %q\n", indent, t))
		}
	}
	if len(p.AddOnImport) > 0 {
		sb.WriteString(fmt.Sprintf("%sadd-on-import:\n", indent))
		for _, a := range p.AddOnImport {
			sb.WriteString(fmt.Sprintf("%s  - %s\n", indent, a))
		}
	}
	if len(p.AddOnExport) > 0 {
		sb.WriteString(fmt.Sprintf("%sadd-on-export:\n", indent))
		for _, a := range p.AddOnExport {
			sb.WriteString(fmt.Sprintf("%s  - %s\n", indent, a))
		}
	}
	if len(p.Announce) > 0 {
		sb.WriteString(fmt.Sprintf("%sannounce:\n", indent))
		for _, a := range p.Announce {
			sb.WriteString(fmt.Sprintf("%s  - %s\n", indent, a))
		}
	}
	if len(p.RemoveCommunities) > 0 {
		sb.WriteString(fmt.Sprintf("%sremove-communities:\n", indent))
		for _, r := range p.RemoveCommunities {
			sb.WriteString(fmt.Sprintf("%s  - %s\n", indent, r))
		}
	}
	if len(p.DontAnnounce) > 0 {
		sb.WriteString(fmt.Sprintf("%sdont-announce:\n", indent))
		for _, d := range p.DontAnnounce {
			sb.WriteString(fmt.Sprintf("%s  - %q\n", indent, d))
		}
	}
	if len(p.OnlyAnnounce) > 0 {
		sb.WriteString(fmt.Sprintf("%sonly-announce:\n", indent))
		for _, o := range p.OnlyAnnounce {
			sb.WriteString(fmt.Sprintf("%s  - %q\n", indent, o))
		}
	}
	if len(p.Prefixes) > 0 {
		sb.WriteString(fmt.Sprintf("%sprefixes:\n", indent))
		for _, pf := range p.Prefixes {
			sb.WriteString(fmt.Sprintf("%s  - %q\n", indent, pf))
		}
	}
	if len(p.ASSetMembers) > 0 {
		sb.WriteString(fmt.Sprintf("%sas-set-members:\n", indent))
		for _, a := range p.ASSetMembers {
			sb.WriteString(fmt.Sprintf("%s  - %d\n", indent, a))
		}
	}

	if len(p.PrefixCommunities) > 0 {
		sb.WriteString(fmt.Sprintf("%sprefix-communities:\n", indent))
		for prefix, communities := range p.PrefixCommunities {
			sb.WriteString(fmt.Sprintf("%s  %q:\n", indent, prefix))
			for _, comm := range communities {
				sb.WriteString(fmt.Sprintf("%s    - %q\n", indent, comm))
			}
		}
	}

	if len(p.ASPrefs) > 0 {
		sb.WriteString(fmt.Sprintf("%sas-prefs:\n", indent))
		for asn, pref := range p.ASPrefs {
			sb.WriteString(fmt.Sprintf("%s  %d: %d\n", indent, asn, pref))
		}
	}

	if len(p.CommunityPrefs) > 0 {
		sb.WriteString(fmt.Sprintf("%scommunity-prefs:\n", indent))
		for comm, pref := range p.CommunityPrefs {
			sb.WriteString(fmt.Sprintf("%s  %q: %d\n", indent, comm, pref))
		}
	}

	preImportFilter := generatePreImportFilter(p)
	if preImportFilter != "" {
		sb.WriteString(fmt.Sprintf("%spre-import-filter: %q\n", indent, preImportFilter))
	} else if p.PreImportFilter != "" {
		sb.WriteString(fmt.Sprintf("%spre-import-filter: %q\n", indent, p.PreImportFilter))
	}
	if p.PostImportFilter != "" {
		sb.WriteString(fmt.Sprintf("%spost-import-filter: %q\n", indent, p.PostImportFilter))
	}
	if p.PreImportAccept != "" {
		sb.WriteString(fmt.Sprintf("%spre-import-accept: %q\n", indent, p.PreImportAccept))
	}
	if p.PreExport != "" {
		sb.WriteString(fmt.Sprintf("%spre-export: %q\n", indent, p.PreExport))
	}
	if p.PreExportFinal != "" {
		sb.WriteString(fmt.Sprintf("%spre-export-final: %q\n", indent, p.PreExportFinal))
	}
}

func writeBoolField(sb *strings.Builder, indent, name string, val *bool) {
	if val != nil {
		sb.WriteString(fmt.Sprintf("%s%s: %v\n", indent, name, *val))
	}
}

func generatePreImportFilter(p *BGPPeer) string {
	var parts []string

	if len(p.DontReceive) > 0 {
		cidrs := strings.Join(p.DontReceive, ", ")
		parts = append(parts, fmt.Sprintf("if (net ~ [ %s ]) then { print \"FloofOS: Prefix rejected by dont-receive filter\"; reject; }", cidrs))
	}

	if len(p.OnlyReceive) > 0 {
		cidrs := strings.Join(p.OnlyReceive, ", ")
		parts = append(parts, fmt.Sprintf("if ! (net ~ [ %s ]) then { print \"FloofOS: Prefix rejected because not in only-receive whitelist\"; reject; }", cidrs))
	}

	return strings.Join(parts, " ")
}

func validateBGPConfig() (bool, []string) {
	var errors []string

	if bgpConfig == nil || (bgpConfig.Global.ASN == 0 && bgpConfig.Global.RouterID == "") {
		return true, nil
	}

	if bgpConfig.Global.ASN == 0 {
		errors = append(errors, "BGP ASN is required (set bgp asn <number>)")
	}
	if bgpConfig.Global.RouterID == "" {
		errors = append(errors, "BGP Router ID is required (set bgp router-id <ip>)")
	}

	for name, peer := range bgpConfig.Peers {
		if len(peer.Neighbors) == 0 {
			errors = append(errors, fmt.Sprintf("BGP peer '%s' has no neighbors configured", name))
		}
	}

	return len(errors) == 0, errors
}

func isBGPConfigured() bool {
	if bgpConfig == nil {
		return false
	}
	return bgpConfig.Global.ASN > 0 || bgpConfig.Global.RouterID != "" ||
		len(bgpConfig.Templates) > 0 || len(bgpConfig.Peers) > 0
}

func hasBGPPeersReady() bool {
	if bgpConfig == nil {
		return false
	}
	if bgpConfig.Global.ASN == 0 || bgpConfig.Global.RouterID == "" {
		return false
	}
	if len(bgpConfig.Peers) == 0 {
		return false
	}
	for _, peer := range bgpConfig.Peers {
		if len(peer.Neighbors) > 0 {
			return true
		}
	}
	return false
}

func resetBGPConfig() {
	bgpConfig = &BGPConfig{
		Global:    BGPGlobal{},
		Templates: make(map[string]*BGPPeer),
		Peers:     make(map[string]*BGPPeer),
	}
}
