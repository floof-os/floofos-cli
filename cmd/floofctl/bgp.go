package main

import (
	"encoding/json"
	"fmt"
	"os"
	"regexp"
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

func ensureBGPMaps() {
	if bgpConfig == nil {
		initBGPConfig()
		return
	}
	if bgpConfig.Templates == nil {
		bgpConfig.Templates = make(map[string]*BGPPeer)
	}
	if bgpConfig.Peers == nil {
		bgpConfig.Peers = make(map[string]*BGPPeer)
	}
}

func ensureBGPConfigLoaded() {
	if bgpConfig == nil {
		loadBGPState()
	}
}

func loadBGPState() error {
	ensureBGPMaps()

	stateInfo, stateErr := os.Stat(bgpStateFile)
	yamlInfo, yamlErr := os.Stat(pathvectorFile)

	if yamlErr == nil && (stateErr != nil || yamlInfo.ModTime().After(stateInfo.ModTime())) {
		return parsePathvectorYAML()
	}

	if stateErr == nil {
		data, err := os.ReadFile(bgpStateFile)
		if err != nil {
			return err
		}
		if err := json.Unmarshal(data, bgpConfig); err != nil {
			return err
		}
		ensureBGPMaps()
		return nil
	}

	if yamlErr == nil {
		return parsePathvectorYAML()
	}

	return nil
}

var bgpStateFrozen = false

func saveBGPState() error {
	if bgpConfig == nil || bgpStateFrozen {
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
	data, err := os.ReadFile(pathvectorFile)
	if err != nil {
		return err
	}

	return parsePathvectorData(data)
}

func parsePathvectorData(data []byte) error {
	ensureBGPMaps()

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
	g := &bgpConfig.Global

	setIntField(raw, "asn", &g.ASN)
	setIntField(raw, "irr-query-timeout", &g.IRRQueryTimeout)
	setIntField(raw, "peeringdb-query-timeout", &g.PeeringDBQueryTimeout)
	setIntField(raw, "confederation", &g.Confederation)

	setStringField(raw, "router-id", &g.RouterID)
	setStringField(raw, "rtr-server", &g.RTRServer)
	setStringField(raw, "irr-server", &g.IRRServer)
	setStringField(raw, "bgpq-args", &g.BGPQArgs)
	setStringField(raw, "peeringdb-api-key", &g.PeeringDBAPIKey)
	setStringField(raw, "peeringdb-url", &g.PeeringDBURL)
	setStringField(raw, "source4", &g.Source4)
	setStringField(raw, "source6", &g.Source6)
	setStringField(raw, "global-config", &g.GlobalConfig)

	setBoolField(raw, "peeringdb-cache", &g.PeeringDBCache)
	setBoolField(raw, "accept-default", &g.AcceptDefault)
	setBoolField(raw, "default-route", &g.DefaultRoute)
	setBoolField(raw, "merge-paths", &g.MergePaths)
	setBoolField(raw, "keep-filtered", &g.KeepFiltered)
	setBoolField(raw, "rpki-enable", &g.RPKIEnable)
	setBoolField(raw, "blackhole-bogon-asns", &g.BlackholeBogonASNs)
	setBoolField(raw, "no-announce", &g.NoAnnounce)
	setBoolField(raw, "no-accept", &g.NoAccept)
	setBoolField(raw, "stun", &g.Stun)

	setStringListField(raw, "prefixes", &g.Prefixes)
	setStringListField(raw, "local-communities", &g.LocalCommunities)
	setStringListField(raw, "origin-communities", &g.OriginCommunities)
	setStringListField(raw, "blocklist", &g.Blocklist)
	setStringListField(raw, "blocklist-urls", &g.BlocklistURLs)
	setStringListField(raw, "blocklist-files", &g.BlocklistFiles)
	setStringListField(raw, "bogon-asns", &g.BogonASNs)
	setStringListField(raw, "bogons4", &g.Bogons4)
	setStringListField(raw, "bogons6", &g.Bogons6)

	setIntListField(raw, "transit-asns", &g.TransitASNs)

	setStringToStringListField(raw, "prefix-communities", &g.PrefixCommunities)
	setStringToIntListField(raw, "authorized-providers", &g.AuthorizedProviders)

	if kernel, ok := asMap(raw["kernel"]); ok {
		g.Kernel = parseKernelFromYAML(kernel)
	}

	if optimizer, ok := asMap(raw["optimizer"]); ok {
		g.Optimizer = parseOptimizerFromYAML(optimizer)
	}

	if mrt, ok := asMap(raw["mrt"]); ok {
		g.MRT = parseMRTFromYAML(mrt)
	}

	if vrrp, ok := asMap(raw["vrrp"]); ok {
		g.VRRP = vrrp
	}

	if bfd, ok := asMap(raw["bfd"]); ok {
		g.BFD = bfd
	}
}

func parseMRTFromYAML(raw map[string]any) map[string]*BGPMRT {
	result := make(map[string]*BGPMRT)
	for name, data := range raw {
		entry, ok := asMap(data)
		if !ok {
			continue
		}
		m := &BGPMRT{}
		setStringField(entry, "file", &m.File)
		setStringField(entry, "table", &m.Table)
		setIntField(entry, "interval", &m.Interval)
		result[name] = m
	}
	if len(result) == 0 {
		return nil
	}
	return result
}

func parseKernelFromYAML(raw map[string]any) *BGPKernel {
	k := &BGPKernel{}

	setBoolField(raw, "learn", &k.Learn)
	setBoolField(raw, "export", &k.Export)
	setBoolField(raw, "reject-connected", &k.RejectConnected)

	setIntField(raw, "table", &k.Table)
	setIntField(raw, "scan-time", &k.ScanTime)

	setStringListField(raw, "accept4", &k.Accept4)
	setStringListField(raw, "accept6", &k.Accept6)
	setStringListField(raw, "reject4", &k.Reject4)
	setStringListField(raw, "reject6", &k.Reject6)
	setStringListField(raw, "srd-communities", &k.SRDCommunities)

	setStringToStringField(raw, "statics", &k.Statics)

	return k
}

func parseOptimizerFromYAML(raw map[string]any) *BGPOptimizer {
	o := &BGPOptimizer{}

	setStringListField(raw, "targets", &o.Targets)

	setIntField(raw, "latency-threshold", &o.LatencyThreshold)
	setIntField(raw, "modifier", &o.Modifier)
	setIntField(raw, "probe-count", &o.ProbeCount)
	setIntField(raw, "probe-timeout", &o.ProbeTimeout)
	setIntField(raw, "probe-interval", &o.ProbeInterval)
	setIntField(raw, "cache-size", &o.CacheSize)

	setFloatField(raw, "packet-loss-threshold", &o.PacketLossThreshold)

	setBoolField(raw, "probe-udp", &o.ProbeUDP)
	setBoolField(raw, "exit-on-cache-full", &o.ExitOnCacheFull)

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

	setStringField(raw, "template", &p.Template)
	setStringField(raw, "description", &p.Description)
	setStringField(raw, "password", &p.Password)
	setStringField(raw, "listen4", &p.Listen4)
	setStringField(raw, "listen6", &p.Listen6)
	setStringField(raw, "import-next-hop", &p.ImportNextHop)
	setStringField(raw, "export-next-hop", &p.ExportNextHop)
	setStringField(raw, "as-set", &p.ASSet)
	setStringField(raw, "role", &p.Role)
	setStringField(raw, "import-limit-violation", &p.ImportLimitViolation)
	setStringField(raw, "receive-limit-violation", &p.ReceiveLimitViolation)
	setStringField(raw, "export-limit-violation", &p.ExportLimitViolation)
	setStringField(raw, "session-global", &p.SessionGlobal)
	setStringField(raw, "post-import-filter", &p.PostImportFilter)
	setStringField(raw, "pre-import-accept", &p.PreImportAccept)
	setStringField(raw, "pre-export", &p.PreExport)
	setStringField(raw, "pre-export-final", &p.PreExportFinal)

	setIntField(raw, "asn", &p.ASN)
	setIntField(raw, "local-port", &p.LocalPort)
	setIntField(raw, "neighbor-port", &p.NeighborPort)
	setIntField(raw, "local-pref", &p.LocalPref)
	setIntField(raw, "local-pref4", &p.LocalPref4)
	setIntField(raw, "local-pref6", &p.LocalPref6)
	setIntField(raw, "default-local-pref", &p.DefaultLocalPref)
	setIntField(raw, "prepends", &p.Prepends)
	setIntField(raw, "remove-all-communities", &p.RemoveAllCommunities)
	setIntField(raw, "import-limit4", &p.ImportLimit4)
	setIntField(raw, "import-limit6", &p.ImportLimit6)
	setIntField(raw, "receive-limit4", &p.ReceiveLimit4)
	setIntField(raw, "receive-limit6", &p.ReceiveLimit6)
	setIntField(raw, "export-limit4", &p.ExportLimit4)
	setIntField(raw, "export-limit6", &p.ExportLimit6)

	setBoolField(raw, "disabled", &p.Disabled)
	setBoolField(raw, "multihop", &p.Multihop)
	setBoolField(raw, "passive", &p.Passive)
	setBoolField(raw, "direct", &p.Direct)
	setBoolField(raw, "bfd", &p.BFD)
	setBoolField(raw, "allow-local-as", &p.AllowLocalAS)
	setBoolField(raw, "remove-private-asns", &p.RemovePrivateASNs)
	setBoolField(raw, "prefer-older-routes", &p.PreferOlderRoutes)
	setBoolField(raw, "announce-default", &p.AnnounceDefault)
	setBoolField(raw, "announce-originated", &p.AnnounceOriginated)
	setBoolField(raw, "announce-all", &p.AnnounceAll)
	setBoolField(raw, "next-hop-self", &p.NextHopSelf)
	setBoolField(raw, "next-hop-self-ebgp", &p.NextHopSelfEBGP)
	setBoolField(raw, "next-hop-self-ibgp", &p.NextHopSelfIBGP)
	setBoolField(raw, "clear-path", &p.ClearPath)
	setBoolField(raw, "set-local-pref", &p.SetLocalPref)
	setBoolField(raw, "interpret-communities", &p.InterpretCommunities)
	setBoolField(raw, "allow-blackhole-community", &p.AllowBlackholeCommunity)
	setBoolField(raw, "blackhole-in", &p.BlackholeIn)
	setBoolField(raw, "blackhole-out", &p.BlackholeOut)
	setBoolField(raw, "filter-rpki", &p.FilterRPKI)
	setBoolField(raw, "filter-irr", &p.FilterIRR)
	setBoolField(raw, "filter-bogon-routes", &p.FilterBogonRoutes)
	setBoolField(raw, "filter-bogon-asns", &p.FilterBogonASNs)
	setBoolField(raw, "filter-transit-asns", &p.FilterTransitASNs)
	setBoolField(raw, "filter-as-set", &p.FilterASSet)
	setBoolField(raw, "filter-blocklist", &p.FilterBlocklist)
	setBoolField(raw, "filter-prefix-length", &p.FilterPrefixLength)
	setBoolField(raw, "filter-max-prefix", &p.FilterMaxPrefix)
	setBoolField(raw, "filter-never-via-route-servers", &p.FilterNeverViaRouteServers)
	setBoolField(raw, "filter-aspa", &p.FilterASPA)
	setBoolField(raw, "strict-rpki", &p.StrictRPKI)
	setBoolField(raw, "irr-accept-child-prefixes", &p.IRRAcceptChildPrefixes)
	setBoolField(raw, "auto-import-limits", &p.AutoImportLimits)
	setBoolField(raw, "auto-as-set", &p.AutoASSet)
	setBoolField(raw, "auto-as-set-members", &p.AutoASSetMembers)
	setBoolField(raw, "enforce-first-as", &p.EnforceFirstAS)
	setBoolField(raw, "enforce-peer-nexthop", &p.EnforcePeerNexthop)
	setBoolField(raw, "force-peer-nexthop", &p.ForcePeerNexthop)
	setBoolField(raw, "ttl-security", &p.TTLSecurity)
	setBoolField(raw, "rr-client", &p.RRClient)
	setBoolField(raw, "rs-client", &p.RSClient)
	setBoolField(raw, "confederation-member", &p.ConfederationMember)
	setBoolField(raw, "require-roles", &p.RequireRoles)
	setBoolField(raw, "add-path-tx", &p.AddPathTX)
	setBoolField(raw, "add-path-rx", &p.AddPathRX)
	setBoolField(raw, "honor-graceful-shutdown", &p.HonorGracefulShutdown)
	setBoolField(raw, "mp-unicast-46", &p.MPUnicast46)
	setBoolField(raw, "advertise-hostname", &p.AdvertiseHostname)
	setBoolField(raw, "disable-after-error", &p.DisableAfterError)

	setStringListField(raw, "neighbors", &p.Neighbors)
	setStringListField(raw, "tags", &p.Tags)
	setStringListField(raw, "transit-lock", &p.TransitLock)
	setStringListField(raw, "add-on-import", &p.AddOnImport)
	setStringListField(raw, "add-on-export", &p.AddOnExport)
	setStringListField(raw, "announce", &p.Announce)
	setStringListField(raw, "remove-communities", &p.RemoveCommunities)
	setStringListField(raw, "dont-announce", &p.DontAnnounce)
	setStringListField(raw, "only-announce", &p.OnlyAnnounce)
	setStringListField(raw, "prefixes", &p.Prefixes)

	setIntListField(raw, "prepend-path", &p.PrependPath)
	setIntListField(raw, "as-set-members", &p.ASSetMembers)

	setStringToStringListField(raw, "prefix-communities", &p.PrefixCommunities)
	setStringToIntField(raw, "community-prefs", &p.CommunityPrefs)
	setIntToIntField(raw, "as-prefs", &p.ASPrefs)

	if v, ok := asString(raw["pre-import-filter"]); ok {
		dontReceive, onlyReceive, custom := splitPreImportFilter(v)
		p.DontReceive = dontReceive
		p.OnlyReceive = onlyReceive
		p.PreImportFilter = custom
	}

	return p
}

func toStringSlice(v []any) []string {
	result := make([]string, 0, len(v))
	for _, item := range v {
		if s, ok := asString(item); ok {
			result = append(result, s)
		}
	}
	return result
}

func toIntSlice(v []any) []int {
	result := make([]int, 0, len(v))
	for _, item := range v {
		if i, ok := asInt(item); ok {
			result = append(result, i)
		}
	}
	return result
}

func asString(v any) (string, bool) {
	switch val := v.(type) {
	case string:
		return val, true
	case int:
		return strconv.Itoa(val), true
	case int64:
		return strconv.FormatInt(val, 10), true
	case float64:
		return strconv.FormatFloat(val, 'f', -1, 64), true
	case bool:
		return strconv.FormatBool(val), true
	}
	return "", false
}

func asInt(v any) (int, bool) {
	switch val := v.(type) {
	case int:
		return val, true
	case int64:
		return int(val), true
	case float64:
		return int(val), true
	case string:
		if i, err := strconv.Atoi(strings.TrimSpace(val)); err == nil {
			return i, true
		}
	}
	return 0, false
}

func asFloat(v any) (float64, bool) {
	switch val := v.(type) {
	case float64:
		return val, true
	case int:
		return float64(val), true
	case int64:
		return float64(val), true
	case string:
		if f, err := strconv.ParseFloat(strings.TrimSpace(val), 64); err == nil {
			return f, true
		}
	}
	return 0, false
}

func asBool(v any) (bool, bool) {
	switch val := v.(type) {
	case bool:
		return val, true
	case string:
		if b, err := strconv.ParseBool(strings.TrimSpace(val)); err == nil {
			return b, true
		}
	}
	return false, false
}

func asMap(v any) (map[string]any, bool) {
	switch val := v.(type) {
	case map[string]any:
		return val, true
	case map[any]any:
		result := make(map[string]any, len(val))
		for key, item := range val {
			if k, ok := asString(key); ok {
				result[k] = item
			}
		}
		return result, true
	}
	return nil, false
}

func setStringField(raw map[string]any, key string, dst *string) {
	if v, ok := raw[key]; ok {
		if s, ok := asString(v); ok {
			*dst = s
		}
	}
}

func setIntField(raw map[string]any, key string, dst *int) {
	if v, ok := raw[key]; ok {
		if i, ok := asInt(v); ok {
			*dst = i
		}
	}
}

func setFloatField(raw map[string]any, key string, dst *float64) {
	if v, ok := raw[key]; ok {
		if f, ok := asFloat(v); ok {
			*dst = f
		}
	}
}

func setBoolField(raw map[string]any, key string, dst **bool) {
	if v, ok := raw[key]; ok {
		if b, ok := asBool(v); ok {
			*dst = &b
		}
	}
}

func setStringListField(raw map[string]any, key string, dst *[]string) {
	if v, ok := raw[key].([]any); ok {
		*dst = toStringSlice(v)
	}
}

func setIntListField(raw map[string]any, key string, dst *[]int) {
	if v, ok := raw[key].([]any); ok {
		*dst = toIntSlice(v)
	}
}

func setStringToStringField(raw map[string]any, key string, dst *map[string]string) {
	entries, ok := asMap(raw[key])
	if !ok {
		return
	}
	result := make(map[string]string)
	for k, v := range entries {
		if s, ok := asString(v); ok {
			result[k] = s
		}
	}
	*dst = result
}

func setStringToIntField(raw map[string]any, key string, dst *map[string]int) {
	entries, ok := asMap(raw[key])
	if !ok {
		return
	}
	result := make(map[string]int)
	for k, v := range entries {
		if i, ok := asInt(v); ok {
			result[k] = i
		}
	}
	*dst = result
}

func setIntToIntField(raw map[string]any, key string, dst *map[int]int) {
	entries, ok := asMap(raw[key])
	if !ok {
		return
	}
	result := make(map[int]int)
	for k, v := range entries {
		asn, err := strconv.Atoi(strings.TrimSpace(k))
		if err != nil {
			continue
		}
		if i, ok := asInt(v); ok {
			result[asn] = i
		}
	}
	*dst = result
}

func setStringToStringListField(raw map[string]any, key string, dst *map[string][]string) {
	entries, ok := asMap(raw[key])
	if !ok {
		return
	}
	result := make(map[string][]string)
	for k, v := range entries {
		if list, ok := v.([]any); ok {
			result[k] = toStringSlice(list)
		}
	}
	*dst = result
}

func setStringToIntListField(raw map[string]any, key string, dst *map[string][]int) {
	entries, ok := asMap(raw[key])
	if !ok {
		return
	}
	result := make(map[string][]int)
	for k, v := range entries {
		if list, ok := v.([]any); ok {
			result[k] = toIntSlice(list)
		}
	}
	*dst = result
}

var (
	dontReceiveFilterRE = regexp.MustCompile(`if \(net ~ \[([^\]]*)\]\) then \{ print "FloofOS: Prefix rejected by dont-receive filter"; reject; \}`)
	onlyReceiveFilterRE = regexp.MustCompile(`if ! \(net ~ \[([^\]]*)\]\) then \{ print "FloofOS: Prefix rejected because not in only-receive whitelist"; reject; \}`)
)

func splitPreImportFilter(filter string) ([]string, []string, string) {
	var dontReceive, onlyReceive []string

	if m := dontReceiveFilterRE.FindStringSubmatch(filter); m != nil {
		dontReceive = splitCIDRList(m[1])
	}
	if m := onlyReceiveFilterRE.FindStringSubmatch(filter); m != nil {
		onlyReceive = splitCIDRList(m[1])
	}

	custom := onlyReceiveFilterRE.ReplaceAllString(dontReceiveFilterRE.ReplaceAllString(filter, ""), "")

	return dontReceive, onlyReceive, strings.TrimSpace(custom)
}

func splitCIDRList(raw string) []string {
	var result []string
	for _, part := range strings.Split(raw, ",") {
		if trimmed := strings.TrimSpace(part); trimmed != "" {
			result = append(result, trimmed)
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
		for _, prefix := range sortedStringKeys(g.PrefixCommunities) {
			sb.WriteString(fmt.Sprintf("  %q:\n", prefix))
			for _, comm := range g.PrefixCommunities[prefix] {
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
		for _, prefix := range sortedStringKeys(g.AuthorizedProviders) {
			sb.WriteString(fmt.Sprintf("  %q:\n", prefix))
			for _, asn := range g.AuthorizedProviders[prefix] {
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
		var kernel strings.Builder
		if g.Kernel.Learn != nil {
			kernel.WriteString(fmt.Sprintf("  learn: %v\n", *g.Kernel.Learn))
		}
		if g.Kernel.Export != nil {
			kernel.WriteString(fmt.Sprintf("  export: %v\n", *g.Kernel.Export))
		}
		if g.Kernel.Table > 0 {
			kernel.WriteString(fmt.Sprintf("  table: %d\n", g.Kernel.Table))
		}
		if g.Kernel.ScanTime > 0 {
			kernel.WriteString(fmt.Sprintf("  scan-time: %d\n", g.Kernel.ScanTime))
		}
		if g.Kernel.RejectConnected != nil {
			kernel.WriteString(fmt.Sprintf("  reject-connected: %v\n", *g.Kernel.RejectConnected))
		}
		if len(g.Kernel.Accept4) > 0 {
			kernel.WriteString("  accept4:\n")
			for _, a := range g.Kernel.Accept4 {
				kernel.WriteString(fmt.Sprintf("    - %s\n", a))
			}
		}
		if len(g.Kernel.Accept6) > 0 {
			kernel.WriteString("  accept6:\n")
			for _, a := range g.Kernel.Accept6 {
				kernel.WriteString(fmt.Sprintf("    - %s\n", a))
			}
		}
		if len(g.Kernel.Reject4) > 0 {
			kernel.WriteString("  reject4:\n")
			for _, r := range g.Kernel.Reject4 {
				kernel.WriteString(fmt.Sprintf("    - %s\n", r))
			}
		}
		if len(g.Kernel.Reject6) > 0 {
			kernel.WriteString("  reject6:\n")
			for _, r := range g.Kernel.Reject6 {
				kernel.WriteString(fmt.Sprintf("    - %s\n", r))
			}
		}
		if len(g.Kernel.Statics) > 0 {
			kernel.WriteString("  statics:\n")
			for _, net := range sortedStringKeys(g.Kernel.Statics) {
				kernel.WriteString(fmt.Sprintf("    %q: %q\n", net, g.Kernel.Statics[net]))
			}
		}
		if len(g.Kernel.SRDCommunities) > 0 {
			kernel.WriteString("  srd-communities:\n")
			for _, c := range g.Kernel.SRDCommunities {
				kernel.WriteString(fmt.Sprintf("    - %s\n", c))
			}
		}
		if kernel.Len() > 0 {
			sb.WriteString("\nkernel:\n")
			sb.WriteString(kernel.String())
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

	if len(g.MRT) > 0 {
		sb.WriteString("\nmrt:\n")
		for _, name := range sortedStringKeys(g.MRT) {
			m := g.MRT[name]
			sb.WriteString(fmt.Sprintf("  %s:\n", name))
			if m.File != "" {
				sb.WriteString(fmt.Sprintf("    file: %q\n", m.File))
			}
			if m.Interval > 0 {
				sb.WriteString(fmt.Sprintf("    interval: %d\n", m.Interval))
			}
			if m.Table != "" {
				sb.WriteString(fmt.Sprintf("    table: %q\n", m.Table))
			}
		}
	}

	writeRawMapYAML(&sb, "vrrp", g.VRRP)
	writeRawMapYAML(&sb, "bfd", g.BFD)

	if len(bgpConfig.Templates) > 0 {
		sb.WriteString("\ntemplates:\n")
		names := make([]string, 0, len(bgpConfig.Templates))
		for name := range bgpConfig.Templates {
			names = append(names, name)
		}
		sort.Strings(names)
		for _, name := range names {
			writeNamedPeerYAML(&sb, name, bgpConfig.Templates[name])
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
			writeNamedPeerYAML(&sb, name, bgpConfig.Peers[name])
		}
	}

	return sb.String(), nil
}

func writeNamedPeerYAML(sb *strings.Builder, name string, peer *BGPPeer) {
	var body strings.Builder
	writePeerYAML(&body, peer, "    ")

	if body.Len() == 0 {
		sb.WriteString(fmt.Sprintf("  %s: {}\n", name))
		return
	}

	sb.WriteString(fmt.Sprintf("  %s:\n", name))
	sb.WriteString(body.String())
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
		for _, prefix := range sortedStringKeys(p.PrefixCommunities) {
			sb.WriteString(fmt.Sprintf("%s  %q:\n", indent, prefix))
			for _, comm := range p.PrefixCommunities[prefix] {
				sb.WriteString(fmt.Sprintf("%s    - %q\n", indent, comm))
			}
		}
	}

	if len(p.ASPrefs) > 0 {
		sb.WriteString(fmt.Sprintf("%sas-prefs:\n", indent))
		asns := make([]int, 0, len(p.ASPrefs))
		for asn := range p.ASPrefs {
			asns = append(asns, asn)
		}
		sort.Ints(asns)
		for _, asn := range asns {
			sb.WriteString(fmt.Sprintf("%s  %d: %d\n", indent, asn, p.ASPrefs[asn]))
		}
	}

	if len(p.CommunityPrefs) > 0 {
		sb.WriteString(fmt.Sprintf("%scommunity-prefs:\n", indent))
		for _, comm := range sortedStringKeys(p.CommunityPrefs) {
			sb.WriteString(fmt.Sprintf("%s  %q: %d\n", indent, comm, p.CommunityPrefs[comm]))
		}
	}

	if preImportFilter := generatePreImportFilter(p); preImportFilter != "" {
		sb.WriteString(fmt.Sprintf("%spre-import-filter: %q\n", indent, preImportFilter))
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

func sortedStringKeys[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

func writeRawMapYAML(sb *strings.Builder, key string, data map[string]any) {
	if len(data) == 0 {
		return
	}

	out, err := yaml.Marshal(data)
	if err != nil {
		return
	}

	sb.WriteString(fmt.Sprintf("\n%s:\n", key))
	for _, line := range strings.Split(strings.TrimRight(string(out), "\n"), "\n") {
		sb.WriteString(fmt.Sprintf("  %s\n", line))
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

	if p.PreImportFilter != "" {
		parts = append(parts, p.PreImportFilter)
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

func yamlTopLevelKeys(data []byte) map[string]bool {
	keys := make(map[string]bool)

	var document map[string]any
	if err := yaml.Unmarshal(data, &document); err != nil {
		return keys
	}

	for key, value := range document {
		keys[key] = true

		nested, ok := value.(map[string]any)
		if !ok {
			continue
		}

		for name, entry := range nested {
			child, ok := entry.(map[string]any)
			if !ok {
				continue
			}
			for field := range child {
				keys[key+"."+name+"."+field] = true
			}
		}
	}

	return keys
}

func droppedYAMLKeys(original, rendered []byte) []string {
	before := yamlTopLevelKeys(original)
	after := yamlTopLevelKeys(rendered)

	var dropped []string
	for key := range before {
		if !after[key] {
			dropped = append(dropped, key)
		}
	}

	sort.Strings(dropped)
	return dropped
}
