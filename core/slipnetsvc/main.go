// Command msnslipnetsvc runs ONE SlipNet DNS engine as a child process.
//
// Why a process and not the gomobile AAR: this app already ships psiphon.aar,
// which owns libgojni.so and the go/Seq glue. A second gomobile AAR cannot be
// linked next to it — :app:mergeReleaseNativeLibs fails with "2 files found
// with path 'lib/arm64-v8a/libgojni.so'", and even past that, both AARs define
// go.Seq/go.Seq$GoRef, and two Go runtimes cannot share one Seq ref table.
// The repo's established answer for extra Go code is an executable sidecar
// launched with ProcessBuilder (libxray.so, libstormdns.so, libanytls.so,
// liblantern.so) — this is that, for the SlipNet engines.
//
// Contract with the Kotlin side (SlipNetEngine):
//   - argv: --config <path to the JSON file the app wrote>
//   - the engine listens on the config's `listen` (always 127.0.0.1)
//   - one `ready:` line on stdout once the engine reports running
//   - `error: …` on stderr and a non-zero exit on any failure
//   - SIGTERM stops the engine cleanly
//
// Build (see .github/workflows/slipnet-binary.yml): the file is copied into
// SlipNet's own gomobile-build module so the engine packages resolve through
// its replace directives, then cross-compiled per ABI.
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"syscall"
	"time"

	"noizdns/mobile"
	"soar-mobile/soar"
	"vaydns-mobile/vaydns"
)

// config mirrors SlipNetSettings on the Kotlin side. Every field is optional;
// zero values mean "use the engine's own default", which is exactly the AAR
// contract this replaces: a setter is only called when the user set something.
type config struct {
	Engine        string `json:"engine"`
	Domain        string `json:"domain"`
	PublicKey     string `json:"publicKey"`
	DNSAddr       string `json:"dnsAddr"`
	Listen        string `json:"listen"`
	ResolverMode  string `json:"resolverMode"`
	RRSpread      int64  `json:"rrSpread"`
	Authoritative bool   `json:"authoritative"`
	PayloadSize   int    `json:"payloadSize"`
	Manufacturer  string `json:"manufacturer"`
	Noiz          bool   `json:"noiz"`
	Stealth       bool   `json:"stealth"`
	SocksUser     string `json:"socksUser"`
	SocksPass     string `json:"socksPass"`

	// VayDNS
	DnsttCompat  bool    `json:"dnsttCompat"`
	RecordType   string  `json:"recordType"`
	MaxQnameLen  int     `json:"maxQnameLen"`
	RPS          float64 `json:"rps"`
	IdleTimeout  int     `json:"idleTimeout"`
	Keepalive    int     `json:"keepalive"`
	UDPTimeout   int     `json:"udpTimeout"`
	MaxNumLabels int     `json:"maxNumLabels"`
	ClientIDSize int     `json:"clientIdSize"`

	// Soar
	Resolvers  string `json:"resolvers"`
	Discovery  bool   `json:"discovery"`
	Country    string `json:"country"`
	Candidates string `json:"candidates"`
	TCPMode    string `json:"tcpMode"`
	SafeQName  int    `json:"safeQName"`
}

func main() {
	configPath := flag.String("config", "", "path to the JSON config the app wrote")
	flag.Parse()
	if *configPath == "" {
		fail("--config is required")
	}
	raw, err := os.ReadFile(*configPath)
	if err != nil {
		fail("reading config: %v", err)
	}
	var cfg config
	if err := json.Unmarshal(raw, &cfg); err != nil {
		fail("parsing config: %v", err)
	}
	if cfg.Listen == "" {
		cfg.Listen = "127.0.0.1:10885"
	}

	if err := startEngine(cfg); err != nil {
		fail("%v", err)
	}

	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGTERM, syscall.SIGINT)
	fmt.Printf("ready: engine=%s listen=%s\n", cfg.Engine, cfg.Listen)
	os.Stdout.Sync()

	<-sig
	fmt.Println("sidecar: stopping on signal")
	os.Stdout.Sync()
	// The process exit is what actually tears the listeners down; the engines'
	// Stop() has no cross-goroutine join we can wait on here.
	time.Sleep(150 * time.Millisecond)
}

func fail(format string, args ...any) {
	fmt.Fprintf(os.Stderr, "error: "+format+"\n", args...)
	os.Exit(1)
}

// startEngine builds and starts the client for cfg.Engine. Every setter runs
// BEFORE Start() — the same ordering the bindings require.
func startEngine(cfg config) error {
	switch cfg.Engine {
	case "dnstt", "dnstt_ssh", "sayedns", "sayedns_ssh":
		return startDnstt(cfg)
	case "vaydns", "vaydns_ssh":
		return startVaydns(cfg)
	case "soar", "soar_ssh":
		return startSoar(cfg)
	default:
		return fmt.Errorf("unsupported engine %q", cfg.Engine)
	}
}

func startDnstt(cfg config) error {
	c, err := mobile.NewClient(cfg.DNSAddr, cfg.Domain, cfg.PublicKey, cfg.Listen)
	if err != nil {
		return fmt.Errorf("dnstt client: %w", err)
	}
	c.SetAuthoritativeMode(cfg.Authoritative)
	if cfg.PayloadSize > 0 {
		c.SetMaxPayload(cfg.PayloadSize)
	}
	if cfg.Noiz {
		// NoizDNS is the same client with NoizMode; stealth is its DPI layer.
		c.SetNoizMode(true)
		if cfg.Manufacturer != "" {
			c.SetDeviceManufacturer(cfg.Manufacturer)
		}
		if cfg.Stealth {
			c.SetStealthMode(true)
		}
	}
	if cfg.ResolverMode != "" {
		c.SetResolverMode(cfg.ResolverMode)
	}
	if cfg.RRSpread > 0 {
		c.SetRRSpreadCount(cfg.RRSpread)
	}
	if cfg.SocksUser != "" || cfg.SocksPass != "" {
		c.SetSocksCredentials(cfg.SocksUser, cfg.SocksPass)
	}
	if err := c.Start(); err != nil {
		return fmt.Errorf("dnstt start: %w", err)
	}
	fmt.Printf("sidecar: %s running on %s\n", cfg.Engine, cfg.Listen)
	return nil
}

func startVaydns(cfg config) error {
	c, err := vaydns.NewClient(cfg.DNSAddr, cfg.Domain, cfg.PublicKey, cfg.Listen)
	if err != nil {
		return fmt.Errorf("vaydns client: %w", err)
	}
	c.SetDnsttCompat(cfg.DnsttCompat)
	if cfg.RecordType != "" {
		c.SetRecordType(cfg.RecordType)
	}
	if cfg.MaxQnameLen > 0 {
		c.SetMaxQnameLen(cfg.MaxQnameLen)
	}
	// SlipNet never wired this for VayDNS even though the setter exists; this
	// app exposes the payload ceiling for every engine, so honour it here.
	if cfg.PayloadSize > 0 {
		c.SetMaxPayload(cfg.PayloadSize)
	}
	if cfg.RPS > 0 {
		c.SetRPS(cfg.RPS)
	}
	if cfg.IdleTimeout > 0 {
		c.SetIdleTimeout(cfg.IdleTimeout)
	}
	if cfg.Keepalive > 0 {
		c.SetKeepAlive(cfg.Keepalive)
	}
	if cfg.UDPTimeout > 0 {
		c.SetUDPTimeout(cfg.UDPTimeout)
	}
	if cfg.MaxNumLabels > 0 {
		c.SetMaxNumLabels(cfg.MaxNumLabels)
	}
	if cfg.ClientIDSize > 0 {
		c.SetClientIDSize(cfg.ClientIDSize)
	}
	if cfg.ResolverMode != "" {
		c.SetResolverMode(cfg.ResolverMode)
	}
	if cfg.RRSpread > 0 {
		c.SetRRSpreadCount(cfg.RRSpread)
	}
	if cfg.SocksUser != "" || cfg.SocksPass != "" {
		c.SetSocksCredentials(cfg.SocksUser, cfg.SocksPass)
	}
	if err := c.Start(); err != nil {
		return fmt.Errorf("vaydns start: %w", err)
	}
	fmt.Printf("sidecar: %s running on %s\n", cfg.Engine, cfg.Listen)
	return nil
}

func startSoar(cfg config) error {
	c, err := soar.NewClient(cfg.Resolvers, cfg.Domain, cfg.PublicKey, cfg.Listen)
	if err != nil {
		return fmt.Errorf("soar client: %w", err)
	}
	c.SetDiscovery(cfg.Discovery, cfg.Country)
	if cfg.Discovery && cfg.Candidates != "" {
		c.SetDiscoveryCandidates(cfg.Candidates)
	}
	if cfg.TCPMode != "" {
		c.SetTCPMode(cfg.TCPMode)
	}
	if cfg.SafeQName > 0 {
		c.SetSafeQName(cfg.SafeQName)
	}
	if err := c.Start(); err != nil {
		return fmt.Errorf("soar start: %w", err)
	}
	fmt.Printf("sidecar: %s running on %s\n", cfg.Engine, cfg.Listen)
	return nil
}
