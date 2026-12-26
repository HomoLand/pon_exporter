package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"html"
	"io"
	"log"
	"math"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"os"
	"os/signal"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/knownhosts"
)

const (
	maxTelnetBytes      = 1 << 20  // 1 MiB cap per Telnet readUntil buffer
	maxSSHStdoutBytes   = 1 << 20  // 1 MiB cap for SSH batch stdout
	maxSSHStderrBytes   = 16 << 10 // 16 KiB cap for SSH batch stderr
	maxHTTPBodyBytes    = 1 << 20  // 1 MiB cap for 8311 JSON response
	maxTelnetSBLen      = 4096     // max IAC SB subnegotiation bytes before reset
	telnetLogoutTimeout = 2 * time.Second
	defaultIntervalSec  = 60
	defaultTimeoutSec   = 15
	maxTimeoutSec       = 300
	promptTailBytes     = 512
)

var errOutputLimitExceeded = errors.New("output buffer limit exceeded")

type Config struct {
	ListenAddr        string   `json:"listen_addr"`
	ScrapeIntervalSec int      `json:"scrape_interval_sec"`
	Targets           []Target `json:"targets"`
}

type Target struct {
	Name           string   `json:"name"`
	Address        string   `json:"address"`
	Driver         string   `json:"driver"`
	Enabled        *bool    `json:"enabled,omitempty"`
	UserEnv        string   `json:"user_env"`
	PassEnv        string   `json:"pass_env"`
	MetricsURL     string   `json:"metrics_url,omitempty"`
	TLSSkipVerify  bool     `json:"tls_insecure_skip_verify,omitempty"`
	CACertPath     string   `json:"ca_cert_path,omitempty"`
	SSHUser        string   `json:"ssh_user,omitempty"`
	SSHKeyPath     string   `json:"ssh_key_path,omitempty"`
	KnownHostsPath string   `json:"known_hosts_path,omitempty"`
	BaseURL        string   `json:"base_url,omitempty"`
	HostHeader     string   `json:"host_header,omitempty"`
	LoginPath      string   `json:"login_path,omitempty"`
	LoginType      string   `json:"login_type,omitempty"`
	GponInfoPath   string   `json:"gpon_info_path,omitempty"`
	DeviceInfoPath string   `json:"device_info_path,omitempty"`
	LogoutPath     string   `json:"logout_path,omitempty"`
	Commands       []string `json:"commands"`
	PromptRegex    string   `json:"prompt_regex"`
	TimeoutSec     int      `json:"timeout_sec"`

	compiledPrompt *regexp.Regexp
}

func (t Target) isEnabled() bool {
	return t.Enabled == nil || *t.Enabled
}

type cmdOutput struct {
	Cmd    string
	Output string
}

type sourceStatus struct {
	hasHTTPS bool
	httpsOK  bool
	hasSSH   bool
	sshOK    bool
}

type opticSample struct {
	// Optical diagnostics
	RxPower     float64
	HasRx       bool
	TxPower     float64
	HasTx       bool
	Temperature float64
	HasTemp     bool
	Voltage     float64
	HasVolt     bool
	Bias        float64
	HasBias     bool
	LinkUp      float64
	HasLink     bool

	// Registration & ONT identity
	PloamState int
	HasPloam   bool
	OnuID      int
	HasOnuID   bool
	Vendor     string
	Model      string
	SN         string
	HWVer      string
	SWVer      string
	AccessMode string
	HasInfo    bool

	// System health
	UptimeSec  float64
	HasUptime  bool
	CPUPercent float64
	HasCPU     bool
	MemPercent float64
	HasMem     bool

	// PON MAC & FEC 64-bit counters
	RxPackets          uint64
	HasRxPackets       bool
	TxPackets          uint64
	HasTxPackets       bool
	RxBytes            uint64
	HasRxBytes         bool
	TxBytes            uint64
	HasTxBytes         bool
	DroppedPackets     uint64
	HasDroppedPackets  bool
	BipErrors          uint64
	HasBipErrors       bool
	PloamErrors        uint64
	HasPloamErrors     bool
	OmciOverflow       uint64
	HasOmciOverflow    bool
	FcsErrors          uint64
	HasFcsErrors       bool
	HecErrors          uint64
	HasHecErrors       bool
	FecCorrectedBytes  uint64
	HasFecCorrBytes    bool
	FecCorrectedCW     uint64
	HasFecCorrCW       bool
	FecUncorrectableCW uint64
	HasFecUncorrCW     bool
	FecTotalCW         uint64
	HasFecTotalCW      bool
	FecSeconds         uint64
	HasFecSeconds      bool

	// 8311 PRX126 extended telemetry
	PloamSubstate    int
	HasPloamSubstate bool
	CPU1TempC        float64
	HasCPU1Temp      bool
	CPU2TempC        float64
	HasCPU2Temp      bool
	EqDelay          uint64
	HasEqDelay       bool
	OnuRespTime      uint64
	HasOnuRespTime   bool
	FecDS            int
	HasFecDS         bool
	FecUS            int
	HasFecUS         bool
	EthLinkSpeedMbps float64
	HasEthSpeed      bool
	HecCorrected     uint64
	HasHecCorr       bool
	DiscGemFrames    uint64
	HasDiscGem       bool
	LodsEvents       uint64
	HasLodsEvents    bool
}

type targetState struct {
	mu            sync.Mutex // guards in-flight scrape (TryLock prevents overlapping ticks)
	target        Target
	sample        opticSample
	sources       sourceStatus
	scrapeSuccess bool
	lastScrapeTS  int64
}

type limitWriter struct {
	buf      bytes.Buffer
	limit    int
	truncate bool
	overflow bool
}

func (w *limitWriter) Write(p []byte) (int, error) {
	if w.buf.Len()+len(p) > w.limit {
		w.overflow = true
		if w.truncate {
			rem := w.limit - w.buf.Len()
			if rem > 0 {
				_, _ = w.buf.Write(p[:rem])
			}
			return len(p), nil
		}
		return 0, errOutputLimitExceeded
	}
	return w.buf.Write(p)
}

func (w *limitWriter) String() string {
	return w.buf.String()
}

var (
	reLogin    = regexp.MustCompile(`(?i)(?:login|user\s*name|username)\s*:\s*\z`)
	rePass     = regexp.MustCompile(`(?i)password\s*:\s*\z`)
	reAuthFail = regexp.MustCompile(`(?i)(?:login incorrect|authentication failed|bad password|invalid password|access denied|(?:^|\n)\s*login failed)`)
	rePloam    = regexp.MustCompile(`(?i)\bO([1-7])\b`)
	reANSI     = regexp.MustCompile(`\x1b\[[0-?]*[ -/]*[@-~]`)
	reCLIError = regexp.MustCompile(`(?i)(?:command is not existed|unknown command|invalid command|command not found|syntax error)`)
	iacBytes   = map[byte]bool{251: true, 252: true, 253: true, 254: true}

	// Huawei B850-5E4P (WAP>) regexes — \b anchors prevent RfRxPower collision
	reHwRx        = regexp.MustCompile(`(?i)\bRxPower\s*:\s*(-?[0-9]+(?:\.[0-9]+)?)`)
	reHwTx        = regexp.MustCompile(`(?i)\bTxPower\s*:\s*(-?[0-9]+(?:\.[0-9]+)?)`)
	reHwTemp      = regexp.MustCompile(`(?i)\bTemperature\s*:\s*(-?[0-9]+(?:\.[0-9]+)?)`)
	reHwVolt      = regexp.MustCompile(`(?i)\bVoltage\s*:\s*([0-9]+(?:\.[0-9]+)?)`)
	reHwBias      = regexp.MustCompile(`(?i)\bBias\s*:\s*([0-9]+(?:\.[0-9]+)?)`)
	reHwLink      = regexp.MustCompile(`(?i)\bLinkStatus\s*:\s*([a-z0-9_-]+)`)
	reHwOnuID     = regexp.MustCompile(`(?i)\bonuid\s*:\s*([0-9]+)`)
	reHwRegStatus = regexp.MustCompile(`(?i)\breg\s+status\s*:\s*(O[1-7])\b`)
	reHwMfr       = regexp.MustCompile(`(?mi)^\s*Manufacturer\s*=\s*(.+?)\s*$`)
	reHwModel     = regexp.MustCompile(`(?mi)^\s*ModelName\s*=\s*(.+?)\s*$`)
	reHwUpTime    = regexp.MustCompile(`(?i)\bUpTime\s*=\s*([0-9]+)\s*seconds?`)
	reHwVer       = regexp.MustCompile(`(?mi)^\s*hardware\s+version\s*=\s*(.+?)\s*$`)
	reHwSwVer     = regexp.MustCompile(`(?mi)^\s*main\s+software\s+version\s*=\s*(.+?)\s*$`)
	reHwSN        = regexp.MustCompile(`(?mi)^\s*sn\s*=\s*(\S+)`)
	reHwAccess    = regexp.MustCompile(`(?i)access\s+mode\s+is\s+(\S+)`)
	reHwCPU       = regexp.MustCompile(`(?i)\bCpuUsed\s*=\s*([0-9]+(?:\.[0-9]+)?)`)
	reHwMem       = regexp.MustCompile(`(?i)\bMemUsed\s*=\s*([0-9]+(?:\.[0-9]+)?)`)
	reHwRxPkts    = regexp.MustCompile(`(?mi)^\s*Rx\s+packets\s*:\s*([0-9]+)`)
	reHwTxPkts    = regexp.MustCompile(`(?mi)^\s*Tx\s+packets\s*:\s*([0-9]+)`)
	reHwRxOct     = regexp.MustCompile(`(?mi)^\s*Rx\s+octets\s*:\s*([0-9]+)`)
	reHwTxOct     = regexp.MustCompile(`(?mi)^\s*Tx\s+octets\s*:\s*([0-9]+)`)
	reHwDrop      = regexp.MustCompile(`(?mi)^\s*Dropped\s+packets\s*:\s*([0-9]+)`)
	reHwBipErr    = regexp.MustCompile(`(?mi)^\s*Bip\s+err\s*:\s*([0-9]+)`)
	reHwPloamBad  = regexp.MustCompile(`(?mi)^\s*Rx\s+ploam\s+wrong\s*:\s*([0-9]+)`)
	reHwPloamDrop = regexp.MustCompile(`(?mi)^\s*Rx\s+ploam\s+drop\s*:\s*([0-9]+)`)
	reHwOmciOvf   = regexp.MustCompile(`(?mi)^\s*Rx\s+omci\s+overflow\s*:\s*([0-9]+)`)

	// ZTE F7005MV3 (/ # BusyBox) regexes — SupplyVo[lt]tage handles firmware spelling
	reZteQoeRx        = regexp.MustCompile(`(?mi)^\s*RxPower\s*=\s*([0-9]+)`)
	reZteQoeTx        = regexp.MustCompile(`(?mi)^\s*TxPower\s*=\s*([0-9]+)`)
	reZteQoeTemp      = regexp.MustCompile(`(?mi)^\s*Temperature\s*=\s*([0-9]+)`)
	reZteQoeVolt      = regexp.MustCompile(`(?mi)^\s*SupplyVo[lt]tage\s*=\s*([0-9]+)`)
	reZteInfoRx       = regexp.MustCompile(`(?i)\bPONRPower\s*=\s*(-?[0-9]+(?:\.[0-9]+)?)`)
	reZteInfoTx       = regexp.MustCompile(`(?i)\bPONTPower\s*=\s*(-?[0-9]+(?:\.[0-9]+)?)`)
	reZteInfoTemp     = regexp.MustCompile(`(?i)\bTemperature\s*=\s*(-?[0-9]+(?:\.[0-9]+)?)`)
	reZteState        = regexp.MustCompile(`(?i)gpon\s+state\s+is\s+\[(O[1-7])\]`)
	reZteStateAlt     = regexp.MustCompile(`(?i)\[(O[1-7])\]`)
	reZteFecCBytes    = regexp.MustCompile(`(?i)FEC\s+correctedBytes\s*:\s*([0-9]+)`)
	reZteFecCCW       = regexp.MustCompile(`(?i)FEC\s+correctedCodeWords\s*:\s*([0-9]+)`)
	reZteFecUCW       = regexp.MustCompile(`(?i)FEC\s+uncorrectableCodeWords\s*:\s*([0-9]+)`)
	reZteFecTotCW     = regexp.MustCompile(`(?i)FEC\s+totalCodeWords\s*:\s*([0-9]+)`)
	reZteFecSec       = regexp.MustCompile(`(?i)FEC\s+FECSeconds\s*:\s*([0-9]+)`)
	reZteTxPkts       = regexp.MustCompile(`(?mi)^\s*TxEthPackets\s*:\s*([0-9]+)`)
	reZteTxBytes      = regexp.MustCompile(`(?mi)^\s*TxEthBytes\s*:\s*([0-9]+)`)
	reZteRxPkts       = regexp.MustCompile(`(?mi)^\s*RxEthPackets\s*:\s*([0-9]+)`)
	reZteRxBytes      = regexp.MustCompile(`(?mi)^\s*RxEthBytes\s*:\s*([0-9]+)`)
	reZteRxDrop       = regexp.MustCompile(`(?mi)^\s*RxEthDropPackets\s*:\s*([0-9]+)`)
	reZteRxFcs        = regexp.MustCompile(`(?mi)^\s*RxFcsErrPackets\s*:\s*([0-9]+)`)
	reZteRxHec        = regexp.MustCompile(`(?mi)^\s*RxHecError\s*:\s*([0-9]+)`)
	reZteDMTag        = regexp.MustCompile(`<DM\b([^>]*)/?>`)
	reZteAttrName     = regexp.MustCompile(`\bname\s*=\s*(?:"([^"]*)"|'([^']*)')`)
	reZteAttrVal      = regexp.MustCompile(`\bval\s*=\s*(?:"([^"]*)"|'([^']*)')`)
	reProcUptime      = regexp.MustCompile(`(?m)^\s*([0-9]+(?:\.[0-9]+)?)\s+[0-9]+(?:\.[0-9]+)?\s*$`)
	reMemTotal        = regexp.MustCompile(`(?mi)^\s*MemTotal:\s*([0-9]+)`)
	reMemAvail        = regexp.MustCompile(`(?mi)^\s*MemAvailable:\s*([0-9]+)`)
	reMemFree         = regexp.MustCompile(`(?mi)^\s*MemFree:\s*([0-9]+)`)
	reMemBuffers      = regexp.MustCompile(`(?mi)^\s*Buffers:\s*([0-9]+)`)
	reMemCached       = regexp.MustCompile(`(?mi)^\s*Cached:\s*([0-9]+)`)
	reMemSReclaimable = regexp.MustCompile(`(?mi)^\s*SReclaimable:\s*([0-9]+)`)

	// Lantiq Falcon (MA5671A OpenWrt SFP 7.5.3) OMCI & OpenWrt regexes
	reLantiqClassID   = regexp.MustCompile(`(?mi)^\s*Class\s+ID\s*=\s*([0-9]+)`)
	reLantiqOMCIAttr  = regexp.MustCompile(`(?ms)^\s*(\d+)\s+([^\n]+?)\s+\d+b\s+(?:STR|UINT|SINT|ENUM)\s+[^\n]*\n\s*(0x[0-9a-fA-F]+(?:\s+0x[0-9a-fA-F]+)*)(?:\s+\((-?[0-9]+)\))?`)
	reOpenWrtDesc     = regexp.MustCompile(`(?mi)^\s*DISTRIB_DESCRIPTION\s*=\s*"?([^"\r\n]+)"?\s*$`)
	reLantiqTemp      = regexp.MustCompile(`(?i)\btemperature\s*=\s*(-?[0-9]+(?:\.[0-9]+)?)`)
	reLantiqVoltFine  = regexp.MustCompile(`(?i)\bvoltage_fine_val\s*=\s*([0-9]+)`)
	reLantiqBias      = regexp.MustCompile(`(?i)\bbias_current\s*=\s*([0-9]+)`)
	reLantiqLinkStat  = regexp.MustCompile(`(?i)\blink_status\s*=\s*([0-9]+)`)
	reLantiqGoiReady  = regexp.MustCompile(`(?i)\bgoi_ready\s*=\s*([0-9]+)`)
	reLantiqLOS       = regexp.MustCompile(`(?i)\bloss_of_signal\s*=\s*([0-9]+)`)
	reLantiqCurrState = regexp.MustCompile(`(?i)\bcurr_state\s*=\s*([0-9]+)`)

	// E8-C / Youhua PT9500-H10 micro_httpd JS variable regexes
	reE8CPassword = regexp.MustCompile(`(?i)(?:id\s*=\s*["']?password_id["']?|function\s+login_button\s*\()`)
)

func isFinite(v float64) bool {
	return !math.IsNaN(v) && !math.IsInf(v, 0)
}

func round2(v float64) float64 {
	return math.Round(v*100) / 100
}

func round3(v float64) float64 {
	return math.Round(v*1000) / 1000
}

func safeAddUint64(a, b uint64) uint64 {
	if math.MaxUint64-a < b {
		return math.MaxUint64
	}
	return a + b
}

func sff8472PowerDBm(raw float64) (float64, bool) {
	if !isFinite(raw) || raw <= 0 || raw > 65535 {
		return 0, false
	}
	dbm := 10 * math.Log10(raw*0.0001)
	if !isFinite(dbm) {
		return 0, false
	}
	return round2(dbm), true
}

func sff8472TempC(raw uint64) (float64, bool) {
	if raw > 65535 {
		return 0, false
	}
	return round2(float64(int16(uint16(raw))) / 256.0), true
}

func parsePloamCode(s string) (int, bool) {
	m := rePloam.FindStringSubmatch(s)
	if len(m) != 2 {
		return 0, false
	}
	v, err := strconv.Atoi(m[1])
	if err != nil || v < 1 || v > 7 {
		return 0, false
	}
	return v, true
}

func matchFloat(re *regexp.Regexp, s string) (float64, bool) {
	m := re.FindStringSubmatch(s)
	if len(m) != 2 {
		return 0, false
	}
	v, err := strconv.ParseFloat(m[1], 64)
	if err != nil || !isFinite(v) {
		return 0, false
	}
	return v, true
}

func matchUint(re *regexp.Regexp, s string) (uint64, bool) {
	m := re.FindStringSubmatch(s)
	if len(m) != 2 {
		return 0, false
	}
	v, err := strconv.ParseUint(m[1], 10, 64)
	if err != nil {
		return 0, false
	}
	return v, true
}

func matchString(re *regexp.Regexp, s string) (string, bool) {
	m := re.FindStringSubmatch(s)
	if len(m) != 2 {
		return "", false
	}
	return strings.TrimSpace(m[1]), true
}

func parseMeminfoPercent(raw string) (float64, bool) {
	tot, okTot := matchFloat(reMemTotal, raw)
	if !okTot || tot <= 0 {
		return 0, false
	}
	avail, okAvail := matchFloat(reMemAvail, raw)
	if !okAvail {
		mf, okMF := matchFloat(reMemFree, raw)
		buf, okBuf := matchFloat(reMemBuffers, raw)
		cac, okCac := matchFloat(reMemCached, raw)
		srec, okSrec := matchFloat(reMemSReclaimable, raw)
		if !okMF && !okBuf && !okCac && !okSrec {
			return 0, false
		}
		avail = mf + buf + cac + srec
	}
	used := tot - avail
	if used < 0 {
		used = 0
	}
	pct := round2(used / tot * 100.0)
	if !isFinite(pct) {
		return 0, false
	}
	return pct, true
}

func defaultPromptForDriver(driver string) string {
	switch driver {
	case "huawei_telnet":
		return `(?:^|\n)(?:SU_)?WAP>\s*\z`
	case "zte_telnet":
		return `(?:^|\n)(?:/ # |~ # |[^\s]* # )\s*\z`
	default:
		return `(?:^|\n)(?:(?:SU_)?WAP>|(?:/ # |~ # |[^\s]* # ))\s*\z`
	}
}

func logoutCommandForDriver(driver string) string {
	if driver == "zte_telnet" {
		return "exit\r\n"
	}
	return "quit\r\n"
}

func hasCtlChars(s string, allowCRLF bool) bool {
	for i := 0; i < len(s); i++ {
		b := s[i]
		if b == 0 {
			return true
		}
		if !allowCRLF && (b == '\r' || b == '\n') {
			return true
		}
	}
	return false
}

func validateConfig(cfg *Config) error {
	if cfg.ListenAddr == "" {
		cfg.ListenAddr = ":9810"
	}
	if cfg.ScrapeIntervalSec < 0 {
		return fmt.Errorf("scrape_interval_sec must be >= 0, got %d", cfg.ScrapeIntervalSec)
	}
	if cfg.ScrapeIntervalSec == 0 {
		cfg.ScrapeIntervalSec = defaultIntervalSec
	}
	if len(cfg.Targets) == 0 {
		return errors.New("config must define at least one target")
	}

	seen := make(map[string]bool, len(cfg.Targets))
	for i := range cfg.Targets {
		t := &cfg.Targets[i]
		t.Name = strings.TrimSpace(t.Name)
		if t.Name == "" {
			return fmt.Errorf("target[%d]: name must not be empty", i)
		}
		if seen[t.Name] {
			return fmt.Errorf("target[%d]: duplicate target name %q", i, t.Name)
		}
		seen[t.Name] = true

		if t.TimeoutSec < 0 || t.TimeoutSec > maxTimeoutSec {
			return fmt.Errorf("target %q: timeout_sec must be between 0 and %d, got %d", t.Name, maxTimeoutSec, t.TimeoutSec)
		}
		if t.TimeoutSec == 0 {
			t.TimeoutSec = defaultTimeoutSec
		}
		if t.TimeoutSec >= cfg.ScrapeIntervalSec {
			return fmt.Errorf("target %q: timeout_sec (%d) must be less than scrape_interval_sec (%d)", t.Name, t.TimeoutSec, cfg.ScrapeIntervalSec)
		}

		switch t.Driver {
		case "pon_8311":
			hasHTTPS := t.MetricsURL != ""
			hasSSH := t.Address != "" && len(t.Commands) > 0
			if !hasHTTPS && !hasSSH {
				return fmt.Errorf("target %q: pon_8311 requires metrics_url and/or (address + commands)", t.Name)
			}
			if hasHTTPS {
				if err := validateHTTPURL(t.MetricsURL); err != nil {
					return fmt.Errorf("target %q: invalid metrics_url: %w", t.Name, err)
				}
			}
			if hasSSH {
				if t.SSHKeyPath == "" {
					return fmt.Errorf("target %q: pon_8311 SSH requires ssh_key_path", t.Name)
				}
				if t.KnownHostsPath == "" {
					return fmt.Errorf("target %q: pon_8311 SSH requires known_hosts_path", t.Name)
				}
			}
			for _, c := range t.Commands {
				if hasCtlChars(c, true) {
					return fmt.Errorf("target %q: SSH command contains NUL byte", t.Name)
				}
			}
		case "huawei_telnet", "zte_telnet":
			if t.Address == "" {
				return fmt.Errorf("target %q: %s requires address", t.Name, t.Driver)
			}
			if t.UserEnv == "" || t.PassEnv == "" {
				return fmt.Errorf("target %q: %s requires user_env and pass_env", t.Name, t.Driver)
			}
			if len(t.Commands) == 0 {
				return fmt.Errorf("target %q: %s requires at least one command", t.Name, t.Driver)
			}
			for _, c := range t.Commands {
				if hasCtlChars(c, false) {
					return fmt.Errorf("target %q: telnet command %q contains control characters", t.Name, c)
				}
			}
			promptExpr := t.PromptRegex
			if promptExpr == "" {
				promptExpr = defaultPromptForDriver(t.Driver)
			}
			re, err := regexp.Compile(promptExpr)
			if err != nil {
				return fmt.Errorf("target %q: invalid prompt_regex: %w", t.Name, err)
			}
			t.compiledPrompt = re
		case "lantiq_ssh":
			if t.Address == "" {
				return fmt.Errorf("target %q: lantiq_ssh requires address", t.Name)
			}
			if len(t.Commands) == 0 {
				return fmt.Errorf("target %q: lantiq_ssh requires at least one command", t.Name)
			}
			if t.KnownHostsPath == "" {
				return fmt.Errorf("target %q: lantiq_ssh requires known_hosts_path", t.Name)
			}
			if t.SSHKeyPath == "" && t.PassEnv == "" {
				return fmt.Errorf("target %q: lantiq_ssh requires ssh_key_path and/or pass_env", t.Name)
			}
			for _, c := range t.Commands {
				if hasCtlChars(c, true) {
					return fmt.Errorf("target %q: SSH command contains NUL byte", t.Name)
				}
			}
		case "e8c_http":
			if t.BaseURL == "" {
				return fmt.Errorf("target %q: e8c_http requires base_url", t.Name)
			}
			if err := validateHTTPURL(t.BaseURL); err != nil {
				return fmt.Errorf("target %q: invalid base_url: %w", t.Name, err)
			}
			if t.PassEnv == "" {
				return fmt.Errorf("target %q: e8c_http requires pass_env", t.Name)
			}
			if hasCtlChars(t.HostHeader, false) {
				return fmt.Errorf("target %q: e8c_http host_header contains control characters", t.Name)
			}
			if t.LoginType != "" && t.LoginType != "adm" && t.LoginType != "usr" {
				return fmt.Errorf("target %q: e8c_http login_type must be adm or usr, got %q", t.Name, t.LoginType)
			}
			for _, p := range []struct {
				name string
				val  string
			}{
				{"login_path", t.LoginPath},
				{"gpon_info_path", t.GponInfoPath},
				{"device_info_path", t.DeviceInfoPath},
				{"logout_path", t.LogoutPath},
			} {
				if p.val != "" && !strings.HasPrefix(p.val, "/") {
					return fmt.Errorf("target %q: %s must start with '/'", t.Name, p.name)
				}
			}
		default:
			return fmt.Errorf("target %q: unsupported driver %q (expected pon_8311, huawei_telnet, zte_telnet, lantiq_ssh, or e8c_http)", t.Name, t.Driver)
		}
	}
	return nil
}

func validateHTTPURL(rawURL string) error {
	u, err := url.Parse(rawURL)
	if err != nil {
		return err
	}
	if u.Scheme != "https" && u.Scheme != "http" {
		return fmt.Errorf("unsupported URL scheme %q (must be https or http)", u.Scheme)
	}
	if u.Host == "" {
		return errors.New("URL host must not be empty")
	}
	return nil
}

func parseHuaweiOutput(outputs []cmdOutput) opticSample {
	var s opticSample
	for _, co := range outputs {
		cmd := strings.ToLower(strings.TrimSpace(co.Cmd))
		raw := co.Output
		switch {
		case strings.Contains(cmd, "display optic"):
			if v, ok := matchFloat(reHwRx, raw); ok {
				s.RxPower, s.HasRx = v, true
			}
			if v, ok := matchFloat(reHwTx, raw); ok {
				s.TxPower, s.HasTx = v, true
			}
			if v, ok := matchFloat(reHwTemp, raw); ok {
				s.Temperature, s.HasTemp = v, true
			}
			if v, ok := matchFloat(reHwVolt, raw); ok {
				if v > 100 {
					v = round3(v / 1000.0)
				}
				if isFinite(v) {
					s.Voltage, s.HasVolt = v, true
				}
			}
			if v, ok := matchFloat(reHwBias, raw); ok {
				s.Bias, s.HasBias = v, true
			}
			if st, ok := matchString(reHwLink, raw); ok {
				switch strings.ToLower(st) {
				case "ok", "up", "o5", "registered", "normal", "active", "1":
					s.LinkUp = 1
				default:
					s.LinkUp = 0
				}
				s.HasLink = true
			}
		case strings.Contains(cmd, "display onu info"):
			if v, ok := matchUint(reHwOnuID, raw); ok && v <= math.MaxInt32 {
				s.OnuID, s.HasOnuID = int(v), true
			}
			if st, ok := matchString(reHwRegStatus, raw); ok {
				if code, ok := parsePloamCode(st); ok {
					s.PloamState, s.HasPloam = code, true
				}
			}
		case strings.Contains(cmd, "display deviceinfo"):
			if v, ok := matchString(reHwMfr, raw); ok {
				s.Vendor = v
			}
			if v, ok := matchString(reHwModel, raw); ok {
				s.Model = v
			}
			if v, ok := matchFloat(reHwUpTime, raw); ok {
				s.UptimeSec, s.HasUptime = v, true
			}
		case strings.Contains(cmd, "display version"):
			if v, ok := matchString(reHwVer, raw); ok {
				s.HWVer = v
			}
			if v, ok := matchString(reHwSwVer, raw); ok {
				s.SWVer = v
			}
		case strings.Contains(cmd, "display sn"):
			if v, ok := matchString(reHwSN, raw); ok {
				s.SN = v
			}
		case strings.Contains(cmd, "display access mode"):
			if v, ok := matchString(reHwAccess, raw); ok {
				s.AccessMode = strings.TrimRight(v, ".,;:!")
			}
		case strings.Contains(cmd, "display sysinfo"):
			if v, ok := matchFloat(reHwCPU, raw); ok && v >= 0 && v <= 100 {
				s.CPUPercent, s.HasCPU = v, true
			}
			if v, ok := matchFloat(reHwMem, raw); ok && v >= 0 && v <= 100 {
				s.MemPercent, s.HasMem = v, true
			}
		case strings.Contains(cmd, "display pon statistics"):
			if v, ok := matchUint(reHwRxPkts, raw); ok {
				s.RxPackets, s.HasRxPackets = v, true
			}
			if v, ok := matchUint(reHwTxPkts, raw); ok {
				s.TxPackets, s.HasTxPackets = v, true
			}
			if v, ok := matchUint(reHwRxOct, raw); ok {
				s.RxBytes, s.HasRxBytes = v, true
			}
			if v, ok := matchUint(reHwTxOct, raw); ok {
				s.TxBytes, s.HasTxBytes = v, true
			}
			if v, ok := matchUint(reHwDrop, raw); ok {
				s.DroppedPackets, s.HasDroppedPackets = v, true
			}
			if v, ok := matchUint(reHwBipErr, raw); ok {
				s.BipErrors, s.HasBipErrors = v, true
			}
			// NOTE: retains combined pon_mac_ploam_errors_total (wrong + dropped) for backwards compat.
			bad, okBad := matchUint(reHwPloamBad, raw)
			drp, okDrp := matchUint(reHwPloamDrop, raw)
			if okBad || okDrp {
				s.PloamErrors, s.HasPloamErrors = safeAddUint64(bad, drp), true
			}
			if v, ok := matchUint(reHwOmciOvf, raw); ok {
				s.OmciOverflow, s.HasOmciOverflow = v, true
			}
		}
	}
	if !s.HasLink && s.HasPloam {
		if s.PloamState == 5 {
			s.LinkUp = 1
		}
		s.HasLink = true
	}
	if s.Vendor != "" || s.Model != "" || s.SN != "" || s.HWVer != "" || s.SWVer != "" || s.AccessMode != "" {
		s.HasInfo = true
	}
	return s
}

func parseZTEDevInfo(raw string, s *opticSample) {
	for _, tm := range reZteDMTag.FindAllStringSubmatch(raw, -1) {
		attrs := tm[1]
		nm := reZteAttrName.FindStringSubmatch(attrs)
		vm := reZteAttrVal.FindStringSubmatch(attrs)
		if len(nm) != 3 || len(vm) != 3 {
			continue
		}
		name := nm[1]
		if name == "" {
			name = nm[2]
		}
		val := vm[1]
		if val == "" {
			val = vm[2]
		}
		val = strings.TrimSpace(html.UnescapeString(val))
		switch name {
		case "ManuFacturer":
			s.Vendor = val
		case "ModelName":
			s.Model = val
		case "SerialNumber":
			s.SN = val
		case "HardwareVer":
			s.HWVer = val
		case "SoftwareVer":
			s.SWVer = val
		}
	}
}

func parseZTEOutput(outputs []cmdOutput) opticSample {
	var s opticSample
	var qoeSawZeroRx, qoeSawZeroTx bool
	var fallbackRx, fallbackTx, fallbackTemp float64
	var hasFallbackRx, hasFallbackTx, hasFallbackTemp bool

	for _, co := range outputs {
		cmd := strings.ToLower(strings.TrimSpace(co.Cmd))
		raw := co.Output
		switch {
		case strings.Contains(cmd, "getqoepara"):
			if v, ok := matchUint(reZteQoeRx, raw); ok {
				if v == 0 {
					qoeSawZeroRx = true
				} else if dbm, ok := sff8472PowerDBm(float64(v)); ok {
					s.RxPower, s.HasRx = dbm, true
				}
			}
			if v, ok := matchUint(reZteQoeTx, raw); ok {
				if v == 0 {
					qoeSawZeroTx = true
				} else if dbm, ok := sff8472PowerDBm(float64(v)); ok {
					s.TxPower, s.HasTx = dbm, true
				}
			}
			if v, ok := matchUint(reZteQoeTemp, raw); ok {
				if tempC, ok := sff8472TempC(v); ok {
					s.Temperature, s.HasTemp = tempC, true
				}
			}
			if v, ok := matchUint(reZteQoeVolt, raw); ok && v <= 65535 {
				s.Voltage, s.HasVolt = round3(float64(v)/10000.0), true
			}
		case strings.Contains(cmd, "getopticalinfo"):
			if v, ok := matchFloat(reZteInfoRx, raw); ok {
				fallbackRx, hasFallbackRx = v, true
			}
			if v, ok := matchFloat(reZteInfoTx, raw); ok {
				fallbackTx, hasFallbackTx = v, true
			}
			if v, ok := matchFloat(reZteInfoTemp, raw); ok {
				fallbackTemp, hasFallbackTemp = v, true
			}
		case strings.Contains(cmd, "-gstate"):
			st, ok := matchString(reZteState, raw)
			if !ok {
				st, ok = matchString(reZteStateAlt, raw)
			}
			if ok {
				if code, ok := parsePloamCode(st); ok {
					s.PloamState, s.HasPloam = code, true
					if code == 5 {
						s.LinkUp = 1
					} else {
						s.LinkUp = 0
					}
					s.HasLink = true
				}
			}
		case strings.Contains(cmd, "-gfeccounters"):
			if v, ok := matchUint(reZteFecCBytes, raw); ok {
				s.FecCorrectedBytes, s.HasFecCorrBytes = v, true
			}
			if v, ok := matchUint(reZteFecCCW, raw); ok {
				s.FecCorrectedCW, s.HasFecCorrCW = v, true
			}
			if v, ok := matchUint(reZteFecUCW, raw); ok {
				s.FecUncorrectableCW, s.HasFecUncorrCW = v, true
			}
			if v, ok := matchUint(reZteFecTotCW, raw); ok {
				s.FecTotalCW, s.HasFecTotalCW = v, true
			}
			if v, ok := matchUint(reZteFecSec, raw); ok {
				s.FecSeconds, s.HasFecSeconds = v, true
			}
		case strings.Contains(cmd, "-gponstat"):
			if v, ok := matchUint(reZteTxPkts, raw); ok {
				s.TxPackets, s.HasTxPackets = v, true
			}
			if v, ok := matchUint(reZteTxBytes, raw); ok {
				s.TxBytes, s.HasTxBytes = v, true
			}
			if v, ok := matchUint(reZteRxPkts, raw); ok {
				s.RxPackets, s.HasRxPackets = v, true
			}
			if v, ok := matchUint(reZteRxBytes, raw); ok {
				s.RxBytes, s.HasRxBytes = v, true
			}
			if v, ok := matchUint(reZteRxDrop, raw); ok {
				s.DroppedPackets, s.HasDroppedPackets = v, true
			}
			if v, ok := matchUint(reZteRxFcs, raw); ok {
				s.FcsErrors, s.HasFcsErrors = v, true
			}
			if v, ok := matchUint(reZteRxHec, raw); ok {
				s.HecErrors, s.HasHecErrors = v, true
			}
		case strings.Contains(cmd, "devinfo"):
			parseZTEDevInfo(raw, &s)
		case strings.Contains(cmd, "/proc/uptime"):
			if v, ok := matchFloat(reProcUptime, raw); ok {
				s.UptimeSec, s.HasUptime = v, true
			}
		case strings.Contains(cmd, "/proc/meminfo"):
			if pct, ok := parseMeminfoPercent(raw); ok {
				s.MemPercent, s.HasMem = pct, true
			}
		}
	}

	if !s.HasRx {
		if hasFallbackRx && fallbackRx != 0 {
			s.RxPower, s.HasRx = fallbackRx, true
		} else if qoeSawZeroRx || (hasFallbackRx && fallbackRx == 0) {
			// ZTE reports 0 on LOS; emit -40 dBm floor so PONRxPowerLow fires consistently.
			s.RxPower, s.HasRx = -40, true
		}
	}
	if !s.HasTx && hasFallbackTx && !(qoeSawZeroTx && fallbackTx == 0) {
		s.TxPower, s.HasTx = fallbackTx, true
	}
	if !s.HasTemp && hasFallbackTemp {
		s.Temperature, s.HasTemp = fallbackTemp, true
	}
	// Default access_mode to "gpon" only for confirmed ZTE F7005* hardware.
	if s.AccessMode == "" && strings.HasPrefix(strings.ToUpper(s.Model), "F7005") {
		s.AccessMode = "gpon"
	}
	if s.Vendor != "" || s.Model != "" || s.SN != "" || s.HWVer != "" || s.SWVer != "" {
		s.HasInfo = true
	}
	return s
}

type metrics8311JSON struct {
	RxPowerDBm    *float64 `json:"rx_power_dBm"`
	TxPowerDBm    *float64 `json:"tx_power_dBm"`
	OpticTempC    *float64 `json:"optic_tempC"`
	ModuleVoltage *float64 `json:"module_voltage"`
	TxBiasMA      *float64 `json:"tx_bias_mA"`
	CPU1TempC     *float64 `json:"cpu1_tempC"`
	CPU2TempC     *float64 `json:"cpu2_tempC"`
	PloamState    *int     `json:"ploam_state"`
}

func isKVSpace(b byte) bool {
	return b == ' ' || b == '\t' || b == '\r' || b == '\n'
}

func findKVToken(raw, key string) (val string, quoted bool, ok bool) {
	n := len(raw)
	for i := 0; i < n; {
		for i < n && isKVSpace(raw[i]) {
			i++
		}
		if i >= n {
			break
		}
		eq := -1
		j := i
		for j < n && !isKVSpace(raw[j]) {
			if raw[j] == '=' {
				eq = j
				break
			}
			j++
		}
		if eq < 0 {
			i = j
			continue
		}
		k := raw[i:eq]
		pos := eq + 1
		if pos < n && raw[pos] == '"' {
			pos++
			start := pos
			for pos < n && raw[pos] != '"' {
				pos++
			}
			if pos >= n {
				break
			}
			v := raw[start:pos]
			pos++
			if k == key {
				return v, true, true
			}
			i = pos
			continue
		}
		start := pos
		for pos < n && !isKVSpace(raw[pos]) {
			pos++
		}
		v := raw[start:pos]
		if k == key {
			return v, false, true
		}
		i = pos
	}
	return "", false, false
}

func parseKVUint(raw, key string) (uint64, bool) {
	val, quoted, ok := findKVToken(raw, key)
	if !ok || quoted || val == "" {
		return 0, false
	}
	v, err := strconv.ParseUint(val, 10, 64)
	if err != nil {
		return 0, false
	}
	return v, true
}

func parseKVString(raw, key string) (string, bool) {
	val, quoted, ok := findKVToken(raw, key)
	if !ok || !quoted {
		return "", false
	}
	return strings.TrimSpace(val), true
}

func normalize8311Ploam(v int) (mainState int, subState int, hasSub bool, ok bool) {
	if v >= 1 && v <= 7 {
		return v, 0, false, true
	}
	if v >= 10 && v <= 79 {
		return v / 10, v, true, true
	}
	return 0, 0, false, false
}

func ponModeName(mode uint64) string {
	switch mode {
	case 1:
		return "gpon"
	case 2:
		return "xgpon"
	case 3:
		return "xgspon"
	case 4:
		return "ngpon2"
	default:
		return ""
	}
}

func trimQuotes(s string) string {
	s = strings.TrimSpace(s)
	if len(s) >= 2 {
		if (s[0] == '"' && s[len(s)-1] == '"') || (s[0] == '\'' && s[len(s)-1] == '\'') {
			return s[1 : len(s)-1]
		}
	}
	return s
}

func parse8311Output(jsonBody []byte, outputs []cmdOutput) opticSample {
	s, err := parse8311OutputChecked(jsonBody, outputs)
	if err != nil {
		log.Printf("8311 JSON parse warning: %v", err)
	}
	return s
}

func parse8311OutputChecked(jsonBody []byte, outputs []cmdOutput) (opticSample, error) {
	var parsedJSON *metrics8311JSON
	var jsonParseErr error
	if len(bytes.TrimSpace(jsonBody)) > 0 {
		var j metrics8311JSON
		if err := json.Unmarshal(jsonBody, &j); err != nil {
			jsonParseErr = fmt.Errorf("decode 8311 JSON: %w", err)
		} else {
			parsedJSON = &j
		}
	}
	return merge8311Data(parsedJSON, outputs), jsonParseErr
}

func merge8311Data(j *metrics8311JSON, outputs []cmdOutput) opticSample {
	var s opticSample
	if j != nil {
		if j.RxPowerDBm != nil && isFinite(*j.RxPowerDBm) {
			s.RxPower, s.HasRx = *j.RxPowerDBm, true
		}
		if j.TxPowerDBm != nil && isFinite(*j.TxPowerDBm) {
			s.TxPower, s.HasTx = *j.TxPowerDBm, true
		}
		if j.OpticTempC != nil && isFinite(*j.OpticTempC) {
			s.Temperature, s.HasTemp = *j.OpticTempC, true
		}
		if j.ModuleVoltage != nil && isFinite(*j.ModuleVoltage) {
			s.Voltage, s.HasVolt = *j.ModuleVoltage, true
		}
		if j.TxBiasMA != nil && isFinite(*j.TxBiasMA) {
			s.Bias, s.HasBias = *j.TxBiasMA, true
		}
		if j.CPU1TempC != nil && isFinite(*j.CPU1TempC) {
			s.CPU1TempC, s.HasCPU1Temp = *j.CPU1TempC, true
		}
		if j.CPU2TempC != nil && isFinite(*j.CPU2TempC) {
			s.CPU2TempC, s.HasCPU2Temp = *j.CPU2TempC, true
		}
		if j.PloamState != nil {
			if ms, sub, hasSub, ok := normalize8311Ploam(*j.PloamState); ok {
				s.PloamState, s.HasPloam = ms, true
				if hasSub {
					s.PloamSubstate, s.HasPloamSubstate = sub, true
				}
			}
		}
	}

	var fwVariant string
	for _, co := range outputs {
		cmd := strings.ToLower(strings.TrimSpace(co.Cmd))
		raw := co.Output
		switch {
		case strings.Contains(cmd, "gpon_status_get"):
			if v, ok := parseKVUint(raw, "ploam_state"); ok && v <= math.MaxInt32 {
				if ms, sub, hasSub, okP := normalize8311Ploam(int(v)); okP {
					if !s.HasPloam {
						s.PloamState, s.HasPloam = ms, true
						if hasSub {
							s.PloamSubstate, s.HasPloamSubstate = sub, true
						}
					} else if !s.HasPloamSubstate && hasSub && ms == s.PloamState {
						// Only attach SSH substate when its main state matches JSON to prevent mismatched pairs.
						s.PloamSubstate, s.HasPloamSubstate = sub, true
					}
				}
			}
			if v, ok := parseKVUint(raw, "onu_id"); ok && v <= math.MaxInt32 {
				s.OnuID, s.HasOnuID = int(v), true
			}
			if v, ok := parseKVUint(raw, "eq_del"); ok {
				s.EqDelay, s.HasEqDelay = v, true
			}
			if v, ok := parseKVUint(raw, "onu_resp_time"); ok {
				s.OnuRespTime, s.HasOnuRespTime = v, true
			}
			if v, ok := parseKVUint(raw, "fec_status_ds"); ok && (v == 0 || v == 1) {
				s.FecDS, s.HasFecDS = int(v), true
			}
			if v, ok := parseKVUint(raw, "fec_status_us"); ok && (v == 0 || v == 1) {
				s.FecUS, s.HasFecUS = int(v), true
			}
			if v, ok := parseKVUint(raw, "pon_mode"); ok {
				if name := ponModeName(v); name != "" {
					s.AccessMode = name
				}
			}
		case strings.Contains(cmd, "gtc_counters_get"):
			if v, ok := parseKVUint(raw, "bip_errors"); ok {
				s.BipErrors, s.HasBipErrors = v, true
			}
			if v, ok := parseKVUint(raw, "disc_gem_frames"); ok {
				s.DiscGemFrames, s.HasDiscGem = v, true
			}
			if v, ok := parseKVUint(raw, "gem_hec_errors_corr"); ok {
				s.HecCorrected, s.HasHecCorr = v, true
			}
			if v, ok := parseKVUint(raw, "gem_hec_errors_uncorr"); ok {
				s.HecErrors, s.HasHecErrors = v, true
			}
			if v, ok := parseKVUint(raw, "bytes_corr"); ok {
				s.FecCorrectedBytes, s.HasFecCorrBytes = v, true
			}
			if v, ok := parseKVUint(raw, "fec_codewords_corr"); ok {
				s.FecCorrectedCW, s.HasFecCorrCW = v, true
			}
			if v, ok := parseKVUint(raw, "fec_codewords_uncorr"); ok {
				s.FecUncorrectableCW, s.HasFecUncorrCW = v, true
			}
			if v, ok := parseKVUint(raw, "fec_sec"); ok {
				s.FecSeconds, s.HasFecSeconds = v, true
			}
			if v, ok := parseKVUint(raw, "lods_events"); ok {
				s.LodsEvents, s.HasLodsEvents = v, true
			}
		case strings.Contains(cmd, "fec_counters_get"):
			if v, ok := parseKVUint(raw, "words"); ok {
				s.FecTotalCW, s.HasFecTotalCW = v, true
			}
			if v, ok := parseKVUint(raw, "bytes_corr"); ok && !s.HasFecCorrBytes {
				s.FecCorrectedBytes, s.HasFecCorrBytes = v, true
			}
			if v, ok := parseKVUint(raw, "words_corr"); ok && !s.HasFecCorrCW {
				s.FecCorrectedCW, s.HasFecCorrCW = v, true
			}
			if v, ok := parseKVUint(raw, "words_uncorr"); ok && !s.HasFecUncorrCW {
				s.FecUncorrectableCW, s.HasFecUncorrCW = v, true
			}
			if v, ok := parseKVUint(raw, "seconds"); ok && !s.HasFecSeconds {
				s.FecSeconds, s.HasFecSeconds = v, true
			}
		case strings.Contains(cmd, "gpon_cfg_get"):
			if v, ok := parseKVString(raw, "serial_no"); ok {
				s.SN = v
			}
		case strings.Contains(cmd, "8311_version"):
			for _, ln := range strings.Split(raw, "\n") {
				ln = strings.TrimSpace(ln)
				if strings.HasPrefix(ln, "FW_VERSION=") {
					s.SWVer = trimQuotes(strings.TrimPrefix(ln, "FW_VERSION="))
				} else if strings.HasPrefix(ln, "FW_VARIANT=") {
					fwVariant = trimQuotes(strings.TrimPrefix(ln, "FW_VARIANT="))
				}
			}
		case strings.Contains(cmd, "eth0_0/speed"):
			if v, err := strconv.ParseFloat(strings.TrimSpace(raw), 64); err == nil && isFinite(v) && v >= 0 {
				s.EthLinkSpeedMbps, s.HasEthSpeed = v, true
			}
		case strings.Contains(cmd, "/proc/net/dev"):
			// NOTE: eth0_0 is the UNI Ethernet interface on PRX126; counters map into pon_mac_* for backwards compat.
			for _, ln := range strings.Split(raw, "\n") {
				ln = strings.TrimSpace(ln)
				if !strings.HasPrefix(ln, "eth0_0:") {
					continue
				}
				fields := strings.Fields(strings.TrimPrefix(ln, "eth0_0:"))
				if len(fields) >= 12 {
					rxB, ok1 := strconv.ParseUint(fields[0], 10, 64)
					rxP, ok2 := strconv.ParseUint(fields[1], 10, 64)
					rxD, ok3 := strconv.ParseUint(fields[3], 10, 64)
					txB, ok4 := strconv.ParseUint(fields[8], 10, 64)
					txP, ok5 := strconv.ParseUint(fields[9], 10, 64)
					txD, ok6 := strconv.ParseUint(fields[11], 10, 64)
					if ok1 == nil && ok2 == nil && ok3 == nil && ok4 == nil && ok5 == nil && ok6 == nil {
						s.RxBytes, s.HasRxBytes = rxB, true
						s.RxPackets, s.HasRxPackets = rxP, true
						s.TxBytes, s.HasTxBytes = txB, true
						s.TxPackets, s.HasTxPackets = txP, true
						s.DroppedPackets, s.HasDroppedPackets = safeAddUint64(rxD, txD), true
					}
				}
				break
			}
		case strings.Contains(cmd, "/proc/uptime"):
			if v, ok := matchFloat(reProcUptime, raw); ok {
				s.UptimeSec, s.HasUptime = v, true
			}
		case strings.Contains(cmd, "/proc/meminfo"):
			if pct, ok := parseMeminfoPercent(raw); ok {
				s.MemPercent, s.HasMem = pct, true
			}
		}
	}

	if s.SN != "" || s.SWVer != "" || fwVariant != "" || s.AccessMode != "" {
		s.Vendor = "8311"
		s.Model = "PRX126-SFP-PON"
		if fwVariant != "" {
			s.HWVer = "PRX126-" + fwVariant
		} else {
			s.HWVer = "PRX126"
		}
		s.HasInfo = true
	}
	if s.HasPloam {
		if s.PloamState == 5 {
			s.LinkUp = 1
		} else {
			s.LinkUp = 0
		}
		s.HasLink = true
	}
	return s
}

type tlsClientKey struct {
	skipVerify bool
	caCertPath string
}

func buildHTTPClient(skipVerify bool, caCertPath string) (*http.Client, error) {
	tlsCfg := &tls.Config{
		MinVersion:         tls.VersionTLS12,
		InsecureSkipVerify: skipVerify,
	}
	if caCertPath != "" {
		pemData, err := os.ReadFile(caCertPath)
		if err != nil {
			return nil, fmt.Errorf("read ca_cert_path: %w", err)
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pemData) {
			return nil, fmt.Errorf("parse ca_cert_path %q: no valid PEM certificates", caCertPath)
		}
		tlsCfg.RootCAs = pool
	}
	tr := &http.Transport{
		DialContext: (&net.Dialer{
			Timeout:   5 * time.Second,
			KeepAlive: 30 * time.Second,
		}).DialContext,
		TLSHandshakeTimeout: 5 * time.Second,
		IdleConnTimeout:     60 * time.Second,
		MaxIdleConnsPerHost: 4,
		TLSClientConfig:     tlsCfg,
	}
	return &http.Client{
		Transport: tr,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 3 {
				return errors.New("stopped after 3 redirects")
			}
			prev := via[len(via)-1].URL
			if req.URL.Scheme != "https" || !strings.EqualFold(req.URL.Host, prev.Host) {
				return fmt.Errorf("refusing redirect from %s to %s", prev.String(), req.URL.String())
			}
			return nil
		},
	}, nil
}

func fetch8311JSON(ctx context.Context, client *http.Client, rawURL string) ([]byte, error) {
	if err := validateHTTPURL(rawURL); err != nil {
		return nil, err
	}
	if client == nil {
		var err error
		client, err = buildHTTPClient(false, "")
		if err != nil {
			return nil, err
		}
		defer client.CloseIdleConnections()
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, err
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("http status %d", resp.StatusCode)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxHTTPBodyBytes+1))
	if err != nil {
		return nil, err
	}
	if len(data) > maxHTTPBodyBytes {
		return nil, fmt.Errorf("response body exceeds %d bytes", maxHTTPBodyBytes)
	}
	return data, nil
}

func generateSSHNonce() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(b[:]), nil
}

func parseSSHBatchOutput(norm, nonce string, commands []string) ([]cmdOutput, []int) {
	lines := strings.Split(norm, "\n")
	outputs := make([]cmdOutput, len(commands))
	rcs := make([]int, len(commands))
	for i, c := range commands {
		outputs[i].Cmd = c
		rcs[i] = -1
	}

	startPrefix := "__PON_EXPORTER_" + nonce + "_START_"
	rcPrefix := "__PON_EXPORTER_" + nonce + "_RC_"
	activeIdx := -1
	var cur strings.Builder

	flush := func(idx int) {
		if idx >= 0 && idx < len(outputs) {
			outputs[idx].Output = cur.String()
		}
		cur.Reset()
	}

	for _, ln := range lines {
		trimmed := strings.TrimRight(ln, "\r")
		if strings.HasPrefix(trimmed, startPrefix) && strings.HasSuffix(trimmed, "__") {
			numStr := strings.TrimSuffix(strings.TrimPrefix(trimmed, startPrefix), "__")
			if idx, err := strconv.Atoi(numStr); err == nil && idx >= 0 && idx < len(commands) {
				flush(activeIdx)
				activeIdx = idx
				continue
			}
		}
		if strings.HasPrefix(trimmed, rcPrefix) && strings.HasSuffix(trimmed, "__") {
			body := strings.TrimSuffix(strings.TrimPrefix(trimmed, rcPrefix), "__")
			parts := strings.SplitN(body, "=", 2)
			if len(parts) == 2 {
				idx, err1 := strconv.Atoi(parts[0])
				rc, err2 := strconv.Atoi(parts[1])
				if err1 == nil && err2 == nil && idx >= 0 && idx < len(commands) {
					if activeIdx == idx {
						flush(idx)
						activeIdx = -1
					}
					rcs[idx] = rc
					continue
				}
			}
		}
		if activeIdx >= 0 {
			if cur.Len() > 0 {
				cur.WriteByte('\n')
			}
			cur.WriteString(trimmed)
		}
	}
	if activeIdx >= 0 {
		flush(activeIdx)
	}
	return outputs, rcs
}

func runSSHBatch(ctx context.Context, addr, user, keyPath, knownHostsPath string, commands []string) ([]cmdOutput, error) {
	return runSSHBatchWithAuth(ctx, addr, user, keyPath, "", knownHostsPath, "", commands)
}

func runSSHBatchWithAuth(ctx context.Context, addr, user, keyPath, pass, knownHostsPath, pathPrefix string, commands []string) ([]cmdOutput, error) {
	if knownHostsPath == "" {
		return nil, errors.New("known_hosts_path is required (fail-closed SSH host verification)")
	}
	for _, c := range commands {
		if hasCtlChars(c, true) {
			return nil, errors.New("ssh command contains NUL byte")
		}
	}
	nonce, err := generateSSHNonce()
	if err != nil {
		return nil, fmt.Errorf("generate nonce: %w", err)
	}
	hostKeyCB, err := knownhosts.New(knownHostsPath)
	if err != nil {
		return nil, fmt.Errorf("load known_hosts: %w", err)
	}
	var authMethods []ssh.AuthMethod
	if keyPath != "" {
		keyPEM, err := os.ReadFile(keyPath)
		if err != nil {
			return nil, fmt.Errorf("read ssh key: %w", err)
		}
		signer, err := ssh.ParsePrivateKey(keyPEM)
		if err != nil {
			return nil, fmt.Errorf("parse ssh key: %w", err)
		}
		authMethods = append(authMethods, ssh.PublicKeys(signer))
	}
	if pass != "" {
		authMethods = append(authMethods, ssh.Password(pass))
	}
	if len(authMethods) == 0 {
		return nil, errors.New("ssh requires keyPath or password")
	}

	var d net.Dialer
	rawConn, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, err
	}
	if deadline, ok := ctx.Deadline(); ok {
		_ = rawConn.SetDeadline(deadline)
	}

	cfg := &ssh.ClientConfig{
		User:            user,
		Auth:            authMethods,
		HostKeyCallback: hostKeyCB,
	}
	c, chans, reqs, err := ssh.NewClientConn(rawConn, addr, cfg)
	if err != nil {
		_ = rawConn.Close()
		return nil, err
	}
	// Clear dial deadline; context cancellation watcher enforces the remaining budget.
	_ = rawConn.SetDeadline(time.Time{})
	client := ssh.NewClient(c, chans, reqs)

	done := make(chan struct{})
	go func() {
		select {
		case <-ctx.Done():
			_ = client.Close()
		case <-done:
		}
	}()
	defer func() {
		close(done)
		_ = client.Close()
	}()

	sess, err := client.NewSession()
	if err != nil {
		return nil, err
	}
	defer sess.Close()

	var script strings.Builder
	if pathPrefix != "" {
		fmt.Fprintf(&script, "export PATH=\"%s:$PATH\"\n", pathPrefix)
	}
	for i, cmd := range commands {
		fmt.Fprintf(&script, "printf '\\n__PON_EXPORTER_%s_START_%d__\\n'\n%s\nprintf '\\n__PON_EXPORTER_%s_RC_%d=%%d__\\n' $?\n", nonce, i, cmd, nonce, i)
	}
	script.WriteString("exit 0\n")

	stdout := &limitWriter{limit: maxSSHStdoutBytes}
	stderr := &limitWriter{limit: maxSSHStderrBytes, truncate: true}
	sess.Stdout = stdout
	sess.Stderr = stderr
	if err := sess.Run(script.String()); err != nil {
		if stdout.overflow {
			return nil, fmt.Errorf("ssh stdout exceeded %d bytes", maxSSHStdoutBytes)
		}
		if ctx.Err() != nil {
			return nil, fmt.Errorf("ssh batch canceled: %w", ctx.Err())
		}
		errMsg := strings.TrimSpace(stderr.String())
		if errMsg != "" {
			return nil, fmt.Errorf("ssh batch run: %w (stderr: %s)", err, errMsg)
		}
		return nil, fmt.Errorf("ssh batch run: %w", err)
	}
	if stderr.overflow {
		log.Printf("ssh batch addr=%s stderr truncated to %d bytes", addr, maxSSHStderrBytes)
	}
	if stderr.buf.Len() > 0 {
		log.Printf("ssh batch addr=%s stderr: %s", addr, strings.TrimSpace(stderr.String()))
	}

	norm := strings.ReplaceAll(stdout.String(), "\r\n", "\n")
	outputs, rcs := parseSSHBatchOutput(norm, nonce, commands)
	for i, rc := range rcs {
		if rc == -1 {
			log.Printf("ssh batch addr=%s command %q missing end marker (shell exited early or truncated output)", addr, commands[i])
		} else if rc != 0 {
			log.Printf("ssh batch addr=%s command %q exited with status %d", addr, commands[i], rc)
		}
	}
	return outputs, nil
}

func scrape8311Target(ctx context.Context, httpClient *http.Client, t Target) (opticSample, sourceStatus, error) {
	var src sourceStatus
	var parsedJSON *metrics8311JSON
	var jsonErr error
	if t.MetricsURL != "" {
		src.hasHTTPS = true
		body, err := fetch8311JSON(ctx, httpClient, t.MetricsURL)
		if err != nil {
			jsonErr = err
			log.Printf("target=%s metrics_url warning: %v", t.Name, err)
		} else if len(bytes.TrimSpace(body)) == 0 {
			jsonErr = errors.New("empty 8311 JSON response")
			log.Printf("target=%s metrics_url warning: %v", t.Name, jsonErr)
		} else {
			var j metrics8311JSON
			if parseErr := json.Unmarshal(body, &j); parseErr != nil {
				jsonErr = fmt.Errorf("decode 8311 JSON: %w", parseErr)
				log.Printf("target=%s metrics_url invalid JSON: %v", t.Name, parseErr)
			} else {
				parsedJSON = &j
				src.httpsOK = true
			}
		}
	}

	var outputs []cmdOutput
	var sshErr error
	if t.Address != "" && len(t.Commands) > 0 {
		src.hasSSH = true
		sshUser := t.SSHUser
		if sshUser == "" {
			sshUser = "root"
		}
		out, err := runSSHBatch(ctx, t.Address, sshUser, t.SSHKeyPath, t.KnownHostsPath, t.Commands)
		if err != nil {
			sshErr = err
			log.Printf("target=%s ssh warning: %v", t.Name, err)
		} else {
			outputs = out
			src.sshOK = true
		}
	}

	if !src.hasHTTPS && !src.hasSSH {
		return opticSample{}, src, errors.New("pon_8311 target has neither metrics_url nor SSH configured")
	}

	sample := merge8311Data(parsedJSON, outputs)

	if jsonErr != nil && sshErr != nil {
		return opticSample{}, src, fmt.Errorf("both 8311 HTTPS (%v) and SSH (%v) failed", jsonErr, sshErr)
	}
	if jsonErr != nil {
		return sample, src, fmt.Errorf("8311 HTTPS source failed: %w", jsonErr)
	}
	if sshErr != nil {
		return sample, src, fmt.Errorf("8311 SSH source failed: %w", sshErr)
	}
	if !sample.HasRx && !sample.HasTx && !sample.HasTemp && !sample.HasPloam {
		return opticSample{}, src, errors.New("no 8311 optical or registration fields parsed")
	}
	return sample, src, nil
}

func (e *exporter) httpClientForTarget(t Target) (*http.Client, error) {
	key := tlsClientKey{skipVerify: t.TLSSkipVerify, caCertPath: t.CACertPath}
	e.clientsMu.Lock()
	defer e.clientsMu.Unlock()
	if e.clients == nil {
		e.clients = make(map[tlsClientKey]*http.Client)
	}
	if c, ok := e.clients[key]; ok {
		return c, nil
	}
	c, err := buildHTTPClient(key.skipVerify, key.caCertPath)
	if err != nil {
		return nil, err
	}
	e.clients[key] = c
	return c, nil
}

func (e *exporter) close() {
	e.clientsMu.Lock()
	defer e.clientsMu.Unlock()
	for _, c := range e.clients {
		c.CloseIdleConnections()
	}
}

func (e *exporter) scrapeTarget(ctx context.Context, t Target) (opticSample, sourceStatus, error) {
	switch t.Driver {
	case "pon_8311":
		client, err := e.httpClientForTarget(t)
		if err != nil {
			return opticSample{}, sourceStatus{hasHTTPS: t.MetricsURL != "", hasSSH: t.Address != "" && len(t.Commands) > 0}, err
		}
		return scrape8311Target(ctx, client, t)
	case "lantiq_ssh":
		sample, err := scrapeLantiqSSHTarget(ctx, t)
		return sample, sourceStatus{}, err
	case "e8c_http":
		client, err := e.httpClientForTarget(t)
		if err != nil {
			return opticSample{}, sourceStatus{}, err
		}
		sample, err := scrapeE8CHTTPTarget(ctx, client, t)
		return sample, sourceStatus{}, err
	default:
		sample, err := scrapeTelnetTarget(ctx, t)
		return sample, sourceStatus{}, err
	}
}

// =============================================================================
// Lantiq Falcon OpenWrt SFP driver (lantiq_ssh — e.g. Huawei MA5671A)
// =============================================================================

func parseOMCIHexBytes(hexStr string) []byte {
	fields := strings.Fields(hexStr)
	out := make([]byte, 0, len(fields))
	for _, f := range fields {
		f = strings.TrimPrefix(strings.TrimPrefix(f, "0x"), "0X")
		b, err := strconv.ParseUint(f, 16, 8)
		if err != nil {
			return nil
		}
		out = append(out, byte(b))
	}
	return out
}

func cleanOMCIString(hexStr string) string {
	raw := parseOMCIHexBytes(hexStr)
	raw = bytes.TrimRight(raw, "\x00 ")
	var b strings.Builder
	for _, c := range raw {
		if c >= 0x20 && c < 0x7f {
			b.WriteByte(c)
		}
	}
	return strings.TrimSpace(b.String())
}

func formatGPONSNFromHex(hexStr string) string {
	raw := parseOMCIHexBytes(hexStr)
	if len(raw) != 8 {
		return ""
	}
	prefix := make([]byte, 4)
	for i := 0; i < 4; i++ {
		if raw[i] < 0x20 || raw[i] >= 0x7f {
			return strings.ToUpper(hex.EncodeToString(raw))
		}
		prefix[i] = raw[i]
	}
	return string(prefix) + strings.ToUpper(hex.EncodeToString(raw[4:]))
}

func lantiqLinkSpeedMbps(status uint64) float64 {
	switch status {
	case 0:
		return 0
	case 1:
		return 10
	case 2:
		return 100
	case 4:
		return 1000
	case 5:
		return 2500
	default:
		return -1
	}
}

func parseLantiqOutput(outputs []cmdOutput) opticSample {
	var s opticSample
	var hasLanCounters bool
	var gemRxPkts, gemTxPkts, gemRxBytes, gemTxBytes uint64
	var hasGemRxPkts, hasGemTxPkts, hasGemRxBytes, hasGemTxBytes bool
	var omciSysUptimeSec float64
	var hasOMCISysUptime bool
	var goiReady, goiLOS uint64
	var hasGoiReady, hasGoiLOS bool
	var openwrtVer, omciHWVer string

	for _, co := range outputs {
		cmd := strings.ToLower(strings.TrimSpace(co.Cmd))
		raw := co.Output
		switch {
		case strings.Contains(cmd, "omci_pipe.sh"):
			classID := 0
			if v, ok := matchUint(reLantiqClassID, raw); ok {
				classID = int(v)
			}
			matches := reLantiqOMCIAttr.FindAllStringSubmatch(raw, -1)
			for _, m := range matches {
				attrID, err := strconv.Atoi(m[1])
				if err != nil {
					continue
				}
				hexStr := m[3]
				decStr := m[4]
				switch classID {
				case 256: // ONU-G
					switch attrID {
					case 0:
						if v := cleanOMCIString(hexStr); v != "" {
							s.Vendor = v
						}
					case 1:
						if v := cleanOMCIString(hexStr); v != "" {
							omciHWVer = v
						}
					case 2:
						if v := formatGPONSNFromHex(hexStr); v != "" {
							s.SN = v
						}
					}
				case 257: // ONU2-G
					switch attrID {
					case 0:
						if v := cleanOMCIString(hexStr); v != "" {
							s.Model = v
						}
					case 9:
						if decStr != "" {
							if ticks, err := strconv.ParseUint(decStr, 10, 64); err == nil {
								omciSysUptimeSec = round2(float64(ticks) / 100.0)
								hasOMCISysUptime = true
							}
						}
					}
				case 263: // ANI-G
					switch attrID {
					case 9: // Optical signal level: sint16 * 0.002 dBm
						if decStr != "" {
							if iv, err := strconv.ParseInt(decStr, 10, 64); err == nil && iv >= -32768 && iv <= 32767 {
								s.RxPower, s.HasRx = round2(float64(iv)*0.002), true
							}
						}
					case 12: // ONT response time
						if decStr != "" {
							if uv, err := strconv.ParseUint(decStr, 10, 64); err == nil {
								s.OnuRespTime, s.HasOnuRespTime = uv, true
							}
						}
					case 13: // Transmit optical level: sint16 * 0.002 dBm
						if decStr != "" {
							if iv, err := strconv.ParseInt(decStr, 10, 64); err == nil && iv >= -32768 && iv <= 32767 {
								s.TxPower, s.HasTx = round2(float64(iv)*0.002), true
							}
						}
					}
				}
			}
		case strings.Contains(cmd, "mmltg") || strings.Contains(cmd, "mm_laser_temperature_get"):
			if v, ok := matchFloat(reLantiqTemp, raw); ok && v > 150 && v < 450 {
				s.Temperature, s.HasTemp = round2(v-273.15), true
			}
		case strings.Contains(cmd, "mmdtg") || strings.Contains(cmd, "mm_die_temperature_get"):
			if v, ok := matchFloat(reLantiqTemp, raw); ok && v > 150 && v < 450 {
				s.CPU1TempC, s.HasCPU1Temp = round2(v-273.15), true
			}
		case strings.Contains(cmd, "mmdevg") || strings.Contains(cmd, "mm_ddmi_electrical_voltage_get"):
			if v, ok := matchUint(reLantiqVoltFine, raw); ok && v > 0 {
				s.Voltage, s.HasVolt = round3(float64(v)/16384.0), true
			}
		case strings.Contains(cmd, "calabcg") || strings.Contains(cmd, "cal_actual_bias_current_get"):
			if v, ok := matchUint(reLantiqBias, raw); ok {
				// Lantiq calabcg uses Q8 fixed-point mA (verified against EdgeRouter mtxrOpticalTxBiasCurrent).
				s.Bias, s.HasBias = round2(float64(v)/256.0), true
			}
		case strings.Contains(cmd, "goi_status_get") || strings.Contains(cmd, "goisg"):
			if v, ok := matchUint(reLantiqGoiReady, raw); ok {
				goiReady, hasGoiReady = v, true
			}
			if v, ok := matchUint(reLantiqLOS, raw); ok {
				goiLOS, hasGoiLOS = v, true
			}
		case strings.Contains(cmd, "ploamsg") || strings.Contains(cmd, "ploam_state_get"):
			if v, ok := matchUint(reLantiqCurrState, raw); ok && v >= 1 && v <= 7 {
				s.PloamState, s.HasPloam = int(v), true
			}
		case strings.Contains(cmd, "gtc_status_get") || strings.Contains(cmd, "gtcsg"):
			if v, ok := parseKVUint(raw, "onu_id"); ok && v <= math.MaxInt32 {
				s.OnuID, s.HasOnuID = int(v), true
			}
			if v, ok := parseKVUint(raw, "ds_fec_enable"); ok && (v == 0 || v == 1) {
				s.FecDS, s.HasFecDS = int(v), true
			}
			if v, ok := parseKVUint(raw, "us_fec_enable"); ok && (v == 0 || v == 1) {
				s.FecUS, s.HasFecUS = int(v), true
			}
			if v, ok := parseKVUint(raw, "gtc_ds_delay"); ok {
				s.EqDelay, s.HasEqDelay = v, true
			}
			if v, ok := parseKVUint(raw, "onu_response_time"); ok && !s.HasOnuRespTime {
				s.OnuRespTime, s.HasOnuRespTime = v, true
			}
		case strings.Contains(cmd, "lan_port_status_get") || strings.Contains(cmd, "lanpsg"):
			if v, ok := matchUint(reLantiqLinkStat, raw); ok {
				if mbps := lantiqLinkSpeedMbps(v); mbps >= 0 {
					s.EthLinkSpeedMbps, s.HasEthSpeed = mbps, true
				}
			}
		case strings.Contains(cmd, "gtctcg") || strings.Contains(cmd, "gtc_total_counter_get") || strings.Contains(cmd, "gtc_counter_get"):
			if v, ok := parseKVUint(raw, "bip"); ok {
				s.BipErrors, s.HasBipErrors = v, true
			}
			if v, ok := parseKVUint(raw, "hec_error_corr"); ok {
				s.HecCorrected, s.HasHecCorr = v, true
			}
			if v, ok := parseKVUint(raw, "hec_error_uncorr"); ok {
				s.HecErrors, s.HasHecErrors = v, true
			}
			if v, ok := parseKVUint(raw, "fec_error_corr"); ok {
				s.FecCorrectedBytes, s.HasFecCorrBytes = v, true
			}
			if v, ok := parseKVUint(raw, "fec_words_corr"); ok {
				s.FecCorrectedCW, s.HasFecCorrCW = v, true
			}
			if v, ok := parseKVUint(raw, "fec_words_uncorr"); ok {
				s.FecUncorrectableCW, s.HasFecUncorrCW = v, true
			}
			if v, ok := parseKVUint(raw, "fec_words_total"); ok {
				s.FecTotalCW, s.HasFecTotalCW = v, true
			}
			if v, ok := parseKVUint(raw, "fec_seconds"); ok {
				s.FecSeconds, s.HasFecSeconds = v, true
			}
			if v, ok := parseKVUint(raw, "rx_gem_frames_dropped"); ok {
				s.DiscGemFrames, s.HasDiscGem = v, true
			}
			if v, ok := parseKVUint(raw, "omci_drop"); ok {
				s.OmciOverflow, s.HasOmciOverflow = v, true
			}
			if v, ok := parseKVUint(raw, "drop"); ok {
				s.DroppedPackets, s.HasDroppedPackets = v, true
			}
			if v, ok := parseKVUint(raw, "rx_gem_frames_total"); ok {
				gemRxPkts, hasGemRxPkts = v, true
			}
			if v, ok := parseKVUint(raw, "tx_gem_frames_total"); ok {
				gemTxPkts, hasGemTxPkts = v, true
			}
			if v, ok := parseKVUint(raw, "rx_gem_bytes_total"); ok && v > 0 {
				gemRxBytes, hasGemRxBytes = v, true
			}
			if v, ok := parseKVUint(raw, "tx_gem_bytes_total"); ok && v > 0 {
				gemTxBytes, hasGemTxBytes = v, true
			}
		case strings.Contains(cmd, "lantcg") || strings.Contains(cmd, "lan_total_counter_get") || strings.Contains(cmd, "lan_counter_get"):
			if v, ok := parseKVUint(raw, "rx_frames"); ok {
				s.RxPackets, s.HasRxPackets = v, true
				hasLanCounters = true
			}
			if v, ok := parseKVUint(raw, "tx_frames"); ok {
				s.TxPackets, s.HasTxPackets = v, true
				hasLanCounters = true
			}
			if v, ok := parseKVUint(raw, "rx_bytes"); ok {
				s.RxBytes, s.HasRxBytes = v, true
				hasLanCounters = true
			}
			if v, ok := parseKVUint(raw, "tx_bytes"); ok {
				s.TxBytes, s.HasTxBytes = v, true
				hasLanCounters = true
			}
			if v, ok := parseKVUint(raw, "rx_fcs_err"); ok {
				s.FcsErrors, s.HasFcsErrors = v, true
			}
		case strings.Contains(cmd, "openwrt_release"):
			if v, ok := matchString(reOpenWrtDesc, raw); ok {
				openwrtVer = v
			}
		case strings.Contains(cmd, "/proc/uptime"):
			if v, ok := matchFloat(reProcUptime, raw); ok {
				s.UptimeSec, s.HasUptime = v, true
			}
		case strings.Contains(cmd, "/proc/meminfo"):
			if pct, ok := parseMeminfoPercent(raw); ok {
				s.MemPercent, s.HasMem = pct, true
			}
		}
	}

	if !hasLanCounters {
		if hasGemRxPkts {
			s.RxPackets, s.HasRxPackets = gemRxPkts, true
		}
		if hasGemTxPkts {
			s.TxPackets, s.HasTxPackets = gemTxPkts, true
		}
		if hasGemRxBytes {
			s.RxBytes, s.HasRxBytes = gemRxBytes, true
		}
		if hasGemTxBytes {
			s.TxBytes, s.HasTxBytes = gemTxBytes, true
		}
	}
	if !s.HasUptime && hasOMCISysUptime {
		s.UptimeSec, s.HasUptime = omciSysUptimeSec, true
	}
	if hasGoiReady && hasGoiLOS {
		if goiReady == 1 && goiLOS == 0 {
			s.LinkUp = 1
		} else {
			s.LinkUp = 0
		}
		s.HasLink = true
	} else if s.HasPloam {
		if s.PloamState == 5 {
			s.LinkUp = 1
		} else {
			s.LinkUp = 0
		}
		s.HasLink = true
	}
	if omciHWVer != "" {
		s.HWVer = omciHWVer
	}
	if openwrtVer != "" {
		s.SWVer = openwrtVer
	}
	if s.Vendor != "" || s.Model != "" || s.SN != "" || s.HWVer != "" || s.SWVer != "" {
		s.AccessMode = "gpon"
		s.HasInfo = true
	}
	return s
}

func scrapeLantiqSSHTarget(ctx context.Context, t Target) (opticSample, error) {
	sshUser := t.SSHUser
	if sshUser == "" {
		sshUser = "root"
	}
	pass := ""
	if t.PassEnv != "" {
		pass = strings.TrimRight(os.Getenv(t.PassEnv), "\r\n")
	}
	if t.SSHKeyPath == "" && pass == "" {
		return opticSample{}, fmt.Errorf("lantiq_ssh missing credentials (ssh_key_path empty and env %q empty)", t.PassEnv)
	}
	outputs, err := runSSHBatchWithAuth(ctx, t.Address, sshUser, t.SSHKeyPath, pass, t.KnownHostsPath, "/opt/lantiq/bin", t.Commands)
	if err != nil {
		return opticSample{}, err
	}
	sample := parseLantiqOutput(outputs)
	if !sample.HasRx && !sample.HasTx && !sample.HasTemp && !sample.HasVolt && !sample.HasBias && !sample.HasPloam && !sample.HasLink {
		return sample, errors.New("no lantiq optical or registration fields parsed")
	}
	return sample, nil
}

// =============================================================================
// China Unicom E8-C micro_httpd driver (e8c_http — e.g. Youhua PT9500-H10)
// =============================================================================

func e8cEncodeURL(val string) string {
	const unsafe = "\"<>%\\^[]`+$\\,'#&"
	var b strings.Builder
	b.Grow(len(val))
	for i := 0; i < len(val); i++ {
		c := val[i]
		if c > 32 && c < 123 && strings.IndexByte(unsafe, c) < 0 {
			b.WriteByte(c)
		} else {
			fmt.Fprintf(&b, "%%%02X", c)
		}
	}
	return b.String()
}

func parseE8CItemList(htmlBody, varName string) map[string]string {
	re, err := regexp.Compile(fmt.Sprintf(`(?i)\bvar\s+%s\s*=\s*['"]([^'"]*)['"]`, regexp.QuoteMeta(varName)))
	if err != nil {
		return nil
	}
	m := re.FindStringSubmatch(htmlBody)
	if len(m) != 2 {
		return nil
	}
	raw := m[1]
	parts := strings.SplitN(raw, "|", 3)
	if len(parts) < 2 {
		return nil
	}
	vals := strings.Split(parts[0], "/")
	keys := strings.Split(parts[1], "/")
	out := make(map[string]string, len(keys))
	for i, k := range keys {
		k = strings.TrimSpace(k)
		if k == "" || i >= len(vals) {
			continue
		}
		out[k] = strings.TrimSpace(vals[i])
	}
	return out
}

func parseE8CJSVar(htmlBody, varName string) (string, bool) {
	re, err := regexp.Compile(fmt.Sprintf(`(?i)\bvar\s+%s\s*=\s*['"]([^'"]*)['"]`, regexp.QuoteMeta(varName)))
	if err != nil {
		return "", false
	}
	m := re.FindStringSubmatch(htmlBody)
	if len(m) != 2 {
		return "", false
	}
	return strings.TrimSpace(m[1]), true
}

func parseE8COutput(gponHTML, infoHTML string) opticSample {
	var s opticSample

	if obj1 := parseE8CItemList(gponHTML, "obj1Items"); obj1 != nil {
		if st, ok := obj1["status"]; ok && st != "" {
			if strings.EqualFold(st, "up") {
				s.LinkUp = 1
			} else {
				s.LinkUp = 0
			}
			s.HasLink = true
		}
		if vs, ok := obj1["transceiverTemperature"]; ok {
			if v, err := strconv.ParseFloat(vs, 64); err == nil && isFinite(v) {
				s.Temperature, s.HasTemp = v, true
			}
		}
		vs := obj1["supplyVottage"]
		if vs == "" {
			vs = obj1["supplyVoltage"]
		}
		if vs != "" {
			if v, err := strconv.ParseFloat(vs, 64); err == nil && isFinite(v) && v > 0 {
				if v > 100 {
					v = round3(v / 1000.0)
				}
				s.Voltage, s.HasVolt = v, true
			}
		}
		if vs, ok := obj1["biasCurrent"]; ok {
			if v, err := strconv.ParseFloat(vs, 64); err == nil && isFinite(v) && v >= 0 {
				s.Bias, s.HasBias = v, true
			}
		}
		if vs, ok := obj1["TxPower"]; ok {
			if v, err := strconv.ParseFloat(vs, 64); err == nil && isFinite(v) {
				s.TxPower, s.HasTx = v, true
			}
		}
		if vs, ok := obj1["RxPower"]; ok {
			if v, err := strconv.ParseFloat(vs, 64); err == nil && isFinite(v) {
				s.RxPower, s.HasRx = v, true
			}
		}
	}

	if obj2 := parseE8CItemList(gponHTML, "obj2Items"); obj2 != nil {
		if vs, ok := obj2["packetsSent"]; ok {
			if v, err := strconv.ParseUint(vs, 10, 64); err == nil {
				s.TxPackets, s.HasTxPackets = v, true
			}
		}
		if vs, ok := obj2["packetsReceived"]; ok {
			if v, err := strconv.ParseUint(vs, 10, 64); err == nil {
				s.RxPackets, s.HasRxPackets = v, true
			}
		}
		if vs, ok := obj2["bytesSent"]; ok {
			if v, err := strconv.ParseUint(vs, 10, 64); err == nil {
				s.TxBytes, s.HasTxBytes = v, true
			}
		}
		rb := obj2["byteReceived"]
		if rb == "" {
			rb = obj2["bytesReceived"]
		}
		if rb != "" {
			if v, err := strconv.ParseUint(rb, 10, 64); err == nil {
				s.RxBytes, s.HasRxBytes = v, true
			}
		}
		if vs, ok := obj2["dropPackets"]; ok {
			if v, err := strconv.ParseUint(vs, 10, 64); err == nil {
				s.DroppedPackets, s.HasDroppedPackets = v, true
			}
		}
		if vs, ok := obj2["FECError"]; ok {
			if v, err := strconv.ParseUint(vs, 10, 64); err == nil {
				s.FecUncorrectableCW, s.HasFecUncorrCW = v, true
			}
		}
	}

	if v, ok := parseE8CJSVar(gponHTML, "fecUpMode"); ok {
		if strings.EqualFold(v, "Enable") {
			s.FecUS = 1
		} else {
			s.FecUS = 0
		}
		s.HasFecUS = true
	}
	if v, ok := parseE8CJSVar(gponHTML, "fecDownMode"); ok {
		if strings.EqualFold(v, "Enable") {
			s.FecDS = 1
		} else {
			s.FecDS = 0
		}
		s.HasFecDS = true
	}
	if v, ok := parseE8CJSVar(gponHTML, "ponStatus"); ok {
		if code, ok := parsePloamCode(v); ok {
			s.PloamState, s.HasPloam = code, true
			if !s.HasLink {
				if code == 5 {
					s.LinkUp = 1
				} else {
					s.LinkUp = 0
				}
				s.HasLink = true
			}
		}
	}

	if infoHTML != "" {
		if info := parseE8CItemList(infoHTML, "obj1Items"); info != nil {
			if v := info["Manufacturer"]; v != "" {
				s.Vendor = v
			}
			if v := info["ModelName"]; v != "" {
				s.Model = v
			}
			if v := info["SerialNumber"]; v != "" {
				s.SN = v
			}
			if v := info["HardwareVersion"]; v != "" {
				s.HWVer = v
			}
			if v := info["SoftwareVersion"]; v != "" {
				s.SWVer = v
			}
			if pc := strings.ToLower(info["ProductClass"]); pc != "" {
				switch {
				case strings.Contains(pc, "gpon"):
					s.AccessMode = "gpon"
				case strings.Contains(pc, "epon"):
					s.AccessMode = "epon"
				default:
					s.AccessMode = pc
				}
			}
		}
	}
	if s.Vendor != "" || s.Model != "" || s.SN != "" || s.HWVer != "" || s.SWVer != "" || s.AccessMode != "" {
		s.HasInfo = true
	}
	return s
}

func e8cHTTPGet(ctx context.Context, client *http.Client, fullURL, hostHeader, cookieHdr string) (int, []byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, fullURL, nil)
	if err != nil {
		return 0, nil, err
	}
	if hostHeader != "" {
		req.Host = hostHeader
	}
	if cookieHdr != "" {
		req.Header.Set("Cookie", cookieHdr)
	}
	resp, err := client.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxHTTPBodyBytes+1))
	if err != nil {
		return resp.StatusCode, nil, err
	}
	if len(data) > maxHTTPBodyBytes {
		return resp.StatusCode, nil, fmt.Errorf("response body exceeds %d bytes", maxHTTPBodyBytes)
	}
	return resp.StatusCode, data, nil
}

func scrapeE8CHTTPTarget(ctx context.Context, baseClient *http.Client, t Target) (opticSample, error) {
	pass := strings.TrimRight(os.Getenv(t.PassEnv), "\r\n")
	if pass == "" {
		return opticSample{}, fmt.Errorf("missing e8c_http password in env %q", t.PassEnv)
	}
	baseParsed, err := url.Parse(strings.TrimRight(t.BaseURL, "/"))
	if err != nil {
		return opticSample{}, fmt.Errorf("parse base_url: %w", err)
	}
	loginPath := t.LoginPath
	if loginPath == "" {
		loginPath = "/cu.html"
	}
	loginType := t.LoginType
	if loginType == "" {
		loginType = "adm"
	}
	gponPath := t.GponInfoPath
	if gponPath == "" {
		gponPath = "/ctgponinterfaceinfo.html"
	}
	infoPath := t.DeviceInfoPath
	if infoPath == "" {
		infoPath = "/ctinfo.html"
	}
	logoutPath := t.LogoutPath
	if logoutPath == "" {
		logoutPath = "/logout.html"
	}

	jar, err := cookiejar.New(nil)
	if err != nil {
		return opticSample{}, err
	}
	var tr http.RoundTripper = http.DefaultTransport
	if baseClient != nil && baseClient.Transport != nil {
		tr = baseClient.Transport
	}
	client := &http.Client{
		Transport: tr,
		Jar:       jar,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 5 {
				return errors.New("stopped after 5 redirects")
			}
			if !strings.EqualFold(req.URL.Scheme, baseParsed.Scheme) || !strings.EqualFold(req.URL.Host, baseParsed.Host) {
				return fmt.Errorf("refusing redirect to %s", req.URL.String())
			}
			if t.HostHeader != "" {
				req.Host = t.HostHeader
			}
			return nil
		},
	}

	baseStr := baseParsed.String()
	encoded := base64.StdEncoding.EncodeToString([]byte(e8cEncodeURL(pass)))
	loginURL := baseStr + loginPath + "?psd=" + url.QueryEscape(encoded)

	status, loginBody, err := e8cHTTPGet(ctx, client, loginURL, t.HostHeader, "logintype="+loginType)
	if err != nil {
		return opticSample{}, fmt.Errorf("e8c login request: %w", err)
	}
	if status < 200 || status >= 300 {
		return opticSample{}, fmt.Errorf("e8c login HTTP %d", status)
	}
	if reE8CPassword.Match(loginBody) {
		return opticSample{}, errors.New("e8c login rejected (returned login page)")
	}

	defer func() {
		lctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_, _, _ = e8cHTTPGet(lctx, client, baseStr+logoutPath, t.HostHeader, "")
	}()

	gStatus, gponBody, err := e8cHTTPGet(ctx, client, baseStr+gponPath, t.HostHeader, "")
	if err != nil {
		return opticSample{}, fmt.Errorf("e8c fetch %s: %w", gponPath, err)
	}
	if gStatus < 200 || gStatus >= 300 {
		return opticSample{}, fmt.Errorf("e8c fetch %s HTTP %d", gponPath, gStatus)
	}

	infoStr := ""
	if iStatus, infoBody, iErr := e8cHTTPGet(ctx, client, baseStr+infoPath, t.HostHeader, ""); iErr == nil && iStatus >= 200 && iStatus < 300 {
		infoStr = string(infoBody)
	}

	sample := parseE8COutput(string(gponBody), infoStr)
	if !sample.HasRx && !sample.HasTx && !sample.HasTemp && !sample.HasVolt && !sample.HasBias && !sample.HasPloam && !sample.HasLink {
		return sample, errors.New("no e8c optical or registration fields parsed")
	}
	return sample, nil
}

func parseTargetOutput(driver string, outputs []cmdOutput) opticSample {
	switch driver {
	case "zte_telnet":
		return parseZTEOutput(outputs)
	case "huawei_telnet":
		return parseHuaweiOutput(outputs)
	default:
		return opticSample{}
	}
}

func writeWithDeadline(conn net.Conn, data []byte, deadline time.Time) error {
	if !deadline.IsZero() {
		if err := conn.SetWriteDeadline(deadline); err != nil {
			return err
		}
	}
	_, err := conn.Write(data)
	return err
}

type telnetFilter struct {
	state int // 0=data, 1=iac, 2=opt, 3=sb, 4=sb_iac
	cmd   byte
	sbLen int
}

func (f *telnetFilter) process(conn net.Conn, in []byte, out *bytes.Buffer, deadline time.Time) error {
	for _, b := range in {
		switch f.state {
		case 0:
			if b == 255 {
				f.state = 1
			} else if b != 0 {
				if out.Len() >= maxTelnetBytes {
					return errOutputLimitExceeded
				}
				out.WriteByte(b)
			}
		case 1:
			switch {
			case b == 255:
				if out.Len() >= maxTelnetBytes {
					return errOutputLimitExceeded
				}
				out.WriteByte(255)
				f.state = 0
			case iacBytes[b]:
				f.cmd = b
				f.state = 2
			case b == 250: // SB
				f.state = 3
				f.sbLen = 0
			default:
				f.state = 0
			}
		case 2:
			switch f.cmd {
			case 253: // DO -> WONT
				if err := writeWithDeadline(conn, []byte{255, 252, b}, deadline); err != nil {
					return fmt.Errorf("telnet IAC WONT write: %w", err)
				}
			case 251: // WILL -> DONT
				if err := writeWithDeadline(conn, []byte{255, 254, b}, deadline); err != nil {
					return fmt.Errorf("telnet IAC DONT write: %w", err)
				}
			}
			f.state = 0
		case 3:
			f.sbLen++
			if b == 255 {
				f.state = 4
			} else if f.sbLen > maxTelnetSBLen {
				f.state = 0
				f.sbLen = 0
			}
		case 4:
			if b == 240 { // SE
				f.state = 0
				f.sbLen = 0
			} else if b != 255 {
				f.state = 3
				f.sbLen++
				if f.sbLen > maxTelnetSBLen {
					f.state = 0
					f.sbLen = 0
				}
			}
		}
	}
	return nil
}

func tailWindow(b []byte, max int) []byte {
	if len(b) <= max {
		return b
	}
	s := b[len(b)-max:]
	if idx := bytes.IndexByte(s, '\n'); idx >= 0 {
		return s[idx:]
	}
	// Avoid matching ^ at an artificial mid-line slice start while preserving \z matches (e.g. Password:).
	out := make([]byte, len(s)+1)
	out[0] = ' '
	copy(out[1:], s)
	return out
}

func cleanTelnetChunk(raw, cmd string, rePrompt *regexp.Regexp) string {
	s := reANSI.ReplaceAllString(raw, "")
	s = strings.ReplaceAll(s, "\r\n", "\n")
	s = strings.ReplaceAll(s, "\r", "\n")
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c == 0x08 || c == 0x7f || (c < 0x20 && c != '\n' && c != '\t') {
			continue
		}
		b.WriteByte(c)
	}
	out := b.String()
	// Strip echoed command line if present at the start.
	trimCmd := strings.TrimSpace(cmd)
	if trimCmd != "" {
		if idx := strings.IndexByte(out, '\n'); idx >= 0 {
			if strings.TrimSpace(out[:idx]) == trimCmd {
				out = out[idx+1:]
			}
		}
	}
	// Strip trailing prompt match.
	if rePrompt != nil {
		out = rePrompt.ReplaceAllString(out, "")
	}
	return out
}

func readUntil(conn net.Conn, f *telnetFilter, deadline time.Time, match func(tail []byte) bool) (string, error) {
	var out bytes.Buffer
	buf := make([]byte, 2048)
	for {
		if err := conn.SetReadDeadline(deadline); err != nil {
			return out.String(), err
		}
		n, err := conn.Read(buf)
		if n > 0 {
			if pErr := f.process(conn, buf[:n], &out, deadline); pErr != nil {
				return out.String(), pErr
			}
			if match(tailWindow(out.Bytes(), promptTailBytes)) {
				return out.String(), nil
			}
		}
		if err != nil {
			if errors.Is(err, io.EOF) && match(tailWindow(out.Bytes(), promptTailBytes)) {
				return out.String(), nil
			}
			return out.String(), err
		}
	}
}

func scrapeTelnetTarget(ctx context.Context, t Target) (opticSample, error) {
	if t.Driver != "huawei_telnet" && t.Driver != "zte_telnet" {
		return opticSample{}, fmt.Errorf("unsupported telnet driver %q", t.Driver)
	}
	rePrompt := t.compiledPrompt
	if rePrompt == nil {
		promptExpr := t.PromptRegex
		if promptExpr == "" {
			promptExpr = defaultPromptForDriver(t.Driver)
		}
		var err error
		rePrompt, err = regexp.Compile(promptExpr)
		if err != nil {
			return opticSample{}, fmt.Errorf("compile prompt_regex: %w", err)
		}
	}

	user := os.Getenv(t.UserEnv)
	pass := os.Getenv(t.PassEnv)
	if user == "" || pass == "" {
		return opticSample{}, fmt.Errorf("missing credentials in env %s/%s", t.UserEnv, t.PassEnv)
	}
	if hasCtlChars(user, false) || hasCtlChars(pass, false) {
		return opticSample{}, errors.New("telnet credentials contain control characters")
	}
	for _, cmd := range t.Commands {
		if hasCtlChars(cmd, false) {
			return opticSample{}, fmt.Errorf("telnet command %q contains control characters", cmd)
		}
	}

	deadline, hasDeadline := ctx.Deadline()
	if !hasDeadline {
		timeout := time.Duration(t.TimeoutSec) * time.Second
		if timeout <= 0 {
			timeout = defaultTimeoutSec * time.Second
		}
		deadline = time.Now().Add(timeout)
	}

	var d net.Dialer
	conn, err := d.DialContext(ctx, "tcp", t.Address)
	if err != nil {
		return opticSample{}, err
	}
	loggedIn := false
	logoutCmd := logoutCommandForDriver(t.Driver)
	stopCancel := context.AfterFunc(ctx, func() {
		// Unblock any pending Read promptly on SIGTERM/context cancellation so defer logout runs within grace period.
		_ = conn.SetReadDeadline(time.Now())
	})
	defer func() {
		stopCancel()
		if loggedIn {
			_ = conn.SetWriteDeadline(time.Now().Add(telnetLogoutTimeout))
			_, _ = conn.Write([]byte(logoutCmd))
		}
		_ = conn.Close()
	}()

	tf := &telnetFilter{}

	if _, err := readUntil(conn, tf, deadline, func(tail []byte) bool { return reLogin.Match(tail) }); err != nil {
		return opticSample{}, fmt.Errorf("wait login: %w", err)
	}
	if err := writeWithDeadline(conn, []byte(user+"\r\n"), deadline); err != nil {
		return opticSample{}, err
	}
	if _, err := readUntil(conn, tf, deadline, func(tail []byte) bool { return rePass.Match(tail) }); err != nil {
		return opticSample{}, fmt.Errorf("wait password: %w", err)
	}
	if err := writeWithDeadline(conn, []byte(pass+"\r\n"), deadline); err != nil {
		return opticSample{}, err
	}

	authFailed := false
	banner, err := readUntil(conn, tf, deadline, func(tail []byte) bool {
		if reAuthFail.Match(tail) || reLogin.Match(tail) {
			authFailed = true
			return true
		}
		return rePrompt.Match(tail)
	})
	if authFailed {
		return opticSample{}, fmt.Errorf("telnet authentication failed (banner: %q)", strings.TrimSpace(banner))
	}
	if err != nil {
		return opticSample{}, fmt.Errorf("wait initial prompt: %w", err)
	}
	loggedIn = true

	outputs := make([]cmdOutput, 0, len(t.Commands))
	for _, cmd := range t.Commands {
		if err := writeWithDeadline(conn, []byte(cmd+"\r\n"), deadline); err != nil {
			return opticSample{}, err
		}
		rawChunk, err := readUntil(conn, tf, deadline, func(tail []byte) bool { return rePrompt.Match(tail) })
		if err != nil {
			return opticSample{}, fmt.Errorf("command %q: %w", cmd, err)
		}
		chunk := cleanTelnetChunk(rawChunk, cmd, rePrompt)
		if reCLIError.MatchString(chunk) {
			log.Printf("target=%s command %q reported CLI error", t.Name, cmd)
		}
		outputs = append(outputs, cmdOutput{Cmd: cmd, Output: chunk})
	}

	sample := parseTargetOutput(t.Driver, outputs)
	if !sample.HasRx && !sample.HasTx && !sample.HasTemp && !sample.HasVolt && !sample.HasBias && !sample.HasLink && !sample.HasPloam {
		return sample, errors.New("no optical or registration fields parsed from output")
	}
	return sample, nil
}

func escapeLabel(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c == '\r' || c == 0x7f || (c < 0x20 && c != '\n'):
			continue
		case c == '\\':
			b.WriteString(`\\`)
		case c == '\n':
			b.WriteString(`\n`)
		case c == '"':
			b.WriteString(`\"`)
		default:
			b.WriteByte(c)
		}
	}
	return b.String()
}

type metricFamily struct {
	name string
	help string
	typ  string
}

var metricFamilies = []metricFamily{
	{"pon_optic_rx_power_dbm", "Optical Rx power in dBm.", "gauge"},
	{"pon_optic_tx_power_dbm", "Optical Tx power in dBm.", "gauge"},
	{"pon_optic_temp_celsius", "Optical module temperature in Celsius.", "gauge"},
	{"pon_optic_voltage_volts", "Optical module voltage in Volts.", "gauge"},
	{"pon_optic_bias_ma", "Optical laser bias current in mA.", "gauge"},
	{"pon_optic_link_up", "Optical link status (1=up, 0=down).", "gauge"},
	{"pon_ploam_state", "GPON/XG-PON PLOAM registration state (1=O1 .. 7=O7, 5=O5 operational).", "gauge"},
	{"pon_onu_id", "Assigned ONU/ONT ID.", "gauge"},
	{"pon_ont_info", "Static ONT device identity info (always 1).", "gauge"},
	{"pon_ont_uptime_seconds", "ONT system uptime in seconds.", "gauge"},
	{"pon_ont_cpu_usage_percent", "ONT CPU utilization percent.", "gauge"},
	{"pon_ont_mem_usage_percent", "ONT memory utilization percent.", "gauge"},
	{"pon_mac_rx_packets_total", "PON MAC received packets (8311: eth0_0 UNI).", "counter"},
	{"pon_mac_tx_packets_total", "PON MAC transmitted packets (8311: eth0_0 UNI).", "counter"},
	{"pon_mac_rx_bytes_total", "PON MAC received bytes (8311: eth0_0 UNI).", "counter"},
	{"pon_mac_tx_bytes_total", "PON MAC transmitted bytes (8311: eth0_0 UNI).", "counter"},
	{"pon_mac_dropped_packets_total", "PON MAC dropped packets (8311: eth0_0 rx+tx drops).", "counter"},
	{"pon_mac_bip_errors_total", "PON BIP errors.", "counter"},
	{"pon_mac_ploam_errors_total", "PON RX PLOAM wrong + dropped count.", "counter"},
	{"pon_mac_omci_overflow_total", "PON RX OMCI overflow count.", "counter"},
	{"pon_mac_fcs_errors_total", "PON RX FCS error packets.", "counter"},
	{"pon_mac_hec_errors_total", "PON RX HEC errors.", "counter"},
	{"pon_fec_corrected_bytes_total", "GPON FEC corrected bytes.", "counter"},
	{"pon_fec_corrected_codewords_total", "GPON FEC corrected codewords.", "counter"},
	{"pon_fec_uncorrectable_codewords_total", "GPON FEC uncorrectable codewords.", "counter"},
	{"pon_fec_total_codewords_total", "GPON FEC total codewords.", "counter"},
	{"pon_fec_seconds_total", "GPON FEC errored seconds.", "counter"},
	{"pon_ploam_substate", "Raw 8311 PLOAM substate (50=O5.0, 51=O5.1).", "gauge"},
	{"pon_ont_cpu_temp_celsius", "ONT SoC/CPU temperature in Celsius.", "gauge"},
	{"pon_eq_delay", "GPON/XG-PON equalization delay.", "gauge"},
	{"pon_onu_response_time", "GPON/XG-PON ONU response time.", "gauge"},
	{"pon_fec_enabled", "FEC status by direction (1=enabled, 0=disabled).", "gauge"},
	{"pon_eth_link_speed_mbps", "UNI Ethernet link speed in Mbps.", "gauge"},
	{"pon_mac_hec_corrected_total", "Corrected GEM HEC errors.", "counter"},
	{"pon_mac_discarded_gem_frames_total", "Discarded GEM frames.", "counter"},
	{"pon_lods_events_total", "Loss of Downstream Synchronization events.", "counter"},
	{"pon_scrape_source_success", "Per-source scrape success for multi-source drivers (1=ok, 0=failed).", "gauge"},
	{"pon_optic_scrape_success", "Last scrape success (1=ok, 0=failed).", "gauge"},
	{"pon_optic_last_scrape_timestamp_seconds", "Unix timestamp of last scrape attempt.", "gauge"},
}

type exporter struct {
	mu        sync.RWMutex
	states    []*targetState
	ready     atomic.Bool
	clientsMu sync.Mutex
	clients   map[tlsClientKey]*http.Client
}

func (e *exporter) pollAll(ctx context.Context) {
	var wg sync.WaitGroup
	for _, st := range e.states {
		if !st.target.isEnabled() {
			continue
		}
		if !st.mu.TryLock() {
			log.Printf("target=%s previous scrape still running; skipping overlapping tick", st.target.Name)
			continue
		}
		wg.Add(1)
		go func(st *targetState) {
			defer wg.Done()
			defer st.mu.Unlock()

			timeout := time.Duration(st.target.TimeoutSec) * time.Second
			if timeout <= 0 {
				timeout = defaultTimeoutSec * time.Second
			}
			tctx, cancel := context.WithTimeout(ctx, timeout)
			sample, src, err := e.scrapeTarget(tctx, st.target)
			cancel()

			now := time.Now().Unix()
			e.mu.Lock()
			st.lastScrapeTS = now
			st.sources = src
			if err != nil {
				st.scrapeSuccess = false
				if st.target.Driver == "pon_8311" && (src.httpsOK || src.sshOK) {
					// Keep only fresh fields from the succeeded source; never retain stale fields from failed source.
					st.sample = sample
				} else {
					st.sample = opticSample{}
				}
				log.Printf("target=%s scrape failed: %v", st.target.Name, err)
			} else {
				st.sample = sample
				st.scrapeSuccess = true
			}
			e.mu.Unlock()
		}(st)
	}
	wg.Wait()
}

func (e *exporter) serveMetrics(w http.ResponseWriter, _ *http.Request) {
	e.mu.RLock()

	grouped := make(map[string][]string, len(metricFamilies))
	addFloat := func(name, lbl string, v float64) {
		if isFinite(v) {
			grouped[name] = append(grouped[name], fmt.Sprintf("%s{%s} %g\n", name, lbl, v))
		}
	}
	addInt := func(name, lbl string, v int) {
		grouped[name] = append(grouped[name], fmt.Sprintf("%s{%s} %d\n", name, lbl, v))
	}
	addUint := func(name, lbl string, v uint64) {
		grouped[name] = append(grouped[name], fmt.Sprintf("%s{%s} %d\n", name, lbl, v))
	}

	for _, st := range e.states {
		if !st.target.isEnabled() {
			continue
		}
		// Never emit bogus scrape_success=0 or epoch timestamp 0 before first scrape completes.
		if st.lastScrapeTS <= 0 {
			continue
		}
		lbl := fmt.Sprintf(`device="%s",driver="%s"`, escapeLabel(st.target.Name), escapeLabel(st.target.Driver))

		emitSample := st.scrapeSuccess || (st.target.Driver == "pon_8311" && (st.sources.httpsOK || st.sources.sshOK))
		if emitSample {
			s := st.sample
			if s.HasRx {
				addFloat("pon_optic_rx_power_dbm", lbl, s.RxPower)
			}
			if s.HasTx {
				addFloat("pon_optic_tx_power_dbm", lbl, s.TxPower)
			}
			if s.HasTemp {
				addFloat("pon_optic_temp_celsius", lbl, s.Temperature)
			}
			if s.HasVolt {
				addFloat("pon_optic_voltage_volts", lbl, s.Voltage)
			}
			if s.HasBias {
				addFloat("pon_optic_bias_ma", lbl, s.Bias)
			}
			if s.HasLink {
				addFloat("pon_optic_link_up", lbl, s.LinkUp)
			}
			if s.HasPloam {
				addInt("pon_ploam_state", lbl, s.PloamState)
			}
			if s.HasOnuID {
				addInt("pon_onu_id", lbl, s.OnuID)
			}
			if s.HasInfo {
				infoLine := fmt.Sprintf(
					`pon_ont_info{%s,vendor="%s",model="%s",sn="%s",hw_ver="%s",sw_ver="%s",access_mode="%s"} 1`+"\n",
					lbl,
					escapeLabel(s.Vendor),
					escapeLabel(s.Model),
					escapeLabel(s.SN),
					escapeLabel(s.HWVer),
					escapeLabel(s.SWVer),
					escapeLabel(s.AccessMode),
				)
				grouped["pon_ont_info"] = append(grouped["pon_ont_info"], infoLine)
			}
			if s.HasUptime {
				addFloat("pon_ont_uptime_seconds", lbl, s.UptimeSec)
			}
			if s.HasCPU {
				addFloat("pon_ont_cpu_usage_percent", lbl, s.CPUPercent)
			}
			if s.HasMem {
				addFloat("pon_ont_mem_usage_percent", lbl, s.MemPercent)
			}
			if s.HasRxPackets {
				addUint("pon_mac_rx_packets_total", lbl, s.RxPackets)
			}
			if s.HasTxPackets {
				addUint("pon_mac_tx_packets_total", lbl, s.TxPackets)
			}
			if s.HasRxBytes {
				addUint("pon_mac_rx_bytes_total", lbl, s.RxBytes)
			}
			if s.HasTxBytes {
				addUint("pon_mac_tx_bytes_total", lbl, s.TxBytes)
			}
			if s.HasDroppedPackets {
				addUint("pon_mac_dropped_packets_total", lbl, s.DroppedPackets)
			}
			if s.HasBipErrors {
				addUint("pon_mac_bip_errors_total", lbl, s.BipErrors)
			}
			if s.HasPloamErrors {
				addUint("pon_mac_ploam_errors_total", lbl, s.PloamErrors)
			}
			if s.HasOmciOverflow {
				addUint("pon_mac_omci_overflow_total", lbl, s.OmciOverflow)
			}
			if s.HasFcsErrors {
				addUint("pon_mac_fcs_errors_total", lbl, s.FcsErrors)
			}
			if s.HasHecErrors {
				addUint("pon_mac_hec_errors_total", lbl, s.HecErrors)
			}
			if s.HasFecCorrBytes {
				addUint("pon_fec_corrected_bytes_total", lbl, s.FecCorrectedBytes)
			}
			if s.HasFecCorrCW {
				addUint("pon_fec_corrected_codewords_total", lbl, s.FecCorrectedCW)
			}
			if s.HasFecUncorrCW {
				addUint("pon_fec_uncorrectable_codewords_total", lbl, s.FecUncorrectableCW)
			}
			if s.HasFecTotalCW {
				addUint("pon_fec_total_codewords_total", lbl, s.FecTotalCW)
			}
			if s.HasFecSeconds {
				addUint("pon_fec_seconds_total", lbl, s.FecSeconds)
			}
			if s.HasPloamSubstate {
				addInt("pon_ploam_substate", lbl, s.PloamSubstate)
			}
			if s.HasCPU1Temp && isFinite(s.CPU1TempC) {
				grouped["pon_ont_cpu_temp_celsius"] = append(grouped["pon_ont_cpu_temp_celsius"],
					fmt.Sprintf("pon_ont_cpu_temp_celsius{%s,cpu=\"cpu1\"} %g\n", lbl, s.CPU1TempC))
			}
			if s.HasCPU2Temp && isFinite(s.CPU2TempC) {
				grouped["pon_ont_cpu_temp_celsius"] = append(grouped["pon_ont_cpu_temp_celsius"],
					fmt.Sprintf("pon_ont_cpu_temp_celsius{%s,cpu=\"cpu2\"} %g\n", lbl, s.CPU2TempC))
			}
			if s.HasEqDelay {
				addUint("pon_eq_delay", lbl, s.EqDelay)
			}
			if s.HasOnuRespTime {
				addUint("pon_onu_response_time", lbl, s.OnuRespTime)
			}
			if s.HasFecDS {
				grouped["pon_fec_enabled"] = append(grouped["pon_fec_enabled"],
					fmt.Sprintf("pon_fec_enabled{%s,direction=\"ds\"} %d\n", lbl, s.FecDS))
			}
			if s.HasFecUS {
				grouped["pon_fec_enabled"] = append(grouped["pon_fec_enabled"],
					fmt.Sprintf("pon_fec_enabled{%s,direction=\"us\"} %d\n", lbl, s.FecUS))
			}
			if s.HasEthSpeed {
				addFloat("pon_eth_link_speed_mbps", lbl, s.EthLinkSpeedMbps)
			}
			if s.HasHecCorr {
				addUint("pon_mac_hec_corrected_total", lbl, s.HecCorrected)
			}
			if s.HasDiscGem {
				addUint("pon_mac_discarded_gem_frames_total", lbl, s.DiscGemFrames)
			}
			if s.HasLodsEvents {
				addUint("pon_lods_events_total", lbl, s.LodsEvents)
			}
		}

		if st.target.Driver == "pon_8311" {
			if st.sources.hasHTTPS {
				v := 0
				if st.sources.httpsOK {
					v = 1
				}
				grouped["pon_scrape_source_success"] = append(grouped["pon_scrape_source_success"],
					fmt.Sprintf("pon_scrape_source_success{%s,source=\"https\"} %d\n", lbl, v))
			}
			if st.sources.hasSSH {
				v := 0
				if st.sources.sshOK {
					v = 1
				}
				grouped["pon_scrape_source_success"] = append(grouped["pon_scrape_source_success"],
					fmt.Sprintf("pon_scrape_source_success{%s,source=\"ssh\"} %d\n", lbl, v))
			}
		}

		okVal := 0
		if st.scrapeSuccess {
			okVal = 1
		}
		addInt("pon_optic_scrape_success", lbl, okVal)
		grouped["pon_optic_last_scrape_timestamp_seconds"] = append(grouped["pon_optic_last_scrape_timestamp_seconds"],
			fmt.Sprintf("pon_optic_last_scrape_timestamp_seconds{%s} %d\n", lbl, st.lastScrapeTS))
	}

	e.mu.RUnlock()

	var b strings.Builder
	for _, fam := range metricFamilies {
		lines := grouped[fam.name]
		if len(lines) == 0 {
			continue
		}
		fmt.Fprintf(&b, "# HELP %s %s\n# TYPE %s %s\n", fam.name, fam.help, fam.name, fam.typ)
		for _, ln := range lines {
			b.WriteString(ln)
		}
	}

	w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
	_, _ = io.WriteString(w, b.String())
}

func (e *exporter) serveReadyz(w http.ResponseWriter, _ *http.Request) {
	if !e.ready.Load() {
		w.WriteHeader(http.StatusServiceUnavailable)
		_, _ = io.WriteString(w, "not ready\n")
		return
	}
	w.WriteHeader(http.StatusOK)
	_, _ = io.WriteString(w, "ok\n")
}

func main() {
	cfgPath := flag.String("config", "/etc/pon-exporter/targets.json", "Path to targets.json")
	flag.Parse()

	data, err := os.ReadFile(*cfgPath)
	if err != nil {
		log.Fatalf("read config: %v", err)
	}
	var cfg Config
	if err := json.Unmarshal(data, &cfg); err != nil {
		log.Fatalf("parse config: %v", err)
	}
	if err := validateConfig(&cfg); err != nil {
		log.Fatalf("invalid config: %v", err)
	}

	exp := &exporter{
		states:  make([]*targetState, 0, len(cfg.Targets)),
		clients: make(map[tlsClientKey]*http.Client),
	}
	for _, t := range cfg.Targets {
		if !t.isEnabled() {
			log.Printf("target=%s disabled in config; skipping", t.Name)
			continue
		}
		exp.states = append(exp.states, &targetState{target: t})
	}
	defer exp.close()

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	var pollWG sync.WaitGroup
	pollWG.Add(1)
	go func() {
		defer pollWG.Done()
		exp.pollAll(ctx)
		exp.ready.Store(true)
		ticker := time.NewTicker(time.Duration(cfg.ScrapeIntervalSec) * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				exp.pollAll(ctx)
			}
		}
	}()

	mux := http.NewServeMux()
	mux.HandleFunc("/metrics", exp.serveMetrics)
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, "ok\n")
	})
	mux.HandleFunc("/readyz", exp.serveReadyz)

	srv := &http.Server{
		Addr:              cfg.ListenAddr,
		Handler:           mux,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      15 * time.Second,
		IdleTimeout:       60 * time.Second,
	}

	srvErr := make(chan error, 1)
	go func() {
		log.Printf("pon-exporter listening on %s (targets=%d, interval=%ds)", cfg.ListenAddr, len(exp.states), cfg.ScrapeIntervalSec)
		if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			srvErr <- err
		}
		close(srvErr)
	}()

	select {
	case err := <-srvErr:
		stop()
		pollWG.Wait()
		if err != nil {
			log.Fatalf("http server error: %v", err)
		}
	case <-ctx.Done():
		log.Printf("shutdown signal received; draining HTTP server and in-flight scrapes")
		shutCtx, shutCancel := context.WithTimeout(context.Background(), 10*time.Second)
		if err := srv.Shutdown(shutCtx); err != nil {
			log.Printf("http shutdown warning: %v", err)
		}
		shutCancel()
		pollWG.Wait()
		log.Printf("pon-exporter stopped cleanly")
	}
}
