package main

import (
	"bufio"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/knownhosts"
)

var huaweiRealOutputs = []cmdOutput{
	{
		Cmd: "display optic",
		Output: `display optic
LinkStatus  : ok
Voltage      : 3243 (mV)
Bias         : 0 (mA)
Temperature  : 11 (C)
RxPower      : -21.25 (dBm)
TxPower      : -30.00 (dBm)
RfRxPower    : -- (dBm)
RfOutputPower: -- (dBmV)
VendorName   : HUAWEI
VendorSN     : 2039U00000001
VendorRev    :
VendorPN     : HW-BOB-0010
DateCode     : 201214

success!
WAP>`,
	},
	{
		Cmd: "display onu info",
		Output: `display onu info
onuid:7 reg status:O5 xpon module:1

success!
WAP>`,
	},
	{
		Cmd: "display deviceInfo",
		Output: `display deviceInfo
*************** device information ***************
Manufacturer     = Huawei Technologies Co., Ltd.
ManufacturerOUI  = 00259E
ModelName        = B850-5E4P
Description      = OptiXstar B850-5E4P XG-PON Terminal
UpTime           = 1477282 seconds
TotalMemory      = 512 Mbytes
*************************************************

success!
WAP>`,
	},
	{
		Cmd: "display version",
		Output: `display version
hardware version          = 1B7B.A
main software version     = V3R020C20S100
standby software version  = V3R020C20S100
uboot version             = 2017.06

success!
WAP>`,
	},
	{
		Cmd: "display sn",
		Output: `display sn
sn = 4857544300000001

success!
WAP>`,
	},
	{
		Cmd: "display access mode",
		Output: `display access mode
access mode is 10g-gpon

success!
WAP>`,
	},
	{
		Cmd: "display sysinfo",
		Output: `display sysinfo
*************** system infomation ***************
CpuUsed  = 1 Percent(s)
MemUsed  = 24 Percent(s)
CurTime  = 2026-12-20 01:47:32+08:00
*************************************************

success!
WAP>`,
	},
	{
		Cmd: "display pon statistics",
		Output: `display pon statistics
GPON statistic as follow:
Rx unicast packets    : 330145545
Tx unicast packets    : 481834708
Dropped packets       : 0
Bip err               : 0
Rx ploam wrong        : 2
Rx ploam drop         : 1
Rx omci overflow      : 3
Tx octets             : 610928274
Tx packets            : 494184070
Rx octets             : 939886401
Rx packets            : 2989281739

success!
WAP>`,
	},
}

var zteRealOutputs = []cmdOutput{
	{
		Cmd: "sendcmd 1 optical_mgr getqoepara",
		Output: `sendcmd 1 optical_mgr getqoepara
TxPower=24571

RxPower=109

Temperature=11353

SupplyVottage=33280
/ # `,
	},
	{
		Cmd: "sendcmd 1 optical_mgr getopticalinfo",
		Output: `sendcmd 1 optical_mgr getopticalinfo
PONRPower=-19  PONTPower=3  Temperature=44
/ # `,
	},
	{
		Cmd: "gpontest -gstate",
		Output: `gpontest -gstate
[gpontest] gpon state is [O5]
/ # `,
	},
	{
		Cmd: "gpontest -gfeccounters",
		Output: `gpontest -gfeccounters
FEC correctedBytes           : 0
FEC correctedCodeWords       : 0
FEC uncorrectableCodeWords   : 0
FEC totalCodeWords           : 948874392
FEC FECSeconds               : 0
/ # `,
	},
	{
		Cmd: "gpontest -gponstat",
		Output: `gpontest -gponstat
TxBroadcastPackets     : 0
RxBroadcastPackets     : 49226
TxEthPackets           : 54941077
TxEthBytes             : 16152456096
RxEthPackets           : 48618904
RxEthBytes             : 17882235278
RxEthDropPackets       : 0
RxFcsErrPackets        : 0
RxHecError             : 0
/ # `,
	},
	{
		Cmd: "sendcmd 1 DB p DevInfo",
		Output: `sendcmd 1 DB p DevInfo
<Tbl name="DevInfo" RowCount="1">
        <Row No="0">
                <DM name="ManuFacturer" val="ZTE"/>
                <DM name="ModelName" val="F7005MV3"/>
                <DM name="SerialNumber" val="ZTEG00000002"/>
                <DM name="HardwareVer" val="V3.0"/>
                <DM name="SoftwareVer" val="V2.3.0P1T11"/>
        </Row>
</Tbl>
/ # `,
	},
	{
		Cmd:    "cat /proc/uptime",
		Output: "123456.78 456789.01\n/ # ",
	},
	{
		Cmd: "cat /proc/meminfo",
		Output: `MemTotal:         524288 kB
MemFree:          131072 kB
MemAvailable:     262144 kB
/ # `,
	},
}

var (
	real8311JSON = []byte(`{
  "cpu1_tempC": 52.48,
  "cpu2_tempC": 50.08,
  "module_voltage": 3.34,
  "optic_tempC": 46.69,
  "ploam_state": 50,
  "rx_power_dBm": -17.40,
  "tx_bias_mA": 16.83,
  "tx_power_dBm": 4.95
}`)
	real8311Outputs = []cmdOutput{
		{
			Cmd:    "pon gpon_status_get",
			Output: `errorcode=0 gem_ports=256 alloc_id=64 onu_resp_time=34999 gtc_stat=3 ploam_state=50 ploam_state_previous=40 time_prev=1298584 psm_state=0 fec_status_ds=1 fec_status_us=1 onu_id=23 eq_del=583754 auth_status=0 pon_id="0 0 0 0 0 0 0" oc_tol=2047 oc_pit=0 oc_c=0 oc_r=0 oc_coex=0 ds_ch_index=0 us_ch_index=0 pon_mode=2 pon_ds_rate=10 pon_us_rate=2` + "\n",
		},
		{
			Cmd:    "pon gtc_counters_get",
			Output: "errorcode=0 bip_errors=0 disc_gem_frames=2200911909 gem_hec_errors_corr=0 gem_hec_errors_uncorr=0 bwmap_hec_errors_corr=0 bytes_corr=0 fec_codewords_corr=0 fec_codewords_uncorr=0 total_frames=10398881983 fec_sec=0 gem_idle=0 lods_events=1 dg_time=0\n",
		},
		{
			Cmd:    "pon fec_counters_get",
			Output: "errorcode=0 bytes_corr=0 words_corr=0 words_uncorr=0 words=6520099129995 seconds=0\n",
		},
		{
			Cmd:    "pon gpon_cfg_get",
			Output: `errorcode=0 mode=2 serial_no="HWTC00000003" password="          " ident=0` + "\n",
		},
		{
			Cmd:    "cat /etc/8311_version",
			Output: "FW_VER=2.8.3-CN3-regidfix\nFW_VERSION=2.8.3-CN3-regidfix\nFW_VARIANT=basic\n",
		},
		{
			Cmd:    "cat /sys/class/net/eth0_0/speed",
			Output: "2500\n",
		},
		{
			Cmd:    "cat /proc/net/dev",
			Output: "Inter-|   Receive                                                |  Transmit\n face |bytes    packets errs drop fifo frame compressed multicast|bytes    packets errs drop fifo colls carrier compressed\neth0_0: 123456789 987654 0 5 0 0 0 0 987654321 654321 0 2 0 0 0 0\n",
		},
		{
			Cmd:    "cat /proc/uptime",
			Output: "98765.43 123456.78\n",
		},
		{
			Cmd:    "cat /proc/meminfo",
			Output: "MemTotal:         262144 kB\nMemFree:           65536 kB\nMemAvailable:     131072 kB\n",
		},
	}
)

// assertProm004Valid enforces strict Prometheus 0.0.4 family grouping, no empty families,
// no duplicate HELP/TYPE blocks for a family, and no NaN/Inf sample values.
func assertProm004Valid(t *testing.T, body string) map[string][]string {
	t.Helper()
	families := make(map[string][]string)
	seenClosed := make(map[string]bool)
	helpSeen := make(map[string]bool)
	typeSeen := make(map[string]bool)
	active := ""
	activeCount := 0

	closeActive := func() {
		if active != "" {
			if activeCount == 0 {
				t.Fatalf("empty metric family %q emitted with 0 samples", active)
			}
			seenClosed[active] = true
			active = ""
			activeCount = 0
		}
	}

	for lineno, raw := range strings.Split(body, "\n") {
		if raw == "" {
			continue
		}
		if strings.HasPrefix(raw, "# HELP ") {
			closeActive()
			parts := strings.SplitN(strings.TrimPrefix(raw, "# HELP "), " ", 2)
			if len(parts) < 2 {
				t.Fatalf("L%d malformed HELP: %q", lineno+1, raw)
			}
			name := parts[0]
			if helpSeen[name] || seenClosed[name] {
				t.Fatalf("L%d duplicate or interleaved HELP for family %q", lineno+1, name)
			}
			helpSeen[name] = true
			active = name
			continue
		}
		if strings.HasPrefix(raw, "# TYPE ") {
			parts := strings.SplitN(strings.TrimPrefix(raw, "# TYPE "), " ", 2)
			if len(parts) != 2 || (parts[1] != "gauge" && parts[1] != "counter") {
				t.Fatalf("L%d malformed TYPE: %q", lineno+1, raw)
			}
			name := parts[0]
			if name != active || typeSeen[name] {
				t.Fatalf("L%d TYPE %q out of order (active=%q)", lineno+1, name, active)
			}
			typeSeen[name] = true
			continue
		}
		if strings.HasPrefix(raw, "#") {
			t.Fatalf("L%d unexpected comment line: %q", lineno+1, raw)
		}
		brace := strings.IndexByte(raw, '{')
		name := raw
		if brace >= 0 {
			name = raw[:brace]
		} else if sp := strings.IndexByte(raw, ' '); sp >= 0 {
			name = raw[:sp]
		}
		if name != active {
			t.Fatalf("L%d interleaved sample for %q inside active family %q: %q", lineno+1, name, active, raw)
		}
		if !typeSeen[name] {
			t.Fatalf("L%d sample %q emitted before TYPE header", lineno+1, name)
		}
		lastSp := strings.LastIndexByte(raw, ' ')
		if lastSp < 0 {
			t.Fatalf("L%d sample missing value: %q", lineno+1, raw)
		}
		valStr := raw[lastSp+1:]
		low := strings.ToLower(valStr)
		if low == "nan" || low == "inf" || low == "+inf" || low == "-inf" {
			t.Fatalf("L%d non-finite value emitted: %q", lineno+1, raw)
		}
		activeCount++
		families[name] = append(families[name], raw)
	}
	closeActive()
	return families
}

func TestParseHuaweiRealHardware(t *testing.T) {
	s := parseHuaweiOutput(huaweiRealOutputs)
	if !s.HasRx || s.RxPower != -21.25 {
		t.Fatalf("RxPower got (%v,%v), want (-21.25,true)", s.RxPower, s.HasRx)
	}
	if !s.HasTx || s.TxPower != -30 {
		t.Fatalf("TxPower got (%v,%v), want (-30,true)", s.TxPower, s.HasTx)
	}
	if !s.HasTemp || s.Temperature != 11 {
		t.Fatalf("Temperature got (%v,%v), want (11,true)", s.Temperature, s.HasTemp)
	}
	if !s.HasVolt || s.Voltage != 3.243 {
		t.Fatalf("Voltage got (%v,%v), want (3.243,true)", s.Voltage, s.HasVolt)
	}
	if !s.HasBias || s.Bias != 0 {
		t.Fatalf("Bias got (%v,%v), want (0,true)", s.Bias, s.HasBias)
	}
	if !s.HasLink || s.LinkUp != 1 {
		t.Fatalf("LinkUp got (%v,%v), want (1,true)", s.LinkUp, s.HasLink)
	}
	if !s.HasOnuID || s.OnuID != 7 {
		t.Fatalf("OnuID got (%v,%v), want (7,true)", s.OnuID, s.HasOnuID)
	}
	if !s.HasPloam || s.PloamState != 5 {
		t.Fatalf("PloamState got (%v,%v), want (5,true)", s.PloamState, s.HasPloam)
	}
	if s.Model != "B850-5E4P" || s.SN != "4857544300000001" || s.HWVer != "1B7B.A" || s.SWVer != "V3R020C20S100" || s.AccessMode != "10g-gpon" {
		t.Fatalf("unexpected identity: %+v", s)
	}
	if !s.HasUptime || s.UptimeSec != 1477282 || !s.HasCPU || s.CPUPercent != 1 || !s.HasMem || s.MemPercent != 24 {
		t.Fatalf("unexpected sysinfo: uptime=%v cpu=%v mem=%v", s.UptimeSec, s.CPUPercent, s.MemPercent)
	}
	if !s.HasRxPackets || s.RxPackets != 2989281739 || !s.HasTxPackets || s.TxPackets != 494184070 {
		t.Fatalf("unexpected packets: rx=%v tx=%v", s.RxPackets, s.TxPackets)
	}
	if !s.HasPloamErrors || s.PloamErrors != 3 || !s.HasOmciOverflow || s.OmciOverflow != 3 || !s.HasBipErrors || s.BipErrors != 0 {
		t.Fatalf("unexpected errors: bip=%v ploam=%v omci=%v", s.BipErrors, s.PloamErrors, s.OmciOverflow)
	}

	// Numeric RfRxPower must NOT collide with RxPower; singular "second" & out-of-range CPU/Mem rejected.
	edge := parseHuaweiOutput([]cmdOutput{
		{Cmd: "display optic", Output: "LinkStatus : normal\nRxPower : -18.5\nRfRxPower : -2.5\n"},
		{Cmd: "display deviceInfo", Output: "UpTime = 1 second\n"},
		{Cmd: "display sysinfo", Output: "CpuUsed = 150 Percent(s)\nMemUsed = 42 Percent(s)\n"},
		{Cmd: "display access mode", Output: "access mode is xg-pon.\n"},
	})
	if !edge.HasRx || edge.RxPower != -18.5 || !edge.HasLink || edge.LinkUp != 1 {
		t.Fatalf("unexpected edge optic: %+v", edge)
	}
	if !edge.HasUptime || edge.UptimeSec != 1 {
		t.Fatalf("singular second uptime failed: %+v", edge)
	}
	if edge.HasCPU || !edge.HasMem || edge.MemPercent != 42 {
		t.Fatalf("CPU>100 should be rejected while Mem=42 accepted: %+v", edge)
	}
	if edge.AccessMode != "xg-pon" {
		t.Fatalf("trailing punctuation not trimmed from access_mode: %q", edge.AccessMode)
	}
}

func TestParseZTERealHardwareAndEdgeCases(t *testing.T) {
	s := parseZTEOutput(zteRealOutputs)
	if !s.HasRx || s.RxPower != -19.63 || !s.HasTx || s.TxPower != 3.9 || !s.HasTemp || s.Temperature != 44.35 || !s.HasVolt || s.Voltage != 3.328 {
		t.Fatalf("unexpected optical values: %+v", s)
	}
	if !s.HasPloam || s.PloamState != 5 || !s.HasLink || s.LinkUp != 1 {
		t.Fatalf("Ploam/Link got (%v/%v), want (5/1)", s.PloamState, s.LinkUp)
	}
	if s.Vendor != "ZTE" || s.Model != "F7005MV3" || s.SN != "ZTEG00000002" || s.HWVer != "V3.0" || s.SWVer != "V2.3.0P1T11" || s.AccessMode != "gpon" {
		t.Fatalf("unexpected identity: %+v", s)
	}
	if !s.HasFecTotalCW || s.FecTotalCW != 948874392 || !s.HasRxBytes || s.RxBytes != 17882235278 {
		t.Fatalf("unexpected counters: fec=%d rxB=%d", s.FecTotalCW, s.RxBytes)
	}
	if !s.HasUptime || s.UptimeSec != 123456.78 || !s.HasMem || s.MemPercent != 50 {
		t.Fatalf("unexpected sysinfo: up=%v mem=%v", s.UptimeSec, s.MemPercent)
	}

	// Fallback when getqoepara has out-of-range SFF-8472 values (>65535) and RxPower=0
	fb := parseZTEOutput([]cmdOutput{
		{Cmd: "sendcmd 1 optical_mgr getqoepara", Output: "RxPower=0\nTxPower=70000\nTemperature=76889\nSupplyVoltage=99999\n"},
		{Cmd: "sendcmd 1 optical_mgr getopticalinfo", Output: "PONRPower=0  PONTPower=2.5  Temperature=45\n"},
	})
	if !fb.HasRx || fb.RxPower != -40 {
		t.Fatalf("RxPower=0/PONRPower=0 should emit -40, got (%v,%v)", fb.RxPower, fb.HasRx)
	}
	if !fb.HasTx || fb.TxPower != 2.5 || !fb.HasTemp || fb.Temperature != 45 {
		t.Fatalf("fallback Tx/Temp should be used when getqoepara >65535: %+v", fb)
	}
	if fb.HasVolt {
		t.Fatalf("out-of-range SupplyVoltage=99999 must be rejected")
	}

	// XML entity unescaping, reversed attribute order, single quotes, and no fake access_mode without F7005 model
	xmlTest := parseZTEOutput([]cmdOutput{
		{Cmd: "sendcmd 1 DB p DevInfo", Output: `<DM val="A&amp;B &lt;Co&gt;" name="ManuFacturer"/><DM val='SN&quot;123' name='SerialNumber'></DM>`},
		{Cmd: "gpontest -gstate", Output: "[gpontest] gpon state is [O5]\n"},
	})
	if xmlTest.Vendor != "A&B <Co>" || xmlTest.SN != `SN"123` {
		t.Fatalf("XML entity/attribute parsing failed: vendor=%q sn=%q", xmlTest.Vendor, xmlTest.SN)
	}
	if xmlTest.AccessMode != "" {
		t.Fatalf("access_mode should not be hardcoded without F7005 model, got %q", xmlTest.AccessMode)
	}
}

func TestSFF8472AndFloatGuards(t *testing.T) {
	if _, ok := sff8472TempC(65536); ok {
		t.Fatalf("expected temp > 65535 to be rejected")
	}
	if _, ok := sff8472TempC(0xFFFFFFFF); ok {
		t.Fatalf("expected 0xFFFFFFFF temp to be rejected")
	}
	neg, ok := sff8472TempC(0xFE00) // -512 / 256 = -2.0 C
	if !ok || neg != -2.0 {
		t.Fatalf("negative SFF-8472 temp got (%v,%v), want (-2,true)", neg, ok)
	}
	for _, bad := range []float64{0, -1, 65536, math.NaN(), math.Inf(1), math.Inf(-1)} {
		if _, ok := sff8472PowerDBm(bad); ok {
			t.Fatalf("expected sff8472PowerDBm(%v) to be rejected", bad)
		}
	}
	reTest := regexp.MustCompile(`v=(\S+)`)
	for _, s := range []string{"v=NaN", "v=Inf", "v=+Inf", "v=-Inf"} {
		if _, ok := matchFloat(reTest, s); ok {
			t.Fatalf("matchFloat should reject non-finite %q", s)
		}
	}
}

func TestMeminfoFallbackAndSReclaimable(t *testing.T) {
	raw := "MemTotal: 1000 kB\nMemFree: 200 kB\nBuffers: 100 kB\nCached: 150 kB\nSReclaimable: 50 kB\n"
	pct, ok := parseMeminfoPercent(raw)
	if !ok || pct != 50 {
		t.Fatalf("meminfo fallback got (%v,%v), want (50,true)", pct, ok)
	}
	if _, ok := parseMeminfoPercent("MemTotal: 1000 kB\n"); ok {
		t.Fatalf("meminfo without any avail/free fields should return false")
	}
}

func TestParse8311RealHardwareAndEdgeCases(t *testing.T) {
	s, err := parse8311OutputChecked(real8311JSON, real8311Outputs)
	if err != nil {
		t.Fatalf("unexpected JSON err: %v", err)
	}
	if !s.HasRx || s.RxPower != -17.4 || !s.HasTx || s.TxPower != 4.95 || !s.HasTemp || s.Temperature != 46.69 || !s.HasVolt || s.Voltage != 3.34 || !s.HasBias || s.Bias != 16.83 {
		t.Fatalf("unexpected optical fields: %+v", s)
	}
	if !s.HasPloam || s.PloamState != 5 || !s.HasPloamSubstate || s.PloamSubstate != 50 || !s.HasLink || s.LinkUp != 1 {
		t.Fatalf("unexpected PLOAM: state=%d sub=%d link=%v", s.PloamState, s.PloamSubstate, s.LinkUp)
	}
	if s.SN != "HWTC00000003" || s.SWVer != "2.8.3-CN3-regidfix" || s.HWVer != "PRX126-basic" || s.AccessMode != "xgpon" || !s.HasInfo {
		t.Fatalf("unexpected identity: %+v", s)
	}
	if !s.HasEthSpeed || s.EthLinkSpeedMbps != 2500 || s.DroppedPackets != 7 {
		t.Fatalf("unexpected eth stats: speed=%v drop=%d", s.EthLinkSpeedMbps, s.DroppedPackets)
	}

	// Empty inputs must NOT emit HasInfo=true
	empty, err := parse8311OutputChecked(nil, nil)
	if err != nil || empty.HasInfo {
		t.Fatalf("empty 8311 input must have HasInfo=false, err=nil; got HasInfo=%v err=%v", empty.HasInfo, err)
	}

	// Malformed JSON returns error
	if _, err := parse8311OutputChecked([]byte("<html>502</html>"), nil); err == nil {
		t.Fatalf("expected error on malformed 8311 JSON")
	}

	// Float prefix rejected by parseKVUint; +Inf rejected by eth0_0/speed; quotes trimmed; invalid FEC/PLOAM rejected; mismatched substate ignored
	edge, err := parse8311OutputChecked(
		[]byte(`{"ploam_state":4,"rx_power_dBm":-19.1}`),
		[]cmdOutput{
			{Cmd: "pon gpon_status_get", Output: "ploam_state=51 eq_del=1.5 fec_status_ds=2 fec_status_us=1 onu_id=12\n"},
			{Cmd: "cat /etc/8311_version", Output: "FW_VERSION=\"2.8.3\"\nFW_VARIANT='basic'\n"},
			{Cmd: "cat /sys/class/net/eth0_0/speed", Output: "+Inf\n"},
		},
	)
	if err != nil {
		t.Fatalf("unexpected err: %v", err)
	}
	if edge.HasEqDelay {
		t.Fatalf("parseKVUint must reject float eq_del=1.5, got %d", edge.EqDelay)
	}
	if edge.HasEthSpeed {
		t.Fatalf("eth0_0/speed must reject +Inf")
	}
	if edge.HasFecDS || !edge.HasFecUS || edge.FecUS != 1 {
		t.Fatalf("fec_status_ds=2 must be rejected while fec_status_us=1 accepted")
	}
	if edge.PloamState != 4 || edge.HasPloamSubstate {
		t.Fatalf("mismatched JSON ploam=4 and SSH substate=51 must not mix; got state=%d sub=%d hasSub=%v", edge.PloamState, edge.PloamSubstate, edge.HasPloamSubstate)
	}
	if edge.SWVer != "2.8.3" || edge.HWVer != "PRX126-basic" {
		t.Fatalf("quotes not trimmed: sw=%q hw=%q", edge.SWVer, edge.HWVer)
	}
}

func TestEscapeLabel(t *testing.T) {
	got := escapeLabel("a\\b\"c\nd\re\x01\x7ff")
	want := `a\\b\"c\ndef`
	if got != want {
		t.Fatalf("escapeLabel got %q, want %q", got, want)
	}
}

func TestValidateConfig(t *testing.T) {
	good := Config{
		ScrapeIntervalSec: 60,
		Targets: []Target{
			{
				Name:       "HW1",
				Address:    "10.0.1.22:23",
				Driver:     "huawei_telnet",
				UserEnv:    "U",
				PassEnv:    "P",
				Commands:   []string{"display optic"},
				TimeoutSec: 15,
			},
		},
	}
	if err := validateConfig(&good); err != nil {
		t.Fatalf("valid config rejected: %v", err)
	}
	if good.Targets[0].compiledPrompt == nil {
		t.Fatalf("expected compiledPrompt to be populated")
	}

	cases := []struct {
		name string
		cfg  Config
	}{
		{"empty_targets", Config{}},
		{"neg_interval", Config{ScrapeIntervalSec: -1, Targets: good.Targets}},
		{"dup_names", Config{Targets: []Target{good.Targets[0], good.Targets[0]}}},
		{"dup_names_whitespace", Config{Targets: []Target{good.Targets[0], {Name: " HW1 ", Address: "10.0.1.23:23", Driver: "huawei_telnet", UserEnv: "U", PassEnv: "P", Commands: []string{"display optic"}, TimeoutSec: 15}}}},
		{"timeout_gte_interval", Config{ScrapeIntervalSec: 15, Targets: []Target{good.Targets[0]}}},
		{"unknown_driver", Config{Targets: []Target{{Name: "X", Driver: "mystery", Address: "1.1.1.1:23"}}}},
		{"bad_regex", Config{Targets: []Target{{Name: "X", Driver: "huawei_telnet", Address: "1.1.1.1:23", UserEnv: "U", PassEnv: "P", Commands: []string{"display optic"}, PromptRegex: "[unclosed"}}}},
		{"missing_known_hosts", Config{Targets: []Target{{Name: "P", Driver: "pon_8311", Address: "1.1.1.1:22", SSHKeyPath: "/k", Commands: []string{"id"}}}}},
		{"crlf_in_telnet_cmd", Config{Targets: []Target{{Name: "H", Driver: "huawei_telnet", Address: "1.1.1.1:23", UserEnv: "U", PassEnv: "P", Commands: []string{"display optic\r\nreboot"}}}}},
		{"bad_url_scheme", Config{Targets: []Target{{Name: "P", Driver: "pon_8311", MetricsURL: "file:///etc/passwd"}}}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if err := validateConfig(&tc.cfg); err == nil {
				t.Fatalf("expected error for %s", tc.name)
			}
		})
	}
}

func readLineStripIAC(r *bufio.Reader) string {
	var b strings.Builder
	for {
		ch, err := r.ReadByte()
		if err != nil {
			return b.String()
		}
		if ch == 255 {
			_, _ = r.ReadByte()
			_, _ = r.ReadByte()
			continue
		}
		if ch == '\n' {
			return strings.TrimSpace(b.String())
		}
		if ch != '\r' {
			b.WriteByte(ch)
		}
	}
}

func startMockTelnet(t *testing.T, initialPrompt string, outputs []cmdOutput, wantLogout string) (string, <-chan string) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	var wg sync.WaitGroup
	t.Cleanup(func() {
		_ = ln.Close()
		wg.Wait()
	})

	logoutCh := make(chan string, 1)
	respMap := make(map[string]string, len(outputs))
	for _, co := range outputs {
		respMap[co.Cmd] = co.Output
	}

	wg.Add(1)
	go func() {
		defer wg.Done()
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()

		_, _ = conn.Write([]byte{255, 253, 24, 255, 251, 1})
		_, _ = conn.Write([]byte("Login:"))
		r := bufio.NewReader(conn)
		if readLineStripIAC(r) != "root" {
			return
		}
		_, _ = conn.Write([]byte("Password:"))
		if readLineStripIAC(r) != "testpass" {
			return
		}
		_, _ = conn.Write([]byte("\r\n" + initialPrompt))
		for {
			cmd := readLineStripIAC(r)
			if cmd == wantLogout || cmd == "" {
				logoutCh <- cmd
				return
			}
			if resp, ok := respMap[cmd]; ok {
				_, _ = conn.Write([]byte(strings.ReplaceAll(resp, "\n", "\r\n")))
			} else {
				_, _ = conn.Write([]byte("\r\n" + initialPrompt))
			}
		}
	}()
	return ln.Addr().String(), logoutCh
}

func TestTelnetAuthFailFastAndOverflow(t *testing.T) {
	// 1. Auth fail must return quickly without sending logout
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	gotLogout := make(chan string, 1)
	var wg sync.WaitGroup
	t.Cleanup(func() {
		_ = ln.Close()
		wg.Wait()
	})
	wg.Add(1)
	go func() {
		defer wg.Done()
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		_, _ = conn.Write([]byte("Login:"))
		r := bufio.NewReader(conn)
		_ = readLineStripIAC(r)
		_, _ = conn.Write([]byte("Password:"))
		_ = readLineStripIAC(r)
		_, _ = conn.Write([]byte("\r\nLogin incorrect\r\nLogin:"))
		_ = conn.SetReadDeadline(time.Now().Add(300 * time.Millisecond))
		if line := readLineStripIAC(r); line != "" {
			gotLogout <- line
		}
	}()

	t.Setenv("BAD_U", "root")
	t.Setenv("BAD_P", "wrong")
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	start := time.Now()
	_, err = scrapeTelnetTarget(ctx, Target{
		Name:       "HW-BAD",
		Address:    ln.Addr().String(),
		Driver:     "huawei_telnet",
		UserEnv:    "BAD_U",
		PassEnv:    "BAD_P",
		Commands:   []string{"display optic"},
		TimeoutSec: 5,
	})
	if err == nil || !strings.Contains(err.Error(), "authentication failed") {
		t.Fatalf("expected fast auth failure error, got %v", err)
	}
	if time.Since(start) > 2*time.Second {
		t.Fatalf("auth failure took too long: %v", time.Since(start))
	}
	select {
	case l := <-gotLogout:
		t.Fatalf("logout must NOT be sent before login succeeded, got %q", l)
	default:
	}

	// 2. Buffer overflow cap in readUntil
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()
	go func() {
		chunk := make([]byte, 4096)
		for i := range chunk {
			chunk[i] = 'A'
		}
		for i := 0; i < (maxTelnetBytes/len(chunk))+4; i++ {
			if _, err := c2.Write(chunk); err != nil {
				return
			}
		}
	}()
	_, err = readUntil(c1, &telnetFilter{}, time.Now().Add(2*time.Second), func(_ []byte) bool { return false })
	if err != errOutputLimitExceeded {
		t.Fatalf("expected errOutputLimitExceeded, got %v", err)
	}

	// 3. writeWithDeadline must bound writes on a stalled pipe (no reader)
	w1, w2 := net.Pipe()
	defer w1.Close()
	defer w2.Close()
	wStart := time.Now()
	if err := writeWithDeadline(w1, []byte("quit\r\n"), time.Now().Add(150*time.Millisecond)); err == nil {
		t.Fatalf("expected write timeout on stalled pipe")
	}
	if time.Since(wStart) > time.Second {
		t.Fatalf("writeWithDeadline took too long: %v", time.Since(wStart))
	}

	// 4. cleanTelnetChunk strips echo, ANSI, CR, BS, and trailing prompt
	reZ := regexp.MustCompile(defaultPromptForDriver("zte_telnet"))
	cleaned := cleanTelnetChunk("gpontest -gstate\r\n\x1b[32m[gpontest] gpon state is [O5]\x1b[0m\x08\r\n/ # ", "gpontest -gstate", reZ)
	if strings.Contains(cleaned, "\x1b") || strings.Contains(cleaned, "\r") || strings.Contains(cleaned, "\x08") || strings.Contains(cleaned, "/ # ") || strings.HasPrefix(cleaned, "gpontest -gstate") {
		t.Fatalf("cleanTelnetChunk left unwanted artifacts: %q", cleaned)
	}
	// ZTE prompt regex must NOT match bare '#' mid-output
	if reZ.MatchString("output line ending with #") {
		t.Fatalf("zte prompt regex falsely matched bare '#' mid-output")
	}
}

func TestParseSSHBatchOutputNonceAndNonZeroRC(t *testing.T) {
	nonce := "0123456789abcdef0123456789abcdef"
	cmds := []string{"cmd0", "cmd1", "cmd2"}
	raw := strings.Join([]string{
		"__PON_EXPORTER_" + nonce + "_START_0__",
		"fake __PON_EXPORTER_CMD_1__ marker inside output",
		"__PON_EXPORTER_" + nonce + "_RC_0=0__",
		"__PON_EXPORTER_" + nonce + "_START_1__",
		"failing cmd output",
		"__PON_EXPORTER_" + nonce + "_RC_1=2__",
		"__PON_EXPORTER_" + nonce + "_START_2__",
		"ok after fail",
		"__PON_EXPORTER_" + nonce + "_RC_2=0__",
	}, "\n")
	outs, rcs := parseSSHBatchOutput(raw, nonce, cmds)
	if !strings.Contains(outs[0].Output, "__PON_EXPORTER_CMD_1__") || rcs[0] != 0 {
		t.Fatalf("cmd0 corrupted: %+v rc=%d", outs[0], rcs[0])
	}
	if outs[1].Output != "failing cmd output" || rcs[1] != 2 {
		t.Fatalf("cmd1 unexpected: %+v rc=%d", outs[1], rcs[1])
	}
	if outs[2].Output != "ok after fail" || rcs[2] != 0 {
		t.Fatalf("cmd2 unexpected: %+v rc=%d", outs[2], rcs[2])
	}

	// Nonce uniqueness
	n1, err1 := generateSSHNonce()
	n2, err2 := generateSSHNonce()
	if err1 != nil || err2 != nil || len(n1) != 32 || n1 == n2 {
		t.Fatalf("bad SSH nonces: %q %q (%v %v)", n1, n2, err1, err2)
	}

	// limitWriter strict cap & truncate mode (for stderr)
	lw := &limitWriter{limit: 10}
	if _, err := lw.Write([]byte("1234567890")); err != nil {
		t.Fatalf("exact limit write failed: %v", err)
	}
	if _, err := lw.Write([]byte("x")); err != errOutputLimitExceeded || !lw.overflow {
		t.Fatalf("expected overflow error, got %v (overflow=%v)", err, lw.overflow)
	}
	lwt := &limitWriter{limit: 5, truncate: true}
	n, err := lwt.Write([]byte("abcdefg"))
	if err != nil || n != 7 || !lwt.overflow || lwt.String() != "abcde" {
		t.Fatalf("truncate limitWriter got n=%d err=%v ovf=%v str=%q", n, err, lwt.overflow, lwt.String())
	}

	// tailWindow must not match ^ at an artificial mid-line slice boundary
	reHw := regexp.MustCompile(defaultPromptForDriver("huawei_telnet"))
	longLine := append([]byte(strings.Repeat("x", promptTailBytes)), []byte("WAP>")...)
	if reHw.Match(tailWindow(longLine, promptTailBytes)) {
		t.Fatalf("tailWindow falsely created line-start anchor mid-line")
	}
	withNL := append([]byte(strings.Repeat("x", promptTailBytes)), []byte("\nWAP>")...)
	if !reHw.Match(tailWindow(withNL, promptTailBytes)) {
		t.Fatalf("tailWindow failed to match real prompt after newline")
	}
}

func startMock8311SSH(t *testing.T, outputs []cmdOutput, failAuth bool) (addr, keyPath, khPath string) {
	t.Helper()
	clientPub, clientPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("gen client key: %v", err)
	}
	_, hostPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("gen host key: %v", err)
	}
	hostSigner, err := ssh.NewSignerFromKey(hostPriv)
	if err != nil {
		t.Fatalf("host signer: %v", err)
	}
	allowedPub, err := ssh.NewPublicKey(clientPub)
	if err != nil {
		t.Fatalf("allowed pub: %v", err)
	}

	tmpDir := t.TempDir()
	privBlock, err := ssh.MarshalPrivateKey(clientPriv, "test")
	if err != nil {
		t.Fatalf("marshal client priv: %v", err)
	}
	keyPath = filepath.Join(tmpDir, "id_ed25519")
	if err := os.WriteFile(keyPath, pem.EncodeToMemory(privBlock), 0o600); err != nil {
		t.Fatalf("write key: %v", err)
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("ssh listen: %v", err)
	}
	khPath = filepath.Join(tmpDir, "known_hosts")
	khLine := knownhosts.Line([]string{ln.Addr().String()}, hostSigner.PublicKey()) + "\n"
	if err := os.WriteFile(khPath, []byte(khLine), 0o600); err != nil {
		t.Fatalf("write known_hosts: %v", err)
	}

	srvCfg := &ssh.ServerConfig{
		PublicKeyCallback: func(_ ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
			if !failAuth && string(key.Marshal()) == string(allowedPub.Marshal()) {
				return &ssh.Permissions{}, nil
			}
			return nil, fmt.Errorf("unauthorized key")
		},
	}
	srvCfg.AddHostKey(hostSigner)

	reNonce := regexp.MustCompile(`__PON_EXPORTER_([0-9a-f]{32})_START_0__`)
	var wg sync.WaitGroup
	t.Cleanup(func() {
		_ = ln.Close()
		wg.Wait()
	})
	wg.Add(1)
	go func() {
		defer wg.Done()
		rawConn, err := ln.Accept()
		if err != nil {
			return
		}
		defer rawConn.Close()
		_, chans, reqs, err := ssh.NewServerConn(rawConn, srvCfg)
		if err != nil {
			return
		}
		go ssh.DiscardRequests(reqs)
		for newCh := range chans {
			if newCh.ChannelType() != "session" {
				_ = newCh.Reject(ssh.UnknownChannelType, "unknown")
				continue
			}
			ch, requests, err := newCh.Accept()
			if err != nil {
				return
			}
			wg.Add(1)
			go func() {
				defer wg.Done()
				defer ch.Close()
				for req := range requests {
					if req.Type == "exec" {
						_ = req.Reply(true, nil)
						m := reNonce.FindSubmatch(req.Payload)
						nonce := ""
						if len(m) == 2 {
							nonce = string(m[1])
						}
						for i, co := range outputs {
							_, _ = fmt.Fprintf(ch, "\n__PON_EXPORTER_%s_START_%d__\n%s\n__PON_EXPORTER_%s_RC_%d=0__\n", nonce, i, co.Output, nonce, i)
						}
						_, _ = ch.SendRequest("exit-status", false, []byte{0, 0, 0, 0})
						return
					}
					if req.WantReply {
						_ = req.Reply(false, nil)
					}
				}
			}()
		}
	}()
	return ln.Addr().String(), keyPath, khPath
}

func TestMultiTargetEndToEndAndProm004(t *testing.T) {
	hwAddr, hwLogout := startMockTelnet(t, "WAP>", huaweiRealOutputs, "quit")
	zteAddr, zteLogout := startMockTelnet(t, "/ # ", zteRealOutputs, "exit")
	t.Setenv("HW_USER", "root")
	t.Setenv("HW_PASS", "testpass")
	t.Setenv("ZTE_USER", "root")
	t.Setenv("ZTE_PASS", "testpass")

	ts := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(real8311JSON)
	}))
	defer ts.Close()
	sshAddr, keyPath, khPath := startMock8311SSH(t, real8311Outputs, false)

	hwCmds := make([]string, 0, len(huaweiRealOutputs))
	for _, co := range huaweiRealOutputs {
		hwCmds = append(hwCmds, co.Cmd)
	}
	zteCmds := make([]string, 0, len(zteRealOutputs))
	for _, co := range zteRealOutputs {
		zteCmds = append(zteCmds, co.Cmd)
	}
	sCmds := make([]string, 0, len(real8311Outputs))
	for _, co := range real8311Outputs {
		sCmds = append(sCmds, co.Cmd)
	}

	exp := &exporter{
		states: []*targetState{
			{target: Target{Name: "HUAWEI-B850-5E4P", Address: hwAddr, Driver: "huawei_telnet", UserEnv: "HW_USER", PassEnv: "HW_PASS", Commands: hwCmds, TimeoutSec: 5}},
			{target: Target{Name: "ZTE-F7005MV3", Address: zteAddr, Driver: "zte_telnet", UserEnv: "ZTE_USER", PassEnv: "ZTE_PASS", Commands: zteCmds, TimeoutSec: 5}},
			{target: Target{Name: "PRX126-SFP-PON", Address: sshAddr, Driver: "pon_8311", MetricsURL: ts.URL, TLSSkipVerify: true, SSHUser: "root", SSHKeyPath: keyPath, KnownHostsPath: khPath, Commands: sCmds, TimeoutSec: 5}},
		},
	}
	defer exp.close()

	// Pre-first-scrape: /readyz=503 and /metrics must emit NO empty families or bogus 0s
	rzPre := httptest.NewRecorder()
	exp.serveReadyz(rzPre, httptest.NewRequest(http.MethodGet, "/readyz", nil))
	if rzPre.Code != http.StatusServiceUnavailable {
		t.Fatalf("pre-scrape /readyz got %d, want 503", rzPre.Code)
	}
	recPre := httptest.NewRecorder()
	exp.serveMetrics(recPre, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	if recPre.Body.Len() != 0 {
		t.Fatalf("pre-scrape /metrics must be empty, got:\n%s", recPre.Body.String())
	}

	exp.pollAll(context.Background())
	exp.ready.Store(true)

	select {
	case got := <-hwLogout:
		if got != "quit" {
			t.Fatalf("Huawei logout got %q", got)
		}
	case <-time.After(3 * time.Second):
		t.Fatalf("Huawei logout timed out")
	}
	select {
	case got := <-zteLogout:
		if got != "exit" {
			t.Fatalf("ZTE logout got %q", got)
		}
	case <-time.After(3 * time.Second):
		t.Fatalf("ZTE logout timed out")
	}

	rzPost := httptest.NewRecorder()
	exp.serveReadyz(rzPost, httptest.NewRequest(http.MethodGet, "/readyz", nil))
	if rzPost.Code != http.StatusOK {
		t.Fatalf("post-scrape /readyz got %d, want 200", rzPost.Code)
	}

	rec := httptest.NewRecorder()
	exp.serveMetrics(rec, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	body := rec.Body.String()
	fams := assertProm004Valid(t, body)

	if len(fams["pon_optic_rx_power_dbm"]) != 3 {
		t.Fatalf("expected 3 grouped RxPower samples, got %v", fams["pon_optic_rx_power_dbm"])
	}
	for _, want := range []string{
		`pon_optic_rx_power_dbm{device="HUAWEI-B850-5E4P",driver="huawei_telnet"} -21.25`,
		`pon_optic_rx_power_dbm{device="ZTE-F7005MV3",driver="zte_telnet"} -19.63`,
		`pon_optic_rx_power_dbm{device="PRX126-SFP-PON",driver="pon_8311"} -17.4`,
		`pon_scrape_source_success{device="PRX126-SFP-PON",driver="pon_8311",source="https"} 1`,
		`pon_scrape_source_success{device="PRX126-SFP-PON",driver="pon_8311",source="ssh"} 1`,
		`pon_optic_scrape_success{device="HUAWEI-B850-5E4P",driver="huawei_telnet"} 1`,
		`pon_optic_scrape_success{device="ZTE-F7005MV3",driver="zte_telnet"} 1`,
		`pon_optic_scrape_success{device="PRX126-SFP-PON",driver="pon_8311"} 1`,
	} {
		if !strings.Contains(body, want) {
			t.Fatalf("missing metric %q in body:\n%s", want, body)
		}
	}
}

func TestStaleSampleSuppressionAnd8311PartialFailure(t *testing.T) {
	// 1. Telnet scrape failure suppresses stale sample
	exp := &exporter{
		states: []*targetState{
			{
				target: Target{Name: "HUAWEI-DOWN", Address: "127.0.0.1:1", Driver: "huawei_telnet", UserEnv: "U", PassEnv: "P", Commands: []string{"display optic"}, TimeoutSec: 1},
				sample: opticSample{RxPower: -20, HasRx: true, PloamState: 5, HasPloam: true},
			},
		},
	}
	t.Setenv("U", "root")
	t.Setenv("P", "pw")
	exp.pollAll(context.Background())
	rec := httptest.NewRecorder()
	exp.serveMetrics(rec, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	body := rec.Body.String()
	assertProm004Valid(t, body)
	if strings.Contains(body, "pon_optic_rx_power_dbm") || strings.Contains(body, "pon_ploam_state") {
		t.Fatalf("stale metrics must NOT be emitted after failed scrape:\n%s", body)
	}
	if !strings.Contains(body, `pon_optic_scrape_success{device="HUAWEI-DOWN",driver="huawei_telnet"} 0`) {
		t.Fatalf("expected scrape_success=0:\n%s", body)
	}

	// 2. 8311 HTTPS ok + SSH fail -> scrape_success=0, source https=1, ssh=0, live HTTPS emitted, NO stale SSH metrics
	ts := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write(real8311JSON)
	}))
	defer ts.Close()
	sshAddr, keyPath, khPath := startMock8311SSH(t, real8311Outputs, true)
	exp2 := &exporter{
		states: []*targetState{
			{
				target: Target{
					Name: "PRX-PARTIAL-SSHFAIL", Driver: "pon_8311", MetricsURL: ts.URL, TLSSkipVerify: true,
					Address: sshAddr, SSHUser: "root", SSHKeyPath: keyPath, KnownHostsPath: khPath,
					Commands: []string{"pon gpon_status_get"}, TimeoutSec: 3,
				},
				sample: opticSample{FecTotalCW: 999, HasFecTotalCW: true},
			},
		},
	}
	defer exp2.close()
	exp2.pollAll(context.Background())
	rec2 := httptest.NewRecorder()
	exp2.serveMetrics(rec2, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	b2 := rec2.Body.String()
	assertProm004Valid(t, b2)
	if !strings.Contains(b2, `pon_optic_scrape_success{device="PRX-PARTIAL-SSHFAIL",driver="pon_8311"} 0`) {
		t.Fatalf("expected scrape_success=0 when SSH fails:\n%s", b2)
	}
	if !strings.Contains(b2, `source="https"} 1`) || !strings.Contains(b2, `source="ssh"} 0`) {
		t.Fatalf("expected https=1 ssh=0:\n%s", b2)
	}
	if !strings.Contains(b2, "pon_optic_rx_power_dbm") {
		t.Fatalf("expected live HTTPS RxPower:\n%s", b2)
	}
	if strings.Contains(b2, "pon_fec_total_codewords_total") {
		t.Fatalf("stale SSH FEC metric must NOT survive SSH failure:\n%s", b2)
	}

	// 3. 8311 bad known_hosts must fail closed
	wrongKH := filepath.Join(t.TempDir(), "known_hosts")
	_, wrongHostPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("gen wrong host key: %v", err)
	}
	wrongSigner, err := ssh.NewSignerFromKey(wrongHostPriv)
	if err != nil {
		t.Fatalf("wrong signer: %v", err)
	}
	sshAddrKH, keyPathKH, _ := startMock8311SSH(t, real8311Outputs, false)
	if err := os.WriteFile(wrongKH, []byte(knownhosts.Line([]string{sshAddrKH}, wrongSigner.PublicKey())+"\n"), 0o600); err != nil {
		t.Fatalf("write wrong known_hosts: %v", err)
	}
	ctxKH, cancelKH := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancelKH()
	if _, err := runSSHBatch(ctxKH, sshAddrKH, "root", keyPathKH, wrongKH, []string{"pon gpon_status_get"}); err == nil {
		t.Fatalf("expected known_hosts mismatch to fail closed")
	}

	// 4. 8311 HTTPS fail (malformed JSON) + SSH ok -> scrape_success=0, https=0, ssh=1, live SSH emitted
	tsBad := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("not-json"))
	}))
	defer tsBad.Close()
	sshAddr2, keyPath2, khPath2 := startMock8311SSH(t, real8311Outputs, false)
	cmds := make([]string, 0, len(real8311Outputs))
	for _, co := range real8311Outputs {
		cmds = append(cmds, co.Cmd)
	}
	exp3 := &exporter{
		states: []*targetState{
			{
				target: Target{
					Name: "PRX-PARTIAL-HTTPFAIL", Driver: "pon_8311", MetricsURL: tsBad.URL, TLSSkipVerify: true,
					Address: sshAddr2, SSHUser: "root", SSHKeyPath: keyPath2, KnownHostsPath: khPath2,
					Commands: cmds, TimeoutSec: 3,
				},
				sample: opticSample{RxPower: -99, HasRx: true},
			},
		},
	}
	defer exp3.close()
	exp3.pollAll(context.Background())
	rec3 := httptest.NewRecorder()
	exp3.serveMetrics(rec3, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	b3 := rec3.Body.String()
	assertProm004Valid(t, b3)
	if !strings.Contains(b3, `pon_optic_scrape_success{device="PRX-PARTIAL-HTTPFAIL",driver="pon_8311"} 0`) {
		t.Fatalf("expected scrape_success=0 when HTTPS returns malformed JSON:\n%s", b3)
	}
	if !strings.Contains(b3, `source="https"} 0`) || !strings.Contains(b3, `source="ssh"} 1`) {
		t.Fatalf("expected https=0 ssh=1:\n%s", b3)
	}
	if strings.Contains(b3, "pon_optic_rx_power_dbm") {
		t.Fatalf("stale HTTPS RxPower must NOT survive HTTPS failure:\n%s", b3)
	}
	if !strings.Contains(b3, "pon_fec_total_codewords_total") {
		t.Fatalf("expected live SSH FEC counter:\n%s", b3)
	}
}

func TestDisabledTargetSkipped(t *testing.T) {
	disabled := false
	exp := &exporter{
		states: []*targetState{
			{
				target: Target{
					Name: "HUAWEI-B850-5E4P", Address: "127.0.0.1:1", Driver: "huawei_telnet",
					Enabled: &disabled, UserEnv: "MISSING_USER", PassEnv: "MISSING_PASS",
					Commands: []string{"display optic"}, TimeoutSec: 1,
				},
			},
		},
	}
	exp.pollAll(context.Background())
	rec := httptest.NewRecorder()
	exp.serveMetrics(rec, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	if strings.Contains(rec.Body.String(), "HUAWEI-B850-5E4P") {
		t.Fatalf("disabled target must NOT appear in /metrics:\n%s", rec.Body.String())
	}
}

func TestConcurrentPollAndServeMetrics(t *testing.T) {
	exp := &exporter{
		states: []*targetState{
			{target: Target{Name: "T1", Address: "127.0.0.1:1", Driver: "huawei_telnet", UserEnv: "U", PassEnv: "P", Commands: []string{"display optic"}, TimeoutSec: 1}},
			{target: Target{Name: "T2", Address: "127.0.0.1:1", Driver: "zte_telnet", UserEnv: "U", PassEnv: "P", Commands: []string{"gpontest -gstate"}, TimeoutSec: 1}},
		},
	}
	t.Setenv("U", "root")
	t.Setenv("P", "pw")
	var wg sync.WaitGroup
	for i := 0; i < 4; i++ {
		wg.Add(2)
		go func() {
			defer wg.Done()
			exp.pollAll(context.Background())
		}()
		go func() {
			defer wg.Done()
			rec := httptest.NewRecorder()
			exp.serveMetrics(rec, httptest.NewRequest(http.MethodGet, "/metrics", nil))
			assertProm004Valid(t, rec.Body.String())
		}()
	}
	wg.Wait()
}

var lantiqRealOutputs = []cmdOutput{
	{
		Cmd: "omci_pipe.sh meg 263 32769",
		Output: `Class ID    = 263 (ANI-G)
Instance ID = 32769
-------------------------------------------------------------------------------
 9 Optical signal level          2b SINT R---O------
   0xd980 (-9856)
-------------------------------------------------------------------------------
12 ONT response time             2b UINT R---O------
   0x88b0 (34992)
-------------------------------------------------------------------------------
13 Transmit optical level        2b SINT R---O------
   0x0380 (896)
errorcode=0`,
	},
	{
		Cmd: "omci_pipe.sh meg 256 0",
		Output: `Class ID    = 256 (ONU-G)
Instance ID = 0
-------------------------------------------------------------------------------
 0 Vendor id                     4b STR  R--A---P---
   0x53 0x50 0x47 0x41
   SPGA
-------------------------------------------------------------------------------
 1 Version                      14b STR  R--A---P---
   0x43 0x43 0x34 0x2e 0x41 0x00 0x00 0x00 0x00 0x00 0x00 0x00 0x00 0x00
   CC4.A
-------------------------------------------------------------------------------
 2 Serial number                 8b STR  R--A---P---
   0x46 0x48 0x54 0x54 0x01 0x02 0x03 0x04
   FHTT...
errorcode=0`,
	},
	{
		Cmd: "omci_pipe.sh meg 257 0",
		Output: `Class ID    = 257 (ONU2-G)
Instance ID = 0
-------------------------------------------------------------------------------
 0 Equipment id                 20b STR  R------P---
   0x53 0x50 0x47 0x4d 0x41 0x43 0x00 0x00 0x00 0x00 0x00 0x00 0x00 0x00 0x00 0x00 0x00 0x00 0x00 0x00
   SPGMAC
-------------------------------------------------------------------------------
 9 SysUpTime                     4b UINT R---O------
   0x0b9dabaf (194882479)
errorcode=0`,
	},
	{Cmd: "optic mmltg", Output: "errorcode=0 temperature=300"},
	{Cmd: "optic mmdtg", Output: "errorcode=0 temperature=314"},
	{Cmd: "optic mmdevg", Output: "errorcode=0 voltage_fine_val=54364"},
	{Cmd: "optic calabcg", Output: "errorcode=0 bias_current=1443"},
	{Cmd: "optic goi_status_get", Output: "errorcode=0 goi_ready=1 mode=2 rx_enable=1 tx_enable=1 loss_of_signal=0"},
	{Cmd: "onu ploamsg", Output: "errorcode=0 curr_state=5 previous_state=4 elapsed_msec=4294738688"},
	{Cmd: "onu gtc_status_get", Output: "errorcode=0 ds_fec_enable=0 us_fec_enable=0 ds_ploam_waiting=0 ds_ploam_overflow=0 ds_state=3 ds_sf_state=3 ds_physical_equipment_error=0 onu_id=2 gtc_ds_delay=28 onu_response_time=34992 start_offset_enable=0"},
	{Cmd: "onu lan_port_status_get 0", Output: "errorcode=0 pport=0 mode=15 enable=1 link_status=5 phy_duplex=1"},
	{Cmd: "onu gtctcg", Output: "errorcode=0 bip=0 hec_error_corr=129 hec_error_uncorr=0 bwmap_error_corr=0 bwmap_error_uncorr=0 fec_error_corr=0 fec_words_corr=0 fec_words_uncorr=0 fec_words_total=0 fec_seconds=0 tx_gem_frames_total=144883765 tx_gem_bytes_total=794053361 tx_gem_idle_frames_total=2619782032 rx_gem_frames_total=981140489 rx_gem_bytes_total=0 rx_gem_frames_dropped=0 omci_drop=0 drop=0 rx_oversized_frames=0 allocations_total=3980438928 allocations_lost=0"},
	{Cmd: "onu lantcg 0", Output: "errorcode=0 lport=0 rx_frames=147221064 rx_bytes=43365385367 tx_frames=125508318 tx_bytes=41991213938 rx_fcs_err=3"},
	{Cmd: "cat /etc/openwrt_release", Output: "DISTRIB_ID=\"OpenWrt\"\nDISTRIB_DESCRIPTION=\"OpenWrt SFP 7.5.3\""},
	{Cmd: "cat /proc/uptime", Output: "1948684.54 1037002.04"},
	{Cmd: "cat /proc/meminfo", Output: "MemTotal:          60388 kB\nMemFree:           34596 kB\nBuffers:            2536 kB\nCached:             9696 kB\nSReclaimable:       1080 kB\n"},
}

const e8cRealGponHTML = `<html><head><script>
var obj1Items = 'Up/47/3/9/2.32/-21.94/|status/transceiverTemperature/supplyVottage/biasCurrent/TxPower/RxPower/|';
var obj2Items = '188383448/242427417/74833243451/205662936481/0/0/|packetsSent/packetsReceived/bytesSent/byteReceived/dropPackets/FECError/|';
var fecUpMode = 'Disable';
var fecDownMode = 'Disable';
var ponStatus = 'O5 OPERATION';
</script></head><body>ok</body></html>`

const e8cRealInfoHTML = `<html><head><script>
var obj1Items = 'Youhua/A857BA/PT9500-H10/GPON4+1/01TESTDUMMY00000001/V41.08.1/V6.01.95041U01/0/0/2026-04-16 12:37:12/|Manufacturer/ManufacturerOUI/ModelName/ProductClass/SerialNumber/HardwareVersion/SoftwareVersion/AdditionalHardwareVersion/AdditionalSoftwareVersion/CompileTime/|';
</script></head><body>ok</body></html>`

func TestParseLantiqOutput(t *testing.T) {
	s := parseLantiqOutput(lantiqRealOutputs)
	if !s.HasRx || s.RxPower != -19.71 {
		t.Fatalf("RxPower got %v (has=%v), want -19.71", s.RxPower, s.HasRx)
	}
	if !s.HasTx || s.TxPower != 1.79 {
		t.Fatalf("TxPower got %v (has=%v), want 1.79", s.TxPower, s.HasTx)
	}
	if !s.HasTemp || s.Temperature != 26.85 {
		t.Fatalf("Temperature got %v (has=%v), want 26.85", s.Temperature, s.HasTemp)
	}
	if !s.HasCPU1Temp || s.CPU1TempC != 40.85 {
		t.Fatalf("CPU1TempC got %v (has=%v), want 40.85", s.CPU1TempC, s.HasCPU1Temp)
	}
	if !s.HasVolt || s.Voltage != 3.318 {
		t.Fatalf("Voltage got %v (has=%v), want 3.318", s.Voltage, s.HasVolt)
	}
	if !s.HasBias || s.Bias != 5.64 {
		t.Fatalf("Bias got %v (has=%v), want 5.64", s.Bias, s.HasBias)
	}
	if !s.HasLink || s.LinkUp != 1 {
		t.Fatalf("LinkUp got %v (has=%v), want 1", s.LinkUp, s.HasLink)
	}
	if !s.HasPloam || s.PloamState != 5 {
		t.Fatalf("PloamState got %d (has=%v), want 5", s.PloamState, s.HasPloam)
	}
	if !s.HasOnuID || s.OnuID != 2 || !s.HasEqDelay || s.EqDelay != 28 || !s.HasOnuRespTime || s.OnuRespTime != 34992 {
		t.Fatalf("unexpected gtc status: %+v", s)
	}
	if !s.HasEthSpeed || s.EthLinkSpeedMbps != 2500 {
		t.Fatalf("EthLinkSpeedMbps got %v (has=%v), want 2500", s.EthLinkSpeedMbps, s.HasEthSpeed)
	}
	if !s.HasHecCorr || s.HecCorrected != 129 || !s.HasRxBytes || s.RxBytes != 43365385367 || !s.HasTxBytes || s.TxBytes != 41991213938 || !s.HasFcsErrors || s.FcsErrors != 3 {
		t.Fatalf("unexpected counters: %+v", s)
	}
	if s.Vendor != "SPGA" || s.Model != "SPGMAC" || s.HWVer != "CC4.A" || s.SWVer != "OpenWrt SFP 7.5.3" || s.SN != "FHTT01020304" || s.AccessMode != "gpon" {
		t.Fatalf("unexpected identity: vendor=%q model=%q hw=%q sw=%q sn=%q mode=%q", s.Vendor, s.Model, s.HWVer, s.SWVer, s.SN, s.AccessMode)
	}
	if !s.HasUptime || s.UptimeSec != 1948684.54 || !s.HasMem || s.MemPercent <= 0 {
		t.Fatalf("unexpected uptime/mem: up=%v (%v) mem=%v (%v)", s.UptimeSec, s.HasUptime, s.MemPercent, s.HasMem)
	}
}

func TestParseE8COutput(t *testing.T) {
	s := parseE8COutput(e8cRealGponHTML, e8cRealInfoHTML)
	if !s.HasLink || s.LinkUp != 1 || !s.HasPloam || s.PloamState != 5 {
		t.Fatalf("unexpected link/ploam: link=%v/%v ploam=%d/%v", s.LinkUp, s.HasLink, s.PloamState, s.HasPloam)
	}
	if !s.HasRx || s.RxPower != -21.94 || !s.HasTx || s.TxPower != 2.32 || !s.HasTemp || s.Temperature != 47 || !s.HasVolt || s.Voltage != 3 || !s.HasBias || s.Bias != 9 {
		t.Fatalf("unexpected optical fields: %+v", s)
	}
	if !s.HasTxPackets || s.TxPackets != 188383448 || !s.HasRxPackets || s.RxPackets != 242427417 || !s.HasTxBytes || s.TxBytes != 74833243451 || !s.HasRxBytes || s.RxBytes != 205662936481 {
		t.Fatalf("unexpected MAC counters: %+v", s)
	}
	if !s.HasFecUS || s.FecUS != 0 || !s.HasFecDS || s.FecDS != 0 {
		t.Fatalf("unexpected FEC flags: %+v", s)
	}
	if s.Vendor != "Youhua" || s.Model != "PT9500-H10" || s.AccessMode != "gpon" || s.HWVer != "V41.08.1" || s.SWVer != "V6.01.95041U01" || s.SN != "01TESTDUMMY00000001" {
		t.Fatalf("unexpected info: %+v", s)
	}

	// Verify mV voltage scaling and Enable FEC
	mvHTML := `<script>
var obj1Items = 'Up/45/3310/10/1.5/-20.0/|status/transceiverTemperature/supplyVoltage/biasCurrent/TxPower/RxPower/|';
var fecUpMode = 'Enable';
var fecDownMode = 'Enable';
</script>`
	s2 := parseE8COutput(mvHTML, "")
	if !s2.HasVolt || s2.Voltage != 3.31 || s2.FecUS != 1 || s2.FecDS != 1 {
		t.Fatalf("expected Voltage=3.31 and FEC=1/1, got %+v", s2)
	}
	if got := e8cEncodeURL("a b#c"); got != "a%20b%23c" {
		t.Fatalf("e8cEncodeURL got %q, want %q", got, "a%20b%23c")
	}
}

func TestValidateConfigNewDrivers(t *testing.T) {
	validCfg := &Config{
		ScrapeIntervalSec: 60,
		Targets: []Target{
			{Name: "ma", Driver: "lantiq_ssh", Address: "127.0.0.1:2210", PassEnv: "MA_PASS", KnownHostsPath: "/etc/ssh/known_hosts", Commands: []string{"onu ploamsg"}, TimeoutSec: 15},
			{Name: "pt", Driver: "e8c_http", BaseURL: "http://127.0.0.1:8010", PassEnv: "PT_PASS", LoginType: "adm", TimeoutSec: 15},
		},
	}
	if err := validateConfig(validCfg); err != nil {
		t.Fatalf("expected valid config, got: %v", err)
	}

	badConfigs := []*Config{
		{ScrapeIntervalSec: 60, Targets: []Target{{Name: "ma", Driver: "lantiq_ssh", Address: "127.0.0.1:22", PassEnv: "P", Commands: []string{"onu ploamsg"}}}},
		{ScrapeIntervalSec: 60, Targets: []Target{{Name: "ma", Driver: "lantiq_ssh", Address: "127.0.0.1:22", KnownHostsPath: "/kh", Commands: []string{"onu ploamsg"}}}},
		{ScrapeIntervalSec: 60, Targets: []Target{{Name: "pt", Driver: "e8c_http", BaseURL: "http://127.0.0.1:80"}}},
		{ScrapeIntervalSec: 60, Targets: []Target{{Name: "pt", Driver: "e8c_http", BaseURL: "http://127.0.0.1:80", PassEnv: "P", LoginType: "root"}}},
		{ScrapeIntervalSec: 60, Targets: []Target{{Name: "pt", Driver: "e8c_http", BaseURL: "http://127.0.0.1:80", PassEnv: "P", GponInfoPath: "no-leading-slash.html"}}},
		{ScrapeIntervalSec: 60, Targets: []Target{{Name: "pt", Driver: "e8c_http", BaseURL: "http://127.0.0.1:80", PassEnv: "P", HostHeader: "192.168.1.1\r\nX-Injected: 1"}}},
	}
	for i, c := range badConfigs {
		if err := validateConfig(c); err == nil {
			t.Fatalf("badConfigs[%d]: expected validation error", i)
		}
	}
}

func startMockPasswordSSH(t *testing.T, expectedPass string, outputs []cmdOutput) (addr, khPath string, sawPathExport chan bool) {
	t.Helper()
	_, hostPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("gen host key: %v", err)
	}
	hostSigner, err := ssh.NewSignerFromKey(hostPriv)
	if err != nil {
		t.Fatalf("host signer: %v", err)
	}
	srvCfg := &ssh.ServerConfig{
		PasswordCallback: func(_ ssh.ConnMetadata, pw []byte) (*ssh.Permissions, error) {
			if string(pw) != expectedPass {
				return nil, errors.New("bad password")
			}
			return nil, nil
		},
	}
	srvCfg.AddHostKey(hostSigner)

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen ssh: %v", err)
	}
	khPath = filepath.Join(t.TempDir(), "known_hosts")
	if err := os.WriteFile(khPath, []byte(knownhosts.Line([]string{ln.Addr().String()}, hostSigner.PublicKey())+"\n"), 0o600); err != nil {
		t.Fatalf("write known_hosts: %v", err)
	}

	sawPathExport = make(chan bool, 1)
	reNonce := regexp.MustCompile(`__PON_EXPORTER_([0-9a-f]+)_START_0__`)
	var wg sync.WaitGroup
	t.Cleanup(func() {
		_ = ln.Close()
		wg.Wait()
	})
	wg.Add(1)
	go func() {
		defer wg.Done()
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		sc, chans, reqs, err := ssh.NewServerConn(conn, srvCfg)
		if err != nil {
			return
		}
		defer sc.Close()
		go ssh.DiscardRequests(reqs)
		for newCh := range chans {
			if newCh.ChannelType() != "session" {
				_ = newCh.Reject(ssh.UnknownChannelType, "unsupported")
				continue
			}
			ch, requests, err := newCh.Accept()
			if err != nil {
				return
			}
			defer ch.Close()
			for req := range requests {
				if req.Type == "exec" {
					_ = req.Reply(true, nil)
					payload := string(req.Payload)
					sawPathExport <- strings.Contains(payload, `export PATH="/opt/lantiq/bin:$PATH"`)
					m := reNonce.FindStringSubmatch(payload)
					nonce := ""
					if len(m) == 2 {
						nonce = m[1]
					}
					for i, co := range outputs {
						_, _ = fmt.Fprintf(ch, "\n__PON_EXPORTER_%s_START_%d__\n%s\n__PON_EXPORTER_%s_RC_%d=0__\n", nonce, i, co.Output, nonce, i)
					}
					_, _ = ch.SendRequest("exit-status", false, []byte{0, 0, 0, 0})
					return
				}
				if req.WantReply {
					_ = req.Reply(false, nil)
				}
			}
		}
	}()
	return ln.Addr().String(), khPath, sawPathExport
}

func TestLantiqAndE8CEndToEnd(t *testing.T) {
	sshAddr, khPath, sawPath := startMockPasswordSSH(t, "ma-secret", lantiqRealOutputs)
	t.Setenv("MA_TEST_PASS", "ma-secret\n")
	t.Setenv("E8C_TEST_PASS", "pt-secret\r\n")

	var loggedOut atomic.Bool
	wantPSD := base64.StdEncoding.EncodeToString([]byte(e8cEncodeURL("pt-secret")))
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/cu.html":
			if r.Host != "192.168.1.1" {
				w.WriteHeader(http.StatusMethodNotAllowed)
				return
			}
			if r.Header.Get("Cookie") != "logintype=adm" && !strings.Contains(r.Header.Get("Cookie"), "logintype=adm") {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			if r.URL.Query().Get("psd") != wantPSD {
				_, _ = io.WriteString(w, `<input id="password_id">`)
				return
			}
			http.SetCookie(w, &http.Cookie{Name: "session", Value: "ok123", Path: "/"})
			_, _ = io.WriteString(w, `<html><script>top.location='mainctrl.html'</script></html>`)
		case "/ctgponinterfaceinfo.html":
			if r.Host != "192.168.1.1" {
				w.WriteHeader(http.StatusMethodNotAllowed)
				return
			}
			if c, err := r.Cookie("session"); err != nil || c.Value != "ok123" {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			_, _ = io.WriteString(w, e8cRealGponHTML)
		case "/ctinfo.html":
			if r.Host != "192.168.1.1" {
				w.WriteHeader(http.StatusMethodNotAllowed)
				return
			}
			_, _ = io.WriteString(w, e8cRealInfoHTML)
		case "/logout.html":
			if r.Host != "192.168.1.1" {
				w.WriteHeader(http.StatusMethodNotAllowed)
				return
			}
			loggedOut.Store(true)
			_, _ = io.WriteString(w, "bye")
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	cmds := make([]string, 0, len(lantiqRealOutputs))
	for _, co := range lantiqRealOutputs {
		cmds = append(cmds, co.Cmd)
	}
	exp := &exporter{
		states: []*targetState{
			{target: Target{Name: "MA5671A", Driver: "lantiq_ssh", Address: sshAddr, SSHUser: "root", PassEnv: "MA_TEST_PASS", KnownHostsPath: khPath, Commands: cmds, TimeoutSec: 5}},
			{target: Target{Name: "PT9500-H10", Driver: "e8c_http", BaseURL: srv.URL, HostHeader: "192.168.1.1", PassEnv: "E8C_TEST_PASS", TimeoutSec: 5}},
		},
	}
	defer exp.close()

	exp.pollAll(context.Background())

	select {
	case ok := <-sawPath:
		if !ok {
			t.Fatalf("expected lantiq_ssh to export /opt/lantiq/bin in PATH")
		}
	case <-time.After(3 * time.Second):
		t.Fatalf("timed out waiting for SSH exec")
	}
	if !loggedOut.Load() {
		t.Fatalf("expected e8c_http to call /logout.html after scrape")
	}

	rec := httptest.NewRecorder()
	exp.serveMetrics(rec, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	body := rec.Body.String()
	assertProm004Valid(t, body)
	for _, want := range []string{
		`pon_optic_rx_power_dbm{device="MA5671A",driver="lantiq_ssh"} -19.71`,
		`pon_optic_tx_power_dbm{device="MA5671A",driver="lantiq_ssh"} 1.79`,
		`pon_optic_bias_ma{device="MA5671A",driver="lantiq_ssh"} 5.64`,
		`pon_optic_scrape_success{device="MA5671A",driver="lantiq_ssh"} 1`,
		`pon_optic_rx_power_dbm{device="PT9500-H10",driver="e8c_http"} -21.94`,
		`pon_optic_tx_power_dbm{device="PT9500-H10",driver="e8c_http"} 2.32`,
		`pon_optic_scrape_success{device="PT9500-H10",driver="e8c_http"} 1`,
	} {
		if !strings.Contains(body, want) {
			t.Fatalf("missing metric %q in:\n%s", want, body)
		}
	}
}
