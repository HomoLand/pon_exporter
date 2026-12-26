# pon_exporter

[![CI](https://github.com/HomoLand/pon_exporter/actions/workflows/ci.yml/badge.svg)](https://github.com/HomoLand/pon_exporter/actions/workflows/ci.yml)
[![Release](https://github.com/HomoLand/pon_exporter/actions/workflows/release.yml/badge.svg)](https://github.com/HomoLand/pon_exporter/actions/workflows/release.yml)
[![Go](https://img.shields.io/badge/Go-1.26-00ADD8?logo=go&logoColor=white)](go.mod)
[![License](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)
[![GHCR Multi-Arch](https://img.shields.io/badge/GHCR-amd64%20%7C%20arm64-2496ED?logo=docker&logoColor=white)](https://github.com/HomoLand/pon_exporter/pkgs/container/pon_exporter)

English | [简体中文](README.zh-CN.md)

Lightweight Prometheus exporter for PON ONT/ONU devices without SNMP, compiling to a single static Go binary (~8 MB Distroless image) with a unified metric model.

## Supported Drivers

| Driver | Devices | Transport |
| :--- | :--- | :--- |
| `pon_8311` | 8311 SFP+ firmware (`PRX126-SFP-PON`, `WAS-110`, v2.8.3+) | HTTPS JSON + Ed25519 SSH (`known_hosts` pinned) |
| `lantiq_ssh` | Lantiq Falcon OpenWrt SFP sticks (e.g. Huawei `MA5671A`, SFP 7.5.3) | SSH key or password (`known_hosts` pinned, `/opt/lantiq/bin`) |
| `e8c_http` | China Unicom E8-C `micro_httpd` ONTs (e.g. Youhua `PT9500-H10`) | HTTP cookie session with auto-logout |
| `huawei_telnet` | Huawei WAP CLI ONTs (e.g. `OptiXstar B850-5E4P`) | Serialized Telnet (`WAP>`) |
| `zte_telnet` | ZTE BusyBox ONTs (e.g. `ZXHN F7005MV3`) | Serialized Telnet (`/ #`) |

## Quick Start

### Docker

```bash
cp targets.example.json targets.json
# Edit targets.json, then run (omit SSH mounts for Telnet-only setups):
docker run -d --name pon-exporter -p 9810:9810 \
  -e HUAWEI_USER=root -e HUAWEI_PASS='CHANGE_ME' \
  -e ZTE_USER=root -e ZTE_PASS='CHANGE_ME' \
  -v "$(pwd)/targets.json:/etc/pon-exporter/targets.json:ro" \
  -v "$(pwd)/id_ed25519:/run/secrets/ssh/id_ed25519:ro" \
  -v "$(pwd)/known_hosts:/etc/ssh/known_hosts:ro" \
  ghcr.io/homoland/pon_exporter:v1.0.0
```

### Kubernetes

```bash
kubectl create configmap pon-exporter-config --from-file=targets.json=./targets.json
# Optional (only for drivers you use):
kubectl create secret generic pon-exporter-env --from-literal=HUAWEI_USER=root --from-literal=HUAWEI_PASS='CHANGE_ME'
kubectl create secret generic pon-exporter-ssh-key --from-file=id_ed25519=./id_ed25519
kubectl create configmap pon-exporter-known-hosts --from-file=known_hosts=./known_hosts
kubectl apply -f deploy/k8s.yaml
```

Add `-n <namespace>` as needed. [deploy/k8s.yaml](deploy/k8s.yaml) includes only a Restricted-PSS `Deployment` and `Service` (no CRD dependencies).

## Configuration

See [targets.example.json](targets.example.json) for a full working template:

- Top-level: `listen_addr` (default `:9810`), `scrape_interval_sec` (default `60`).
- `pon_8311`: `metrics_url` (optional HTTPS JSON), `tls_insecure_skip_verify` (default `false`), `ca_cert_path`, `ssh_user`, `ssh_key_path`, `known_hosts_path` (required when `commands` is set).
- `lantiq_ssh`: `address`, `ssh_user` (default `root`), `known_hosts_path` (required), `ssh_key_path` and/or `pass_env`, `commands` (runs with `PATH=/opt/lantiq/bin:$PATH`).
- `e8c_http`: `base_url`, `pass_env`, optional `host_header` (required when accessing behind NAT/port-forward since `micro_httpd` checks `Host`), `login_path` (`/cu.html`), `login_type` (`adm`/`usr`), `gpon_info_path` (`/ctgponinterfaceinfo.html`), `device_info_path` (`/ctinfo.html`), `logout_path` (`/logout.html`).
- `huawei_telnet` / `zte_telnet`: `user_env`, `pass_env`, optional `prompt_regex`.
- Per-target: `enabled: false` skips a target; `timeout_sec` must be `< scrape_interval_sec`.
- Reload: `targets.json` is loaded at startup; restart the container/pod after changes.

## Endpoints & Metrics

Endpoints: `/metrics` (Prometheus 0.0.4, 39 metric families with `device` and `driver` labels), `/healthz`, and `/readyz` (`503` until the first poll finishes).

| Category | Key Metrics |
| :--- | :--- |
| Optical | `pon_optic_{rx_power_dbm,tx_power_dbm,temp_celsius,voltage_volts,bias_ma,link_up}` |
| Registration | `pon_ploam_state`, `pon_ploam_substate`, `pon_onu_id`, `pon_ont_info`, `pon_eq_delay`, `pon_onu_response_time`, `pon_fec_enabled` |
| System & UNI | `pon_ont_{uptime_seconds,cpu_usage_percent,mem_usage_percent,cpu_temp_celsius}`, `pon_eth_link_speed_mbps` |
| MAC & Errors | `pon_mac_{rx,tx}_{packets,bytes}_total`, `pon_mac_{dropped_packets,bip_errors,ploam_errors,omci_overflow,fcs_errors,hec_errors,hec_corrected,discarded_gem_frames}_total`, `pon_lods_events_total` |
| FEC | `pon_fec_{corrected_bytes,corrected_codewords,uncorrectable_codewords,total_codewords,seconds}_total` |
| Health | `pon_optic_scrape_success`, `pon_scrape_source_success`, `pon_optic_last_scrape_timestamp_seconds` |

## Development

```bash
make vet        # go vet ./...
make test       # go test -race -count=1 -v ./...
make build-all  # Static binaries for linux/{amd64,arm64}
```

## License

[Apache License 2.0](LICENSE) — Copyright 2026 HomoLand.
