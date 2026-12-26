# pon_exporter

[![CI](https://github.com/HomoLand/pon_exporter/actions/workflows/ci.yml/badge.svg)](https://github.com/HomoLand/pon_exporter/actions/workflows/ci.yml)
[![Release](https://github.com/HomoLand/pon_exporter/actions/workflows/release.yml/badge.svg)](https://github.com/HomoLand/pon_exporter/actions/workflows/release.yml)
[![Go](https://img.shields.io/badge/Go-1.26-00ADD8?logo=go&logoColor=white)](go.mod)
[![License](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)
[![GHCR Multi-Arch](https://img.shields.io/badge/GHCR-amd64%20%7C%20arm64-2496ED?logo=docker&logoColor=white)](https://github.com/HomoLand/pon_exporter/pkgs/container/pon_exporter)

[English](README.md) | 简体中文

面向无 SNMP PON 光猫/光棒的轻量级统一 Prometheus Exporter，纯 Go 静态单二进制（Distroless 镜像约 8 MB）。

## 支持驱动

| 驱动 | 适用设备 | 协议 |
| :--- | :--- | :--- |
| `pon_8311` | 8311 社区固件光棒（`PRX126-SFP-PON`、`WAS-110`，v2.8.3+） | HTTPS JSON + Ed25519 SSH（校验 `known_hosts`） |
| `lantiq_ssh` | Lantiq Falcon OpenWrt 光棒（如华为 `MA5671A`、`OpenWrt SFP 7.5.3`） | SSH 公钥或密码（校验 `known_hosts`，自动注入 `/opt/lantiq/bin`） |
| `e8c_http` | 联通 E8-C `micro_httpd` 光猫（如友华 `PT9500-H10`） | HTTP Cookie 会话（采集后自动调用 `/logout.html`） |
| `huawei_telnet` | 华为 WAP CLI 光猫（如 `OptiXstar B850-5E4P`） | 串行 Telnet（`WAP>`） |
| `zte_telnet` | 中兴 BusyBox 光猫（如 `ZXHN F7005MV3`） | 串行 Telnet（`/ #`） |

## 快速启动

### Docker

```bash
cp targets.example.json targets.json
# 编辑 targets.json 后启动（仅用 Telnet 时可省略 SSH 挂载）：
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
# 按需创建（可选）：
kubectl create secret generic pon-exporter-env --from-literal=HUAWEI_USER=root --from-literal=HUAWEI_PASS='CHANGE_ME'
kubectl create secret generic pon-exporter-ssh-key --from-file=id_ed25519=./id_ed25519
kubectl create configmap pon-exporter-known-hosts --from-file=known_hosts=./known_hosts
kubectl apply -f deploy/k8s.yaml
```

可按需追加 `-n <namespace>`。[deploy/k8s.yaml](deploy/k8s.yaml) 仅包含符合 Restricted PSS 的 `Deployment` 与 `Service`，无 CRD 依赖。

## 配置说明

完整模板见 [targets.example.json](targets.example.json)：

- 顶层字段：`listen_addr`（默认 `:9810`）、`scrape_interval_sec`（默认 `60`）。
- `pon_8311`：`metrics_url`、`tls_insecure_skip_verify`（默认 `false`）、`ca_cert_path`、`ssh_user`、`ssh_key_path`、`known_hosts_path`（配置 `commands` 时必填）。
- `lantiq_ssh`：`address`、`ssh_user`（默认 `root`）、`known_hosts_path`（必填）、`ssh_key_path` 和/或 `pass_env`、`commands`。
- `e8c_http`：`base_url`、`pass_env`，可选 `host_header`（经 NAT/端口转发访问时建议填光猫原 IP，避免 `micro_httpd` 校验 `Host` 返回 405）、`login_path`（`/cu.html`）、`login_type`（`adm`/`usr`）、`gpon_info_path`（`/ctgponinterfaceinfo.html`）、`device_info_path`（`/ctinfo.html`）、`logout_path`（`/logout.html`）。
- `huawei_telnet` / `zte_telnet`：`user_env`、`pass_env`，可选 `prompt_regex`。
- 目标选项：`enabled: false` 可跳过目标；`timeout_sec` 必须小于 `scrape_interval_sec`。
- 配置在启动时加载，修改 `targets.json` 后重启容器或 Pod 即可生效。

## 接口与指标

提供 `/metrics`（Prometheus 0.0.4，39 个指标族，含 `device` / `driver` 标签）、`/healthz` 与 `/readyz`（首轮采集完成前返回 `503`）。

| 分类 | 主要指标 |
| :--- | :--- |
| 光模块 | `pon_optic_{rx_power_dbm,tx_power_dbm,temp_celsius,voltage_volts,bias_ma,link_up}` |
| 注册状态 | `pon_ploam_state`、`pon_ploam_substate`、`pon_onu_id`、`pon_ont_info`、`pon_eq_delay`、`pon_onu_response_time`、`pon_fec_enabled` |
| 系统与 UNI | `pon_ont_{uptime_seconds,cpu_usage_percent,mem_usage_percent,cpu_temp_celsius}`、`pon_eth_link_speed_mbps` |
| MAC 与错包 | `pon_mac_{rx,tx}_{packets,bytes}_total`、`pon_mac_{dropped_packets,bip_errors,ploam_errors,omci_overflow,fcs_errors,hec_errors,hec_corrected,discarded_gem_frames}_total`、`pon_lods_events_total` |
| FEC | `pon_fec_{corrected_bytes,corrected_codewords,uncorrectable_codewords,total_codewords,seconds}_total` |
| 健康状态 | `pon_optic_scrape_success`、`pon_scrape_source_success`、`pon_optic_last_scrape_timestamp_seconds` |

## 许可

[Apache License 2.0](LICENSE) — Copyright 2026 HomoLand.
