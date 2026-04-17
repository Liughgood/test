# mdnsmap

一个用 Go 写的本地二层网段 mDNS 资产发现 + 端口 banner 识别 CLI。

## 前置条件
- 本机需要安装 Go（建议 Go 1.22+）。

## 快速体验（不依赖局域网）

```bash
go run ./cmd/mdnsmap --demo
```

你会看到类似 `doc.md` 示例风格的输出，其中包含 `qdiscover` 的 TXT 深度字段（`accessType/accessPort/model/fwVer/...`）。

## 实际扫描

```bash
go run ./cmd/mdnsmap --cidr 192.168.1.0/24 --ports 1-1024,445,5000 --listen 10s
```

常用参数：
- `--iface en0`: 指定网卡（不指定则自动挑选可用多播网卡）
- `--listen 10s`: 监听/收集 mDNS 的时间窗口
- `--qevery 2s`: 主动查询频率
- `--timeout 3s`: 单端口探测超时
- `--workers 200`: 探测并发

