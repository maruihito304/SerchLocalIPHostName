#!/usr/bin/env python3
"""
LAN内のアクティブなマシンのIPアドレスとホスト名を取得してファイルに出力するスクリプト。
本スクリプトは Gemini4 Neon を使用して作成しました。
"""

from __future__ import annotations

import argparse
from concurrent.futures import ThreadPoolExecutor, as_completed
import ipaddress
import math
from pathlib import Path
import re
import shutil
import socket
import subprocess
import sys

# 自動検出時に /22 より広いサブネットだった場合、スキャン対象を /24 に絞り込む閾値
MAX_AUTO_SCAN_ADDRESSES = 1024
# デフォルトルートが取得できない場合に優先から除外する仮想インターフェース接頭辞
VIRTUAL_IFACE_PREFIXES = ("docker", "br-", "veth", "virbr", "lo")
# ip -4 -o addr show scope global の出力を抽出する正規表現
IP_ADDR_RE = re.compile(r"^\d+:\s+(\S+)\s+inet\s+(\d+\.\d+\.\d+\.\d+/\d+)")
# ip -4 route show default の出力からインターフェース名を抽出する正規表現
DEFAULT_ROUTE_DEV_RE = re.compile(r"\bdev\s+(\S+)")
# arp -a の出力からIPv4アドレスを抽出する正規表現
IPV4_RE = re.compile(r"\b(\d{1,3}(?:\.\d{1,3}){3})\b")


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    """コマンドライン引数を解析する。"""
    parser = argparse.ArgumentParser(
        description="LAN内のマシンのIPアドレスとホスト名を一覧で取得し、指定ファイルに出力します。"
    )
    parser.add_argument(
        "output_file",
        type=Path,
        help="結果を出力するファイルパス（例: output.txt）",
    )
    parser.add_argument(
        "-s",
        "--subnet",
        type=str,
        default=None,
        help="スキャン対象のサブネット（CIDR形式、例: 192.168.1.0/24）。省略時は自動検出します。",
    )
    parser.add_argument(
        "-t",
        "--timeout",
        type=float,
        default=1.0,
        help="pingおよび名前解決のタイムアウト秒数（デフォルト: 1.0）",
    )
    parser.add_argument(
        "-w",
        "--workers",
        type=int,
        default=64,
        help="並列実行するスレッド数（デフォルト: 64）",
    )
    parser.add_argument(
        "--no-ping",
        action="store_true",
        help="pingスイープをスキップし、ARPテーブルのみからホストを取得します。",
    )
    return parser.parse_args(argv)


def _run_command(args: list[str], timeout: float) -> subprocess.CompletedProcess[str] | None:
    """外部コマンドを安全に実行し、失敗時は None を返す。"""
    try:
        return subprocess.run(
            args,
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired):
        return None


def _is_virtual_interface(iface_name: str) -> bool:
    """仮想・ループバックインターフェースかどうかを判定する。"""
    return iface_name.startswith(VIRTUAL_IFACE_PREFIXES)


def get_default_route_interface() -> str | None:
    """デフォルトルートのインターフェース名を返す。取得できない場合は None。"""
    if not shutil.which("ip"):
        return None
    result = _run_command(["ip", "-4", "route", "show", "default"], timeout=3.0)
    if result is None or result.returncode != 0:
        return None
    for line in result.stdout.splitlines():
        match = DEFAULT_ROUTE_DEV_RE.search(line)
        if match:
            return match.group(1)
    return None


def _detect_local_ip_via_udp() -> ipaddress.IPv4Address | None:
    """UDPソケットを用いて外向き通信に使われるローカルIPv4アドレスを推定する。"""
    targets = [("8.8.8.8", 80), ("10.255.255.255", 1)]
    for host, port in targets:
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
                sock.settimeout(1.0)
                sock.connect((host, port))
                ip_str = sock.getsockname()[0]
                ip = ipaddress.IPv4Address(ip_str)
                if not ip.is_loopback and not ip.is_unspecified:
                    return ip
        except (OSError, ValueError):
            continue
    return None


def _normalize_auto_network(iface: ipaddress.IPv4Interface) -> ipaddress.IPv4Network:
    """自動検出されたネットワークが広すぎる場合に /24 サブネットへ絞り込む。"""
    network = iface.network
    if network.num_addresses > MAX_AUTO_SCAN_ADDRESSES:
        narrowed = ipaddress.IPv4Network(f"{iface.ip}/24", strict=False)
        print(
            f"注意: 検出されたサブネット {network} が広いため、"
            f"スキャン対象を {narrowed} に絞り込みます。"
            "（別範囲をスキャンする場合は --subnet を指定してください）"
        )
        return narrowed
    return network


def detect_local_networks() -> tuple[list[ipaddress.IPv4Network], set[ipaddress.IPv4Address]]:
    """ローカルのIPv4サブネット一覧と自ホストのIPv4アドレス集合を自動検出する。"""
    candidates: list[tuple[str, ipaddress.IPv4Interface]] = []

    if shutil.which("ip"):
        result = _run_command(["ip", "-4", "-o", "addr", "show", "scope", "global"], timeout=3.0)
        if result is not None and result.returncode == 0:
            for line in result.stdout.splitlines():
                match = IP_ADDR_RE.match(line.strip())
                if not match:
                    continue
                iface_name, cidr = match.group(1), match.group(2)
                try:
                    iface = ipaddress.IPv4Interface(cidr)
                except ValueError:
                    continue
                if iface.ip.is_loopback:
                    continue
                candidates.append((iface_name, iface))

    selected: list[tuple[str, ipaddress.IPv4Interface]] = []
    if candidates:
        default_iface = get_default_route_interface()
        if default_iface:
            selected = [(name, iface) for name, iface in candidates if name == default_iface]
        if not selected:
            physical = [(name, iface) for name, iface in candidates if not _is_virtual_interface(name)]
            selected = physical if physical else candidates

    networks: list[ipaddress.IPv4Network] = []
    seen_networks: set[ipaddress.IPv4Network] = set()
    local_ips: set[ipaddress.IPv4Address] = set()

    for _, iface in selected:
        local_ips.add(iface.ip)
        network = _normalize_auto_network(iface)
        if network not in seen_networks:
            seen_networks.add(network)
            networks.append(network)

    if not networks:
        udp_ip = _detect_local_ip_via_udp()
        if udp_ip is not None:
            local_ips.add(udp_ip)
            networks.append(ipaddress.IPv4Network(f"{udp_ip}/24", strict=False))

    return networks, local_ips


def ping_host(ip: ipaddress.IPv4Address, timeout: float) -> bool:
    """指定IPに1回pingを送信し、応答があれば True を返す。"""
    ip_str = str(ip)
    if sys.platform == "win32":
        timeout_ms = max(1, int(math.ceil(timeout * 1000)))
        cmd = ["ping", "-n", "1", "-w", str(timeout_ms), ip_str]
    elif sys.platform == "darwin":
        timeout_ms = max(1, int(math.ceil(timeout * 1000)))
        cmd = ["ping", "-c", "1", "-W", str(timeout_ms), ip_str]
    else:
        timeout_sec = max(1, int(math.ceil(timeout)))
        cmd = ["ping", "-c", "1", "-W", str(timeout_sec), ip_str]

    try:
        result = subprocess.run(
            cmd,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=timeout + 2.0,
            check=False,
        )
        return result.returncode == 0
    except (OSError, subprocess.TimeoutExpired):
        return False


def parse_ip_neigh(output: str) -> set[ipaddress.IPv4Address]:
    """`ip -4 neigh show` の出力から有効なIPv4アドレス集合を抽出する。"""
    ips: set[ipaddress.IPv4Address] = set()
    for line in output.splitlines():
        tokens = line.split()
        if not tokens:
            continue
        upper_tokens = {token.upper() for token in tokens}
        if "FAILED" in upper_tokens or "INCOMPLETE" in upper_tokens:
            continue
        if "lladdr" not in tokens:
            continue
        try:
            ips.add(ipaddress.IPv4Address(tokens[0]))
        except ValueError:
            continue
    return ips


def parse_proc_net_arp(content: str) -> set[ipaddress.IPv4Address]:
    """`/proc/net/arp` の内容から有効なIPv4アドレス集合を抽出する。"""
    ips: set[ipaddress.IPv4Address] = set()
    lines = content.splitlines()
    for line in lines[1:]:
        parts = line.split()
        if len(parts) < 4:
            continue
        ip_str, _, flags, hw_addr = parts[0], parts[1], parts[2], parts[3]
        if flags == "0x0" or hw_addr == "00:00:00:00:00:00":
            continue
        try:
            ips.add(ipaddress.IPv4Address(ip_str))
        except ValueError:
            continue
    return ips


def parse_arp_a(output: str) -> set[ipaddress.IPv4Address]:
    """`arp -a` の出力から有効なIPv4アドレス集合を抽出する。"""
    ips: set[ipaddress.IPv4Address] = set()
    for line in output.splitlines():
        if "incomplete" in line.lower():
            continue
        match = IPV4_RE.search(line)
        if not match:
            continue
        try:
            ips.add(ipaddress.IPv4Address(match.group(1)))
        except ValueError:
            continue
    return ips


def get_arp_table_ips() -> set[ipaddress.IPv4Address]:
    """ARP/近隣テーブルから有効なIPv4アドレスを統合取得する。"""
    ips: set[ipaddress.IPv4Address] = set()
    collected_from_primary = False

    if shutil.which("ip"):
        result = _run_command(["ip", "-4", "neigh", "show"], timeout=3.0)
        if result is not None and result.returncode == 0:
            ips.update(parse_ip_neigh(result.stdout))
            collected_from_primary = True

    proc_arp = Path("/proc/net/arp")
    if proc_arp.is_file():
        try:
            content = proc_arp.read_text(encoding="utf-8", errors="ignore")
            ips.update(parse_proc_net_arp(content))
            collected_from_primary = True
        except OSError:
            pass

    if (not collected_from_primary or not ips) and shutil.which("arp"):
        result = _run_command(["arp", "-a"], timeout=3.0)
        if result is not None and result.returncode == 0:
            ips.update(parse_arp_a(result.stdout))

    return ips


def _iter_target_hosts(networks: list[ipaddress.IPv4Network]) -> list[ipaddress.IPv4Address]:
    """指定サブネット群からスキャン対象ホストIPの一覧を重複なく生成する。"""
    hosts: set[ipaddress.IPv4Address] = set()
    for net in networks:
        if net.prefixlen >= 31:
            hosts.update(net)
        else:
            hosts.update(net.hosts())
    return sorted(hosts)


def discover_hosts(
    networks: list[ipaddress.IPv4Network],
    local_ips: set[ipaddress.IPv4Address],
    timeout: float,
    workers: int,
    use_ping: bool,
) -> list[ipaddress.IPv4Address]:
    """対象サブネット内のアクティブなIPv4アドレスを昇順で返す。"""
    discovered: set[ipaddress.IPv4Address] = set()

    if use_ping:
        targets = _iter_target_hosts(networks)
        if targets:
            max_workers = max(1, min(workers, len(targets)))
            with ThreadPoolExecutor(max_workers=max_workers) as executor:
                future_to_ip = {
                    executor.submit(ping_host, ip, timeout): ip for ip in targets
                }
                for future in as_completed(future_to_ip):
                    ip = future_to_ip[future]
                    if future.result():
                        discovered.add(ip)

    arp_ips = get_arp_table_ips()
    for ip in arp_ips:
        if any(ip in net for net in networks):
            discovered.add(ip)

    for ip in local_ips:
        if any(ip in net for net in networks):
            discovered.add(ip)

    return sorted(discovered)


def resolve_via_avahi(ip: ipaddress.IPv4Address, timeout: float) -> str | None:
    """`avahi-resolve` を用いてmDNSホスト名を解決する。"""
    if not shutil.which("avahi-resolve"):
        return None
    result = _run_command(["avahi-resolve", "-a", str(ip)], timeout=max(1.0, timeout))
    if result is None or result.returncode != 0:
        return None
    for line in result.stdout.splitlines():
        parts = line.split()
        if len(parts) >= 2:
            hostname = parts[1].strip().rstrip(".")
            if hostname and hostname != str(ip):
                return hostname
    return None


def resolve_via_nmblookup(ip: ipaddress.IPv4Address, timeout: float) -> str | None:
    """`nmblookup` を用いてNetBIOSホスト名を解決する。"""
    if not shutil.which("nmblookup"):
        return None
    result = _run_command(["nmblookup", "-A", str(ip)], timeout=max(1.0, timeout))
    if result is None or result.returncode != 0:
        return None
    for line in result.stdout.splitlines():
        if "<00>" not in line or "<GROUP>" in line:
            continue
        tokens = line.split()
        if tokens:
            hostname = tokens[0].strip()
            if hostname and hostname != str(ip):
                return hostname
    return None


def resolve_hostname(
    ip: ipaddress.IPv4Address,
    local_ips: set[ipaddress.IPv4Address],
    timeout: float,
) -> str:
    """IPアドレスからホスト名を解決する（DNS逆引き → mDNS → NetBIOS → ローカル名）。"""
    ip_str = str(ip)
    try:
        hostname = socket.gethostbyaddr(ip_str)[0].strip().rstrip(".")
        if hostname and hostname != ip_str:
            return hostname
    except (socket.herror, socket.gaierror, OSError):
        pass

    avahi_name = resolve_via_avahi(ip, timeout)
    if avahi_name:
        return avahi_name

    netbios_name = resolve_via_nmblookup(ip, timeout)
    if netbios_name:
        return netbios_name

    if ip in local_ips:
        local_name = socket.gethostname().strip().rstrip(".")
        if local_name:
            return local_name

    return "Unknown"


def write_results(output_path: Path, results: list[tuple[ipaddress.IPv4Address, str]]) -> None:
    """`:` の位置が揃うようIPv4アドレスを15文字幅でパディングしてUTF-8ファイルに書き出す。"""
    output_path.parent.mkdir(parents=True, exist_ok=True)
    lines = [f"{str(ip):<15} : {hostname}\n" for ip, hostname in results]
    output_path.write_text("".join(lines), encoding="utf-8")


def main(argv: list[str] | None = None) -> int:
    """CLIエントリーポイント。"""
    try:
        args = parse_args(argv)

        if args.timeout <= 0:
            print("エラー: --timeout は正の数を指定してください。", file=sys.stderr)
            return 1
        if args.workers <= 0:
            print("エラー: --workers は1以上の整数を指定してください。", file=sys.stderr)
            return 1

        local_ips: set[ipaddress.IPv4Address]
        if args.subnet is not None:
            try:
                networks = [ipaddress.IPv4Network(args.subnet, strict=False)]
            except ValueError:
                print(
                    f"エラー: 無効なサブネット形式です: {args.subnet}"
                    "（例: 192.168.1.0/24）",
                    file=sys.stderr,
                )
                return 1
            _, detected_local_ips = detect_local_networks()
            local_ips = detected_local_ips
        else:
            networks, local_ips = detect_local_networks()
            if not networks:
                print(
                    "ローカルネットワークを自動検出できませんでした。"
                    "`--subnet` オプションで対象サブネット（例: `192.168.1.0/24`）を指定してください。",
                    file=sys.stderr,
                )
                return 1

        subnet_label = ", ".join(str(net) for net in networks)
        mode_label = "ARPテーブルのみ" if args.no_ping else "pingスイープ + ARPテーブル"
        print(f"スキャン対象: {subnet_label}（方式: {mode_label}）")

        hosts = discover_hosts(
            networks=networks,
            local_ips=local_ips,
            timeout=args.timeout,
            workers=args.workers,
            use_ping=not args.no_ping,
        )

        results: list[tuple[ipaddress.IPv4Address, str]] = []
        if hosts:
            max_workers = max(1, min(args.workers, len(hosts)))
            with ThreadPoolExecutor(max_workers=max_workers) as executor:
                future_to_ip = {
                    executor.submit(resolve_hostname, ip, local_ips, args.timeout): ip
                    for ip in hosts
                }
                for future in as_completed(future_to_ip):
                    ip = future_to_ip[future]
                    results.append((ip, future.result()))
            results.sort(key=lambda item: item[0])

        write_results(args.output_file, results)
        print(f"{len(results)} 件のホストを {args.output_file} に出力しました。")
        return 0
    except KeyboardInterrupt:
        print("\n中断されました。", file=sys.stderr)
        return 130


if __name__ == "__main__":
    sys.exit(main())
