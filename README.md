# SerchLocalIPHostName

LAN内のアクティブなマシンのIPアドレスとホスト名を一覧で取得し、指定ファイルへ出力するPythonスクリプトです（標準ライブラリのみ使用）。

## 使い方

```bash
python SerchLocalIPHostName.py output.txt
```

### 主なオプション

- `-s, --subnet`: スキャン対象のサブネットをCIDR形式で指定（例: `192.168.1.0/24`）。省略時は自動検出します。
- `-t, --timeout`: pingおよび名前解決のタイムアウト秒数（デフォルト: `1.0`）。
- `-w, --workers`: 並列実行するスレッド数（デフォルト: `64`）。
- `--no-ping`: pingスイープをスキップし、ARPテーブルのみからホストを取得します。

## 出力フォーマット

```text
xxx.xxx.xxx.xxx : Hostname1
xxx.xxx.xxx.xxx : Hostname2
xxx.xxx.xxx.xxx : Hostname3
```
