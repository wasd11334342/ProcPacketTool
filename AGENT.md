# ppt 指令（給 agent）

`ppt.exe` 在 `tools/ProcPacketTool/`。輸出以 Tab 分隔；結束代碼 0 成功、1 錯誤、2 連不到工具。

## 開關工具
```
ppt start-admin        以系統管理員開啟工具（縮到最小、不跳 UAC）；收包前先跑這個
ppt quit               關閉工具（停止收包、還原系統代理）
ppt status             目標、admin、收包、統計、代理狀態
```
`start-admin` 說 pipe 被非系統管理員的工具占用 → `ppt quit` 後重跑。

## 選目標
```
ppt procs [名稱片段] [--bits 32|64]          不需工具開著
ppt windows [標題或名稱片段] [--no-hidden]    不需工具開著；預設含隱藏視窗
ppt target pid <PID>
ppt target name <名稱片段> [--first]
ppt target title <視窗標題片段> [--first]
ppt target window <0xHWND>
ppt conns [PID]                               不給 PID 就是目前目標
```

## 收包
```
ppt iface [<ip>]                列出／切換網卡（* 為目前）
ppt firewall status|add         沒有輸入規則只收得到 out
ppt hide-empty on|off           預設 on：丟掉無資料封包
ppt capture start|stop
ppt clear
```

## 讀封包
```
ppt packets [--since SEQ] [--limit N] [--dir in|out] [--kind http|tls|other]
            [--proto tcp|udp] [--port N] [--text 文字] [--hex "DE AD"]
            [--from 時間] [--to 時間] [--seq A-B]
            [--max-bytes N] [--ascii]
ppt packets --follow [--seconds 30] [--interval 500] [其他過濾]
ppt export [--out 檔案.txt] [同 packets 的過濾，不含 --limit]
```
欄位：`seq 時間 方向 協定 類型 來源 目的 旗標 長度 十六進位`；最後一行 `# last_seq=…`，下次用 `--since` 接著讀。`--text` 同時比對 UTF-8／Big5／UTF-16。

時間：`13:51:44`、`13:51:44.500`、`2026-12-03 13:51:44`；只給時間是當天。`--from`／`--to` 都含頭尾（`--to 13:51:46` 含整秒）。`--seq`：`16-29`、`16-`、`-29`、`16`。

`export`：不限筆數、時間含日期、完整十六進位，開頭有 `#` 說明行（目標、筆數、時間範圍、欄位）；沒給 `--out` 就印到 stdout。

## API／HTTPS
```
ppt api [--since ID] [--limit N] [--all] [--follow ...]
ppt api show <ID>
ppt proxy start [--port 8888] | stop | status | only-target on|off
```
`proxy start` 需要根憑證已安裝；沒裝的話請使用者在畫面 API 分頁按「安裝根憑證」，不要自己繞過。

## 發包（不需 GUI 開著）
```
ppt send --pid <Online PID> --opcode <編號> (--text <body> | --hex "...") [--timeout ms]
ppt send --proto tcp|udp --host <主機> --port <埠> (--text <文字> | --hex "...") [--timeout ms]
```

第一種由 ProcPacketTool 驗證 Online.exe 版本與唯一的既有 TCP 連線，再在目標進程內呼叫遊戲 send。它不修改 MyPatch.dll。例：

```
ppt send --pid 40908 --opcode 1962 --hex "01"
```

## 修改限制

| 規則 | 強制方式 |
|---|---|
| 既有 socket 發包只能由 ProcPacketTool 實作，不得要求修改目標 DLL | `build.bat` 掃描 C# 原始碼；出現 `OnlineSocketAgent`、`SocketControl` 或 `MyPatch.dll` 就中止建置 |
| Online.exe 固定 offset 不得套到未知版本 | `OnlineProcessSender` 在寫入進程前驗證完整 SHA-256 |
| 無法唯一判定遊戲 TCP 連線時不得發送 | `OnlineProcessSender` 要求目標 PID 只有一條 `ESTABLISHED` TCP |
