# ProcPacketTool

Windows 上的進程收發包工具（WinForms）：選一個進程或視窗，看它收發的 TCP/UDP 封包與 HTTP(S) API 呼叫。

## 功能

- **選目標**：依進程或依視窗（含隱藏視窗），可搜尋名稱、標題或 PID，或用準星拖到視窗上；標示 32／64 位元。
- **收包**：用 Windows 原始通訊端（`SIO_RCVALL`）抓選定網卡上的 IPv4 封包，依目標進程的埠號篩選；新連線會當場查表，不會漏掉短連線。
- **封包清單**：方向、類型（GET／POST／HTTP 狀態／TLS）、TCP 旗標、十六進位內容；可依方向、類型、內容（文字以 UTF-8／Big5／UTF-16 比對，或十六進位位元組）過濾；Ctrl+C 複製位元組。
- **API 分頁**：把明文 HTTP 的請求與回應配對成一筆，自動解開 chunked／gzip／deflate；HTTPS 從 TLS ClientHello 讀出主機名稱。
- **HTTPS 解密代理**：本機產生根憑證並安裝到「目前使用者」的受信任根憑證，在 127.0.0.1 開代理並設定系統代理，解密目標進程的 HTTPS，看得到方法、路徑、標頭與內容。
- **發包**：指定 Online.exe PID 與 opcode，透過該進程已登入的既有 socket 發送；一般 TCP／UDP 新連線仍保留為測試模式。
- **命令列（`ppt.exe`）**：工具開著放背景時，用命令列選目標、開始／停止收包、列出與過濾封包、看 API 紀錄、啟動代理，不用切到前景。

## 命令列

工具視窗開著時（收包要以系統管理員執行），`ppt.exe` 透過 named pipe 對它下指令；這條 pipe 只開放給同一個 Windows 帳號，並拒絕從網路連進來。

```
ppt target title 勞氏            # 依視窗標題選目標（含隱藏視窗）
ppt capture start
ppt packets --dir in --kind other --max-bytes 32
ppt packets --follow --seconds 60   # 持續印出新封包
ppt export --out p.txt --from 13:51:44 --to 13:51:46   # 匯出某段時間的封包
ppt api show 12
ppt help                         # 完整指令
```

`procs`、`windows`、`conns <PID>`、`send` 不需要工具開著。結束代碼：0 成功、1 錯誤、2 連不到工具。指令一覽見 [AGENT.md](AGENT.md)。

### 讓命令列能以系統管理員開啟工具

以系統管理員執行一次 `install-admin-task.ps1`：它把 `ProcPacketTool.exe` 複製到 `C:\Program Files\ProcPacketTool\`（一般權限改不了，避免被替換來取得系統管理員權限），建立以最高權限執行的排程工作「ProcPacketTool (admin)」並加上防火牆規則。之後 `ppt start-admin` 就能以系統管理員開啟工具，不會跳 UAC。`build.bat` 編譯完會自動執行它來更新那份複本（會跳一次 UAC）；加 `-Uninstall` 可全部移除。

## 編譯

需要 .NET Framework 4.7.2 以上（Windows 10／11 內建），不需要另外安裝 SDK：

```
build.bat
```

產生 `ProcPacketTool.exe`（AnyCPU）、`ProcPacketTool32.exe`（x86）與命令列的 `ppt.exe`，接著跳 UAC 更新 `C:\Program Files\ProcPacketTool\` 裡給排程用的複本。只想編譯、不更新複本時用 `build.bat nodeploy`。

## 使用須知

- 收包需要以系統管理員身分執行；第一次收包會詢問是否新增 Windows 防火牆輸入規則，否則只看得到送出的封包。
- 收包只支援 IPv4，抓不到 127.0.0.1 的本機流量。
- `Online 既有 Socket` 不修改 MyPatch.dll。工具會驗證 Online.exe 版本與唯一的既有 TCP 連線，再在目標進程內呼叫該版本的遊戲 send 函式。
- 解密代理：
  - 根憑證的私鑰以 DPAPI 加密存在 `%LOCALAPPDATA%\ProcPacketTool`；不用時請按「移除根憑證」，私鑰會一起刪除。
  - 停止代理、關閉工具或工具異常結束時會還原系統代理設定；若仍未還原，下次啟動會自動還原。
  - 真正伺服器的憑證照常驗證，無效的會被拒絕。
  - 有做憑證綁定（certificate pinning）或不走系統代理的程式無法解密。
  - 只處理 HTTP/1.1。

請只用在自己的電腦與自己有權限分析的程式上。
