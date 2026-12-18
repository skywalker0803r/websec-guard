# WebSec Guard — 實用級網站安全體檢與風險評估平台開發藍圖（Windows 原生完整版）

> **目標**：打造一套可長期穩定運作於自有 **Windows 10/11 主機**（搭配 Cloudflare Tunnel）與 GitHub Pages 前端的網站安全體檢與主機風險追蹤系統。
> **核心原則**：防禦導向、被動稽核優先、架構解耦、嚴格安全邊界（Anti-SSRF + DNS 所有權白名單）、**零 Docker / 零 Redis 原生執行**。

---

## 1. 系統架構與技術選型

### 1.1 架構圖

```text
[GitHub Pages: 單頁 Dashboard (HTML5 + Tailwind CSS CDN + JS + Chart.js)]
        │  HTTPS + X-API-Key Header
[Cloudflare Tunnel (cloudflared.exe)]  <-- 加密穿牆，免開路由器 Port
        │
[FastAPI Backend (控制層: 參數驗證、Anti-SSRF、任務派發、報表查詢)]
        │
   ┌────┴──────────────────────────────────┐
   ▼                                       ▼
[SqliteHuey Worker (-k thread -w 2)]   [SQLite (WAL Mode)]
   │  (並發控制、逾時保護、重試)             (資產、任務狀態、弱點指紋、歷史紀錄)
   ▼
[Scanner Adapter Layer (統一輸出 Finding Schema)]
   ├── header_audit.py     (Phase 2: HTTP 安全標頭與 CSP 強度解析)
   ├── tls_audit.py        (Phase 2: TLS/SSL 憑證到期日、憑證鏈、弱協定檢查)
   ├── dns_audit.py        (Phase 2: SPF / DMARC / CAA 郵件與網域設定檢查)
   ├── asset_audit.py      (Phase 2: 公開 JS/設定檔靜態檢查：硬編碼金鑰與元件版本)
   ├── service_exposure.py (Phase 5: 高風險服務連接埠暴露盤點 - 需通過所有權驗證)
   ├── cve_correlator.py   (Phase 5: 元件版本與 NVD / OSV / CISA KEV 漏洞關聯)
   └── config_exposure.py  (Phase 5: 致命設定檔與除錯端點外洩檢查 - 需通過所有權驗證)
```

### 1.2 技術棧

* **作業系統**：Windows 10 / 11 原生環境（Python 3.11+）
* **後端框架**：FastAPI, Uvicorn, Pydantic v2
* **任務佇列**：`huey` 的 **`SqliteHuey`**（免裝 Redis，直接以 `huey_queue.db` 儲存佇列，Windows 下強制使用 `-k thread` 模式）
* **資料庫**：SQLite（開啟 WAL 模式）+ SQLAlchemy 2.0（`websec.db`）
* **HTTP 與解析**：`httpx`, `dnspython`, `cryptography`, `beautifulsoup4`
* **前端**：純靜態 `docs/index.html`（直接部署 GitHub Pages），CDN 載入 Tailwind CSS、Chart.js，無 Node.js 打包依賴
* **告警通知**：Telegram Bot API（僅在出現新 High/Critical、淪陷風險升高或憑證即將到期時推播）

---

## 2. 專案目錄結構

請 Agent 嚴格依照以下結構建立專案：

```text
websec-guard/
├── DEVELOPMENT_BLUEPRINT.md
├── .env.example
├── requirements.txt
├── backend/
│   ├── __init__.py
│   ├── config.py                # 環境變數與安全常數 (API_KEY, HUEY_DB_PATH, DB_URL 等)
│   ├── database.py              # SQLAlchemy Engine / Session (SQLite WAL 設定)
│   ├── models.py                # 資料表定義 (Target, ScanJob, Finding)
│   ├── schemas.py               # Pydantic Request/Response 模型與統一 Finding Schema
│   ├── security.py              # API Key 驗證、Anti-SSRF IP 檢查、DNS TXT 所有權驗證
│   ├── worker.py                # SqliteHuey 任務定義、逾時控制、Diff 比對與 Telegram 告警
│   ├── main.py                  # FastAPI 路由進入點與 CORS 設定
│   └── scanners/
│       ├── __init__.py
│       ├── base.py              # BaseScanner 抽象類別與統一指紋雜湊函數
│       ├── header_audit.py      # HTTP Headers / CSP / Cookie 安全屬性檢查
│       ├── tls_audit.py         # SSL/TLS 憑證有效期與協定版本檢查
│       ├── dns_audit.py         # DNS SPF / DMARC / CAA 檢查
│       ├── asset_audit.py       # 公開 HTML/JS 靜態敏感資訊與版本盤點
│       ├── service_exposure.py  # [Phase 5] 高風險連接埠暴露盤點
│       ├── cve_correlator.py    # [Phase 5] 元件版本與 NVD / OSV / CISA KEV 關聯
│       └── config_exposure.py   # [Phase 5] 敏感設定檔與除錯端點外洩檢查
├── docs/
│   └── index.html               # GitHub Pages 前端 Dashboard (含評分圖、淪陷風險燈號、Diff)
├── tests/
│   ├── test_security.py         # 測試 Anti-SSRF (擋下 127.0.0.1, 10.x, 169.254.x 等)
│   └── test_scanners.py         # 測試掃描模組回傳格式與 fingerprint 一致性
└── scripts/
    └── run_local.bat            # Windows 原生一鍵啟動 (Uvicorn + Huey Thread Worker)
```

---

## 3. 資料庫 Schema 設計 (`backend/models.py`)

### 3.1 `targets` (受控管網站資產)

| 欄位 | 型別 | 說明 |
| :--- | :--- | :--- |
| `id` | Integer (PK) | 自增主鍵 |
| `url` | String (Unique) | 標準化後的目標網址 (例：`https://example.com`) |
| `domain` | String (Index) | 主網域名稱 |
| `is_verified` | Boolean | 是否已通過 DNS TXT 所有權驗證（預設 `False`） |
| `verify_token` | String | 隨機產生的驗證字串（`websec-verify=<token>`） |
| `created_at` | DateTime | 建立時間 |

### 3.2 `scan_jobs` (掃描任務紀錄)

| 欄位 | 型別 | 說明 |
| :--- | :--- | :--- |
| `id` | String (PK, UUID) | 任務唯一識別碼 |
| `target_id` | Integer (FK) | 關聯 `targets.id` |
| `profile` | String | 掃描設定檔：`quick` (被動體檢) / `full` (含資產靜態檢查) / `risk` (含 Phase 5 淪陷風險評估) |
| `status` | String | `queued` / `running` / `completed` / `failed` / `timeout` |
| `score` | Integer (Nullable) | 安全評分 (0-100) |
| `grade` | String (Nullable) | 等級 (`A+`, `A`, `B`, `C`, `D`, `F`) |
| `compromise_risk` | String (Nullable) | 主機淪陷風險等級：`low` / `medium` / `high` / `critical` |
| `summary_json` | Text | 各嚴重度數量統計 (`critical`, `high`, `medium`, `low`, `info`) |
| `error_message` | Text (Nullable) | 失敗原因記錄 |
| `started_at` | DateTime | 開始時間 |
| `finished_at` | DateTime | 結束時間 |

### 3.3 `findings` (統一弱點與發現紀錄)

| 欄位 | 型別 | 說明 |
| :--- | :--- | :--- |
| `id` | Integer (PK) | 自增主鍵 |
| `job_id` | String (FK) | 關聯 `scan_jobs.id` |
| `target_id` | Integer (FK) | 關聯 `targets.id` |
| `fingerprint` | String (Index) | `sha256(f"{target_domain}|{tool}|{rule_id}|{location}")` |
| `tool` | String | 模組名稱（如 `header_audit`, `tls_audit`, `cve_correlator`） |
| `rule_id` | String | 規則代碼（如 `CSP_MISSING`, `CVE-2024-XXXX`, `EXPOSED_ENV_FILE`） |
| `severity` | String | `critical` / `high` / `medium` / `low` / `info` |
| `possible_host_compromise` | Boolean | 是否可能導致主機淪陷（預設 `False`） |
| `title` | String | 簡短標題 |
| `location` | String | 發生位置（URL / Header 名稱 / DNS 紀錄 / Port） |
| `evidence` | Text | 證據摘要（禁止儲存敏感完整金鑰或檔案內容） |
| `remediation` | Text | 具體修復建議 |
| `status` | String | `open` / `ignored` / `resolved` |
| `first_seen_at` | DateTime | 首次發現時間 |
| `last_seen_at` | DateTime | 最後一次掃描仍發現的時間 |

---

## 4. API 介面規格 (`backend/main.py`)

> 所有 API 端點（`/health` 除外）均須驗證 HTTP Header：`X-API-Key: <API_KEY>`。

| Method | Endpoint | 功能說明 |
| :--- | :--- | :--- |
| `GET` | `/health` | 健康檢查，回傳 `{"status": "ok"}` |
| `POST` | `/api/v1/targets` | 新增或取得目標網站（自動執行 URL 正規化與 Anti-SSRF 檢查） |
| `GET` | `/api/v1/targets` | 列出所有受控管目標與最新評分、淪陷風險狀態 |
| `POST` | `/api/v1/targets/{id}/verify` | 檢查目標 DNS `_websec-verify.<domain>` TXT 紀錄是否符合 `verify_token` |
| `POST` | `/api/v1/scans` | 建立掃描任務 (`{"url": "...", "profile": "quick\|full\|risk"}`)；若 `profile="risk"` 且未驗證所有權則回傳 `403` |
| `GET` | `/api/v1/scans/{job_id}` | 查詢單次任務進度、評分、`compromise_risk`、Findings 清單與前一次掃描的 **Diff**（新增 / 已修復） |
| `PATCH` | `/api/v1/findings/{id}/status` | 將某筆發現標記為 `ignored`（誤報/接受風險）或恢復 `open`，後續重掃會自動繼承狀態 |

---

## 5. 安全邊界與防護要求 (`backend/security.py`)

**Agent 必須嚴格實作以下防護，並通過單元測試：**

1. **Anti-SSRF 防護**：
   * 僅允許 `http` 與 `https` scheme，禁止 `file://`, `gopher://`, `ftp://` 等協定。
   * 掃描前必須先透過 `socket.getaddrinfo` 解析目標 IP。
   * 使用 Python 內建 `ipaddress` 模組擋掉所有非公開路由位址：`is_private`, `is_loopback`, `is_link_local`, `is_multicast`, `is_reserved`（完整涵蓋 `127.0.0.0/8`, `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, `169.254.0.0/16`, `::1`）。
2. **強制所有權驗證閘門 (Hard Gate)**：
   * 任何 `profile="risk"`（包含連接埠盤點與敏感路徑檢查）的掃描，**必須強制驗證 `target.is_verified == True`**，否則回傳 `403 Forbidden`。
3. **逾時與資源限制**：
   * 每個 HTTP 請求強制設定 `timeout=10.0` 秒、回應大小上限 `2MB`。
   * `SqliteHuey` Worker 單一任務執行上限 `120` 秒，並限制同時最大並發數為 `2`。
4. **誤報抑制與狀態繼承**：
   * 當新任務完成時，針對同一個 `target_id` 比對 `fingerprint`：
     * 若上一次為 `ignored`，本次維持 `ignored`。
     * 若上一次為 `open` 且本次未再出現，自動標記差異為 `resolved`。
     * 若本次出現全新 `high` / `critical` 且未被忽略，觸發 Telegram 通知（若有設定 `TELEGRAM_BOT_TOKEN` 與 `TELEGRAM_CHAT_ID`）。
5. **評分演算法**：
   * 滿分 100 分：每個 `critical` 扣 25 分、`high` 扣 15 分、`medium` 扣 8 分、`low` 扣 3 分（最低 0 分）。
   * 等級對應：`90-100: A+`, `80-89: A`, `70-79: B`, `55-69: C`, `40-54: D`, `<40: F`。

---

## 6. 主機淪陷風險評估層 (Phase 5 擴充規格)

> **核心邏輯**：不執行破壞性攻擊，而是透過「暴露服務盤點 → 版本與 CVE 關聯 → 敏感檔案檢查」，交叉評估主機是否存在 **RCE（遠端程式碼執行）**、**權限繞過** 或 **憑證外洩** 的風險。

### 6.1 新增三個 Scanner Adapter (`backend/scanners/`)

1. **`service_exposure.py`（高風險服務暴露盤點）**
   * 使用標準 Python `socket` 連線測試，檢查目標主機是否意外對外開放管理介面或資料庫連接埠：
     * 遠端管理：`22` (SSH), `3389` (RDP), `2375` (未加密 Docker API)
     * 資料庫與快取：`3306` (MySQL), `5432` (PostgreSQL), `6379` (Redis), `27017` (MongoDB)
     * 檔案共享：`445` (SMB)
   * 若偵測到開放，直接記錄 `high` 或 `critical` 級別的 Finding，並提醒設定防火牆白名單或 VPN。
2. **`cve_correlator.py`（元件版本與已知高危漏洞關聯）**
   * 接收 `header_audit`、`asset_audit` 與 `service_exposure` 抓取到的軟體名稱與版本號。
   * 查詢公開漏洞資料庫 API（如 **NVD API** 或 **OSV API**），並比對 **CISA KEV（已知被積極利用漏洞清單）**。
   * 僅標記影響等級為 `High` / `Critical` 且屬於 `RCE`、`Authentication Bypass` 或 `Arbitrary File Upload` 類型的已知 CVE，標註 `possible_host_compromise: true`。
3. **`config_exposure.py`（致命設定與憑證外洩檢查）**
   * 針對目標執行限速的 HTTP `HEAD` / 唯讀 `GET`（**禁止讀取並儲存敏感完整內容**，僅確認 HTTP 狀態碼與特徵字串）：
     * 常見設定檔與原始碼殘留：`/.env`, `/.git/HEAD`, `/wp-config.php.bak`, `/backup.sql`
     * 框架除錯與監控端點：`/actuator/env`, `/debug`, `/phpinfo.php`
   * 只要這類端點可被公開存取（`200 OK` 且符合特徵），即判定為 **極高淪陷風險**。

### 6.2 `compromise_risk` 判定規則

* **`critical`**：命中 CISA KEV 漏洞、暴露未加密管理/資料庫介面、或 `.env`/`.git` 等憑證檔可公開存取。
* **`high`**：對應到 CVSS ≥ 7.5 且具備 RCE / 權限繞過特性的已知 CVE。
* **`medium`**：暴露過時元件版本或非必要連接埠，但暫無直接對應的高危漏洞。
* **`low`**：未發現上述高危暴露面。

---

## 7. Windows 專屬啟動腳本規格 (`scripts/run_local.bat`)

請 Agent 產生以下內容的啟動腳本，使用多執行緒模式避免 Windows multiprocessing 問題：

```bat
@echo off
title WebSec Guard Launcher
cd /d "%~dp0\.."

echo Starting FastAPI Server...
start "WebSec-API" cmd /k "uvicorn backend.main:app --host 127.0.0.1 --port 8000"

echo Starting SqliteHuey Worker (Thread Mode)...
start "WebSec-Worker" cmd /k "huey_consumer.exe backend.worker.huey -k thread -w 2"

echo All services launched.
```

---

## 8. Agent 分階段執行計畫

* **Phase 1**：建立 `requirements.txt`、`.env.example`、`config.py`、`database.py`、`models.py`、`schemas.py`（SQLite WAL 模式自動建表）。
* **Phase 2**：實作 `security.py`、`scanners/` 四大基礎被動稽核模組，並通過 `pytest tests/`。
* **Phase 3**：實作 `worker.py`（使用 `SqliteHuey`）、`main.py` 與 `scripts/run_local.bat`。
* **Phase 4**：實作 `docs/index.html`（GitHub Pages 深色資安 Dashboard，支援 `localStorage` 存 API URL/Key、輪詢進度、Chart.js 評分圖、一鍵忽略誤報、歷史 Diff 檢視）。
* **Phase 5**：實作 `service_exposure.py`、`cve_correlator.py`、`config_exposure.py`，在 `main.py` 加上 `is_verified` 強制閘門，並在 `docs/index.html` 新增 **「主機淪陷風險（Host Compromise Risk）」** 狀態燈號與 CVE 建議清單。