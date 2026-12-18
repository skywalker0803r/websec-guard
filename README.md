# WebSec Guard

WebSec Guard 是依《Windows 原生完整版開發藍圖》建立的防禦導向網站安全體檢與主機風險追蹤平台。

後端使用 FastAPI、SQLite、SqliteHuey 與被動式掃描模組；前端為可部署至 GitHub Pages 的靜態 Dashboard。

> 僅掃描您擁有或已取得明確授權的網站。包含連接埠盤點、敏感路徑檢查及其他風險掃描的功能，不得用於未授權測試。

## Windows 一鍵啟動

在 Windows 10/11 上：

1. 下載或 clone 此 repository。
2. 在 repository 根目錄雙擊 `start.bat`。
3. 等待啟動器開啟 API、Worker、Dashboard 與瀏覽器。

啟動器會嘗試：

- 依序尋找 `py -3.12`、`py -3.13`、`py -3.11`、`py -3.14`，最後才使用 `python`；每個候選版本都會實際執行並檢查輸出，不只看結束代碼（新版 Python 安裝管理員的 `py` 在找不到版本時仍可能回傳成功）。缺少時嘗試透過 `winget` 安裝 Python 3.12。
- 若 `.venv` 不完整（缺少 `python.exe`），自動刪除後重建。
- 建立 `.venv`，並確認其中的 Python 可執行。
- 安裝 `requirements.txt`。
- 若 `.env` 不存在，複製 `.env.example` 為 `.env`。
- 若 `.env` 的 API 金鑰為空白或仍為範例值，自動產生隨機金鑰並寫入 `.env`。
- 依 Dashboard 埠號同步 `.env` 的 `CORS_ORIGINS`。
- 為 Dashboard 建立不會提交至 Git 的 `docs/runtime-config.js`，讓本機前端使用相同 API 金鑰。
- 啟動 API、SqliteHuey Thread Worker 與 Dashboard 靜態伺服器。
- 開啟 `http://127.0.0.1:8090/`。

服務位址：

- Dashboard：`http://127.0.0.1:8090/`
- API：`http://127.0.0.1:8000`
- API 文件：`http://127.0.0.1:8000/docs`

首次啟動或重新安裝相依套件時可能需要數分鐘。關閉由啟動器開出的三個服務視窗即可停止服務。

Dashboard 預設使用 `8090` 埠。若該埠已被佔用，修改 `scripts\run_local.bat` 開頭的 `set "DASH_PORT=8090"` 後重新執行 `start.bat`；啟動器會自動更新 `.env` 的 `CORS_ORIGINS`。

完全自動啟動仍可能受以下因素影響：

- 沒有網際網路或無法使用 pip／winget。
- Windows 未允許執行腳本、建立虛擬環境或安裝套件。
- 防毒軟體、公司政策或系統權限阻擋。
- `8000` 或 Dashboard 埠號（預設 `8090`）已被其他程式佔用。

若出現上述問題，啟動視窗會顯示錯誤訊息，可依訊息進行手動處理。

若錯誤為「No runtime installed that matches 3.11」，表示 `py` 啟動器已存在，但沒有安裝對應的 Python runtime。目前的啟動器會自動改用其他已安裝的 3.11+ 版本（優先 3.12）；若仍失敗，可先用 `py -0p` 檢查已安裝版本，或執行：

```bat
winget install --id Python.Python.3.12 -e --source winget
py -0p
```

安裝後完全關閉再重新開啟終端機／檔案總管視窗，確認 `py -3.12 --version` 可執行後再雙擊 `start.bat`。啟動器也支援偵測其他可用的 Python 3.11+ runtime。

若已經 clone 過此 repository，可更新啟動器修正：

```bat
git pull
```

若修改仍未出現，確認目前目錄是 repository 根目錄；必要時重新 clone。

## 設定

Windows 一鍵啟動器會在首次啟動時自動產生隨機 API 金鑰。若 `.env` 中的 `API_KEY` 是空白或仍為 `change-this-api-key`，啟動器會使用高強度隨機值取代它，並產生 Dashboard 的執行期設定。已設定的自訂金鑰會保留。

也可以自行設定：

```env
API_KEY=請改成自己的強金鑰
DATABASE_URL=sqlite:///./websec.db
HUEY_DB_PATH=./huey_queue.db
TELEGRAM_BOT_TOKEN=
TELEGRAM_CHAT_ID=
CORS_ORIGINS=http://127.0.0.1:8090,http://localhost:8090
```

Dashboard 的 API URL 與 API Key 儲存在瀏覽器 `localStorage`。Windows 啟動器會透過 `docs/runtime-config.js` 提供與 `.env` 相同的金鑰；此執行期檔案不會提交至 Git。修改 `.env` 的自訂金鑰後需重新執行啟動器。

若您直接以手動方式啟動且未執行啟動器，請確定已設定有效的 `API_KEY`，且 Dashboard 能取得對應金鑰。手動提供 `runtime-config.js` 時，可使用：

```javascript
window.WEBSEC_GUARD_CONFIG = {
  apiUrl: "http://127.0.0.1:8000",
  apiKey: "與 .env 相同的 API_KEY"
};
```

`risk` 掃描包含需驗證所有權的高風隱功能；目標未通過 DNS TXT 所有權驗證時會回傳 `403 Forbidden`。

## 手動啟動

```bat
py -3.12 -m venv .venv
.venv\Scripts\activate
python -m pip install --upgrade pip
python -m pip install -r requirements.txt
copy .env.example .env
```

然後開啟三個終端機：

```bat
.venv\Scripts\activate
python -m uvicorn backend.main:app --host 127.0.0.1 --port 8000
```

```bat
.venv\Scripts\activate
.venv\Scripts\huey_consumer.exe backend.worker.huey -k thread -w 2
```

```bat
.venv\Scripts\activate
python -m http.server 8090 --directory docs
```

也可在 repository 根目錄執行 `scripts\run_local.bat`。

## Linux／開發環境啟動

```sh
python -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
cp .env.example .env
python -m uvicorn backend.main:app --host 127.0.0.1 --port 8000
```

另一個終端機啟動 Worker：

```sh
source .venv/bin/activate
huey_consumer.py backend.worker.huey -k thread -w 2
```

第三個終端機提供 Dashboard：

```sh
python -m http.server 8090 --directory docs
```

## 測試

```sh
python -m pytest -q
```

目前的測試主要涵蓋 Anti-SSRF、URL 正規化及 Finding fingerprint 一致性；實際公開網站掃描、Windows 啟動流程、Telegram 通知及外部漏洞資料庫應另外在目標環境驗證。

## 專案結構

- `backend/`：FastAPI、資料庫、安全控制、Worker 與掃描器。
- `docs/`：靜態 Dashboard。
- `tests/`：pytest 測試。
- `scripts/run_local.bat`：Windows 啟動程序。
- `start.bat`：Repository 根目錄的一鍵啟動入口。
- `DEVELOPMENT_BLUEPRINT.md`：原始開發藍圖。
