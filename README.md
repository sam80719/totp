# 會員登入系統：Captcha + 帳號密碼 + TOTP 雙因子驗證

Go 1.24 撰寫的會員登入系統，資料庫使用 MySQL 8.4，以 docker-compose 啟動。

## 快速開始

```bash
# 1. 建立 .env 並產生隨機 ENC_KEY（只需做一次，macOS 指令）
cp .env.example .env && sed -i '' "s|^ENC_KEY=.*|ENC_KEY=$(openssl rand -base64 32)|" .env

# 2. 啟動
docker compose up -d --build

# 3. 開瀏覽器
open http://localhost:8080
```

流程：註冊 → 登入（captcha + 帳密）→ 首次登入掃 QR code 綁定 Authenticator App → 保存救援碼 → 會員中心。
之後每次登入：captcha + 帳密 → 輸入 App 上的 6 位數驗證碼 → 會員中心。

本機開發（不用 Docker 跑 app）：

```bash
docker compose up -d mysql
go mod tidy          # 第一次會產生 go.sum
export DB_DSN='app:apppass@tcp(127.0.0.1:3307)/memberdb?parseTime=true&loc=UTC&charset=utf8mb4'
export ENC_KEY=$(grep ENC_KEY .env | cut -d= -f2-)
go run ./cmd/server
go test ./...        # 單元測試 + 完整登入流程測試（不需資料庫）
```

## 登入流程

```
            ┌───────────────────────────── anon session（只帶 CSRF token）
            ▼
POST /login ─ 1. CSRF 檢查
            ─ 2. 圖形驗證碼（一次性，錯誤就停止，不會去查帳密）
            ─ 3. 帳號密碼（bcrypt；帳號不存在也跑一次 bcrypt，防帳號列舉）
            │     └ 連續錯 5 次 → 鎖 15 分鐘
            ▼  通過 → 換新 session id，狀態 = mfa_pending（5 分鐘內有效）
   ┌────────┴─────────┐
   │ 尚未綁定          │ 已綁定
   ▼                  ▼
/mfa/setup         /mfa/verify
掃 QR、輸入驗證碼    輸入 6 位數 TOTP 或救援碼
   │ 產生 8 組救援碼     │ 錯 5 次 → 作廢 session，從頭來
   └────────┬─────────┘
            ▼  通過 → 再換一次 session id，狀態 = authenticated（8 小時）
       /dashboard
```

## 安全設計

| 項目 | 做法 |
|---|---|
| Captcha | `dchest/captcha` 6 位數字圖形驗證碼，存在 MySQL（多台 app 可共用），5 分鐘過期、驗證一次即作廢 |
| 密碼 | bcrypt cost 12，長度 8–72 |
| TOTP | RFC 6238（SHA1 / 6 位 / 30 秒，相容 Google / Microsoft Authenticator、1Password），用標準函式庫實作並通過 RFC 測試向量 |
| 時鐘誤差 | 容許 ±1 個時間窗（±30 秒） |
| 防重放 | 記錄最後使用的 time-step，用 `UPDATE … WHERE totp_last_step < ?` 原子更新，同一組碼併發送出也只有一個成功 |
| Secret 保存 | AES-256-GCM 加密後存 DB，金鑰在 `ENC_KEY` 環境變數 |
| 救援碼 | 8 組，只存 SHA-256，每組限用一次，只在綁定時顯示一次 |
| Session | Server-side，DB 只存 token 的 SHA-256；HttpOnly + SameSite=Lax；每次狀態提升都換新 id（防 session fixation） |
| 繞過防護 | 已綁定者不能再進 `/mfa/setup`；`mfa_pending` 狀態不能進會員頁 |
| 暴力破解 | 每 IP 每分鐘 10 次敏感 POST、帳號鎖定、MFA 錯誤次數上限 |
| CSRF | 每個 session 一組 token，所有 POST 都檢查 |
| Headers | CSP、X-Frame-Options、nosniff、no-referrer |
| 稽核 | `login_audit` 表記錄 captcha 失敗、密碼錯誤、鎖定、MFA 成功／失敗等事件 |

## 專案結構

```
cmd/server/main.go          進入點、graceful shutdown
internal/config             環境變數設定
internal/db                 MySQL 連線（等待 DB 就緒）、自動 migration
internal/store              Repository 介面、MySQL 實作、記憶體實作（測試用）
internal/security           bcrypt、AES-GCM、救援碼、亂數
internal/mfa                TOTP 產生 / 驗證 / QR code
internal/web                路由、handler、session、CSRF、rate limit、HTML 樣板
migrations/001_init.sql     資料表（app 啟動時自動套用，可重複執行）
```

## 環境變數

| 變數 | 說明 | 預設 |
|---|---|---|
| `DB_DSN` | MySQL DSN，需含 `parseTime=true&loc=UTC` | 必填 |
| `ENC_KEY` | 32 bytes 的 base64，用來加密 TOTP secret。**遺失或更換後所有人都要重新綁定** | 必填 |
| `TOTP_ISSUER` | App 中顯示的服務名稱 | `MemberDemo` |
| `COOKIE_SECURE` | 走 HTTPS 時設為 `true` | `false` |
| `LISTEN_ADDR` | 監聽位址 | `:8080` |

## 上線前建議

- 放在 HTTPS 反向代理後並設 `COOKIE_SECURE=true`。目前 rate limit 以連線來源 IP 計算，若前面有 proxy，需改成讀取可信任的 `X-Forwarded-For`。
- rate limiter 存在記憶體；多台 app 時建議改用 Redis。
- 視需求加上：救援碼重新產生、解除綁定（需重新驗證）、忘記密碼、語音 captcha 或改用 reCAPTCHA / Turnstile。
