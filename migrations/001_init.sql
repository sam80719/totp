-- 會員帳號
CREATE TABLE IF NOT EXISTS users (
    id               BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    username         VARCHAR(64)  NOT NULL,
    password_hash    VARCHAR(255) NOT NULL,
    totp_secret_enc  VARBINARY(255) NULL,          -- AES-256-GCM 加密後的 TOTP secret
    totp_enabled     TINYINT(1)   NOT NULL DEFAULT 0,
    totp_last_step   BIGINT       NOT NULL DEFAULT 0, -- 最後一次成功使用的 time-step，防止重放
    failed_logins    INT          NOT NULL DEFAULT 0,
    locked_until     DATETIME     NULL,
    created_at       DATETIME     NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at       DATETIME     NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    UNIQUE KEY uk_users_username (username)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

-- 備用救援碼（只存 SHA-256）
CREATE TABLE IF NOT EXISTS recovery_codes (
    id         BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    user_id    BIGINT UNSIGNED NOT NULL,
    code_hash  CHAR(64) NOT NULL,
    used_at    DATETIME NULL,
    KEY idx_recovery_user (user_id),
    CONSTRAINT fk_recovery_user FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

-- Server-side session（id 存 token 的 SHA-256，資料庫外洩也無法直接盜用）
CREATE TABLE IF NOT EXISTS sessions (
    id                  CHAR(64) PRIMARY KEY,
    user_id             BIGINT UNSIGNED NULL,
    state               VARCHAR(16) NOT NULL,      -- anon / mfa_pending / authenticated
    csrf_token          CHAR(64) NOT NULL,
    mfa_attempts        INT NOT NULL DEFAULT 0,
    pending_secret_enc  VARBINARY(255) NULL,       -- 綁定 TOTP 期間暫存的 secret
    expires_at          DATETIME NOT NULL,
    created_at          DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    KEY idx_sessions_expires (expires_at),
    KEY idx_sessions_user (user_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

-- 圖形驗證碼（存在 DB，多台 app 也能共用）
CREATE TABLE IF NOT EXISTS captchas (
    id          VARCHAR(32) PRIMARY KEY,
    digits      VARBINARY(16) NOT NULL,
    expires_at  DATETIME NOT NULL,
    KEY idx_captchas_expires (expires_at)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

-- 登入稽核紀錄
CREATE TABLE IF NOT EXISTS login_audit (
    id          BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    user_id     BIGINT UNSIGNED NULL,
    username    VARCHAR(64) NOT NULL,
    ip          VARCHAR(64) NOT NULL,
    event       VARCHAR(32) NOT NULL,
    created_at  DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    KEY idx_audit_user (user_id),
    KEY idx_audit_created (created_at)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
