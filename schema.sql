-- SmartStego Cloud MySQL Schema

CREATE TABLE IF NOT EXISTS users (
    id BIGINT AUTO_INCREMENT PRIMARY KEY,
    unique_uid VARCHAR(20) NOT NULL UNIQUE,
    username VARCHAR(50) NOT NULL UNIQUE,
    email VARCHAR(255) NOT NULL UNIQUE,
    password_hash VARCHAR(255) NOT NULL,
    display_name VARCHAR(100) NOT NULL,
    avatar_color VARCHAR(20) NOT NULL DEFAULT '#0f766e',
    bio VARCHAR(255) NOT NULL DEFAULT 'Using SmartStego Cloud',
    is_verified TINYINT(1) NOT NULL DEFAULT 0,
    is_online TINYINT(1) NOT NULL DEFAULT 0,
    last_seen DATETIME NULL,
    created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    INDEX idx_users_username (username),
    INDEX idx_users_uid (unique_uid)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS email_verifications (
    id BIGINT AUTO_INCREMENT PRIMARY KEY,
    user_id BIGINT NOT NULL,
    email VARCHAR(255) NOT NULL,
    purpose ENUM('register', 'reset_password', 'file_otp') NOT NULL,
    file_id BIGINT NULL,
    otp_hash VARCHAR(128) NOT NULL,
    token_hash VARCHAR(128) NULL,
    attempts INT NOT NULL DEFAULT 0,
    resend_count INT NOT NULL DEFAULT 0,
    last_sent_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    expires_at DATETIME NOT NULL,
    consumed_at DATETIME NULL,
    created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    INDEX idx_ev_user_purpose (user_id, purpose, file_id),
    INDEX idx_ev_token (token_hash),
    CONSTRAINT fk_ev_user FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS conversations (
    id BIGINT AUTO_INCREMENT PRIMARY KEY,
    type ENUM('private', 'group') NOT NULL,
    direct_key VARCHAR(64) NULL UNIQUE,
    created_by BIGINT NOT NULL,
    created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    INDEX idx_conv_updated (updated_at),
    CONSTRAINT fk_conv_creator FOREIGN KEY (created_by) REFERENCES users(id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS conversation_members (
    id BIGINT AUTO_INCREMENT PRIMARY KEY,
    conversation_id BIGINT NOT NULL,
    user_id BIGINT NOT NULL,
    joined_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    last_read_at DATETIME NULL,
    UNIQUE KEY uk_conv_member (conversation_id, user_id),
    INDEX idx_cm_user (user_id),
    CONSTRAINT fk_cm_conv FOREIGN KEY (conversation_id) REFERENCES conversations(id) ON DELETE CASCADE,
    CONSTRAINT fk_cm_user FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS `groups` (
    id BIGINT AUTO_INCREMENT PRIMARY KEY,
    conversation_id BIGINT NOT NULL UNIQUE,
    name VARCHAR(100) NOT NULL,
    description VARCHAR(255) NOT NULL DEFAULT '',
    avatar_filename VARCHAR(255) NULL,
    created_by BIGINT NOT NULL,
    created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    CONSTRAINT fk_grp_conv FOREIGN KEY (conversation_id) REFERENCES conversations(id) ON DELETE CASCADE,
    CONSTRAINT fk_grp_creator FOREIGN KEY (created_by) REFERENCES users(id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS group_members (
    id BIGINT AUTO_INCREMENT PRIMARY KEY,
    group_id BIGINT NOT NULL,
    user_id BIGINT NOT NULL,
    role ENUM('admin', 'member') NOT NULL DEFAULT 'member',
    added_by BIGINT NOT NULL,
    joined_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    UNIQUE KEY uk_grp_member (group_id, user_id),
    INDEX idx_gm_user (user_id),
    CONSTRAINT fk_gm_group FOREIGN KEY (group_id) REFERENCES `groups`(id) ON DELETE CASCADE,
    CONSTRAINT fk_gm_user FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE,
    CONSTRAINT fk_gm_added_by FOREIGN KEY (added_by) REFERENCES users(id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS shared_files (
    id BIGINT AUTO_INCREMENT PRIMARY KEY,
    file_ref VARCHAR(32) NOT NULL UNIQUE,
    sender_id BIGINT NOT NULL,
    conversation_id BIGINT NOT NULL,
    original_filename VARCHAR(255) NOT NULL,
    stored_filename VARCHAR(255) NOT NULL,
    mime_type VARCHAR(120) NOT NULL,
    file_size BIGINT NOT NULL,
    sha256_hash VARCHAR(64) NOT NULL,
    sharing_mode ENUM('confidential', 'normal') NOT NULL DEFAULT 'confidential',
    is_encrypted TINYINT(1) NOT NULL DEFAULT 1,
    encrypted_dek TEXT NULL,
    file_nonce VARCHAR(64) NULL,
    file_tag VARCHAR(64) NULL,
    requires_otp TINYINT(1) NOT NULL DEFAULT 1,
    watermark_enabled TINYINT(1) NOT NULL DEFAULT 1,
    allow_forwarding TINYINT(1) NOT NULL DEFAULT 0,
    available_from DATETIME NULL,
    expires_at DATETIME NULL,
    is_revoked TINYINT(1) NOT NULL DEFAULT 0,
    revoked_at DATETIME NULL,
    created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    INDEX idx_sf_sender (sender_id, created_at),
    INDEX idx_sf_conv (conversation_id, created_at),
    INDEX idx_sf_ref (file_ref),
    CONSTRAINT fk_sf_sender FOREIGN KEY (sender_id) REFERENCES users(id) ON DELETE CASCADE,
    CONSTRAINT fk_sf_conv FOREIGN KEY (conversation_id) REFERENCES conversations(id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS messages (
    id BIGINT AUTO_INCREMENT PRIMARY KEY,
    conversation_id BIGINT NOT NULL,
    sender_id BIGINT NOT NULL,
    message_type ENUM('text', 'file', 'system') NOT NULL DEFAULT 'text',
    sharing_mode ENUM('confidential', 'normal') NOT NULL DEFAULT 'confidential',
    content_plain TEXT NULL,
    content_encrypted LONGTEXT NULL,
    nonce VARCHAR(64) NULL,
    auth_tag VARCHAR(64) NULL,
    file_id BIGINT NULL,
    is_delivered TINYINT(1) NOT NULL DEFAULT 1,
    delivered_at DATETIME NULL,
    is_read TINYINT(1) NOT NULL DEFAULT 0,
    read_at DATETIME NULL,
    allow_forwarding TINYINT(1) NOT NULL DEFAULT 0,
    created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    INDEX idx_msg_conv_created (conversation_id, created_at),
    INDEX idx_msg_file (file_id),
    CONSTRAINT fk_msg_conv FOREIGN KEY (conversation_id) REFERENCES conversations(id) ON DELETE CASCADE,
    CONSTRAINT fk_msg_sender FOREIGN KEY (sender_id) REFERENCES users(id) ON DELETE CASCADE,
    CONSTRAINT fk_msg_file FOREIGN KEY (file_id) REFERENCES shared_files(id) ON DELETE SET NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS file_permissions (
    id BIGINT AUTO_INCREMENT PRIMARY KEY,
    file_id BIGINT NOT NULL,
    recipient_id BIGINT NOT NULL,
    can_view TINYINT(1) NOT NULL DEFAULT 1,
    can_download TINYINT(1) NOT NULL DEFAULT 1,
    otp_verified_until DATETIME NULL,
    granted_by BIGINT NOT NULL,
    created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    UNIQUE KEY uk_fp_file_recipient (file_id, recipient_id),
    INDEX idx_fp_recipient (recipient_id),
    CONSTRAINT fk_fp_file FOREIGN KEY (file_id) REFERENCES shared_files(id) ON DELETE CASCADE,
    CONSTRAINT fk_fp_recipient FOREIGN KEY (recipient_id) REFERENCES users(id) ON DELETE CASCADE,
    CONSTRAINT fk_fp_granted FOREIGN KEY (granted_by) REFERENCES users(id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS watermark_records (
    id BIGINT AUTO_INCREMENT PRIMARY KEY,
    watermark_ref VARCHAR(40) NOT NULL UNIQUE,
    file_id BIGINT NOT NULL,
    recipient_id BIGINT NOT NULL,
    recipient_username VARCHAR(50) NOT NULL,
    recipient_uid VARCHAR(20) NOT NULL,
    file_ref VARCHAR(32) NOT NULL,
    watermark_text VARCHAR(255) NOT NULL,
    output_filename VARCHAR(255) NULL,
    created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    INDEX idx_wm_file (file_id, recipient_id),
    CONSTRAINT fk_wm_file FOREIGN KEY (file_id) REFERENCES shared_files(id) ON DELETE CASCADE,
    CONSTRAINT fk_wm_recipient FOREIGN KEY (recipient_id) REFERENCES users(id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS file_access_logs (
    id BIGINT AUTO_INCREMENT PRIMARY KEY,
    file_id BIGINT NOT NULL,
    recipient_id BIGINT NOT NULL,
    event_type ENUM(
        'otp_sent',
        'otp_verified',
        'otp_failed',
        'opened',
        'downloaded',
        'denied',
        'expired_blocked',
        'revoked_blocked',
        'scheduled_blocked',
        'forward_blocked',
        'session_closed'
    ) NOT NULL,
    access_status ENUM('granted', 'denied', 'pending') NOT NULL,
    open_count INT NOT NULL DEFAULT 0,
    session_start DATETIME NULL,
    session_end DATETIME NULL,
    watermark_ref VARCHAR(40) NULL,
    gps_lat DECIMAL(10, 7) NULL,
    gps_lng DECIMAL(10, 7) NULL,
    gps_accuracy FLOAT NULL,
    location_consent ENUM('granted', 'denied', 'not_asked') NOT NULL DEFAULT 'not_asked',
    ip_address VARCHAR(64) NULL,
    approx_ip_location VARCHAR(150) NULL,
    user_agent VARCHAR(255) NULL,
    details VARCHAR(500) NULL,
    created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    INDEX idx_fal_file (file_id, created_at),
    INDEX idx_fal_recipient (recipient_id, created_at),
    INDEX idx_fal_event (event_type, access_status),
    CONSTRAINT fk_fal_file FOREIGN KEY (file_id) REFERENCES shared_files(id) ON DELETE CASCADE,
    CONSTRAINT fk_fal_recipient FOREIGN KEY (recipient_id) REFERENCES users(id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS security_alerts (
    id BIGINT AUTO_INCREMENT PRIMARY KEY,
    user_id BIGINT NOT NULL,
    actor_id BIGINT NULL,
    file_id BIGINT NULL,
    alert_type VARCHAR(60) NOT NULL,
    severity ENUM('info', 'warning', 'critical') NOT NULL DEFAULT 'info',
    title VARCHAR(160) NOT NULL,
    message TEXT NOT NULL,
    is_resolved TINYINT(1) NOT NULL DEFAULT 0,
    created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    INDEX idx_sa_user (user_id, created_at),
    INDEX idx_sa_file (file_id),
    CONSTRAINT fk_sa_user FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE,
    CONSTRAINT fk_sa_actor FOREIGN KEY (actor_id) REFERENCES users(id) ON DELETE SET NULL,
    CONSTRAINT fk_sa_file FOREIGN KEY (file_id) REFERENCES shared_files(id) ON DELETE SET NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS steganography_records (
    id BIGINT AUTO_INCREMENT PRIMARY KEY,
    user_id BIGINT NOT NULL,
    operation ENUM('hide', 'extract') NOT NULL,
    cover_filename VARCHAR(255) NULL,
    stego_filename VARCHAR(255) NULL,
    payload_type ENUM('text', 'file', 'text_and_file') NOT NULL DEFAULT 'text',
    attached_filename VARCHAR(255) NULL,
    encryption_alg VARCHAR(40) NOT NULL DEFAULT 'AES-256-GCM+PBKDF2',
    payload_bytes INT NOT NULL DEFAULT 0,
    capacity_bytes INT NOT NULL DEFAULT 0,
    status ENUM('success', 'failed') NOT NULL,
    error_message VARCHAR(500) NULL,
    created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    INDEX idx_sr_user (user_id, created_at),
    CONSTRAINT fk_sr_user FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
