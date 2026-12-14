# SmartStego Cloud

An Intelligent Secure File Sharing and Steganography System with Real-Time Access Monitoring.

## Features Implemented
- **WhatsApp-Inspired Responsive Dashboard**: Navy-blue, teal, and emerald-green 3-column workspace (Left Sidebar, Main Chat Area, Right Security Inspector Panel).
- **Authentication & Verification**: Registration with unique `SS-XXXXXXXX` user IDs, scrypt/PBKDF2 password hashing, email OTP verification, login/logout, password reset via email OTP, and verified-account gating on all protected routes.
- **User Discovery & Messaging**: Search verified users by `@username` or `SS-` ID without exposing private emails; real-time private chats and group chats (admin add/remove members, group profile images) via Flask-SocketIO; delivery & read receipts.
- **Confidential Sharing (Default) vs Normal Sharing**:
  - Confidential mode encrypts messages and files with **AES-256-GCM** (per-file 256-bit DEKs wrapped by `APP_MASTER_KEY`), disables in-app forwarding, logs blocked forwarding attempts, and enforces backend recipient authorization.
- **Image Steganography Studio**: Lossless PNG/BMP/TIFF RGB LSB embedding with zlib compression + PBKDF2-HMAC-SHA256 + AES-256-GCM payload encryption for secret text and/or attached files, capacity checking, cover preservation, and extraction history.
- **Dynamic Recipient Watermarking**: Semi-transparent diagonal and footer stamps on PDFs (`PyMuPDF`) and images (`Pillow`) containing `CONFIDENTIAL`, recipient username, `SS-` ID, file reference, watermark reference, and timestamp.
- **Email OTP Unlock & Consented Location Monitoring**: Receivers verify single-use rate-limited email OTPs before opening confidential files, with explicit browser GPS permission consent (or `Location Unavailable` if declined, kept separate from approximate IP info).
- **Expiry, Scheduled Release & Revocation**: Backend-enforced `available_from`, `expires_at`, and instant sender revocation.
- **Security Centre**: Live Socket.IO dashboard with KPI cards, 7-day activity chart, file status filters (`Opened`, `Pending`, `Denied`, `Expired`, `Revoked`), access event table, and security alerts.

## Project Structure
- `app.py` — Flask + Flask-SocketIO app factory & entry point
- `config.py` — Environment and security configuration
- `db.py` — MySQL connection pool & query helpers + `init_db()`
- `schema.sql` — MySQL schema (13 tables with foreign keys & indexes)
- `sockets.py` — Authenticated Socket.IO handlers
- `services/`
  - `crypto_service.py` — AES-256-GCM, DEK wrapping, PBKDF2, HMAC OTP hashing
  - `email_service.py` — SMTP TLS/SSL OTP delivery via environment variables
  - `stego_service.py` — LSB + AES-256-GCM image steganography
  - `watermark_service.py` — Dynamic PDF & image watermarking
  - `access_control.py` — Policy enforcement, access logs, security alerts
- `routes/`
  - `auth.py`, `users.py`, `chat.py`, `files.py`, `stego.py`, `security.py`
- `templates/index.html`, `static/css/style.css`, `static/js/app.js`
- `tests/test_services.py`, `tests/test_api_e2e.py`

## Setup & Running
1. Copy `.env.example` to `.env` and configure MySQL and SMTP credentials:
   ```powershell
   Copy-Item .env.example .env
   ```
2. Set MySQL credentials in `.env`:
   - `MYSQL_HOST=127.0.0.1`
   - `MYSQL_PORT=3306`
   - `MYSQL_USER=root`
   - `MYSQL_PASSWORD=your_mysql_password`
   - `MYSQL_DATABASE=smartstego_cloud`
3. Configure Email SMTP credentials via environment variables in `.env`:
   - `SMTP_HOST=smtp.gmail.com`
   - `SMTP_PORT=587`
   - `SMTP_USER=your_email@gmail.com`
   - `SMTP_PASSWORD=your_16_char_app_password`
   - `SMTP_FROM=SmartStego Cloud <your_email@gmail.com>`
   - `SMTP_USE_TLS=true`
   *(For offline/local classroom demos without an SMTP server, you may temporarily set `ALLOW_DEV_OTP_FALLBACK=true` so OTP codes appear in the server console and UI fallback box.)*
4. Run tests:
   ```powershell
   .\.venv\Scripts\python.exe -m pytest -v
   ```
5. Start the application:
   ```powershell
   .\.venv\Scripts\python.exe app.py
   ```
   Open `http://127.0.0.1:5000` in your browser.
