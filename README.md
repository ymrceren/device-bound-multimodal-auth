#  NexusAuth: Zero-Trust, Device-Bound Biometric 2FA E-Commerce Architecture

An enterprise-grade, end-to-end security architecture developed for modern e-commerce ecosystems. This project addresses vulnerabilities inherent in conventional 2FA systems (such as SMS interception, SIM swapping, and credential phishing) by introducing an **Application-Layer Cryptographic Handshake**, **Hardware Device Binding**, **Local Biometrics**, and **Modern Key Derivation Functions (Argon2id)**.

---

##  Table of Contents
- [Executive Overview](#-executive-overview)
- [Key Innovations & Threat Modeling](#-key-innovations--threat-modeling)
- [Cryptographic Primitives & Algorithms](#-cryptographic-primitives--algorithms)
- [End-to-End Authentication Lifecycle](#-end-to-end-authentication-lifecycle)
- [System Architecture](#-system-architecture)
- [Database Schema & Security Primitives](#-database-schema--security-primitives)
- [Installation & Local Deployment](#-installation--local-deployment)
- [Security Auditing & Incident Response](#-security-auditing--incident-response)

---

##  Executive Overview

Traditional Two-Factor Authentication (SMS OTP, basic TOTP apps) often leaves endpoints vulnerable to:
1. **Man-in-the-Middle (MitM) & Reverse Proxies:** Attackers relaying one-time codes in real time.
2. **Session Hijacking / Replay Attacks:** Sniffed payloads replayed against authentication servers.
3. **Stolen Credentials on Unauthorized Hardware:** Passwords compromised via breaches being leveraged across untrusted devices.

**NexusAuth** mitigates these risks via a decoupled, multi-tier trust model:
- **Separation of Secrets:** Dual-password architecture separating the Web Master Credential from the Mobile 2FA Signature.
- **Hardware Enclave Binding:** The user's account is cryptographically tied to a physical mobile device hardware identifier (`deviceId`).
- **Zero-Knowledge Web-to-Mobile Pipe:** Sensitive approval payloads are encrypted directly on the mobile client using backend RSA Public Keys before transmission.

---

##  Key Innovations & Threat Modeling

| Threat Vector | Conventional Weakness | NexusAuth Mitigation |
| :--- | :--- | :--- |
| **Credential Stuffing** | Reused passwords expose user accounts globally. | Independent **Argon2id** hashes for Web and Mobile access, reinforced with unique 16-byte cryptographic salts and a private server pepper. |
| **Session & QR Replay** | Static or long-lived QR tokens can be intercepted and reused. | Dynamic **CSPRNG 256-bit Challenge Tokens** with a strict 3-minute Time-To-Live (TTL), stored as **SHA-256 digests** and atomically invalidated (`is_used = TRUE`) upon first verification. |
| **Unauthorized Device Approvals** | Compromised credentials allow approval from any smartphone running the app. | **Hardware Device Binding**: The backend validates `deviceId` inside the decrypted payload against `registered_device_id`. Approvals from alien hardware are immediately rejected and logged. |
| **Network Sniffing / TLS Termination Risks** | Plaintext credentials traverse intermediate proxies or load balancers. | **Application-Layer RSA-OAEP Encryption**: Payloads are encrypted end-to-end at the application layer, ensuring secrecy even across untrusted or intercepted networks. |
| **Brute-Force & Denial-of-Service** | Repeated attempts degrade server performance and compromise accounts. | Dual-layer defense: **Google reCAPTCHA v3/v2** on Step 1, coupled with **Stateful Exponential Lockout** (5 failed attempts trigger an automated 15-minute lock). |

---

##  Cryptographic Primitives & Algorithms

### 1. Argon2id (Hybrid Key Derivation)
- **Role:** Password Hashing & Key Derivation.
- **Why Argon2id:** Unlike bcrypt, PBKDF2, or Scrypt, Argon2id provides superior resistance against both GPU/ASIC side-channel attacks and trade-off attacks by combining data-independent memory access (Argon2i) with data-dependent memory access (Argon2d).
- **Parameters:**
  - Salt: Cryptographically secure pseudo-random numbers (16 bytes / 128-bit CSPRNG).
  - Pepper: Secret environment key appended at server runtime to prevent offline dictionary attacks if the database is leaked.

### 2. RSA-OAEP 2048-bit (Optimal Asymmetric Encryption Padding)
- **Role:** Secure Payload Transport from Mobile to Backend.
- **Hash Function:** SHA-256 for MGF1 (Mask Generation Function).
- **Why OAEP:** PKCS#1 v1.5 padding is vulnerable to chosen-ciphertext attacks (e.g., Bleichenbacher's attack). OAEP introduces randomized all-or-nothing transforms, ensuring semantic security against active adversaries.

### 3. SHA-256 (Challenge Hashing & Integrity)
- **Role:** Storing and searching QR challenge tokens.
- **Design Decision:** The raw 256-bit challenge token is exposed only to the web client via QR code. The database stores strictly its SHA-256 digest (`challenge_token_hash`), preventing token exposure even in the event of unauthorized database read access.

---

##  End-to-End Authentication Lifecycle

1. **Step 1: Web Challenge Request**
   * The user enters their username, primary web password, and solves the reCAPTCHA on the React dashboard.
   * The backend verifies the web credential using **Argon2id**.
   * Upon success, the server generates a 32-byte CSPRNG challenge token, stores its **SHA-256** digest in the database (3-minute TTL), and returns the token along with the RSA-2048 public key.

2. **Step 2: QR Code Rendering & Mobile Optical Scan**
   * The React web client encodes the challenge token and public key into a dynamic QR code.
   * The user scans the QR code using the integrated camera scanner in the Flutter mobile application.

3. **Step 3: Local Biometric Authorization**
   * The mobile app prompts the user for local biometric authentication (Fingerprint / Face ID).
   * Network execution is strictly gated behind successful hardware biometric verification.

4. **Step 4: RSA-OAEP Payload Assembly & Dispatch**
   * The user inputs their secondary mobile password.
   * The mobile client bundles `{ mobilePassword, deviceId }` and encrypts it using **RSA-OAEP (SHA-256)** via the fetched public key.
   * The encrypted payload and challenge token are dispatched to `/login-step2`.

5. **Step 5: Backend Cryptographic & Device Verification**
   * The backend decrypts the payload with its private key.
   * **Device Binding Check:** The backend checks the incoming `deviceId` against `registered_device_id`. If unassigned, it pairs the device; if mismatched, the session is immediately aborted and audited.
   * **Mobile Credential Check:** The secondary password is authenticated against the user's mobile Argon2id hash.
   * The challenge token is marked as consumed (`is_used = TRUE`).

6. **Step 6: Web Session Handshake & JWT Grant**
   * The web client polls `/status/:token`.
   * Upon detecting verification, the backend permanently consumes the challenge record and issues a signed **JWT session token**.
   * The web client redirects the authenticated user to the protected dashboard.



   ---

##  System Architecture

* **Backend:** Node.js, Express.js, MySQL (`mysql2/promise`)
* **Web Frontend:** React, Tailwind CSS, HTML5 QR Generation, Axios
* **Mobile Client:** Flutter, Local Auth (Biometric Enclave), PointyCastle / Crypto
* **Security & Logging:** Node.js `crypto`, JWT (`jsonwebtoken`), Custom Audit Trails

---

##  Database Schema & Security Primitives

The architecture relies on relational isolation with fine-grained tracking:

### `users` Table
* `id`: Primary Key (INT).
* `username`, `email`: Unique identity anchors.
* `web_password_hash`, `web_password_salt`: Primary web credentials (Argon2id).
* `mobile_password_hash`, `mobile_password_salt`: Secondary 2FA mobile credentials (Argon2id).
* `registered_device_id`: Fixed hardware fingerprint assigned on first mobile pairing.
* `failed_login_attempts`: Brute-force failure counter.
* `lockout_until`: Dynamic timestamp blocking access upon threshold breach.

### `login_challenges` Table
* `id`: Primary Key.
* `user_id`: Foreign key linked to user entity.
* `challenge_token_hash`: SHA-256 digest of the CSPRNG token (prevents plaintext storage).
* `is_used`: Atomic boolean flag ensuring single-use validity.
* `expires_at`: Strict 3-minute TTL boundary.

### `audit_logs` Table
* `id`: Primary Key.
* `user_id`: Subject tracking identifier (nullable for anonymous attacks).
* `action`: Specific audit tag (`LOGIN_STEP1_SUCCESS`, `LOGIN_STEP2_BLOCKED`, etc.).
* `ip_address`: Source IPv4/IPv6 address.
* `user_agent`: Client signature string.
* `status`: Execution state (`SUCCESS` / `FAILED`).
* `details`: Contextual event telemetry.