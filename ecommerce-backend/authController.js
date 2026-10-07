const crypto = require('crypto');
const fs = require('fs');
const path = require('path');
const jwt = require('jsonwebtoken');
const pool = require('./db');
const { generateSalt, hashPassword, verifyPassword } = require('./security');

const keysDir = path.join(__dirname, 'keys');
const privateKeyPath = path.join(keysDir, 'private.pem');
const publicKeyPath = path.join(keysDir, 'public.pem');

// YARDIMCI: Güvenlik Logu Kaydetme
async function recordAuditLog(userId, action, ip, userAgent, status, details = null) {
    try {
        await pool.query(
            `INSERT INTO audit_logs (user_id, action, ip_address, user_agent, status, details) 
             VALUES (?, ?, ?, ?, ?, ?)`,
            [userId, action, ip, userAgent, status, details]
        );
    } catch (err) {
        console.error('Audit Log Hatası:', err);
    }
}

// 1. KULLANICI KAYDI (REGISTER)
async function register(req, res) {
    const ip = req.ip || req.connection.remoteAddress;
    const userAgent = req.headers['user-agent'] || 'Unknown';

    try {
        const { username, email, webPassword, mobilePassword } = req.body;

        if (!username || !email || !webPassword || !mobilePassword) {
            return res.status(400).json({ error: 'Tüm alanlar zorunludur.' });
        }

        const [existing] = await pool.query(
            'SELECT id FROM users WHERE username = ? OR email = ?',
            [username, email]
        );
        if (existing.length > 0) {
            await recordAuditLog(null, 'REGISTER_ATTEMPT', ip, userAgent, 'FAILED', 'Kullanıcı adı veya e-posta mükerrer');
            return res.status(400).json({ error: 'Kullanıcı adı veya e-posta zaten kullanımda.' });
        }

        const webSalt = generateSalt();
        const mobileSalt = generateSalt();

        const webHash = await hashPassword(webPassword, webSalt);
        const mobileHash = await hashPassword(mobilePassword, mobileSalt);

        const [result] = await pool.query(
            `INSERT INTO users 
            (username, email, web_password_hash, web_password_salt, mobile_password_hash, mobile_password_salt) 
            VALUES (?, ?, ?, ?, ?, ?)`,
            [username, email, webHash, webSalt, mobileHash, mobileSalt]
        );

        await recordAuditLog(result.insertId, 'REGISTER_SUCCESS', ip, userAgent, 'SUCCESS', 'Kullanıcı oluşturuldu');

        return res.status(201).json({ message: 'Kullanıcı başarıyla kaydedildi.' });
    } catch (error) {
        console.error('Kayıt Hatası:', error);
        return res.status(500).json({ error: 'Sunucu hatası oluştu.' });
    }
}

// 2. ADIM 1: WEB GİRİŞİ + QR TOKEN OLUŞTURMA
// loginStep1 fonksiyonunun en başını şu şekilde güncelleyin:
async function loginStep1(req, res) {
    const ip = req.ip || req.connection.remoteAddress;
    const userAgent = req.headers['user-agent'] || 'Unknown';

    try {
        // React'tan "webPassword" veya "password" gelse de yakala:
        const username = req.body.username;
        const password = req.body.webPassword || req.body.password;

        if (!username || !password) {
            return res.status(400).json({ error: 'Kullanıcı adı ve şifre zorunludur.' });
        }
        const [users] = await pool.query('SELECT * FROM users WHERE username = ?', [username]);
        if (users.length === 0) {
            await recordAuditLog(null, 'LOGIN_STEP1_FAILED', ip, userAgent, 'FAILED', 'Kullanıcı bulunamadı');
            return res.status(401).json({ error: 'Kullanıcı adı veya şifre hatalı.' });
        }

        const user = users[0];

        // Hesap Kilit Kontrolü
        if (user.lockout_until && new Date(user.lockout_until) > new Date()) {
            const remainingMinutes = Math.ceil((new Date(user.lockout_until) - new Date()) / 60000);
            return res.status(429).json({
                error: `Hesap kilitlidir. Kalan süre: ${remainingMinutes} dakika.`
            });
        }

        // Web Şifresi Doğrulama (Argon2id)
        const isWebValid = await verifyPassword(
            user.web_password_hash,
            password,
            user.web_password_salt
        );

        if (!isWebValid) {
            const attempts = (user.failed_login_attempts || 0) + 1;
            let lockoutTime = null;
            if (attempts >= 5) {
                lockoutTime = new Date(Date.now() + 15 * 60000);
            }
            await pool.query(
                'UPDATE users SET failed_login_attempts = ?, lockout_until = ? WHERE id = ?',
                [attempts, lockoutTime, user.id]
            );
            await recordAuditLog(user.id, 'LOGIN_STEP1_FAILED', ip, userAgent, 'FAILED', `Hatalı web şifresi (${attempts})`);
            return res.status(401).json({ error: 'Kullanıcı adı veya şifre hatalı.' });
        }

        // 3 Dakikalık QR Challenge Token Üretimi
        const challengeToken = crypto.randomBytes(32).toString('hex');
        const tokenHash = crypto.createHash('sha256').update(challengeToken).digest('hex');
        const expiresAt = new Date(Date.now() + 3 * 60000);

        await pool.query(
            'INSERT INTO login_challenges (user_id, challenge_token_hash, expires_at) VALUES (?, ?, ?)',
            [user.id, tokenHash, expiresAt]
        );

        const publicKey = fs.readFileSync(publicKeyPath, 'utf8');

        await recordAuditLog(user.id, 'LOGIN_STEP1_SUCCESS', ip, userAgent, 'SUCCESS', '1. Adım başarılı, QR üretildi');

        return res.status(200).json({
            message: '1. Aşama başarılı. Lütfen QR kodu mobil uygulama ile tarayın.',
            challengeToken,
            publicKey,
            userId: user.id
        });
    } catch (error) {
        console.error('Login Step 1 Hatası:', error);
        return res.status(500).json({ error: 'Sunucu hatası oluştu.' });
    }
}

// 3. ADIM 2: MOBİL ONAY, CİHAZ DOĞRULAMA VE RSA-OAEP DEŞİFRELEME
async function loginStep2(req, res) {
    const ip = req.ip || req.connection.remoteAddress;
    const userAgent = req.headers['user-agent'] || 'Unknown';

    try {
        const { challengeToken, encryptedPayload } = req.body;

        if (!challengeToken || !encryptedPayload) {
            return res.status(400).json({ error: 'Eksik veya geçersiz parametre. Şifreli veri zorunludur.' });
        }

        const tokenHash = crypto.createHash('sha256').update(challengeToken).digest('hex');

        const [challenges] = await pool.query(
            'SELECT * FROM login_challenges WHERE challenge_token_hash = ? AND is_used = FALSE',
            [tokenHash]
        );

        if (challenges.length === 0) {
            await recordAuditLog(null, 'LOGIN_STEP2_FAILED', ip, userAgent, 'FAILED', 'Geçersiz veya kullanılmış token');
            return res.status(400).json({ error: 'Geçersiz veya daha önce kullanılmış oturum belirteci.' });
        }

        const challenge = challenges[0];

        if (new Date(challenge.expires_at) < new Date()) {
            await recordAuditLog(challenge.user_id, 'LOGIN_STEP2_TIMEOUT', ip, userAgent, 'FAILED', '3 dk TTL süresi doldu');
            return res.status(400).json({ error: 'QR kod oturum süresi dolmuştur.' });
        }

        const [users] = await pool.query('SELECT * FROM users WHERE id = ?', [challenge.user_id]);
        if (users.length === 0) {
            return res.status(404).json({ error: 'Kullanıcı bulunamadı.' });
        }
        const user = users[0];

        if (user.lockout_until && new Date(user.lockout_until) > new Date()) {
            const remainingMinutes = Math.ceil((new Date(user.lockout_until) - new Date()) / 60000);
            await recordAuditLog(user.id, 'LOGIN_STEP2_BLOCKED', ip, userAgent, 'FAILED', 'Hesap kilitli');
            return res.status(429).json({
                error: `Hesap kilitlidir. Kalan süre: ${remainingMinutes} dakika.`
            });
        }

        // RSA-OAEP (SHA-256) Deşifreleme
        let mobilePassword;
        let deviceId;

        try {
            const privateKey = fs.readFileSync(privateKeyPath, 'utf8');
            const buffer = Buffer.from(encryptedPayload, 'base64');

            const decrypted = crypto.privateDecrypt(
                {
                    key: privateKey,
                    padding: crypto.constants.RSA_PKCS1_OAEP_PADDING,
                    oaepHash: 'sha256'
                },
                buffer
            );

            const parsedPayload = JSON.parse(decrypted.toString('utf8'));
            mobilePassword = parsedPayload.mobilePassword;
            deviceId = parsedPayload.deviceId;
        } catch (decryptErr) {
            console.error('RSA-OAEP Deşifreleme Hatası:', decryptErr);
            await recordAuditLog(user.id, 'LOGIN_STEP2_DECRYPT_ERROR', ip, userAgent, 'FAILED', 'RSA deşifreleme başarısız');
            return res.status(400).json({ error: 'Şifreli paket çözülemedi veya bozuk.' });
        }

        // CİHAZ DOĞRULAMA (DEVICE BINDING)
        if (!user.registered_device_id) {
            await pool.query('UPDATE users SET registered_device_id = ? WHERE id = ?', [deviceId, user.id]);
            console.log(`[Cihaz Eşleştirildi] ${user.username} -> ${deviceId}`);
        } else if (user.registered_device_id !== deviceId) {
            console.warn(`[Yetkisiz Cihaz] Beklenen: ${user.registered_device_id}, Gelen: ${deviceId}`);
            await recordAuditLog(user.id, 'LOGIN_STEP2_BLOCKED', ip, userAgent, 'FAILED', `Yetkisiz cihaz denemesi: ${deviceId}`);
            return res.status(403).json({ error: 'Bu hesaba yalnızca kayıtlı cihazınızdan onay verebilirsiniz! Yetkisiz cihaz algılandı.' });
        }

        // 2. Parola Doğrulama
        const isMobileValid = await verifyPassword(
            user.mobile_password_hash,
            mobilePassword,
            user.mobile_password_salt
        );

        if (!isMobileValid) {
            const attempts = (user.failed_login_attempts || 0) + 1;
            let lockoutTime = null;
            if (attempts >= 5) {
                lockoutTime = new Date(Date.now() + 15 * 60000);
            }

            await pool.query(
                'UPDATE users SET failed_login_attempts = ?, lockout_until = ? WHERE id = ?',
                [attempts, lockoutTime, user.id]
            );

            await recordAuditLog(user.id, 'LOGIN_STEP2_FAILED', ip, userAgent, 'FAILED', `Hatalı 2. şifre (${attempts})`);
            return res.status(401).json({ error: 'Girdiğiniz 2. şifre hatalı.' });
        }

        await pool.query('UPDATE login_challenges SET is_used = TRUE WHERE id = ?', [challenge.id]);
        await pool.query(
            'UPDATE users SET failed_login_attempts = 0, lockout_until = NULL WHERE id = ?',
            [user.id]
        );

        await recordAuditLog(user.id, 'LOGIN_STEP2_SUCCESS', ip, userAgent, 'SUCCESS', 'Mobil 2FA doğrulaması tamamlandı');

        return res.status(200).json({ message: '2. Faktör doğrulaması başarıyla tamamlandı.' });
    } catch (error) {
        console.error('Login Step 2 Hatası:', error);
        return res.status(500).json({ error: 'Sunucu hatası oluştu.' });
    }
}

// 4. ADIM 3: POLLING & JWT BASIMI
async function checkStatus(req, res) {
    try {
        const { challengeToken } = req.params;
        const tokenHash = crypto.createHash('sha256').update(challengeToken).digest('hex');

        const [challenges] = await pool.query(
            'SELECT * FROM login_challenges WHERE challenge_token_hash = ?',
            [tokenHash]
        );

        if (challenges.length === 0) {
            return res.status(200).json({ verified: false });
        }

        const challenge = challenges[0];

        if (new Date(challenge.expires_at) < new Date()) {
            return res.status(200).json({ verified: false, expired: true });
        }

        if (challenge.is_used) {
            const [users] = await pool.query(
                'SELECT id, username, email FROM users WHERE id = ?',
                [challenge.user_id]
            );
            const user = users[0];

            const token = jwt.sign(
                { userId: user.id, username: user.username, email: user.email },
                process.env.JWT_SECRET,
                { expiresIn: '2h' }
            );

            await pool.query('DELETE FROM login_challenges WHERE id = ?', [challenge.id]);

            return res.status(200).json({
                verified: true,
                token: token,
                user: user
            });
        }

        return res.status(200).json({ verified: false, waiting: true });
    } catch (error) {
        console.error('Status Hatası:', error);
        return res.status(500).json({ error: 'Sunucu hatası oluştu.' });
    }
}

module.exports = {
    register,
    loginStep1,
    loginStep2,
    checkStatus
};