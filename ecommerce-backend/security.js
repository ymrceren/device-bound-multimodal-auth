const crypto = require('crypto');
const argon2 = require('argon2');
require('dotenv').config();

const PEPPER = process.env.PEPPER_SECRET || 'varsayilan_yedek_karabiber_anahtari';

/**
 * 128-bit (16 bayt) CSPRNG rastgele tuz üretir
 */
function generateSalt(length = 16) {
    return crypto.randomBytes(length).toString('hex');
}

/**
 * Parolayı HMAC-Pepper ile harmanlayıp Argon2id ile hashler
 */
async function hashPassword(plainPassword, salt) {
    const hmac = crypto.createHmac('sha256', PEPPER);
    hmac.update(plainPassword + salt);
    const pepperedHash = hmac.digest('hex');

    return await argon2.hash(pepperedHash, {
        type: argon2.argon2id,
        memoryCost: 65536, // 64 MB RAM
        timeCost: 3,       // 3 iterasyon
        parallelism: 1     // 1 thread
    });
}

/**
 * Veritabanındaki hash ile kullanıcının girdiği parolayı karşılaştırır
 */
async function verifyPassword(storedHash, plainPassword, salt) {
    const hmac = crypto.createHmac('sha256', PEPPER);
    hmac.update(plainPassword + salt);
    const pepperedHash = hmac.digest('hex');

    return await argon2.verify(storedHash, pepperedHash);
}

module.exports = {
    generateSalt,
    hashPassword,
    verifyPassword
};