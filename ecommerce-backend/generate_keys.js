const crypto = require('crypto');
const fs = require('fs');
const path = require('path');

const keysDir = path.join(__dirname, 'keys');

// keys klasörü yoksa oluştur
if (!fs.existsSync(keysDir)) {
    fs.mkdirSync(keysDir);
}

// 2048-bit RSA anahtar çiftini standart PKCS#8 ve SPKI PEM formatında üret
const { publicKey, privateKey } = crypto.generateKeyPairSync('rsa', {
    modulusLength: 2048,
    publicKeyEncoding: {
        type: 'spki',
        format: 'pem'
    },
    privateKeyEncoding: {
        type: 'pkcs8',
        format: 'pem'
    }
});

// Dosyalara yaz
fs.writeFileSync(path.join(keysDir, 'private.pem'), privateKey);
fs.writeFileSync(path.join(keysDir, 'public.pem'), publicKey);

console.log('✅ RSA Anahtarları başarıyla üretildi:');
console.log('   - keys/private.pem (PKCS#8)');
console.log('   - keys/public.pem (SPKI)');