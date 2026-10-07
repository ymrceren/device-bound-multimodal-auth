import 'dart:convert';
import 'dart:io';
import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:device_info_plus/device_info_plus.dart';
import 'package:local_auth/local_auth.dart';
import 'package:mobile_scanner/mobile_scanner.dart';
import 'package:http/http.dart' as http;
import 'package:encrypt/encrypt.dart' as encrypt_pkg;
import 'package:pointycastle/asymmetric/api.dart';

void main() {
  WidgetsFlutterBinding.ensureInitialized();
  runApp(const MyApp());
}

class MyApp extends StatelessWidget {
  const MyApp({super.key});

  @override
  Widget build(BuildContext context) {
    return MaterialApp(
      title: 'NexusStore 2FA',
      debugShowCheckedModeBanner: false,
      theme: ThemeData(
        colorScheme: ColorScheme.fromSeed(seedColor: const Color(0xFF2563EB)),
        useMaterial3: true,
      ),
      home: const BiometricAuthScreen(),
    );
  }
}

// ---------------------------------------------------------------------------
// 1. AŞAMA: BİYOMETRİK / PARMAK İZİ EKRANI
// ---------------------------------------------------------------------------
class BiometricAuthScreen extends StatefulWidget {
  const BiometricAuthScreen({super.key});

  @override
  State<BiometricAuthScreen> createState() => _BiometricAuthScreenState();
}

class _BiometricAuthScreenState extends State<BiometricAuthScreen> {
  final LocalAuthentication _auth = LocalAuthentication();
  bool _isAuthenticating = false;
  String _errorMessage = '';

  @override
  void initState() {
    super.initState();
    _authenticateUser();
  }

  Future<void> _authenticateUser() async {
    setState(() {
      _isAuthenticating = true;
      _errorMessage = '';
    });

    try {
      final bool canAuthenticateWithBiometrics = await _auth.canCheckBiometrics;
      final bool canAuthenticate =
          canAuthenticateWithBiometrics || await _auth.isDeviceSupported();

      if (!canAuthenticate) {
        setState(() {
          _errorMessage =
              'Cihazınızda biyometrik kimlik doğrulama desteklenmiyor veya ayarlanmamış.';
          _isAuthenticating = false;
        });
        return;
      }

      final bool authenticated = await _auth.authenticate(
        localizedReason: '2FA oturumunu açmak için lütfen parmak izinizi doğrulayın',
      );

      if (authenticated && mounted) {
        Navigator.of(context).pushReplacement(
          MaterialPageRoute(builder: (context) => const ScannerScreen()),
        );
      } else {
        setState(() {
          _errorMessage = 'Biyometrik doğrulama başarısız oldu.';
        });
      }
    } on PlatformException catch (e) {
      setState(() {
        _errorMessage = 'Hata: ${e.message}';
      });
    } finally {
      if (mounted) {
        setState(() {
          _isAuthenticating = false;
        });
      }
    }
  }

  @override
  Widget build(BuildContext context) {
    return Scaffold(
      backgroundColor: const Color(0xFF0F172A),
      body: Center(
        child: Padding(
          padding: const EdgeInsets.symmetric(horizontal: 32.0),
          child: Column(
            mainAxisAlignment: MainAxisAlignment.center,
            children: [
              Container(
                width: 100,
                height: 100,
                decoration: BoxDecoration(
                  color: const Color(0xFF1E293B),
                  shape: BoxShape.circle,
                  border: Border.all(color: const Color(0xFF38BDF8), width: 2),
                ),
                child: const Icon(
                  Icons.fingerprint,
                  size: 60,
                  color: Color(0xFF38BDF8),
                ),
              ),
              const SizedBox(height: 32),
              const Text(
                'NexusStore Mobil Onay',
                style: TextStyle(
                  color: Colors.white,
                  fontSize: 22,
                  fontWeight: FontWeight.bold,
                ),
              ),
              const SizedBox(height: 12),
              const Text(
                'Uygulama içi güvenli QR tarayıcısına erişmek için biyometrik doğrulamayı tamamlayın.',
                textAlign: TextAlign.center,
                style: TextStyle(color: Color(0xFF94A3B8), fontSize: 14),
              ),
              const SizedBox(height: 36),
              if (_isAuthenticating)
                const CircularProgressIndicator(color: Color(0xFF38BDF8))
              else
                ElevatedButton.icon(
                  onPressed: _authenticateUser,
                  icon: const Icon(Icons.fingerprint),
                  label: const Text('Parmak İzi ile Doğrula'),
                  style: ElevatedButton.styleFrom(
                    backgroundColor: const Color(0xFF2563EB),
                    foregroundColor: Colors.white,
                    padding: const EdgeInsets.symmetric(
                        horizontal: 24, vertical: 14),
                    shape: RoundedRectangleBorder(
                      borderRadius: BorderRadius.circular(12),
                    ),
                  ),
                ),
              if (_errorMessage.isNotEmpty) ...[
                const SizedBox(height: 20),
                Text(
                  _errorMessage,
                  textAlign: TextAlign.center,
                  style:
                      const TextStyle(color: Color(0xFFEF4444), fontSize: 13),
                ),
              ],
            ],
          ),
        ),
      ),
    );
  }
}

// ---------------------------------------------------------------------------
// 2. AŞAMA: QR TARAMA, CİHAZ KİMLİĞİ VE RSA-OAEP GÖNDERİMİ
// ---------------------------------------------------------------------------
class ScannerScreen extends StatefulWidget {
  const ScannerScreen({super.key});

  @override
  State<ScannerScreen> createState() => _ScannerScreenState();
}

class _ScannerScreenState extends State<ScannerScreen> {
  final MobileScannerController _controller = MobileScannerController();
  bool _isProcessing = false;

  // Bilgisayarınızın IPv4 adresi (ipconfig çıktınızdaki):
  final String backendBaseUrl = 'http://192.168.1.102:5000';

  Future<String> _getDeviceId() async {
    try {
      final DeviceInfoPlugin deviceInfo = DeviceInfoPlugin();
      if (Platform.isAndroid) {
        final AndroidDeviceInfo androidInfo = await deviceInfo.androidInfo;
        return androidInfo.id;
      }
    } catch (e) {
      debugPrint('Cihaz ID alma hatası: $e');
    }
    return 'unknown_device';
  }

  void _onDetect(BarcodeCapture capture) {
    if (_isProcessing) return;

    final List<Barcode> barcodes = capture.barcodes;
    for (final barcode in barcodes) {
      if (barcode.rawValue != null) {
        _isProcessing = true;
        _controller.stop();
        _handleQrCode(barcode.rawValue!);
        break;
      }
    }
  }

  void _handleQrCode(String rawData) {
    try {
      final Map<String, dynamic> data = jsonDecode(rawData);
      final String? challengeToken = data['challengeToken'];
      final String? publicKeyPem = data['publicKey'];

      if (challengeToken == null || publicKeyPem == null) {
        _showErrorDialog('Geçersiz QR Kod formatı.');
        return;
      }

      _showPasswordDialog(challengeToken, publicKeyPem);
    } catch (e) {
      _showErrorDialog('QR kod verisi okunamadı.');
    }
  }

  void _showPasswordDialog(String challengeToken, String publicKeyPem) {
    final TextEditingController passwordController = TextEditingController();

    showDialog(
      context: context,
      barrierDismissible: false,
      builder: (ctx) => AlertDialog(
        title: const Text('2. Faktör Doğrulama'),
        content: Column(
          mainAxisSize: MainAxisSize.min,
          children: [
            const Text('Lütfen mobil onay parolanızı girin:'),
            const SizedBox(height: 12),
            TextField(
              controller: passwordController,
              obscureText: true,
              autofocus: true,
              decoration: const InputDecoration(
                border: OutlineInputBorder(),
                labelText: '2. Şifre',
              ),
            ),
          ],
        ),
        actions: [
          TextButton(
            onPressed: () {
              Navigator.pop(ctx);
              _resetScanner();
            },
            child: const Text('İptal'),
          ),
          ElevatedButton(
            onPressed: () {
              final pass = passwordController.text.trim();
              if (pass.isNotEmpty) {
                Navigator.pop(ctx);
                _submitSecondFactor(challengeToken, publicKeyPem, pass);
              }
            },
            child: const Text('Onayla'),
          ),
        ],
      ),
    );
  }

  Future<void> _submitSecondFactor(
    String challengeToken,
    String publicKeyPem,
    String mobilePassword,
  ) async {
    try {
      final String deviceId = await _getDeviceId();

      // RSA-OAEP (SHA-256) Şifreleme
      final RSAPublicKey rsaPublicKey =
          encrypt_pkg.RSAKeyParser().parse(publicKeyPem) as RSAPublicKey;

      final encrypter = encrypt_pkg.Encrypter(
        encrypt_pkg.RSA(
          publicKey: rsaPublicKey,
          encoding: encrypt_pkg.RSAEncoding.OAEP,
          digest: encrypt_pkg.RSADigest.SHA256,
        ),
      );

      final payloadJson = jsonEncode({
        'mobilePassword': mobilePassword,
        'deviceId': deviceId,
      });

      final encrypted = encrypter.encrypt(payloadJson);
      final String base64Payload = encrypted.base64;

      // Backend'e İstek Gönderme
      final response = await http.post(
        Uri.parse('$backendBaseUrl/api/auth/login-step2'),
        headers: {'Content-Type': 'application/json'},
        body: jsonEncode({
          'challengeToken': challengeToken,
          'encryptedPayload': base64Payload,
        }),
      );

      final resData = jsonDecode(response.body);

      if (response.statusCode == 200) {
        if (!mounted) return;
        showDialog(
          context: context,
          barrierDismissible: false,
          builder: (ctx) => AlertDialog(
            title: const Text('Giriş Başarılı'),
            content: const Text('2. Faktör doğrulandı! Web oturumunuz açıldı.'),
            actions: [
              TextButton(
                onPressed: () {
                  Navigator.pop(ctx);
                  _resetScanner();
                },
                child: const Text('Tamam'),
              ),
            ],
          ),
        );
      } else {
        _showErrorDialog(resData['error'] ?? 'Doğrulama başarısız.');
      }
    } catch (err) {
      _showErrorDialog('Sunucuya bağlanılamadı: $err');
    }
  }

  void _showErrorDialog(String message) {
    if (!mounted) return;
    showDialog(
      context: context,
      builder: (ctx) => AlertDialog(
        title: const Text('Hata'),
        content: Text(message),
        actions: [
          TextButton(
            onPressed: () {
              Navigator.pop(ctx);
              _resetScanner();
            },
            child: const Text('Tamam'),
          ),
        ],
      ),
    );
  }

  void _resetScanner() {
    setState(() {
      _isProcessing = false;
    });
    _controller.start();
  }

  @override
  void dispose() {
    _controller.dispose();
    super.dispose();
  }

  @override
  Widget build(BuildContext context) {
    return Scaffold(
      appBar: AppBar(
        title: const Text('QR Kod Doğrulama'),
        backgroundColor: const Color(0xFF1E293B),
        foregroundColor: Colors.white,
      ),
      body: Stack(
        children: [
          MobileScanner(
            controller: _controller,
            onDetect: _onDetect,
          ),
          Center(
            child: Container(
              width: 250,
              height: 250,
              decoration: BoxDecoration(
                border: Border.all(color: Colors.greenAccent, width: 3),
                borderRadius: BorderRadius.circular(16),
              ),
            ),
          ),
          Positioned(
            bottom: 40,
            left: 20,
            right: 20,
            child: Container(
              padding: const EdgeInsets.symmetric(horizontal: 16, vertical: 8),
              decoration: BoxDecoration(
                color: Colors.black.withOpacity(0.7),
                borderRadius: BorderRadius.circular(8),
              ),
              child: const Text(
                'Web ekranındaki QR kodu karenin içine hizalayın',
                textAlign: TextAlign.center,
                style: TextStyle(
                  color: Colors.white,
                  fontSize: 15,
                  fontWeight: FontWeight.w500,
                ),
              ),
            ),
          ),
        ],
      ),
    );
  }
}