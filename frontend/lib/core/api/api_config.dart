import 'dart:io' show Platform;
import 'package:flutter/foundation.dart' show kIsWeb;

/// API endpoint configuration.
///
/// Automatically uses `10.0.2.2` on Android emulators and `127.0.0.1` on
/// Windows desktop / web.
class ApiConfig {
  static String get baseUrl {
    if (kIsWeb) return 'http://127.0.0.1:8000/api';
    if (Platform.isAndroid) return 'http://10.0.2.2:8000/api';
    return 'http://127.0.0.1:8000/api';
  }

  static String get health => '$baseUrl/health/';
  static String get predictPair => '$baseUrl/predict-pair/';
  static String get buildAttackGraph => '$baseUrl/build-attack-graph/';
}
