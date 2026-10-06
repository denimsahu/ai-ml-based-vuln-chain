import 'dart:convert';

import 'package:http/http.dart' as http;
import 'package:vuln_chain_app/core/error/exceptions.dart';

/// Thin wrapper around [http.BaseClient] that centralises JSON
/// parsing and error handling, matching the patient-rewards-app pattern.
///
/// No auth tokens needed — the Django ML backend is stateless.
class ApiClient extends http.BaseClient {
  final http.Client _inner = http.Client();

  @override
  Future<http.StreamedResponse> send(http.BaseRequest request) async {
    request.headers['Content-Type'] = 'application/json';
    return _inner.send(request);
  }

  /// POST helper that encodes [body] as JSON, sends the request,
  /// and returns the decoded response body on success.
  ///
  /// Throws [ServerException] on non-2xx status codes.
  Future<dynamic> postParsed(String url, {Map<String, dynamic>? body}) async {
    final response = await post(
      Uri.parse(url),
      body: body != null ? jsonEncode(body) : null,
    );

    if (response.statusCode >= 200 && response.statusCode < 300) {
      return jsonDecode(response.body);
    }

    // Try to extract a structured error message from the response body.
    String? errorMessage;
    try {
      final decoded = jsonDecode(response.body);
      if (decoded is Map<String, dynamic>) {
        // DRF validation errors come as field→[messages] maps.
        errorMessage = decoded['detail']?.toString() ??
            decoded['message']?.toString() ??
            _flattenValidationErrors(decoded);
      }
    } catch (_) {}

    if (response.statusCode >= 500) {
      throw ServerException(
        errorMessage ??
            'Something went wrong on our end. Please try again later.',
      );
    } else {
      throw ServerException(
        errorMessage ?? 'API Error: ${response.statusCode}',
      );
    }
  }

  /// GET helper with the same JSON-parse + error-throw pattern.
  Future<dynamic> getParsed(String url) async {
    final response = await get(Uri.parse(url));

    if (response.statusCode >= 200 && response.statusCode < 300) {
      return jsonDecode(response.body);
    }

    String? errorMessage;
    try {
      final decoded = jsonDecode(response.body);
      if (decoded is Map<String, dynamic>) {
        errorMessage = decoded['detail']?.toString() ??
            decoded['message']?.toString();
      }
    } catch (_) {}

    if (response.statusCode >= 500) {
      throw ServerException(
        errorMessage ??
            'Something went wrong on our end. Please try again later.',
      );
    } else {
      throw ServerException(
        errorMessage ?? 'API Error: ${response.statusCode}',
      );
    }
  }

  /// Flattens DRF-style validation error maps into a single readable string.
  /// e.g. `{"vuln_a": {"type": ["This field is required."]}}` → `"vuln_a → type: This field is required."`
  String? _flattenValidationErrors(Map<String, dynamic> body) {
    final buffer = StringBuffer();
    for (final entry in body.entries) {
      final value = entry.value;
      if (value is List) {
        buffer.writeln('${entry.key}: ${value.join(', ')}');
      } else if (value is Map) {
        for (final inner in value.entries) {
          if (inner.value is List) {
            buffer.writeln(
              '${entry.key} → ${inner.key}: ${(inner.value as List).join(', ')}',
            );
          }
        }
      }
    }
    final result = buffer.toString().trim();
    return result.isEmpty ? null : result;
  }
}
