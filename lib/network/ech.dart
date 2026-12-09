import 'dart:convert';
import 'dart:typed_data';

import 'package:rhttp/rhttp.dart' as rhttp;
import 'package:venera/foundation/appdata.dart';
import 'package:venera/foundation/log.dart';
import 'package:venera/network/proxy.dart';

/// ECH (Encrypted ClientHello) config manager.
///
/// Fetches the `ech=` parameter from a domain's HTTPS DNS record over DoH,
/// base64-decodes it, and caches it per domain. The bytes are handed to
/// rhttp's `TlsSettings.echConfigList`, which makes the Rust side build an
/// ECH-enabled TLS config for that one domain.
///
/// Notes:
/// - The DoH request itself never uses ECH (it is the bootstrap), and it
///   goes through raw `rhttp.Rhttp` instead of `AppDio`, so there is no
///   recursion into this manager.
/// - ECH configs rotate about hourly; the cache TTL is 50 minutes.
/// - A domain that publishes no `ech=` is remembered briefly (negative
///   cache) so we don't re-query on every request.
/// - The user's own DoH endpoint can be set in Settings -> Network ->
///   ECH DoH Endpoint. It is stored in appdata (not in code) and is tried
///   first when set; the built-in public endpoints are the fallback.
class EchManager {
  EchManager._();

  static final EchManager instance = EchManager._();

  /// How long a fetched ECH config stays valid.
  static const _configTtl = Duration(minutes: 50);

  /// How long a "this domain publishes no ech=" answer is remembered.
  static const _negativeTtl = Duration(minutes: 10);

  /// Built-in public DoH endpoints (JSON API), tried in order after the
  /// user-configured endpoint (if any).
  static const _publicDohEndpoints = [
    'https://cloudflare-dns.com/dns-query',
    'https://dns.google/resolve',
  ];

  final Map<String, _CachedConfig> _cache = {};
  final Map<String, DateTime> _negativeCache = {};
  final Map<String, Future<Uint8List?>> _inflight = {};

  List<String> get _dohEndpoints {
    final custom = (appdata.settings['echDohEndpoint'] as String?)?.trim() ?? '';
    if (custom.isEmpty) return _publicDohEndpoints;
    return [custom, ..._publicDohEndpoints];
  }

  bool get enabled => appdata.settings['enableEch'] != false;

  /// Returns the ECH config bytes for [host], or null when ECH is disabled,
  /// the domain publishes no `ech=`, or all DoH attempts failed.
  /// When [forceRefresh] is true, the cache is bypassed (used after an ECH
  /// handshake failure, when the config may have just rotated).
  Future<Uint8List?> getEchConfig(String host, {bool forceRefresh = false}) async {
    if (!enabled) return null;
    if (host.isEmpty) return null;
    host = host.toLowerCase();
    if (forceRefresh) {
      _cache.remove(host);
      _negativeCache.remove(host);
    }
    final cached = _cache[host];
    if (cached != null &&
        DateTime.now().difference(cached.fetchedAt) < _configTtl) {
      return cached.bytes;
    }
    final negativeAt = _negativeCache[host];
    if (negativeAt != null &&
        DateTime.now().difference(negativeAt) < _negativeTtl) {
      return null;
    }
    // Coalesce concurrent fetches for the same host.
    return _inflight.putIfAbsent(
      host,
      () => _fetchEchConfig(host).whenComplete(() => _inflight.remove(host)),
    );
  }

  /// Drop the cached config (and negative entry) for [host], so the next
  /// lookup fetches it again.
  void invalidate(String host) {
    host = host.toLowerCase();
    _cache.remove(host);
    _negativeCache.remove(host);
  }

  Future<Uint8List?> _fetchEchConfig(String host) async {
    for (final endpoint in _dohEndpoints) {
      final bytes = await _queryDoh(endpoint, host);
      if (bytes != null) {
        _cache[host] = _CachedConfig(bytes, DateTime.now());
        Log.info("ECH", "Fetched ECH config for $host via $endpoint");
        return bytes;
      }
      // First attempt failed: sleep 700ms before the next attempt, so a
      // not-yet-ready config gets a second chance instead of failing closed.
      await Future.delayed(const Duration(milliseconds: 700));
    }
    _negativeCache[host] = DateTime.now();
    // Warning (not info): the 500-entry log cap evicts info entries first,
    // and a flood of image-response info lines would otherwise erase the
    // only record of why ECH was not used for this host.
    Log.warning("ECH", "No ECH config for $host (all DoH attempts failed)");
    return null;
  }

  /// Query one DoH endpoint for the domain's HTTPS record and extract the
  /// `ech=` parameter. Returns null when the endpoint fails or the record
  /// carries no `ech=`.
  Future<Uint8List?> _queryDoh(String endpoint, String host) async {
    try {
      final proxy = await getProxy();
      final res = await rhttp.Rhttp.requestText(
        method: rhttp.HttpMethod.get,
        url: '$endpoint?name=$host&type=HTTPS',
        headers: rhttp.HttpHeaders.rawMap({
          'Accept': 'application/dns-json',
        }),
        settings: rhttp.ClientSettings(
          proxySettings: proxy == null
              ? const rhttp.ProxySettings.noProxy()
              : rhttp.ProxySettings.proxy(proxy),
          timeoutSettings: const rhttp.TimeoutSettings(
            connectTimeout: Duration(seconds: 5),
          ),
          throwOnStatusCode: false,
        ),
      );
      if (res.statusCode != 200) return null;
      final data = jsonDecode(res.body) as Map<String, dynamic>;
      final answers = data['Answer'] as List<dynamic>?;
      if (answers == null) return null;
      for (final answer in answers) {
        final record = (answer as Map<String, dynamic>)['data'] as String?;
        if (record == null) continue;
        final ech = _extractEch(record);
        if (ech != null) return ech;
      }
      return null;
    } catch (e) {
      Log.info("ECH", "DoH query failed ($endpoint, $host): $e");
      return null;
    }
  }

  /// Extract and base64-decode the `ech=` parameter from one HTTPS record
  /// in presentation format, e.g. `1 . alpn=h2 ech=AAA... ipv4hint=...`.
  /// Returns null when the record has no `ech=` or it cannot be decoded.
  Uint8List? _extractEch(String record) {
    for (final part in record.split(' ')) {
      if (!part.startsWith('ech=')) continue;
      final value = part.substring(4);
      if (value.isEmpty) return null;
      try {
        return base64Decode(value);
      } catch (_) {
        // Presentation format is standard base64, but tolerate base64url
        // (and missing padding) just in case.
        try {
          var normalized = value.replaceAll('-', '+').replaceAll('_', '/');
          while (normalized.length % 4 != 0) {
            normalized += '=';
          }
          return base64Decode(normalized);
        } catch (_) {
          return null;
        }
      }
    }
    return null;
  }
}

class _CachedConfig {
  final Uint8List bytes;
  final DateTime fetchedAt;

  _CachedConfig(this.bytes, this.fetchedAt);
}
