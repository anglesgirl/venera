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
/// Shared ECH fallback: a domain hosted on Cloudflare that publishes no
/// `ech=` of its own (e.g. wnacg.com, cdn.jsdelivr.net) can still use ECH
/// with the config published by a benign Cloudflare domain (default
/// cloudflare-ech.com). Cloudflare's edge shares one ECH keypair, so the
/// edge can decrypt the inner ClientHello and route by the inner SNI.
/// rustls uses the config's `public_name` as the outer (cover) SNI and the
/// real host as the inner SNI, and never requires them to match — the Rust
/// side takes only the raw config bytes, no host is ever compared
/// (see client.rs `build_custom_tls_config`). The shared config is cached
/// under its own name and under each target host, reusing the same 50-minute
/// cache as a domain's own config; no separate cache exists.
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
  /// user-configured endpoint (if any). Ali + 360 first: they are domestic
  /// services and reachable on the user's network, while
  /// cloudflare-dns.com and dns.google are RST there, so ECH config could
  /// never be fetched from them.
  static const _publicDohEndpoints = [
    'https://dns.alidns.com/resolve',
    'https://doh.360.cn/resolve',
    'https://cloudflare-dns.com/dns-query',
    'https://dns.google/resolve',
  ];

  final Map<String, _CachedConfig> _cache = {};
  final Map<String, DateTime> _negativeCache = {};
  final Map<String, Future<Uint8List?>> _inflight = {};

  /// Default shared ECH source: a benign Cloudflare domain that publishes
  /// `ech=`. Used when a target domain publishes no config of its own.
  static const _defaultSharedSource = 'cloudflare-ech.com';

  /// The shared ECH source domain from settings (empty means the default).
  String get sharedSource {
    final custom =
        (appdata.settings['echSharedSource'] as String?)?.trim() ?? '';
    return custom.isEmpty ? _defaultSharedSource : custom.toLowerCase();
  }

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
      // The config in use may be a shared one that just rotated; drop it
      // too so the retry fetches a fresh copy.
      _cache.remove(sharedSource);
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

  /// Record that ECH for [host] failed deterministically (e.g. the server
  /// presented a certificate that does not match the host: the edge could
  /// not decrypt the inner SNI and answered with its own default cert).
  /// Refreshing the config or retrying ECH cannot fix that, so remember
  /// the host in the negative cache: for the next ~10 minutes it falls
  /// straight back to fragmentation instead of retrying ECH on every
  /// request. The shared config itself is left alone — it works fine
  /// for hosts the edge actually serves.
  void recordDeterministicFailure(String host) {
    host = host.toLowerCase();
    _cache.remove(host);
    _negativeCache[host] = DateTime.now();
  }

  Future<Uint8List?> _fetchEchConfig(String host) async {
    final endpoints = _dohEndpoints;
    for (var i = 0; i < endpoints.length; i++) {
      final endpoint = endpoints[i];
      final answer = await _queryDoh(endpoint, host);
      if (answer.config != null) {
        _cache[host] = _CachedConfig(answer.config!, DateTime.now());
        Log.info("ECH", "Fetched ECH config for $host via $endpoint");
        return answer.config;
      }
      if (answer.outcome == _DohOutcome.noConfig) {
        // The endpoint answered normally: this domain publishes no
        // `ech=`. Another resolver would return the same record, so
        // asking the remaining endpoints only burns seconds on dead
        // ones (RST/timeout) with 700ms sleeps between them. Go
        // straight to the shared fallback instead.
        break;
      }
      // Network failure: give the next endpoint a chance, with a short
      // pause so a not-yet-ready config gets a second chance instead of
      // failing closed. No sleep after the last endpoint: there is
      // nothing left to try.
      if (i < endpoints.length - 1) {
        await Future.delayed(const Duration(milliseconds: 700));
      }
    }
    // No config of its own: fall back to the shared ECH config from the
    // source domain (default cloudflare-ech.com). A shared config only
    // works when the target is served by the same edge that holds the
    // shared key (Cloudflare); otherwise the handshake fails and the
    // retry chain falls back to fragmentation.
    final shared = await _fetchSharedEchConfig(host);
    if (shared != null) return shared;
    _negativeCache[host] = DateTime.now();
    // Warning (not info): the 500-entry log cap evicts info entries first,
    // and a flood of image-response info lines would otherwise erase the
    // only record of why ECH was not used for this host.
    Log.warning("ECH", "No ECH config for $host (own and shared DoH attempts failed)");
    return null;
  }

  /// Fetch the shared ECH config published by the source domain and cache
  /// it under both the source name and [host], so the target reuses the
  /// same 50-minute cache as a domain's own config. Returns null when the
  /// source publishes no `ech=` or all DoH attempts fail.
  Future<Uint8List?> _fetchSharedEchConfig(String host) async {
    final source = sharedSource;
    if (source.isEmpty || source == host) return null;
    final cached = _cache[source];
    if (cached != null &&
        DateTime.now().difference(cached.fetchedAt) < _configTtl) {
      _cache[host] = _CachedConfig(cached.bytes, DateTime.now());
      // Warning (not info): shared vs own config must stay distinguishable
      // in an exported log, and info entries are evicted first.
      Log.warning("ECH", "Using shared ECH config from $source for $host");
      return cached.bytes;
    }
    final endpoints = _dohEndpoints;
    for (var i = 0; i < endpoints.length; i++) {
      final endpoint = endpoints[i];
      final answer = await _queryDoh(endpoint, source);
      if (answer.config != null) {
        _cache[source] = _CachedConfig(answer.config!, DateTime.now());
        _cache[host] = _CachedConfig(answer.config!, DateTime.now());
        Log.warning("ECH", "Using shared ECH config from $source for $host");
        return answer.config;
      }
      if (answer.outcome == _DohOutcome.noConfig) {
        // The source publishes no `ech=`; another resolver would say
        // the same. Stop instead of burning seconds on dead endpoints.
        return null;
      }
      if (i < endpoints.length - 1) {
        await Future.delayed(const Duration(milliseconds: 700));
      }
    }
    return null;
  }

  /// Query one DoH endpoint for the domain's HTTPS record and extract
  /// the `ech=` parameter.
  Future<({ _DohOutcome outcome, Uint8List? config })> _queryDoh(
    String endpoint,
    String host,
  ) async {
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
      if (res.statusCode != 200) {
        return (outcome: _DohOutcome.failed, config: null);
      }
      final data = jsonDecode(res.body) as Map<String, dynamic>;
      final status = data['Status'] as int?;
      // A resolver-side failure (SERVFAIL, REFUSED, ...) says nothing
      // about the record; try the next endpoint. NOERROR (0) and
      // NXDOMAIN (3) are definite: the record is absent (or the name
      // does not exist at all, in which case ECH is moot anyway).
      if (status != null && status != 0 && status != 3) {
        return (outcome: _DohOutcome.failed, config: null);
      }
      final answers = data['Answer'] as List<dynamic>?;
      if (answers != null) {
        for (final answer in answers) {
          final record = (answer as Map<String, dynamic>)['data'] as String?;
          if (record == null) continue;
          final ech = _extractEch(record);
          if (ech != null) {
            return (outcome: _DohOutcome.config, config: ech);
          }
        }
      }
      // Answered normally, no usable `ech=` in the record.
      return (outcome: _DohOutcome.noConfig, config: null);
    } catch (e) {
      Log.info("ECH", "DoH query failed ($endpoint, $host): $e");
      return (outcome: _DohOutcome.failed, config: null);
    }
  }

  /// Extract and base64-decode the `ech=` parameter from one HTTPS record
  /// in presentation format, e.g. `1 . alpn=h2 ech=AAA... ipv4hint=...`.
  /// Ali/360 quote every parameter value (`ech="AAA..."`), Cloudflare and
  /// Google do not (`ech=AAA...`); both forms are accepted. Returns null
  /// when the record has no `ech=` or it cannot be decoded.
  Uint8List? _extractEch(String record) {
    for (final part in record.split(' ')) {
      if (!part.startsWith('ech=')) continue;
      var value = part.substring(4);
      // Strip surrounding quotes (Ali/360 presentation format).
      if (value.length >= 2 &&
          ((value.startsWith('"') && value.endsWith('"')) ||
              (value.startsWith("'") && value.endsWith("'")))) {
        value = value.substring(1, value.length - 1);
      }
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

/// What one DoH query established.
///
/// - [config]: the endpoint returned an `ech=` and it decoded.
/// - [noConfig]: the endpoint answered normally (HTTP 200, valid DoH
///   JSON, NOERROR/NXDOMAIN) but the record carries no usable `ech=`.
///   This is a definite answer: another resolver would return the
///   same record, so there is no point trying the next endpoint.
/// - [failed]: the query never got a usable answer (connection
///   reset, timeout, non-200, bad JSON, resolver error). Only this
///   case justifies trying the next endpoint.
///
/// Before this, all three cases collapsed to "null" and the caller
/// kept asking dead endpoints with 700ms sleeps between them: Ali
/// had already answered "no ech=" for a domain, yet the code still
/// waited on 360 (RST), cloudflare-dns.com (RST) and dns.google
/// (~5s timeout), burning ~10s per new domain on the Discover page.
enum _DohOutcome { config, noConfig, failed }

class _CachedConfig {
  final Uint8List bytes;
  final DateTime fetchedAt;

  _CachedConfig(this.bytes, this.fetchedAt);
}
