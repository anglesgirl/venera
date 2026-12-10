import 'dart:async';
import 'dart:convert';

import 'package:dio/dio.dart';
import 'package:flutter/services.dart';
import 'package:rhttp/rhttp.dart' as rhttp;
import 'package:venera/foundation/appdata.dart';
import 'package:venera/foundation/log.dart';
import 'package:venera/network/cache.dart';
import 'package:venera/network/proxy.dart';

import '../foundation/app.dart';
import 'cloudflare.dart';
import 'cookie_jar.dart';
import 'ech.dart';

export 'package:dio/dio.dart';

class MyLogInterceptor implements Interceptor {
  @override
  void onError(DioException err, ErrorInterceptorHandler handler) {
    Log.error("Network",
        "${err.requestOptions.method} ${err.requestOptions.path}\n$err\n${err.response?.data.toString()}");
    switch (err.type) {
      case DioExceptionType.badResponse:
        var statusCode = err.response?.statusCode;
        if (statusCode != null) {
          err = err.copyWith(
              message: "Invalid Status Code: $statusCode. "
                  "${_getStatusCodeInfo(statusCode)}");
        }
      case DioExceptionType.connectionTimeout:
        err = err.copyWith(message: "Connection Timeout");
      case DioExceptionType.receiveTimeout:
        err = err.copyWith(
            message: "Receive Timeout: "
                "This indicates that the server is too busy to respond");
      case DioExceptionType.unknown:
        if (err.toString().contains("Connection terminated during handshake")) {
          err = err.copyWith(
              message: "Connection terminated during handshake: "
                  "This may be caused by the firewall blocking the connection "
                  "or your requests are too frequent.");
        } else if (err.toString().contains("Connection reset by peer")) {
          err = err.copyWith(
              message: "Connection reset by peer: "
                  "The error is unrelated to app, please check your network.");
        }
      default:
        {}
    }
    handler.next(err);
  }

  static const errorMessages = <int, String>{
    400: "The Request is invalid.",
    401: "The Request is unauthorized.",
    403: "No permission to access the resource. Check your account or network.",
    404: "Not found.",
    429: "Too many requests. Please try again later.",
  };

  String _getStatusCodeInfo(int? statusCode) {
    if (statusCode != null && statusCode >= 500) {
      return "This is server-side error, please try again later. "
          "Do not report this issue.";
    } else {
      return errorMessages[statusCode] ?? "";
    }
  }

  @override
  void onResponse(
      Response<dynamic> response, ResponseInterceptorHandler handler) {
    var headers = response.headers.map.map((key, value) => MapEntry(
        key.toLowerCase(), value.length == 1 ? value.first : value.toString()));
    headers.remove("cookie");
    String content;
    if (response.data is List<int>) {
      try {
        content = utf8.decode(response.data, allowMalformed: false);
      } catch (e) {
        content = "<Bytes>\nlength:${response.data.length}";
      }
    } else {
      content = response.data.toString();
    }
    Log.addLog(
        (response.statusCode != null && response.statusCode! < 400)
            ? LogLevel.info
            : LogLevel.error,
        "Network",
        "Response ${response.realUri.toString()} ${response.statusCode}\n"
            "headers:\n$headers\n$content");
    handler.next(response);
  }

  @override
  void onRequest(RequestOptions options, RequestInterceptorHandler handler) {
    const String headerMask = "********";
    const String dataMask = "****** DATA_PROTECTED ******";
    Log.info(
        "Network",
        "${options.method} ${options.uri}\n"
            "headers:\n${
              options.extra.containsKey("maskHeadersInLog")
                ? options.headers.map((key, value) =>
                  MapEntry(
                    key,
                    options.extra["maskHeadersInLog"].contains(key)
                      ? headerMask
                      : value
                  ))
                : options.headers
            }\n"
            "data:\n${
              options.extra["maskDataInLog"] == true
                ? dataMask
                : options.data
            }"
    );
    options.connectTimeout = const Duration(seconds: 15);
    options.receiveTimeout = const Duration(seconds: 15);
    options.sendTimeout = const Duration(seconds: 15);
    handler.next(options);
  }
}

class AppDio with DioMixin {
  AppDio([BaseOptions? options]) {
    this.options = options ?? BaseOptions();
    httpClientAdapter = RHttpAdapter();
    if (App.isInitialized) {
      interceptors.add(CookieManagerSql(SingleInstanceCookieJar.instance!));
      interceptors.add(NetworkCacheManager());
      interceptors.add(CloudflareInterceptor());
      interceptors.add(MyLogInterceptor());
    }
  }

  static final Map<String, bool> _requests = {};

  @override
  Future<Response<T>> request<T>(
    String path, {
    Object? data,
    Map<String, dynamic>? queryParameters,
    CancelToken? cancelToken,
    Options? options,
    ProgressCallback? onSendProgress,
    ProgressCallback? onReceiveProgress,
  }) async {
    if (options?.headers?['prevent-parallel'] == 'true') {
      while (_requests.containsKey(path)) {
        await Future.delayed(const Duration(milliseconds: 20));
      }
      _requests[path] = true;
      options!.headers!.remove('prevent-parallel');
    }
    try {
      return super.request<T>(
        path,
        data: data,
        queryParameters: queryParameters,
        cancelToken: cancelToken,
        options: options,
        onSendProgress: onSendProgress,
        onReceiveProgress: onReceiveProgress,
      );
    } finally {
      if (_requests.containsKey(path)) {
        _requests.remove(path);
      }
    }
  }
}

class RHttpAdapter implements HttpClientAdapter {
  /// Build the rhttp settings for one request. When [useEch] is true, the
  /// ECH config for [uri].host is fetched (cached, see [EchManager]) and
  /// passed to the Rust side, which builds an ECH-enabled TLS config for
  /// that one domain. When the host publishes no config of its own, the
  /// shared ECH config from the configured source domain is used instead.
  /// When no ECH config is available at all, TLS record fragmentation is
  /// used instead (if enabled in settings): the ClientHello is split into
  /// small TLS records as a best-effort fallback.
  /// ECH is always the primary path; fragmentation is only the fallback.
  Future<rhttp.ClientSettings> settingsFor(
    Uri uri, {
    bool useEch = true,
    bool forceRefresh = false,
    bool useFragmentation = true,
  }) async {
    var proxy = await getProxy();

    Uint8List? echConfig;
    if (useEch) {
      echConfig = await EchManager.instance.getEchConfig(
        uri.host,
        forceRefresh: forceRefresh,
      );
      if (echConfig != null) {
        Log.info("ECH", "ECH enabled for ${uri.host}");
      }
    }

    // No ECH for this host: fall back to TLS record fragmentation
    // (default on, 500 bytes) so the SNI is at least split across
    // records instead of going out in one plaintext ClientHello.
    int? fragmentSize;
    if (echConfig == null &&
        useFragmentation &&
        appdata.settings['enableTlsFragmentation'] != false) {
      final size = appdata.settings['tlsFragmentSize'];
      fragmentSize = size is num ? size.toInt() : 500;
      if (fragmentSize < 32) fragmentSize = 32;
      if (fragmentSize > 16384) fragmentSize = 16384;
      // Warning (not info): this is the only record of why ECH was not
      // used for this host; info entries are evicted first by the log cap.
      Log.warning("ECH", "No ECH config for ${uri.host}, using TLS fragmentation ($fragmentSize)");
    }

    return rhttp.ClientSettings(
      proxySettings: proxy == null
          ? const rhttp.ProxySettings.noProxy()
          : rhttp.ProxySettings.proxy(proxy),
      redirectSettings: const rhttp.RedirectSettings.limited(5),
      timeoutSettings: const rhttp.TimeoutSettings(
        connectTimeout: Duration(seconds: 15),
        keepAliveTimeout: Duration(seconds: 60),
        keepAlivePing: Duration(seconds: 30),
      ),
      throwOnStatusCode: false,
      dnsSettings: rhttp.DnsSettings.static(overrides: _getOverrides()),
      tlsSettings: rhttp.TlsSettings(
        // Always the bundled Mozilla roots (webpki). The platform
        // verifier is not used: its OCSP/CRL check reports valid
        // certificates as Revoked when the responder is unreachable
        // (Venera log_8: t4.qy0.ru, wn01.link, wnacg.com -- all
        // verified not revoked by SSL Labs), and the rhttp fork now
        // maps every trust source to webpki. The app setting is kept
        // for compatibility but no longer selects a verifier.
        rootCertSource: rhttp.RootCertSource.webpki,
        sni: appdata.settings['sni'] != false,
        verifyCertificates: appdata.settings['ignoreBadCertificate'] != true,
        echConfigList: echConfig,
        maxFragmentSize: fragmentSize,
      ),
    );
  }

  static Map<String, List<String>> _getOverrides() {
    if (!appdata.settings['enableDnsOverrides'] == true) {
      return {};
    }
    var config = appdata.settings["dnsOverrides"];
    var result = <String, List<String>>{};
    if (config is Map) {
      for (var entry in config.entries) {
        if (entry.key is String && entry.value is String) {
          result[entry.key] = [entry.value];
        }
      }
    }
    return result;
  }

  @override
  void close({bool force = false}) {}

  @override
  Future<ResponseBody> fetch(
    RequestOptions options,
    Stream<Uint8List>? requestStream,
    Future<void>? cancelFuture,
  ) async {
    if (options.headers['User-Agent'] == null &&
        options.headers['user-agent'] == null) {
      options.headers['User-Agent'] = "venera/v${App.version}";
    }

    final res = await _requestWithEchRetry(options, requestStream);
    if (res is! rhttp.HttpStreamResponse) {
      throw Exception("Invalid response type: ${res.runtimeType}");
    }
    var headers = <String, List<String>>{};
    for (var entry in res.headers) {
      var key = entry.$1.toLowerCase();
      headers[key] ??= [];
      headers[key]!.add(entry.$2);
    }
    return ResponseBody(
      res.body,
      res.statusCode,
      statusMessage: _getStatusMessage(res.statusCode),
      isRedirect: false,
      headers: headers,
    );
  }

  /// One rhttp request, with the ECH retry chain.
  ///
  /// 1. First attempt with ECH (when a config is available for the host).
  /// 2. If it fails with a certificate error, or with a TLS alert
  ///    rejecting the handshake, the failure is deterministic: the
  ///    server presented a certificate that does not match the host
  ///    (e.g. shared ECH used against a non-Cloudflare edge, which
  ///    cannot decrypt the inner SNI and serves its own default
  ///    certificate), or it rejected the ClientHello itself (e.g.
  ///    AlertReceived(ProtocolVersion) from a server that cannot parse
  ///    the ECH extension, or the fragmented records). Refreshing the
  ///    config or retrying ECH cannot change the certificate the
  ///    server presents, nor how it parses the handshake, so ECH is
  ///    not retried: the host is recorded as a deterministic ECH
  ///    failure (negative cache, ~10 min) and the request falls back
  ///    to a plaintext-SNI request with TLS record fragmentation.
  /// 3. If it fails with a network error or timeout, the cached config
  ///    may have just rotated: invalidate it, fetch a fresh config,
  ///    retry once with ECH.
  /// 4. Still failing: fall back to a plaintext-SNI request with TLS
  ///    record fragmentation (if enabled in settings).
  /// 5. If the fragmented handshake itself is rejected with a TLS
  ///    alert, retry once more with plain, unfragmented records.
  ///
  /// Retries only apply to requests without a body stream (a consumed
  /// upload stream cannot be replayed). Steps 2-5 are skipped when ECH
  /// was not in use, except step 5, which also applies to a direct
  /// fragmentation request: a server that cannot parse fragmented
  /// records must still be reachable.
  Future<rhttp.HttpResponse> _requestWithEchRetry(
    RequestOptions options,
    Stream<Uint8List>? requestStream,
  ) async {
    final settings = await settingsFor(options.uri);
    final echUsed = settings.tlsSettings?.echConfigList?.isNotEmpty ?? false;
    if (!echUsed || requestStream != null) {
      // No ECH for this host: fragmentation only. If the server
      // rejects the fragmented handshake, try once without it.
      return _doRequestWithNoFragRetry(options, requestStream, settings);
    }

    try {
      return await _doRequest(options, requestStream, settings);
    } catch (e) {
      if (_isCertificateError(e) || _isTlsAlertError(e)) {
        // Deterministic failure (see doc comment above): do not retry
        // ECH and do not refresh the config. Record it so the next
        // requests for this host skip ECH for a while, then fall back
        // to fragmentation.
        Log.warning(
          "ECH",
          "ECH failed for ${options.uri.host} ${_failureReason(e)}, "
          "skipping ECH retry and falling back to TLS fragmentation: $e",
        );
        EchManager.instance.recordDeterministicFailure(options.uri.host);
        return _doFragmentFallback(options, requestStream);
      }
      // Warning (not info): ECH retry/fallback state must survive the
      // log cap's info-first eviction, or a failed ECH attempt is
      // invisible in an exported log.
      Log.warning(
        "ECH",
        "Request failed with ECH for ${options.uri.host}, "
        "refreshing config and retrying: $e",
      );
      EchManager.instance.invalidate(options.uri.host);
      final freshSettings = await settingsFor(
        options.uri,
        forceRefresh: true,
      );
      try {
        return await _doRequest(options, requestStream, freshSettings);
      } catch (e2) {
        if (_isCertificateError(e2) || _isTlsAlertError(e2)) {
          // Same deterministic failure, only seen on the retry: record
          // it so the next requests skip ECH, then fall back.
          Log.warning(
            "ECH",
            "ECH retry failed for ${options.uri.host} ${_failureReason(e2)}, "
            "falling back to TLS fragmentation: $e2",
          );
          EchManager.instance.recordDeterministicFailure(options.uri.host);
        } else {
          Log.warning(
            "ECH",
            "ECH retry failed for ${options.uri.host}, "
            "falling back to plaintext SNI + TLS fragmentation: $e2",
          );
        }
        return _doFragmentFallback(options, requestStream);
      }
    }
  }

  /// Fall back to TLS fragmentation (no ECH). If the server rejects
  /// the fragmented handshake itself, retry once with plain,
  /// unfragmented records.
  Future<rhttp.HttpResponse> _doFragmentFallback(
    RequestOptions options,
    Stream<Uint8List>? requestStream,
  ) async {
    final plainSettings = await settingsFor(
      options.uri,
      useEch: false,
    );
    return _doRequestWithNoFragRetry(options, requestStream, plainSettings);
  }

  /// Do the request; if the server rejects the (fragmented) handshake
  /// with a TLS alert, retry once with fragmentation disabled. A
  /// server that cannot parse fragmented records cannot be reached
  /// any other way, and the SNI is already plaintext without ECH.
  Future<rhttp.HttpResponse> _doRequestWithNoFragRetry(
    RequestOptions options,
    Stream<Uint8List>? requestStream,
    rhttp.ClientSettings settings,
  ) async {
    try {
      return await _doRequest(options, requestStream, settings);
    } catch (e) {
      final fragmented = (settings.tlsSettings?.maxFragmentSize ?? 0) > 0;
      if (requestStream == null && fragmented && _isTlsAlertError(e)) {
        Log.warning(
          "ECH",
          "Fragmented handshake rejected for ${options.uri.host}, "
          "retrying without fragmentation: $e",
        );
        final noFragSettings = await settingsFor(
          options.uri,
          useEch: false,
          useFragmentation: false,
        );
        return await _doRequest(options, requestStream, noFragSettings);
      }
      rethrow;
    }
  }

  /// Short reason for a deterministic ECH failure, for the log.
  static String _failureReason(Object e) {
    if (_isCertificateError(e)) return 'with a certificate error';
    return 'with a TLS alert (the server rejected the handshake)';
  }

  /// True when [e] is a TLS alert sent by the server during the
  /// handshake (e.g. AlertReceived(ProtocolVersion)): the server
  /// rejected the ClientHello itself -- it cannot parse the ECH
  /// extension, or the fragmented records. A fresh ECH config cannot
  /// change how the server parses the handshake, so such a failure is
  /// deterministic for ECH and must not be retried.
  static bool _isTlsAlertError(Object e) {
    return e.toString().contains('AlertReceived');
  }

  /// True when [e] is a TLS certificate error: the handshake got far
  /// enough for the server to present a certificate, but it does not
  /// validate for the requested host (name mismatch, expired, revoked,
  /// unknown issuer). A fresh ECH config cannot change the certificate
  /// the server presents, so such a failure is deterministic and ECH
  /// must not be retried for this host.
  static bool _isCertificateError(Object e) {
    if (e is rhttp.RhttpInvalidCertificateException) return true;
    // Safety net: the same error wrapped or rethrown as another type
    // still carries its rustls name in the message.
    return e.toString().contains('InvalidCertificate');
  }

  Future<rhttp.HttpResponse> _doRequest(
    RequestOptions options,
    Stream<Uint8List>? requestStream,
    rhttp.ClientSettings settings,
  ) {
    return rhttp.Rhttp.request(
      method: rhttp.HttpMethod(options.method),
      url: options.uri.toString(),
      settings: settings,
      expectBody: rhttp.HttpExpectBody.stream,
      body: requestStream == null ? null : rhttp.HttpBody.stream(requestStream),
      headers: rhttp.HttpHeaders.rawMap(
        Map.fromEntries(
          options.headers.entries.map(
            (e) => MapEntry(e.key, e.value.toString().trim()),
          ),
        ),
      ),
    );
  }

  static String _getStatusMessage(int statusCode) {
    return switch (statusCode) {
      200 => "OK",
      201 => "Created",
      202 => "Accepted",
      204 => "No Content",
      206 => "Partial Content",
      301 => "Moved Permanently",
      302 => "Found",
      400 => "Invalid Status Code 400: The Request is invalid.",
      401 => "Invalid Status Code 401: The Request is unauthorized.",
      403 =>
        "Invalid Status Code 403: No permission to access the resource. Check your account or network.",
      404 => "Invalid Status Code 404: Not found.",
      429 =>
        "Invalid Status Code 429: Too many requests. Please try again later.",
      _ => "Invalid Status Code $statusCode",
    };
  }
}
