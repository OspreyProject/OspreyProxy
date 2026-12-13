/*
 * Copyright (C) 2024-2026 Osprey Project LLC and contributors (https://osprey.ac)
 * SPDX-License-Identifier: GPL-3.0-or-later
 *
 * This program is free software: you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation, either version 3 of the License, or
 * (at your option) any later version.
 *
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with this program. If not, see <https://www.gnu.org/licenses/>.
 */
package net.foulest.ospreyproxy.handlers;

import jakarta.annotation.PreDestroy;
import jakarta.servlet.http.HttpServletRequest;
import lombok.extern.slf4j.Slf4j;
import net.foulest.ospreyproxy.exceptions.StatusCodeException;
import net.foulest.ospreyproxy.providers.AbstractDNSProvider;
import net.foulest.ospreyproxy.providers.AbstractProvider;
import net.foulest.ospreyproxy.providers.Provider;
import net.foulest.ospreyproxy.result.LookupResult;
import net.foulest.ospreyproxy.result.LookupVerdict;
import net.foulest.ospreyproxy.services.CircuitBreakerService;
import net.foulest.ospreyproxy.services.MetricsService;
import net.foulest.ospreyproxy.tenant.TenantService;
import net.foulest.ospreyproxy.util.*;
import net.foulest.ospreyproxy.util.check.PreparedUrl;
import net.foulest.ospreyproxy.util.list.Descriptor;
import net.foulest.ospreyproxy.util.list.LocalListUtil;
import org.apache.hc.client5.http.config.ConnectionConfig;
import org.apache.hc.client5.http.config.RequestConfig;
import org.apache.hc.client5.http.impl.classic.CloseableHttpClient;
import org.apache.hc.client5.http.impl.classic.HttpClients;
import org.apache.hc.client5.http.impl.io.PoolingHttpClientConnectionManagerBuilder;
import org.apache.hc.core5.http.*;
import org.apache.hc.core5.http.io.entity.EntityUtils;
import org.apache.hc.core5.http.io.support.ClassicRequestBuilder;
import org.apache.hc.core5.util.TimeValue;
import org.apache.hc.core5.util.Timeout;
import org.jetbrains.annotations.Unmodifiable;
import org.jspecify.annotations.NonNull;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RestController;

import java.io.IOException;
import java.net.SocketException;
import java.net.SocketTimeoutException;
import java.net.URI;
import java.net.UnknownHostException;
import java.util.*;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.function.Function;
import java.util.stream.Collectors;

/**
 * Central controller for all incoming requests. Performs IP extraction, rate limiting, body validation,
 * URL normalization and SSRF checks, and upstream request execution for all providers.
 */
@Slf4j
@RestController
public class ProxyHandler {

    // HTTP/1.1 client for upstream API requests (some providers don't support HTTP/2)
    // 200 max conn. total, 100 max conn. per route
    // 5s connect timeout, 5s connection request timeout, 7s response timeout
    private static final CloseableHttpClient HTTP_CLIENT = HttpClients.custom()
            .setConnectionManager(PoolingHttpClientConnectionManagerBuilder.create()
                    .setDnsResolver(NetworkUtil.DNS_RESOLVER)
                    .setMaxConnTotal(200)
                    .setMaxConnPerRoute(100)
                    .setDefaultConnectionConfig(ConnectionConfig.custom()
                            .setConnectTimeout(Timeout.ofSeconds(5))
                            .setTimeToLive(Timeout.ofMinutes(5))
                            .setValidateAfterInactivity(TimeValue.ofSeconds(5))
                            .build())
                    .build())
            .setDefaultRequestConfig(RequestConfig.custom()
                    .setConnectionRequestTimeout(Timeout.ofSeconds(5))
                    .setResponseTimeout(Timeout.ofSeconds(7))
                    .build())
            .disableRedirectHandling()
            .disableAutomaticRetries()
            .build();

    // Maximum number of bytes to read from an upstream response (1 MB)
    private static final int MAX_RESPONSE_BYTES = 1_048_576;

    // All providers keyed by endpoint name for O(1) dispatch and O(1) DNS provider lookup
    private final Map<String, Provider> providersByEndpointName;

    // Injected services
    private final MetricsService metrics;
    private final CircuitBreakerService circuitBreaker;
    private final CloseableHttpClient httpClient;

    // Collapses concurrent duplicate lookups (same provider + same key) into a single execution,
    // so a burst of identical requests doesn't fan out into redundant upstream calls or log lines
    private final RequestCoalescer<ResponseEntity<String>> coalescer = new RequestCoalescer<>();

    // Coalesces concurrent duplicate DNS and local-list lookups for the /check aggregator, which
    // resolves verdicts directly rather than HTTP responses. The costly upstream API path still
    // shares the ResponseEntity coalescer above, so a /check and an extension request for the same
    // provider and key collapse into one upstream call
    private final RequestCoalescer<LookupVerdict> verdictCoalescer = new RequestCoalescer<>();

    // Maps a provider result string back to its enum, so the /check aggregator can rebuild a verdict
    // from an upstream ResponseEntity produced by executeUpstream without re-running the interpret step
    private static final Map<String, LookupResult> RESULT_BY_VALUE = buildResultByValue();

    /**
     * Builds the immutable {@link LookupResult} lookup map keyed by wire value.
     *
     * @return A map from each {@link LookupResult#getValue()} to its enum constant.
     */
    private static @NonNull @Unmodifiable Map<String, LookupResult> buildResultByValue() {
        Map<String, LookupResult> map = HashMap.newHashMap(LookupResult.values().length);

        for (LookupResult result : LookupResult.values()) {
            map.put(result.getValue(), result);
        }
        return Map.copyOf(map);
    }

    /**
     * Constructor for ProxyHandler. Spring injects every {@link Provider} bean automatically.
     *
     * @param providers All registered providers, injected by Spring.
     * @param metrics Micrometer-backed metrics service, injected by Spring.
     * @param circuitBreaker Resilience4j circuit breaker service, injected by Spring.
     */
    @Autowired
    public ProxyHandler(@NonNull List<Provider> providers,
                        @NonNull MetricsService metrics,
                        @NonNull CircuitBreakerService circuitBreaker) {
        this(providers, metrics, circuitBreaker, HTTP_CLIENT);
    }

    ProxyHandler(@NonNull List<Provider> providers,
                 @NonNull MetricsService metrics,
                 @NonNull CircuitBreakerService circuitBreaker,
                 @NonNull CloseableHttpClient httpClient) {
        this.metrics = metrics;
        this.circuitBreaker = circuitBreaker;
        this.httpClient = httpClient;

        // Build the provider map for O(1) lookup by endpoint name
        providersByEndpointName = providers.stream()
                .collect(Collectors.toMap(Provider::getEndpointName, Function.identity()));

        // Pre-warm Jackson type metadata
        JacksonUtil.MAPPER.constructType(Map.class);
        JacksonUtil.MAPPER.constructType(String.class);
        JacksonUtil.MAPPER.constructType(Object.class);
    }

    /**
     * Releases shared resources owned or coordinated by ProxyHandler.
     */
    @PreDestroy
    public void destroy() {
        try {
            httpClient.close();
        } catch (IOException e) {
            log.warn("Failed to close upstream API HTTP client: {} ({})", e.getMessage(), e.getClass().getName());
        }

        AbstractDNSProvider.closeSharedClients();
    }

    /**
     * Dynamic endpoint for all providers.
     * Routes to the provider whose {@link Provider#getEndpointName()} matches {@code providerName}.
     * Keep @RequestBody(required = false) for rate-limiting.
     *
     * @param providerName The path variable extracted from the URL, used to look up the provider.
     * @param body The raw request body bytes, passed to the provider for validation and forwarding.
     * @param request The incoming servlet request, used for IP extraction and header validation.
     * @return A {@link ResponseEntity} containing the provider's response or an appropriate error status.
     */
    @PostMapping(value = "/{providerName}",
            consumes = MediaType.APPLICATION_JSON_VALUE,
            produces = MediaType.APPLICATION_JSON_VALUE)
    public ResponseEntity<String> handleProvider(@PathVariable String providerName,
                                                 @RequestBody(required = false) byte[] body,
                                                 @NonNull HttpServletRequest request) {
        // Tenant was resolved by the SecurityFilter (or "anonymous" when tenant auth is off)
        String tenant = TenantService.tenantOf(request);
        Provider provider = providersByEndpointName.get(providerName);

        if (provider == null) {
            metrics.recordBlocked("unknown", 404, tenant);
            return ErrorUtil.RESP_404;
        }
        return proxyRequest(body, request, provider, tenant);
    }

    /**
     * Core method implementing all proxy logic: IP extraction, rate limiting,
     * body parsing and validation, URL normalization and SSRF checks, and
     * upstream request execution.
     * <p>
     * Runs sequentially on a virtual thread. All blocking calls (body read,
     * upstream HTTP) park the virtual thread rather than blocking a platform thread.
     * <p>
     * All validation steps throw {@link StatusCodeException} on failure; a single
     * catch block at the top level converts them to the appropriate response.
     *
     * @param bodyBytes Raw request body bytes delivered by Spring MVC.
     * @param request   The incoming servlet request (used for IP extraction).
     * @param provider  The upstream provider to forward to.
     * @param tenant    The resolved tenant id, or {@code anonymous} when tenant auth is off.
     * @return A {@link ResponseEntity} to return to the client.
     */
    private ResponseEntity<String> proxyRequest(byte[] bodyBytes,
                                                @NonNull HttpServletRequest request,
                                                @NonNull Provider provider,
                                                @NonNull String tenant) {
        String providerName = provider.getDisplayName();
        String endpointName = provider.getEndpointName();

        // Namespace rate-limit buckets by tenant, but never by the anonymous placeholder, so the public
        // deployment keeps its original hashed-IP-only bucketing.
        String rateTenant = TenantService.ANONYMOUS.equals(tenant) ? null : tenant;

        try {
            if (!provider.isEnabled()) {
                metrics.recordBlocked(providerName, 503, tenant);
                return ErrorUtil.RESP_503;
            }

            String hashedIp = RequestUtil.validateIP(request, provider, providerName, rateTenant);
            Map<String, String> incoming = RequestUtil.validateBody(bodyBytes, provider, providerName, hashedIp);
            String url = Objects.toString(incoming.get("url"), "").strip();
            URI parsedUri = RequestUtil.validateURI(url, provider, providerName, hashedIp);
            String scheme = RequestUtil.validateScheme(parsedUri, provider, providerName, hashedIp);
            String host = RequestUtil.validateHost(parsedUri, provider, providerName, hashedIp);
            parsedUri = RequestUtil.reconstructURI(parsedUri, host, scheme, provider, providerName, hashedIp);

            Descriptor descriptor = LocalListUtil.findByEndpointName(endpointName);
            boolean stripToBareHost = provider.isStripToBareHost();
            boolean hostKeyed = provider instanceof AbstractDNSProvider || provider.isStripToHost() || stripToBareHost;
            String hostKey = stripToBareHost ? RequestUtil.getBareHost(host) : host;

            // Bare-host providers look up registrable domains only. An IP literal is reported as
            // FAILED (never cached), so the extension neither treats it as checked-and-safe nor
            // caches a pass; a bare public suffix has nothing to look up and stays ALLOWED.
            if (stripToBareHost && NetworkUtil.isIpLiteral(host)) {
                metrics.recordRequest(providerName, tenant);
                return resultResponse(LookupVerdict.FAILED, providerName);
            }

            if (stripToBareHost && !RequestUtil.hasRegistrableDomain(host)) {
                metrics.recordRequest(providerName, tenant);

                if (provider instanceof AbstractProvider ap) {
                    ap.putCachedResult(hostKey, LookupVerdict.ALLOWED);
                }
                return resultResponse(LookupVerdict.ALLOWED, providerName);
            }

            String lookupKey;

            if (hostKeyed) {
                lookupKey = hostKey;
            } else {
                URI canonicalUri = RequestUtil.reconstructURI(parsedUri, host, "https", provider, providerName, hashedIp);
                lookupKey = canonicalUri.toString();
            }

            if (descriptor == null && provider instanceof AbstractProvider ap) {
                LookupVerdict cached = ap.getCachedResult(lookupKey);

                if (cached != null) {
                    metrics.recordRequest(providerName, tenant);
                    metrics.recordCacheHit();
                    return resultResponse(cached, providerName);
                }

                metrics.recordCacheMiss();
            }

            if (NetworkUtil.isPrivateHost(host)) {
                RateLimitUtil.rejectInvalidRequest(provider, hashedIp, providerName, "");
                return ErrorUtil.RESP_400;
            }

            metrics.recordRequest(providerName, tenant);

            // One key per (provider, lookup target). Concurrent duplicates share a single execution;
            // the NUL separator can't appear in an endpoint name or normalized host/URL, so it's an
            // unambiguous delimiter between the two parts
            String coalesceKey = endpointName + '\u0000' + lookupKey;

            if (provider instanceof AbstractDNSProvider dnsProvider) {
                return coalescer.get(coalesceKey, () -> {
                    LookupVerdict verdict = dnsProvider.lookupAndCache(lookupKey);

                    if (verdict.isRateLimited()) {
                        return ErrorUtil.RESP_429;
                    }

                    // Log the domain if the result is MALICIOUS or PHISHING for false-positive monitoring.
                    // This is never logged for benign results, and logs aren't stored to disk or sent to external systems.
                    if (verdict.primary() == LookupResult.MALICIOUS || verdict.primary() == LookupResult.PHISHING) {
                        log.warn("[{}] Result for '{}': {}", dnsProvider.getDisplayName(), host, verdict.primary().getValue());
                    }
                    return resultResponse(verdict, providerName);
                });
            }

            if (descriptor != null) {
                return coalescer.get(coalesceKey, () -> {
                    LookupVerdict verdict = LookupVerdict.of(LocalListUtil.lookup(descriptor, lookupKey));

                    // Log the domain if the result is MALICIOUS or PHISHING for false-positive monitoring.
                    // This is never logged for benign results, and logs aren't stored to disk or sent to external systems.
                    if (verdict.primary() == LookupResult.MALICIOUS || verdict.primary() == LookupResult.PHISHING) {
                        log.warn("[{}] Result for '{}': {}", descriptor.getShortName(), lookupKey, verdict.primary().getValue());
                    }
                    return resultResponse(verdict, providerName);
                });
            }
            return coalescer.get(coalesceKey, () -> executeUpstream(provider, providerName, lookupKey));
        } catch (StatusCodeException e) {
            ResponseEntity<String> status = e.getStatus();
            int code = status.getStatusCode().value();
            metrics.recordBlocked(providerName, code, tenant);
            return status;
        }
    }

    /**
     * Executes an upstream API provider request and returns the interpreted result as JSON.
     * <p>
     * The result cache has already been probed (and missed) in {@code proxyRequest},
     * so this method only handles the circuit breaker, the upstream HTTP call,
     * response interpretation, and the cache write.
     *
     * @param provider The provider configuration.
     * @param providerName The provider display name for logging.
     * @param forwardUrl The validated string to look up (host or normalized URL).
     * @return A {@link ResponseEntity} containing {@code {"result": "<value>"}},
     *         or an appropriate error response on failure.
     */
    private ResponseEntity<String> executeUpstream(@NonNull Provider provider,
                                                   @NonNull String providerName,
                                                   @NonNull String forwardUrl) {
        // Skip the upstream call if the circuit breaker is open, or half-open with its trial calls taken
        if (circuitBreaker.isCallRejected(providerName)) {
            return ErrorUtil.RESP_429;
        }

        // Paths that record no outcome (e.g. a 4xx caused by the query) must return the permission
        AtomicBoolean outcomeRecorded = new AtomicBoolean();

        try {
            return callUpstream(provider, providerName, forwardUrl, outcomeRecorded);
        } finally {
            if (!outcomeRecorded.get()) {
                circuitBreaker.releasePermission(providerName);
            }
        }
    }

    /**
     * Performs the upstream call for {@link #executeUpstream} once the circuit breaker has admitted it.
     *
     * @param provider The provider configuration.
     * @param providerName The provider display name for logging.
     * @param forwardUrl The validated string to look up (host or normalized URL).
     * @param outcomeRecorded Set once a success or failure has been recorded with the circuit breaker.
     * @return The response, as described on {@link #executeUpstream}.
     */
    @SuppressWarnings("NestedMethodCall")
    private ResponseEntity<String> callUpstream(@NonNull Provider provider,
                                                @NonNull String providerName,
                                                @NonNull String forwardUrl,
                                                @NonNull AtomicBoolean outcomeRecorded) {
        String requestUrl = provider.buildRequestUrl(forwardUrl);
        ClassicRequestBuilder requestBuilder = ClassicRequestBuilder
                .create(provider.getMethod().name())
                .setUri(requestUrl);

        Map<String, Object> requestBody = provider.buildBody(forwardUrl);

        if (requestBody != null) {
            String jsonBody;

            try {
                jsonBody = JacksonUtil.MAPPER.writeValueAsString(requestBody);
            } catch (@SuppressWarnings("OverlyBroadCatchBlock") Exception e) {
                log.error("[{}] Failed to serialize request body: {} ({})",
                        providerName, e.getMessage(), e.getClass().getName());
                return ErrorUtil.RESP_502;
            }

            requestBuilder.setEntity(jsonBody, ContentType.APPLICATION_JSON);
        }

        // Applies provider-specific headers (e.g., API key headers)
        for (Map.Entry<String, String> header : provider.getHeaders().entrySet()) {
            requestBuilder.addHeader(header.getKey(), header.getValue());
        }

        long callStart = System.nanoTime();

        try {
            ClassicHttpRequest httpRequest = requestBuilder.build();

            return httpClient.execute(httpRequest, (ClassicHttpResponse response) -> {
                long durationNanos = System.nanoTime() - callStart;
                int statusCode = response.getCode();
                HttpEntity entity = response.getEntity();
                byte[] responseBytes;

                try {
                    responseBytes = EntityUtils.toByteArray(entity, MAX_RESPONSE_BYTES + 1);
                } catch (IOException e) {
                    EntityUtils.consumeQuietly(entity);
                    log.error("[{}] Failed to read response body: {}", providerName, e.getClass().getName());
                    return ErrorUtil.RESP_502;
                }

                if (responseBytes.length > MAX_RESPONSE_BYTES) {
                    log.warn("[{}] Upstream response exceeded {} bytes; rejecting", providerName, MAX_RESPONSE_BYTES);
                    return ErrorUtil.RESP_502;
                }

                // A 404 from providers that report misses this way (e.g. BforeAI) is a valid
                // "not in database" answer, not a failure: fall through to interpret-and-cache
                boolean notFoundIsValid = statusCode == 404 && provider.isNotFoundValidResponse();

                // Rejects non-200 responses with provider-specific error mapping
                if (statusCode != 200 && !notFoundIsValid) {
                    log.warn("[{}] Upstream request failed with status code: {}", providerName, statusCode);

                    return switch (statusCode) {
                        case 400 -> {
                            log.warn("[{}] Upstream returned 400 ({} body bytes)", providerName, responseBytes.length);
                            yield ErrorUtil.RESP_400;
                        }

                        case 401, 498 -> {
                            log.error("[{}] Upstream rejected API key (HTTP {})", providerName, statusCode);
                            yield ErrorUtil.RESP_502;
                        }

                        case 404 -> ErrorUtil.RESP_404;
                        case 415 -> ErrorUtil.RESP_415;

                        case 422 -> {
                            log.warn("[{}] Upstream returned 422 ({} body bytes)", providerName, responseBytes.length);
                            yield ErrorUtil.RESP_422;
                        }

                        case 429 -> {
                            circuitBreaker.recordFailure(providerName, durationNanos, new RuntimeException("HTTP 429"));
                            outcomeRecorded.set(true);
                            yield ErrorUtil.RESP_429;
                        }

                        default -> {
                            if (statusCode >= 500) {
                                circuitBreaker.recordFailure(providerName, durationNanos, new RuntimeException("HTTP " + statusCode));
                                outcomeRecorded.set(true);
                            }
                            yield ErrorUtil.RESP_502;
                        }
                    };
                }

                // Rejects empty responses
                if (responseBytes.length == 0) {
                    log.error("[{}] Upstream response was empty", providerName);
                    circuitBreaker.recordFailure(providerName, durationNanos, new IOException("Empty response body"));
                    outcomeRecorded.set(true);
                    return ErrorUtil.RESP_502;
                }

                LookupVerdict verdict = provider.interpretAll(responseBytes, forwardUrl);

                // Log the domain if the result is MALICIOUS or PHISHING for false-positive monitoring.
                // This is never logged for benign results, and logs aren't stored to disk or sent to external systems.
                if (verdict.primary() == LookupResult.MALICIOUS || verdict.primary() == LookupResult.PHISHING) {
                    log.warn("[{}] Result for '{}': {}", providerName, forwardUrl, verdict.primary().getValue());
                }

                // Every provider interpreter returns FAILED for a body it cannot read (an error page
                // served with HTTP 200, a changed schema), so that counts toward the breaker like a 5xx
                if (verdict.isFailed()) {
                    circuitBreaker.recordFailure(providerName, durationNanos, new IOException("Unusable response body"));
                } else {
                    circuitBreaker.recordSuccess(providerName, durationNanos);
                }

                outcomeRecorded.set(true);

                // Caches the result for future requests
                if (provider instanceof AbstractProvider ap) {
                    ap.putCachedResult(forwardUrl, verdict);
                }
                return resultResponse(verdict, providerName);
            });
        } catch (SocketTimeoutException | ConnectionRequestTimeoutException | NoHttpResponseException e) {
            long durationNanos = System.nanoTime() - callStart;
            log.error("[{}] Upstream request timed out ({})", providerName, e.getClass().getName());
            circuitBreaker.recordFailure(providerName, durationNanos, e);
            outcomeRecorded.set(true);
            return ErrorUtil.RESP_504;
        } catch (UnknownHostException e) {
            log.error("[{}] Upstream request blocked by SSRF resolver", providerName, e);
            return ErrorUtil.RESP_502;
        } catch (SocketException e) {
            // Connection refused or reset: the provider host is down, so this must count toward the breaker
            log.error("[{}] Upstream request failed due to socket error ({})", providerName, e.getClass().getName());
            circuitBreaker.recordFailure(providerName, System.nanoTime() - callStart, e);
            outcomeRecorded.set(true);
            return ErrorUtil.RESP_502;
        } catch (IOException e) {
            log.error("[{}] Upstream request failed due to I/O error ({})", providerName, e.getClass().getName());
            circuitBreaker.recordFailure(providerName, System.nanoTime() - callStart, e);
            outcomeRecorded.set(true);
            return ErrorUtil.RESP_502;
        } catch (@SuppressWarnings("OverlyBroadCatchBlock") Exception e) {
            log.error("[{}] Unexpected error during upstream request ({})", providerName, e.getClass().getName(), e);
            return ErrorUtil.RESP_502;
        }
    }

    /**
     * Resolves a single provider's verdict for the /check aggregator against an already-validated URL.
     * <p>
     * This reuses the same per-provider machinery as {@link #proxyRequest}: the result cache, the
     * request coalescer, the DNS and local-list lookups, the circuit breaker, and the upstream cache
     * write. It differs only in that it skips the per-request IP rate limiting and body validation,
     * which the /check endpoint performs once up front, and returns a {@link LookupVerdict} instead of
     * an HTTP response so that a single failing provider degrades to {@code failed} in the grid rather
     * than aborting the whole scan.
     *
     * @param provider The enabled provider to resolve.
     * @param prepared The URL prepared once for this scan.
     * @return The provider's verdict, or {@link LookupVerdict#FAILED} if the lookup could not complete.
     */
    public @NonNull LookupVerdict resolveForCheck(@NonNull Provider provider, @NonNull PreparedUrl prepared) {
        String providerName = provider.getDisplayName();
        String endpointName = provider.getEndpointName();

        Descriptor descriptor = LocalListUtil.findByEndpointName(endpointName);
        boolean stripToBareHost = provider.isStripToBareHost();
        boolean hostKeyed = provider instanceof AbstractDNSProvider || provider.isStripToHost() || stripToBareHost;

        String lookupKey;

        if (stripToBareHost) {
            // Mirrors proxyRequest: an IP literal cannot be looked up by bare-host providers and is
            // reported as FAILED rather than allowed; a bare public suffix stays ALLOWED.
            if (NetworkUtil.isIpLiteral(prepared.host())) {
                metrics.recordRequest(providerName, TenantService.PUBLIC);
                return LookupVerdict.FAILED;
            }

            if (!prepared.hasRegistrableDomain()) {
                metrics.recordRequest(providerName, TenantService.PUBLIC);

                if (provider instanceof AbstractProvider ap) {
                    ap.putCachedResult(prepared.bareHost(), LookupVerdict.ALLOWED);
                }
                return LookupVerdict.ALLOWED;
            }

            lookupKey = prepared.bareHost();
        } else if (hostKeyed) {
            lookupKey = prepared.host();
        } else {
            lookupKey = prepared.canonicalUrl();
        }

        // Probe the result cache for API and DNS providers (local lists are looked up in memory)
        if (descriptor == null && provider instanceof AbstractProvider ap) {
            LookupVerdict cached = ap.getCachedResult(lookupKey);

            if (cached != null) {
                metrics.recordRequest(providerName, TenantService.PUBLIC);
                metrics.recordCacheHit();
                return cached;
            }

            metrics.recordCacheMiss();
        }

        metrics.recordRequest(providerName, TenantService.PUBLIC);

        String coalesceKey = endpointName + '\u0000' + lookupKey;
        String key = lookupKey;

        if (provider instanceof AbstractDNSProvider dnsProvider) {
            return verdictCoalescer.get(coalesceKey, () -> dnsProvider.lookupAndCache(key));
        }

        if (descriptor != null) {
            return verdictCoalescer.get(coalesceKey, () -> LookupVerdict.of(LocalListUtil.lookup(descriptor, key)));
        }

        // Share the ResponseEntity coalescer with the extension endpoint so duplicate in-flight
        // upstream calls collapse into one, then rebuild the verdict from the response
        ResponseEntity<String> response = coalescer.get(coalesceKey, () -> executeUpstream(provider, providerName, key));
        return verdictFromResponse(response);
    }

    /**
     * Rebuilds a {@link LookupVerdict} from an HTTP response produced by {@link #executeUpstream}.
     * <p>
     * A 429 maps to {@link LookupVerdict#RATE_LIMITED}; any other non-200 or unparseable body maps to
     * {@link LookupVerdict#FAILED}. A 200 body is parsed for its {@code results} array (falling back to
     * the scalar {@code result}) and rebuilt into a verdict.
     *
     * @param response The response returned by the upstream execution.
     * @return The reconstructed verdict, never empty.
     */
    @SuppressWarnings("NestedMethodCall")
    private static @NonNull LookupVerdict verdictFromResponse(@NonNull ResponseEntity<String> response) {
        int code = response.getStatusCode().value();

        if (code == 429) {
            return LookupVerdict.RATE_LIMITED;
        }

        String body = response.getBody();

        if (code != 200 || body == null || body.isEmpty()) {
            return LookupVerdict.FAILED;
        }

        try {
            Map<String, Object> parsed = JacksonUtil.MAPPER.readValue(body, JacksonUtil.MAP_TYPE_OBJECT);
            List<LookupResult> results = new ArrayList<>();
            Object resultsValue = parsed.get("results");

            if (resultsValue instanceof List<?> list) {
                for (Object element : list) {
                    LookupResult mapped = RESULT_BY_VALUE.get(String.valueOf(element));

                    if (mapped != null) {
                        results.add(mapped);
                    }
                }
            }

            if (results.isEmpty()) {
                LookupResult mapped = RESULT_BY_VALUE.get(String.valueOf(parsed.get("result")));

                if (mapped != null) {
                    results.add(mapped);
                }
            }
            return results.isEmpty() ? LookupVerdict.FAILED : LookupVerdict.of(results);
        } catch (@SuppressWarnings("OverlyBroadCatchBlock") Exception e) {
            log.warn("Failed to parse upstream verdict for /check: {}", e.getClass().getName());
            return LookupVerdict.FAILED;
        }
    }

    /**
     * Serializes a {@link LookupVerdict} into a JSON response.
     * <p>
     * Emits both a backward-compatible {@code "result"} scalar (the single most severe
     * {@link LookupResult}, for clients that expect one value) and a {@code "results"} array
     * containing every result in the verdict, severity-ordered. Single-result providers therefore
     * produce {@code {"result":"x","results":["x"]}}; multi-category providers such as AlphaMountain
     * produce {@code {"result":"malicious","results":["malicious","newly_registered",...]}}.
     *
     * @param verdict      The verdict to serialize.
     * @param providerName The provider display name for error logging.
     * @return A {@link ResponseEntity} with the JSON body, or a 502 on serialization failure.
     */
    @SuppressWarnings("NestedMethodCall")
    private static @NonNull ResponseEntity<String> resultResponse(@NonNull LookupVerdict verdict,
                                                                  @NonNull String providerName) {
        try {
            Map<String, Object> payload = LinkedHashMap.newLinkedHashMap(2);
            payload.put("result", verdict.primary().getValue());
            payload.put("results", verdict.values());

            String responseBody = JacksonUtil.MAPPER.writeValueAsString(payload);
            return ResponseEntity.ok().contentType(MediaType.APPLICATION_JSON).body(responseBody);
        } catch (@SuppressWarnings("OverlyBroadCatchBlock") Exception e) {
            log.error("[{}] Failed to serialize result: {} ({})", providerName, e.getMessage(), e.getClass().getName());
            return ErrorUtil.RESP_502;
        }
    }
}
