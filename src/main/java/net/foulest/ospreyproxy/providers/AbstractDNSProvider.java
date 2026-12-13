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
package net.foulest.ospreyproxy.providers;

import lombok.AllArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import net.foulest.ospreyproxy.result.LookupResult;
import net.foulest.ospreyproxy.result.LookupVerdict;
import net.foulest.ospreyproxy.services.CircuitBreakerService;
import net.foulest.ospreyproxy.util.HttpClientFactory;
import net.foulest.ospreyproxy.util.JacksonUtil;
import net.foulest.ospreyproxy.util.dns.Accept;
import net.foulest.ospreyproxy.util.dns.DNSFormat;
import net.foulest.ospreyproxy.util.dns.DNSUtil;
import org.apache.hc.client5.http.classic.methods.HttpGet;
import org.apache.hc.client5.http.impl.classic.CloseableHttpClient;
import org.apache.hc.core5.http.*;
import org.apache.hc.core5.http.io.entity.EntityUtils;
import org.jspecify.annotations.NonNull;
import org.jspecify.annotations.Nullable;

import java.io.Closeable;
import java.io.IOException;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.stream.Collectors;

/**
 * Abstract base class for DNS providers, handling the common logic of fetching and interpreting DNS responses.
 */
@Slf4j
@AllArgsConstructor
public abstract class AbstractDNSProvider extends AbstractProvider {

    // Shared HTTP/2 client across DNS providers.
    private static final CloseableHttpClient FILTERING_CLIENT =
            HttpClientFactory.createHttp2Client(5, 5, 5, 10);

    // Shared classic HTTP/1.1 client for providers that explicitly opt out of the HTTP/2 client.
    private static final CloseableHttpClient LEGACY_FILTERING_CLIENT =
            HttpClientFactory.createHttp1Client(5, 5, 10);

    private static final AtomicBoolean SHARED_CLIENTS_CLOSED = new AtomicBoolean(false);

    private static final Set<DNSFormat> NAME_PARAMETER_FORMATS =
            Set.of(DNSFormat.NAME_MESSAGE, DNSFormat.NAME_JSON);

    private static final Set<DNSFormat> MESSAGE_RESPONSE_FORMATS =
            Set.of(DNSFormat.NAME_MESSAGE, DNSFormat.PATH_MESSAGE);

    // Injected by Spring into each concrete @Component subclass
    private final CircuitBreakerService circuitBreakerService;

    protected @NonNull CloseableHttpClient getDnsHttpClient() {
        return isUsingOldHTTP() ? LEGACY_FILTERING_CLIENT : FILTERING_CLIENT;
    }

    /**
     * Closes shared DNS HTTP clients. Safe to call more than once.
     */
    public static void closeSharedClients() {
        if (!SHARED_CLIENTS_CLOSED.compareAndSet(false, true)) {
            return;
        }

        closeHttpClient("DNS HTTP/2", FILTERING_CLIENT);
        closeHttpClient("legacy DNS HTTP/1.1", LEGACY_FILTERING_CLIENT);
    }

    /**
     * Closes a shared DNS HTTP client.
     *
     * @param clientName Human-readable client name for logging.
     * @param client The client to close.
     */
    private static void closeHttpClient(@NonNull String clientName, @NonNull Closeable client) {
        try {
            client.close();
        } catch (IOException e) {
            log.warn("Failed to close {} client: {} ({})", clientName, e.getMessage(), e.getClass().getName());
        }
    }

    /**
     * Performs a live DNS-filter lookup for the given host and caches the result.
     * The caller (ProxyHandler) has already probed the cache and recorded hit/miss
     * metrics; this method only handles the circuit breaker, the lookup itself,
     * and the cache write.
     *
     * @param host The hostname to lookup, e.g. "example.com".
     * @return The {@link LookupVerdict} for this host, or {@link LookupVerdict#RATE_LIMITED} if the circuit breaker is open.
     */
    public final @NonNull LookupVerdict lookupAndCache(@NonNull String host) {
        String displayName = getDisplayName();

        // Skips the lookup if the breaker is open, or half-open with its trial calls taken
        if (circuitBreakerService.isCallRejected(displayName)) {
            return LookupVerdict.RATE_LIMITED;
        }

        // Paths that record no outcome (e.g. a 4xx caused by the query) must return the permission
        AtomicBoolean outcomeRecorded = new AtomicBoolean();
        LookupVerdict verdict;

        try {
            verdict = LookupVerdict.of(lookup(host, outcomeRecorded));
        } finally {
            if (!outcomeRecorded.get()) {
                circuitBreakerService.releasePermission(displayName);
            }
        }

        putCachedResult(host, verdict);
        return verdict;
    }

    /**
     * Checks a hostname against this provider's DNS filter.
     * <p>
     * Handles the full fetch-and-interpret cycle; subclasses only implement {@link #interpret}.
     *
     * @param host The hostname to lookup, e.g. "example.com".
     * @param outcomeRecorded Set once a success or failure has been recorded with the circuit breaker.
     * @return The {@link LookupResult} for this host.
     */
    @SuppressWarnings("NestedMethodCall")
    private LookupResult lookup(@NonNull String host, @NonNull AtomicBoolean outcomeRecorded) {
        String displayName = getDisplayName();
        String url = getApiUrl();
        DNSFormat format = getDnsFormat();

        // IPv6 literals pass host validation but have no DNS name to filter; skip without an exception
        if (host.indexOf(':') >= 0) {
            return LookupResult.FAILED;
        }

        try {
            boolean usesNameParameter = NAME_PARAMETER_FORMATS.contains(format);
            String encodedUrl = url + (usesNameParameter
                    ? DNSUtil.encodeHostParam(host)
                    : DNSUtil.buildBase64Query(host));

            long startNanos = System.nanoTime();

            // fetchBytes records failures but not success: a 200 the resolver filled with something that
            // is not a DNS answer counts toward the breaker, so success is recorded only once it is understood
            if (MESSAGE_RESPONSE_FORMATS.contains(format)) {
                byte[] response = fetchBytes(encodedUrl, Accept.DNS_MESSAGE, displayName, outcomeRecorded);

                if (response == null) {
                    return LookupResult.FAILED;
                }

                if (!isDnsResponse(response)) {
                    log.warn("[{}] DNS response is not a DNS message ({} bytes)", displayName, response.length);
                    recordMalformed(displayName, startNanos, outcomeRecorded);
                    return LookupResult.FAILED;
                }

                int rcode = response[3] & 0x0F;

                if (!isAnswerRcode(rcode)) {
                    log.warn("[{}] DNS response is not a usable answer (RCODE {})", displayName, rcode);
                    recordAnswered(displayName, startNanos, outcomeRecorded);
                    return LookupResult.FAILED;
                }
                return interpretAndRecord(response, null, displayName, startNanos, outcomeRecorded);
            }

            byte[] body = fetchBytes(encodedUrl, Accept.DNS_JSON, displayName, outcomeRecorded);

            if (body == null) {
                return LookupResult.FAILED;
            }

            Map<String, Object> response = parseDnsJson(body, displayName);

            if (response == null || !(response.get("Status") instanceof Number status)) {
                if (response != null) {
                    log.warn("[{}] DNS JSON response has no numeric Status", displayName);
                }

                recordMalformed(displayName, startNanos, outcomeRecorded);
                return LookupResult.FAILED;
            }

            if (!isAnswerRcode(status.intValue())) {
                log.warn("[{}] DNS response is not a usable answer (Status {})", displayName, status);
                recordAnswered(displayName, startNanos, outcomeRecorded);
                return LookupResult.FAILED;
            }
            return interpretAndRecord(null, response, displayName, startNanos, outcomeRecorded);
        } catch (@SuppressWarnings("OverlyBroadCatchBlock") Exception e) {
            log.warn("[{}] Failed to perform lookup ({})", displayName, e.getClass().getName(), e);
            return LookupResult.FAILED;
        }
    }

    /**
     * Checks that a wire-format body is a DNS response at all: a full 12-byte header with the QR
     * (response) bit set. Anything else means the resolver is misbehaving.
     *
     * @param response The raw body.
     * @return {@code true} if the body starts with a DNS response header.
     */
    private static boolean isDnsResponse(byte @NonNull [] response) {
        return response.length >= 12 && (response[2] & 0x80) != 0;
    }

    /**
     * Whether an RCODE (or DNS JSON {@code Status}) is a real answer. Only NOERROR and NXDOMAIN are
     * answers (filtering resolvers signal a block with either); SERVFAIL, REFUSED and the other codes
     * mean the resolver did not evaluate the name, so they must not be reported as clean. They are
     * still well-formed replies about that one name, so they do not count against the resolver.
     *
     * @param rcode The response code.
     * @return {@code true} for NOERROR or NXDOMAIN.
     */
    private static boolean isAnswerRcode(int rcode) {
        return rcode == 0 || rcode == 3;
    }

    /**
     * Interprets a well-formed answer and records the call's outcome: success once the provider has
     * read it, failure if its interpreter cannot (a truncated or garbled answer section).
     *
     * @param rawBytes The wire-format answer, or {@code null} for JSON providers.
     * @param jsonResponse The parsed JSON answer, or {@code null} for wire-format providers.
     * @param displayName The provider name for the breaker.
     * @param startNanos When the fetch started.
     * @param outcomeRecorded Set once the outcome has been recorded with the circuit breaker.
     * @return The interpreted result.
     */
    private LookupResult interpretAndRecord(byte @Nullable [] rawBytes,
                                            @Nullable Map<String, Object> jsonResponse,
                                            @NonNull String displayName,
                                            long startNanos,
                                            @NonNull AtomicBoolean outcomeRecorded) {
        LookupResult result;

        try {
            result = interpret(rawBytes, jsonResponse);
        } catch (RuntimeException | Error e) {
            circuitBreakerService.recordFailure(displayName, System.nanoTime() - startNanos, e);
            outcomeRecorded.set(true);
            throw e;
        }

        recordAnswered(displayName, startNanos, outcomeRecorded);
        return result;
    }

    /**
     * Records a reply the resolver gave in a well-formed DNS shape as a success.
     *
     * @param displayName The provider name for the breaker.
     * @param startNanos When the fetch started.
     * @param outcomeRecorded Set once the outcome has been recorded with the circuit breaker.
     */
    private void recordAnswered(@NonNull String displayName, long startNanos, @NonNull AtomicBoolean outcomeRecorded) {
        circuitBreakerService.recordSuccess(displayName, System.nanoTime() - startNanos);
        outcomeRecorded.set(true);
    }

    /**
     * Records an HTTP 200 whose body is not a DNS reply as a failure, like a wrong Content-Type.
     *
     * @param displayName The provider name for the breaker.
     * @param startNanos When the fetch started.
     * @param outcomeRecorded Set once the outcome has been recorded with the circuit breaker.
     */
    private void recordMalformed(@NonNull String displayName, long startNanos, @NonNull AtomicBoolean outcomeRecorded) {
        circuitBreakerService.recordFailure(displayName, System.nanoTime() - startNanos,
                new IOException("Malformed DNS response"));
        outcomeRecorded.set(true);
    }

    /**
     * Specifies the DNS format used by this provider, which determines how the request is built
     * and how the response is interpreted. The default is {@link DNSFormat#PATH_MESSAGE}
     * which works for most providers, but some (e.g. Control D Family) require {@link DNSFormat#NAME_MESSAGE}
     * or {@link DNSFormat#NAME_JSON}.
     * <p>
     * The format determines whether the hostname is encoded as a query parameter or as a base64-encoded DNS message in the path,
     * and whether the response is expected as raw bytes or as JSON.
     *
     * @return The {@link DNSFormat} used by this provider.
     */
    protected DNSFormat getDnsFormat() {
        return DNSFormat.PATH_MESSAGE;
    }

    /**
     * Interprets a DNS response and returns the appropriate {@link LookupResult}.
     * <p>
     * Exactly one of {@code rawBytes} or {@code jsonResponse} will be non-null,
     * based on {@link #getDnsFormat()}.
     *
     * @param rawBytes The raw DNS wire-format response, or {@code null} for JSON providers.
     * @param jsonResponse The parsed DNS JSON response map, or {@code null} for wire-format providers.
     * @return The {@link LookupResult} for this host.
     */
    protected abstract LookupResult interpret(byte @Nullable [] rawBytes,
                                              @Nullable Map<String, Object> jsonResponse);

    /**
     * Extracts the {@code Comment} field from a Cloudflare-style DNS JSON response as a single string.
     * The field may be a {@link String} or a {@link List} of strings; both are handled.
     *
     * @param jsonResponse The parsed DNS JSON response map.
     * @return The comment string, or an empty string if absent or of an unexpected type.
     */
    protected static @NonNull String extractComment(@NonNull Map<String, Object> jsonResponse) {
        Object comment = jsonResponse.get("Comment");

        if (comment == null) {
            return "";
        }

        return switch (comment) {
            case List<?> list -> list.stream().map(Object::toString).collect(Collectors.joining(" "));
            case String s -> s;
            default -> "";
        };
    }

    /**
     * Parses a DNS JSON body into a map.
     *
     * @param body        The response body.
     * @param displayName The provider name for logging.
     * @return The parsed object, or {@code null} if the body is not a JSON object.
     */
    private static @Nullable Map<String, Object> parseDnsJson(byte @NonNull [] body, @NonNull String displayName) {
        try {
            return JacksonUtil.MAPPER.readValue(body, JacksonUtil.MAP_TYPE_OBJECT);
        } catch (@SuppressWarnings("OverlyBroadCatchBlock") Exception e) {
            log.warn("[{}] Failed to parse DNS JSON response ({})", displayName, e.getClass().getName());
            return null;
        }
    }

    /**
     * Fetches raw bytes from the given URL, validating HTTP status and Content-Type. Records every
     * failure with the circuit breaker but never a success: the caller records that once it has
     * confirmed the body is a DNS reply.
     *
     * @param url The full URL to fetch.
     * @param accept The Accept header value (also used for Content-Type validation).
     * @param displayName The provider name for logging.
     * @param outcomeRecorded Set once a failure has been recorded with the circuit breaker.
     * @return The raw response bytes, or {@code null} on failure.
     */
    @SuppressWarnings("NestedMethodCall")
    private byte @Nullable [] fetchBytes(@NonNull String url,
                                         @NonNull CharSequence accept,
                                         @NonNull String displayName,
                                         @NonNull AtomicBoolean outcomeRecorded) {
        long startNanos = System.nanoTime();
        CloseableHttpClient client = getDnsHttpClient();

        try {
            ClassicHttpRequest request = new HttpGet(url);
            request.addHeader("Accept", accept);

            return client.execute(request, (ClassicHttpResponse response) -> {
                int statusCode = response.getCode();
                String contentType = getContentType(response);

                if (statusCode != 200) {
                    EntityUtils.consumeQuietly(response.getEntity());

                    if (statusCode == 429) {
                        circuitBreakerService.recordFailure(displayName, 0L, new RuntimeException("HTTP 429"));
                        outcomeRecorded.set(true);
                    } else if (statusCode >= 500) {
                        circuitBreakerService.recordFailure(displayName, 0L, new RuntimeException("HTTP " + statusCode));
                        outcomeRecorded.set(true);
                    } else {
                        log.warn("[{}] Unexpected status code {} for '{}'", displayName, statusCode, url);
                    }
                    return null;
                }

                // A wrong Content-Type, unreadable or oversized body, or empty body means the resolver
                // is misbehaving, so each counts toward the breaker like a 5xx. Other 4xx statuses are
                // left out above because they reflect the query rather than the resolver's health.
                if (!contentType.contains(accept)) {
                    EntityUtils.consumeQuietly(response.getEntity());
                    log.warn("[{}] Unexpected Content-Type '{}'", displayName, contentType);
                    circuitBreakerService.recordFailure(displayName, System.nanoTime() - startNanos,
                            new IOException("Unexpected Content-Type"));
                    outcomeRecorded.set(true);
                    return null;
                }

                HttpEntity entity = response.getEntity();
                byte[] body;

                try {
                    body = EntityUtils.toByteArray(entity, 64 << 10);
                } catch (IOException e) {
                    EntityUtils.consumeQuietly(entity);
                    log.warn("[{}] Failed to read DNS response body", displayName);
                    circuitBreakerService.recordFailure(displayName, System.nanoTime() - startNanos, e);
                    outcomeRecorded.set(true);
                    return null;
                }

                long totalElapsedMs = (System.nanoTime() - startNanos) / 1_000_000L;

                if (body == null || body.length == 0) {
                    log.warn("[{}] Empty response body after {} ms", displayName, totalElapsedMs);
                    circuitBreakerService.recordFailure(displayName, System.nanoTime() - startNanos,
                            new IOException("Empty response body"));
                    outcomeRecorded.set(true);
                    return null;
                }
                return body;
            });
        } catch (Exception e) {
            long elapsed = System.nanoTime() - startNanos;
            circuitBreakerService.recordFailure(displayName, elapsed, e);
            outcomeRecorded.set(true);
            log.warn("[{}] HTTP fetch failed: {} ({})", displayName, e.getMessage(), e.getClass().getName());
            return null;
        }
    }

    /**
     * Extracts the Content-Type header value from the response.
     *
     * @param response The response to extract the Content-Type from.
     * @return The Content-Type as a String.
     */
    private static @NonNull String getContentType(@NonNull MessageHeaders response) {
        Header header = response.getFirstHeader("Content-Type");
        return header != null ? header.getValue() : "";
    }
}
