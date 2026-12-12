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

import com.github.benmanes.caffeine.cache.Cache;
import com.github.benmanes.caffeine.cache.Caffeine;
import io.github.bucket4j.Bandwidth;
import io.github.bucket4j.Bucket;
import jakarta.servlet.http.HttpServletRequest;
import lombok.extern.slf4j.Slf4j;
import net.foulest.ospreyproxy.util.ErrorUtil;
import net.foulest.ospreyproxy.util.JacksonUtil;
import net.foulest.ospreyproxy.util.RequestUtil;
import net.foulest.ospreyproxy.util.reporting.ReceivedPayload;
import org.jspecify.annotations.NonNull;
import org.jspecify.annotations.Nullable;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;
import tools.jackson.databind.DeserializationFeature;
import tools.jackson.databind.JsonNode;

import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.ArrayDeque;
import java.util.Collection;
import java.util.Deque;
import java.util.List;
import java.util.regex.Pattern;

/**
 * Throwaway reference receiver for the extension's {@code ReportingEndpoint} policy, backing the
 * "check my reporting setup" page on the website.
 * <p>
 * An MSP technician opens the site page, which generates a random session token and shows the URL
 * {@code /reporting/test/{token}}. The technician sets that URL as the {@code ReportingEndpoint} on a
 * pilot endpoint; the extension POSTs its event batches and heartbeats here, and the page polls
 * {@code GET /reporting/test/{token}} to display and validate what arrived. Nothing is persisted:
 * payloads live in a small in-memory ring per token and the whole session evaporates minutes after
 * the last touch. This is a configuration checker, not a place to point a production fleet.
 * <p>
 * The token is never issued by the server. The page invents it client-side, so an unused token holds
 * no state and a GET for it simply returns an empty list. Bodies must be valid JSON and are stored
 * verbatim; validation of the reporting schema happens on the page, keeping this endpoint dumb.
 */
@Slf4j
@RestController
@ConditionalOnProperty(name = "osprey.reporting-test.enabled", havingValue = "true")
public class ReportingTestHandler {

    // Tokens are page-generated (crypto.randomUUID or similar); constrain the shape so the path
    // cannot be abused as arbitrary keyspace.
    private static final Pattern TOKEN_PATTERN = Pattern.compile("[A-Za-z0-9-]{16,64}");

    // One stored payload's raw JSON is capped here, matching the SecurityFilter's reporting-test
    // body ceiling so nothing the filter admits is rejected here.
    private static final int MAX_PAYLOAD_BYTES = 262_144;

    // Most recent payloads kept per session; a fresh pilot endpoint sends far fewer.
    private static final int MAX_PAYLOADS_PER_SESSION = 30;

    // Total raw JSON bytes kept per session, so large batches cannot multiply into excessive memory.
    private static final int MAX_BYTES_PER_SESSION = 1_048_576;

    // Sessions keyed by token, evicted shortly after the page stops polling. Each value is an immutable
    // snapshot replaced on every POST, so the cache re-weighs it; together the sessions are bounded by
    // one character budget, and a fixed per-session weight keeps their count within maxSessions.
    private final Cache<String, List<ReceivedPayload>> sessions;

    // Per-IP buckets so one caller cannot spray the endpoint
    private final Cache<String, Bucket> ipBuckets = Caffeine.newBuilder()
            .expireAfterAccess(Duration.ofHours(1))
            .maximumSize(20_000)
            .build();

    private final Bandwidth ipBandwidth;

    /**
     * @param sessionTtlMinutes Minutes an idle session (no POST and no poll) survives before eviction.
     * @param maxSessions Maximum concurrent sessions held in memory.
     * @param rateCapacity Requests one IP may make per rate window, across POST and GET combined.
     * @param rateWindowSeconds The rate window length in seconds.
     * @param maxTotalChars Characters of raw JSON all sessions together may hold, including a
     *                      {@code maxTotalChars / maxSessions} share each session reserves.
     * @throws IllegalArgumentException If {@code maxSessions} is not positive, or the budget left after
     *                                  one session's reserved share cannot hold a full session.
     */
    public ReportingTestHandler(@Value("${osprey.reporting-test.session-ttl-minutes:30}") long sessionTtlMinutes,
                                @Value("${osprey.reporting-test.max-sessions:300}") long maxSessions,
                                @Value("${osprey.reporting-test.rate.capacity:120}") long rateCapacity,
                                @Value("${osprey.reporting-test.rate.window-seconds:60}") long rateWindowSeconds,
                                @Value("${osprey.reporting-test.max-total-chars:33554432}") long maxTotalChars) {
        if (maxSessions <= 0) {
            throw new IllegalArgumentException("osprey.reporting-test.max-sessions must be positive");
        }

        // A full session keeps up to MAX_BYTES_PER_SESSION characters plus the newest payload it kept anyway
        long sessionReserve = maxTotalChars / maxSessions;

        if (sessionReserve > Integer.MAX_VALUE - (MAX_BYTES_PER_SESSION + MAX_PAYLOAD_BYTES)
                || maxTotalChars - sessionReserve < MAX_BYTES_PER_SESSION + MAX_PAYLOAD_BYTES) {
            throw new IllegalArgumentException("osprey.reporting-test.max-total-chars cannot hold one full session");
        }

        int reserve = (int) sessionReserve;

        // Runs eviction on the writing thread, so the budget holds as soon as receive() returns
        sessions = Caffeine.newBuilder()
                .expireAfterAccess(Duration.ofMinutes(sessionTtlMinutes))
                .maximumWeight(maxTotalChars)
                .weigher((String token, List<ReceivedPayload> payloads) -> reserve + charCount(payloads))
                .executor(Runnable::run)
                .build();

        ipBandwidth = Bandwidth.builder()
                .capacity(rateCapacity)
                .refillGreedy(rateCapacity, Duration.ofSeconds(rateWindowSeconds))
                .build();
    }

    /**
     * Receives one reporting POST (an event batch or a heartbeat) for a session and stores it.
     * Mirrors what a real receiver should do: accept JSON, return 2xx. A non-2xx other than 429 is
     * treated as a permanent rejection by the extension, so malformed input gets 400.
     *
     * @param token The page-generated session token from the path.
     * @param body The raw JSON body the extension sent.
     * @param request The incoming request, for the Authorization check and rate limiting.
     * @return {@code 200 {"ok":true}} on success.
     */
    @PostMapping(value = "/reporting/test/{token}", produces = MediaType.APPLICATION_JSON_VALUE)
    public @NonNull ResponseEntity<String> receive(@PathVariable @NonNull String token,
                                                   @RequestBody @NonNull String body,
                                                   @NonNull HttpServletRequest request) {
        ResponseEntity<String> rejection = reject(token, request);

        if (rejection != null) {
            return rejection;
        }

        if (body.getBytes(StandardCharsets.UTF_8).length > MAX_PAYLOAD_BYTES) {
            return ErrorUtil.RESP_400;
        }

        // Must be exactly one JSON value (trailing tokens would break out of the poll response, and a
        // whitespace-only body parses to a missing node that would leave "body": empty in it);
        // stored verbatim so the page sees exactly what the extension sent
        try {
            JsonNode node = JacksonUtil.MAPPER.readerFor(JsonNode.class)
                    .with(DeserializationFeature.FAIL_ON_TRAILING_TOKENS)
                    .readTree(body);

            if (node.isMissingNode()) {
                log.warn("Rejected reporting-test payload that is not valid JSON");
                return ErrorUtil.RESP_400;
            }
        } catch (Exception ex) {
            log.warn("Rejected reporting-test payload that is not valid JSON");
            return ErrorUtil.RESP_400;
        }

        boolean authPresent = request.getHeader(HttpHeaders.AUTHORIZATION) != null;
        ReceivedPayload payload = new ReceivedPayload(System.currentTimeMillis(), authPresent, body);

        // Replaces the session's snapshot atomically, so the cache re-weighs it against the global budget
        sessions.asMap().compute(token, (ignored, previous) -> appendAndTrim(previous, payload));
        return ResponseEntity.ok().contentType(MediaType.APPLICATION_JSON).body("{\"ok\":true}");
    }

    /**
     * Returns everything received for a session, oldest first, for the site page to poll. A token
     * nothing has posted to yet returns an empty list rather than an error, since the page starts
     * polling before the technician has finished configuring the endpoint.
     *
     * @param token The page-generated session token from the path.
     * @param request The incoming request, for rate limiting.
     * @return {@code {"payloads":[{"receivedAt":...,"authPresent":...,"body":{...}}, ...]}}
     */
    @GetMapping(value = "/reporting/test/{token}", produces = MediaType.APPLICATION_JSON_VALUE)
    public @NonNull ResponseEntity<String> poll(@PathVariable @NonNull String token,
                                                @NonNull HttpServletRequest request) {
        ResponseEntity<String> rejection = reject(token, request);

        if (rejection != null) {
            return rejection;
        }

        List<ReceivedPayload> payloads = sessions.getIfPresent(token);
        StringBuilder out = new StringBuilder(256);
        out.append("{\"payloads\":[");

        if (payloads != null) {
            boolean first = true;

            for (ReceivedPayload payload : payloads) {
                if (!first) {
                    out.append(',');
                }

                first = false;

                out.append("{\"receivedAt\":").append(payload.receivedAt())
                        .append(",\"authPresent\":").append(payload.authPresent())
                        .append(",\"body\":").append(payload.rawJson())
                        .append('}');
            }
        }

        out.append("]}");
        return ResponseEntity.ok()
                .contentType(MediaType.APPLICATION_JSON)
                .header(HttpHeaders.CACHE_CONTROL, "no-store")
                .body(out.toString());
    }

    /**
     * Builds a session's next snapshot: the previous payloads plus the new one, dropping the oldest
     * while the session holds more than {@link #MAX_PAYLOADS_PER_SESSION} payloads or
     * {@link #MAX_BYTES_PER_SESSION} characters. The newest payload is always kept.
     *
     * @param previous The session's current snapshot, or {@code null} for a new session.
     * @param payload The payload just received.
     * @return The new immutable snapshot, oldest first.
     */
    private static @NonNull List<ReceivedPayload> appendAndTrim(@Nullable List<ReceivedPayload> previous,
                                                                @NonNull ReceivedPayload payload) {
        Deque<ReceivedPayload> next = previous == null ? new ArrayDeque<>() : new ArrayDeque<>(previous);
        next.addLast(payload);
        long chars = charCount(next);

        while (next.size() > 1 && (next.size() > MAX_PAYLOADS_PER_SESSION || chars > MAX_BYTES_PER_SESSION)) {
            chars -= next.removeFirst().rawJson().length();
        }
        return List.copyOf(next);
    }

    /**
     * Counts the raw JSON characters a session's payloads hold.
     *
     * @param payloads The session's payloads.
     * @return The total {@code rawJson} length, at most about 1.3 million (the per-session cap plus one payload).
     */
    private static int charCount(@NonNull Collection<ReceivedPayload> payloads) {
        int chars = 0;

        for (ReceivedPayload payload : payloads) {
            chars += payload.rawJson().length();
        }
        return chars;
    }

    /**
     * Shared token and rate-limit gate for both verbs.
     *
     * @param token The session token from the path.
     * @param request The incoming request.
     * @return An error response to return, or {@code null} when the request may proceed.
     */
    private @Nullable ResponseEntity<String> reject(@NonNull String token, @NonNull HttpServletRequest request) {
        if (!TOKEN_PATTERN.matcher(token).matches()) {
            return ErrorUtil.RESP_400;
        }

        String hashedIp = RequestUtil.hashClientIp(request, "reporting-test");
        Bucket bucket = ipBuckets.get(hashedIp, ignored -> Bucket.builder().addLimit(ipBandwidth).build());

        if (!bucket.tryConsume(1)) {
            return ErrorUtil.RESP_429;
        }
        return null;
    }
}
