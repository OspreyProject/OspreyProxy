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
import net.foulest.ospreyproxy.exceptions.StatusCodeException;
import net.foulest.ospreyproxy.providers.Provider;
import net.foulest.ospreyproxy.result.LookupResult;
import net.foulest.ospreyproxy.result.LookupVerdict;
import net.foulest.ospreyproxy.store.ScanAggregator;
import net.foulest.ospreyproxy.store.ScanRecord;
import net.foulest.ospreyproxy.store.ScanStore;
import net.foulest.ospreyproxy.util.ErrorUtil;
import net.foulest.ospreyproxy.util.JacksonUtil;
import net.foulest.ospreyproxy.util.NetworkUtil;
import net.foulest.ospreyproxy.util.RequestUtil;
import net.foulest.ospreyproxy.util.check.CheckRequest;
import net.foulest.ospreyproxy.util.check.IndexedVerdict;
import net.foulest.ospreyproxy.util.check.PreparedUrl;
import org.jetbrains.annotations.Unmodifiable;
import org.jspecify.annotations.NonNull;
import org.jspecify.annotations.Nullable;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.servlet.mvc.method.annotation.StreamingResponseBody;

import java.io.OutputStream;
import java.net.URI;
import java.net.URLEncoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.*;
import java.util.concurrent.*;
import java.util.regex.Pattern;

/**
 * Public URL-checking aggregator behind {@code osprey.ac/check}.
 * <p>
 * A single POST fans out to every enabled provider and streams one NDJSON line per verdict as it
 * lands, so the page fills in progressively like a multivendor scanner. This endpoint is the only
 * browser-facing surface: the per-provider endpoints stay reachable only by the extension. Because
 * one call touches every provider, the endpoint is gated by its own captcha and its own stricter
 * per-IP rate limits (there is no global limit), and it delegates the actual per-provider work to
 * {@link ProxyHandler#resolveForCheck} so caching, coalescing, and circuit breaking are shared with
 * the extension path rather than duplicated.
 */
@Slf4j
@RestController
public class CheckHandler {

    // NDJSON: one JSON object per line. Not a registered MediaType constant, so it is built once here
    private static final MediaType NDJSON = MediaType.parseMediaType("application/x-ndjson");

    // Context label used for IP-hash log correlation, mirroring the provider-name label elsewhere
    private static final String CONTEXT = "check";
    private static final Pattern HTTPS_PATTERN = Pattern.compile("(?i)^https?://.*");

    private static final EnumSet<LookupResult> CHECK_RESULTS = EnumSet.of(
            LookupResult.FAILED,
            LookupResult.RATE_LIMITED,
            LookupResult.ALLOWED,
            LookupResult.PHISHING,
            LookupResult.MALICIOUS,
            LookupResult.SUSPICIOUS,
            LookupResult.NEWLY_REGISTERED,
            LookupResult.DYNAMIC_DNS
    );

    private static final Set<String> CHECK_RESULT_VALUES = checkResultValues();

    private final ProxyHandler proxyHandler;
    private final List<Provider> providers;

    // Durable aggregate store; null when the store feature is disabled, in which case every scan is
    // live and nothing is persisted, exactly as before the store existed
    private final @Nullable ScanStore store;

    // How long a stored scan is served before a fresh scan is forced
    private final long freshnessMillis;

    // Turnstile config
    private final boolean turnstileEnabled;
    private final String turnstileSecret;
    private final String turnstileVerifyUrl;
    private final Duration turnstileTimeout;
    private final HttpClient turnstileClient;

    // Per-IP rate-limit definitions
    private final Bandwidth burstBandwidth;
    private final Bandwidth sustainedBandwidth;

    // Per-IP token buckets, evicted after an hour of inactivity
    private final Cache<String, Bucket> burstBuckets = Caffeine.newBuilder()
            .expireAfterAccess(Duration.ofHours(1))
            .maximumSize(20_000)
            .build();
    private final Cache<String, Bucket> sustainedBuckets = Caffeine.newBuilder()
            .expireAfterAccess(Duration.ofHours(1))
            .maximumSize(20_000)
            .build();

    // Hard deadline for a single scan; providers still pending past this are reported as failed
    private final long deadlineMillis;

    /**
     * Constructs the aggregator, wiring in the shared proxy logic and reading its own configuration.
     *
     * @param proxyHandler The shared per-provider resolution logic.
     * @param providers All registered providers, injected by Spring.
     * @param storeProvider The provider for the scan store.
     * @param freshnessSeconds How long a stored scan is served before a fresh scan is forced.
     * @param turnstileEnabled Whether captcha verification is enforced.
     * @param turnstileSecret The Cloudflare Turnstile secret key.
     * @param turnstileVerifyUrl The Turnstile siteverify URL.
     * @param turnstileTimeoutSeconds The Turnstile verification request timeout, in seconds.
     * @param burstCapacity Per-IP burst token capacity.
     * @param burstWindowSeconds Per-IP burst refill window, in seconds.
     * @param sustainedCapacity Per-IP sustained token capacity.
     * @param sustainedWindowSeconds Per-IP sustained refill window, in seconds.
     * @param deadlineSeconds Hard per-scan deadline, in seconds.
     */
    @Autowired
    public CheckHandler(@NonNull ProxyHandler proxyHandler,
                        @NonNull List<Provider> providers,
                        @NonNull ObjectProvider<ScanStore> storeProvider,
                        @Value("${osprey.store.freshness-seconds:86400}") long freshnessSeconds,
                        @Value("${osprey.check.turnstile.enabled:false}") boolean turnstileEnabled,
                        @Value("${osprey.check.turnstile.secret:}") String turnstileSecret,
                        @Value("${osprey.check.turnstile.verify-url:https://challenges.cloudflare.com/turnstile/v0/siteverify}") String turnstileVerifyUrl,
                        @Value("${osprey.check.turnstile.timeout-seconds:5}") long turnstileTimeoutSeconds,
                        @Value("${osprey.check.rate.burst-capacity:5}") long burstCapacity,
                        @Value("${osprey.check.rate.burst-window-seconds:20}") long burstWindowSeconds,
                        @Value("${osprey.check.rate.sustained-capacity:40}") long sustainedCapacity,
                        @Value("${osprey.check.rate.sustained-window-seconds:3600}") long sustainedWindowSeconds,
                        @Value("${osprey.check.deadline-seconds:12}") long deadlineSeconds) {
        this(proxyHandler, providers, storeProvider, freshnessSeconds, turnstileEnabled, turnstileSecret,
                turnstileVerifyUrl, turnstileTimeoutSeconds, burstCapacity, burstWindowSeconds, sustainedCapacity,
                sustainedWindowSeconds, deadlineSeconds, HttpClient.newBuilder()
                        .connectTimeout(Duration.ofSeconds(turnstileTimeoutSeconds))
                        .build());
    }

    CheckHandler(@NonNull ProxyHandler proxyHandler,
                 @NonNull List<Provider> providers,
                 @NonNull ObjectProvider<ScanStore> storeProvider,
                 long freshnessSeconds,
                 boolean turnstileEnabled,
                 @NonNull String turnstileSecret,
                 @NonNull String turnstileVerifyUrl,
                 long turnstileTimeoutSeconds,
                 long burstCapacity,
                 long burstWindowSeconds,
                 long sustainedCapacity,
                 long sustainedWindowSeconds,
                 long deadlineSeconds,
                 @NonNull HttpClient turnstileClient) {
        this.proxyHandler = proxyHandler;
        this.providers = List.copyOf(providers);
        store = storeProvider.getIfAvailable();
        freshnessMillis = Duration.ofSeconds(freshnessSeconds).toMillis();

        this.turnstileEnabled = turnstileEnabled;
        this.turnstileSecret = turnstileSecret;
        this.turnstileVerifyUrl = turnstileVerifyUrl;
        turnstileTimeout = Duration.ofSeconds(turnstileTimeoutSeconds);
        this.turnstileClient = turnstileClient;

        burstBandwidth = Bandwidth.builder()
                .capacity(burstCapacity)
                .refillGreedy(burstCapacity, Duration.ofSeconds(burstWindowSeconds))
                .build();

        sustainedBandwidth = Bandwidth.builder()
                .capacity(sustainedCapacity)
                .refillGreedy(sustainedCapacity, Duration.ofSeconds(sustainedWindowSeconds))
                .build();

        deadlineMillis = Duration.ofSeconds(deadlineSeconds).toMillis();

        if (turnstileEnabled && turnstileSecret.isBlank()) {
            log.warn("[check] Turnstile is enabled but no secret is configured; all scans will be rejected");
        }
    }

    /**
     * Handles a scan request. Runs all gating synchronously, then returns a streaming body that
     * fans out to every enabled provider and emits one NDJSON line per verdict.
     *
     * @param body The request body carrying the URL and captcha token.
     * @param request The incoming servlet request, used for IP extraction and captcha remote IP.
     * @return A streaming NDJSON response.
     */
    @PostMapping(value = "/check",
            consumes = MediaType.APPLICATION_JSON_VALUE,
            produces = "application/x-ndjson")
    public ResponseEntity<StreamingResponseBody> check(@RequestBody(required = false) CheckRequest body,
                                                       @NonNull HttpServletRequest request) {
        String hashedIp = RequestUtil.hashClientIp(request, CONTEXT);

        // Per-IP burst and sustained limiters
        if (!bucket(burstBuckets, hashedIp, burstBandwidth).tryConsume(1)
                || !bucket(sustainedBuckets, hashedIp, sustainedBandwidth).tryConsume(1)) {
            throw new StatusCodeException(ErrorUtil.RESP_429);
        }

        String url = body == null ? null : body.url();
        String token = body == null ? null : body.token();

        // Captcha must pass before any provider is contacted
        if (!verifyTurnstile(token, request)) {
            throw new StatusCodeException(ErrorUtil.RESP_403);
        }

        PreparedUrl prepared = prepareUrl(url);

        if (prepared == null) {
            throw new StatusCodeException(ErrorUtil.RESP_400);
        }

        boolean force = body.force();

        // Read-through: serve a fresh stored verdict without touching any provider, unless the caller
        // forced a re-scan. A stale or missing record falls through to a live scan below, and so does a
        // record without a public result page: replaying it would reveal that the exact URL was scanned
        // recently, which GET /result also withholds
        if (store != null && !force) {
            ScanRecord cached = store.get(prepared.canonicalUrl());

            if (cached != null && cached.indexable()
                    && System.currentTimeMillis() - cached.lastScannedAt() < freshnessMillis) {
                StreamingResponseBody stored = out -> streamStored(out, cached);

                return ResponseEntity.ok()
                        .contentType(NDJSON)
                        .header("X-Accel-Buffering", "no")
                        .body(stored);
            }
        }

        List<Provider> active = new ArrayList<>(providers.size());

        for (Provider provider : providers) {
            if (provider.isEnabled()) {
                active.add(provider);
            }
        }

        StreamingResponseBody stream = out -> streamResults(out, active, prepared);

        return ResponseEntity.ok()
                .contentType(NDJSON)
                .header("X-Accel-Buffering", "no")
                .body(stream);
    }

    /**
     * Streams the meta line, one result line per provider as verdicts arrive, and a final done line.
     *
     * @param out The response output stream.
     * @param active The enabled providers to scan.
     * @param prepared The prepared URL.
     */
    private void streamResults(@NonNull OutputStream out,
                               @NonNull List<Provider> active,
                               @NonNull PreparedUrl prepared) {
        boolean[] reported = new boolean[active.size()];

        // Every provider's verdict is collected here so the whole scan can be persisted once it ends
        Map<String, LookupVerdict> collected = LinkedHashMap.newLinkedHashMap(active.size());

        List<String> endpointNames = new ArrayList<>(active.size());

        for (Provider provider : active) {
            endpointNames.add(provider.getEndpointName());
        }

        Map<String, Object> meta = LinkedHashMap.newLinkedHashMap(4);
        meta.put("type", "meta");
        meta.put("url", prepared.canonicalUrl());
        meta.put("count", active.size());
        meta.put("providers", endpointNames);
        writeLine(out, meta);

        int flagged = 0;

        // Per-request virtual-thread pool: one task per provider, results consumed as they complete.
        // Not try-with-resources: close() would wait for stragglers and defeat the deadline.
        ExecutorService pool = Executors.newVirtualThreadPerTaskExecutor();

        try {
            ExecutorCompletionService<IndexedVerdict> completion = new ExecutorCompletionService<>(pool);

            for (int i = 0; i < active.size(); i++) {
                Provider provider = active.get(i);
                int index = i;
                completion.submit(() -> new IndexedVerdict(index, safeResolve(provider, prepared)));
            }

            long deadline = System.nanoTime() + Duration.ofMillis(deadlineMillis).toNanos();

            for (int done = 0; done < active.size(); done++) {
                long remaining = deadline - System.nanoTime();

                if (remaining <= 0L) {
                    break;
                }

                Future<IndexedVerdict> future = completion.poll(remaining, TimeUnit.NANOSECONDS);

                // Deadline reached before this result arrived; stragglers are filled in below
                if (future == null) {
                    break;
                }

                IndexedVerdict result = safeGet(future);

                if (result == null) {
                    continue;
                }

                reported[result.index()] = true;
                LookupVerdict verdict = result.verdict();
                Provider provider = active.get(result.index());

                if (isFlagged(verdict)) {
                    flagged++;
                }

                collected.put(provider.getEndpointName(), verdict);
                writeResult(out, provider.getEndpointName(), verdict);
            }
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        } finally {
            // Stop accepting work without waiting for or interrupting stragglers. An interrupt would
            // close the socket of an upstream call that extension lookups may share through the
            // request coalescer, failing those lookups too; stragglers finish on their own.
            pool.shutdown();
        }

        boolean missedDeadline = false;

        // Any provider that did not report before the deadline is shown as failed
        for (int i = 0; i < active.size(); i++) {
            if (!reported[i]) {
                missedDeadline = true;
                collected.put(active.get(i).getEndpointName(), LookupVerdict.FAILED);
                writeResult(out, active.get(i).getEndpointName(), LookupVerdict.FAILED);
            }
        }

        Map<String, Object> doneLine = LinkedHashMap.newLinkedHashMap(3);
        doneLine.put("type", "done");
        doneLine.put("total", active.size());
        doneLine.put("flagged", flagged);
        writeLine(out, doneLine);

        // A scan cut short by the deadline is partial, so it is never stored as a fresh result;
        // otherwise the next lookups would serve the partial verdict for the whole freshness window.
        // The aggregator also returns null for a degraded scan (most providers failed).
        if (!missedDeadline) {
            persist(prepared, collected);
        }
    }

    /**
     * Persists a completed scan to the durable store, if the store is enabled.
     *
     * @param prepared The scanned URL.
     * @param collected Every provider's verdict for this scan.
     */
    private void persist(@NonNull PreparedUrl prepared, @NonNull Map<String, LookupVerdict> collected) {
        if (store == null) {
            return;
        }

        try {
            ScanRecord scanRecord = ScanAggregator.build(prepared, collected, System.currentTimeMillis());

            if (scanRecord != null) {
                store.upsert(scanRecord);
            }
        } catch (@SuppressWarnings("OverlyBroadCatchBlock") Exception e) {
            log.warn("[check] Failed to persist scan for {}: {}",
                    prepared.canonicalUrl(), e.getClass().getName());
        }
    }

    /**
     * Streams a stored scan back to the client in the exact NDJSON shape a live scan produces, so the
     * page renders a cached verdict with no code path of its own.
     *
     * @param out The response output stream.
     * @param storedRecord The stored record to replay.
     */
    private static void streamStored(@NonNull OutputStream out, @NonNull ScanRecord storedRecord) {
        ScanRecord scanRecord = forCheck(storedRecord);
        Map<String, List<String>> results = scanRecord.results();

        Map<String, Object> meta = LinkedHashMap.newLinkedHashMap(4);
        meta.put("type", "meta");
        meta.put("url", scanRecord.canonicalUrl());
        meta.put("count", results.size());
        meta.put("providers", new ArrayList<>(results.keySet()));
        writeLine(out, meta);

        for (Map.Entry<String, List<String>> entry : results.entrySet()) {
            List<String> values = entry.getValue();
            String primary = values.isEmpty() ? LookupVerdict.FAILED.primary().getValue() : values.getFirst();

            Map<String, Object> line = LinkedHashMap.newLinkedHashMap(4);
            line.put("type", "result");
            line.put("provider", entry.getKey());
            line.put("result", primary);
            line.put("results", values);
            writeLine(out, line);
        }

        Map<String, Object> doneLine = LinkedHashMap.newLinkedHashMap(4);
        doneLine.put("type", "done");
        doneLine.put("total", scanRecord.totalCount());
        doneLine.put("flagged", scanRecord.flaggedCount());
        doneLine.put("cached", true);
        writeLine(out, doneLine);
    }

    /**
     * Resolves a single provider, converting any failure into a {@link LookupVerdict#FAILED} so one
     * bad provider never aborts the scan.
     *
     * @param provider The provider to resolve.
     * @param prepared The prepared URL.
     * @return The provider's verdict, or {@link LookupVerdict#FAILED} on error.
     */
    private @NonNull LookupVerdict safeResolve(@NonNull Provider provider,
                                               @NonNull PreparedUrl prepared) {
        try {
            return filterForCheck(proxyHandler.resolveForCheck(provider, prepared));
        } catch (@SuppressWarnings("OverlyBroadCatchBlock") Exception e) {
            log.warn("[{}] /check resolution failed: {}", provider.getDisplayName(), e.getClass().getName());
            return LookupVerdict.FAILED;
        }
    }

    /**
     * Limits a live verdict to the public checker's supported results.
     *
     * @param verdict The full provider verdict.
     * @return A verdict containing only results understood by the public checker.
     */
    private static @NonNull LookupVerdict filterForCheck(@NonNull LookupVerdict verdict) {
        List<LookupResult> filtered = verdict.results().stream()
                .filter(CHECK_RESULTS::contains)
                .toList();
        return filtered.isEmpty() ? LookupVerdict.ALLOWED : LookupVerdict.of(filtered);
    }

    /**
     * Returns a copy of a stored record limited to the public checker's supported results, with its
     * flagged count recomputed from the filtered values. Records written before legacy content
     * categories were removed can otherwise expose those values and count content-only providers as
     * flagged.
     *
     * @param scanRecord The stored record.
     * @return The record as the public checker presents it.
     */
    static @NonNull ScanRecord forCheck(@NonNull ScanRecord scanRecord) {
        Map<String, List<String>> results = LinkedHashMap.newLinkedHashMap(scanRecord.results().size());
        int flagged = 0;

        for (Map.Entry<String, List<String>> entry : scanRecord.results().entrySet()) {
            List<String> values = filterForCheck(entry.getValue());
            results.put(entry.getKey(), values);

            if (isFlagged(values)) {
                flagged++;
            }
        }

        return new ScanRecord(scanRecord.canonicalUrl(), scanRecord.host(), scanRecord.bareHost(),
                scanRecord.primaryResult(), results, flagged, scanRecord.totalCount(),
                scanRecord.firstScannedAt(), scanRecord.lastScannedAt(), scanRecord.scanCount(),
                scanRecord.indexable(), scanRecord.publishedAt());
    }

    /**
     * Mirrors {@link #isFlagged(LookupVerdict)} for stored wire values.
     *
     * @param values The filtered stored values.
     * @return {@code true} if the values are a real detection rather than allowed, failed, or rate limited.
     */
    private static boolean isFlagged(@NonNull List<String> values) {
        if (values.isEmpty()) {
            return false;
        }

        if (values.size() > 1) {
            return true;
        }

        String value = values.getFirst();
        return !LookupResult.ALLOWED.getValue().equals(value)
                && !LookupResult.FAILED.getValue().equals(value)
                && !LookupResult.RATE_LIMITED.getValue().equals(value);
    }

    /**
     * Removes unsupported values, including legacy content categories, from a stored verdict.
     *
     * @param values The stored wire values.
     * @return Values understood by the public checker.
     */
    private static @NonNull List<String> filterForCheck(@NonNull List<String> values) {
        if (values.isEmpty()) {
            return values;
        }

        List<String> filtered = values.stream()
                .filter(CHECK_RESULT_VALUES::contains)
                .toList();
        return filtered.isEmpty() ? LookupVerdict.ALLOWED.values() : filtered;
    }

    private static @NonNull @Unmodifiable Set<String> checkResultValues() {
        Set<String> values = HashSet.newHashSet(CHECK_RESULTS.size());

        for (LookupResult result : CHECK_RESULTS) {
            values.add(result.getValue());
        }
        return Set.copyOf(values);
    }

    /**
     * Writes a single provider result line.
     *
     * @param out The response output stream.
     * @param endpointName The provider endpoint name (the grid key).
     * @param verdict The resolved verdict.
     */
    private static void writeResult(@NonNull OutputStream out,
                                    @NonNull String endpointName,
                                    @NonNull LookupVerdict verdict) {
        Map<String, Object> line = LinkedHashMap.newLinkedHashMap(4);
        line.put("type", "result");
        line.put("provider", endpointName);
        line.put("result", verdict.primary().getValue());
        line.put("results", verdict.values());
        writeLine(out, line);
    }

    /**
     * Serializes one map as a JSON object followed by a newline and flushes it.
     *
     * @param out The response output stream.
     * @param line The object to serialize.
     */
    private static void writeLine(@NonNull OutputStream out, @NonNull Map<String, Object> line) {
        try {
            String json = JacksonUtil.MAPPER.writeValueAsString(line);
            out.write(json.getBytes(StandardCharsets.UTF_8));
            out.write('\n');
            out.flush();
        } catch (@SuppressWarnings("OverlyBroadCatchBlock") Exception e) {
            // The client likely disconnected mid-stream; nothing more can be written
            log.warn("[check] Failed to write stream line: {}", e.getClass().getName());
        }
    }

    /**
     * Whether a verdict counts as a detection for the summary tally.
     *
     * @param verdict The verdict to test.
     * @return {@code true} if the verdict is neither allowed, failed, nor rate-limited.
     */
    private static boolean isFlagged(@NonNull LookupVerdict verdict) {
        return !verdict.isAllowedOnly() && !verdict.isFailed() && !verdict.isRateLimited();
    }

    /**
     * Verifies a Cloudflare Turnstile token. Fails closed on any error. Skipped when disabled.
     *
     * @param token The captcha token from the client.
     * @param request The incoming request, used for the optional remote IP hint.
     * @return {@code true} if verification passed or is disabled, {@code false} otherwise.
     */
    @SuppressWarnings("NestedMethodCall")
    private boolean verifyTurnstile(@Nullable String token, @NonNull HttpServletRequest request) {
        if (!turnstileEnabled) {
            return true;
        }

        if (turnstileSecret.isBlank() || token == null || token.isBlank() || token.length() > 2048) {
            return false;
        }

        try {
            StringBuilder form = new StringBuilder(256)
                    .append("secret=").append(URLEncoder.encode(turnstileSecret, StandardCharsets.UTF_8))
                    .append("&response=").append(URLEncoder.encode(token, StandardCharsets.UTF_8));

            String remoteIp = RequestUtil.trustedRealIpHeader(request);

            if (remoteIp != null && remoteIp.length() <= 45) {
                String stripped = remoteIp.strip();

                if (isIpLiteral(stripped)) {
                    form.append("&remoteip=").append(URLEncoder.encode(stripped, StandardCharsets.UTF_8));
                }
            }

            HttpRequest httpRequest = HttpRequest.newBuilder()
                    .uri(URI.create(turnstileVerifyUrl))
                    .timeout(turnstileTimeout)
                    .header("Content-Type", "application/x-www-form-urlencoded")
                    .POST(HttpRequest.BodyPublishers.ofString(form.toString()))
                    .build();

            HttpResponse<String> response = turnstileClient.send(httpRequest, HttpResponse.BodyHandlers.ofString());

            if (response.statusCode() != 200) {
                log.warn("[check] Turnstile verify returned HTTP {}", response.statusCode());
                return false;
            }

            Map<String, Object> parsed = JacksonUtil.MAPPER.readValue(response.body(), JacksonUtil.MAP_TYPE_OBJECT);
            return Boolean.TRUE.equals(parsed.get("success"));
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            return false;
        } catch (@SuppressWarnings("OverlyBroadCatchBlock") Exception e) {
            log.warn("[check] Turnstile verification error: {}", e.getClass().getName());
            return false;
        }
    }

    /**
     * Whether the value contains only characters valid in an IPv4 or IPv6 literal. A cheap shape
     * check, not a full parse; it never resolves anything, and is used only to decide whether the
     * client hint is worth forwarding to Turnstile.
     *
     * @param value The candidate value.
     * @return {@code true} if every character is a hex digit, dot, or colon.
     */
    private static boolean isIpLiteral(@NonNull String value) {
        if (value.isEmpty()) {
            return false;
        }

        for (int i = 0; i < value.length(); i++) {
            char c = value.charAt(i);
            boolean ok = (c >= '0' && c <= '9')
                    || (c >= 'a' && c <= 'f')
                    || (c >= 'A' && c <= 'F')
                    || c == '.' || c == ':';

            if (!ok) {
                return false;
            }
        }
        return true;
    }

    /**
     * Parses, validates, and normalizes a URL into the same canonical form used for a scan, so
     * read-only callers (for example {@link ResultHandler}) key the store identically.
     *
     * @param rawUrl The raw URL string.
     * @return The prepared URL, or {@code null} if the input is not a valid public http(s) URL.
     */
    public static @Nullable PreparedUrl prepare(@Nullable String rawUrl) {
        return prepareUrl(rawUrl);
    }

    /**
     * Parses, validates, and normalizes a URL into the three key forms the providers need.
     * <p>
     * The normalization mirrors the extension's own URL handling: a scheme is assumed when missing,
     * the host is lowercased and IDN-encoded with any leading {@code www.} removed, the path keeps no
     * trailing slash, and the query and fragment are dropped. A few hosts are exceptions whose
     * query parameters identify the resource and are retained (see {@link RequestUtil#retainedQuery}).
     * Private, internal, and malformed hosts are rejected.
     *
     * @param rawUrl The raw URL string from the request.
     * @return The prepared URL, or {@code null} if the input is not a valid public http(s) URL.
     */
    private static @Nullable PreparedUrl prepareUrl(@Nullable String rawUrl) {
        if (rawUrl == null) {
            return null;
        }

        String trimmed = rawUrl.strip();

        if (trimmed.isEmpty() || trimmed.length() > 8192) {
            return null;
        }

        // Assume https for schemeless input, matching common scanners and the extension
        if (!HTTPS_PATTERN.matcher(trimmed).matches()) {
            trimmed = "https://" + trimmed;
        }

        URI uri;

        try {
            uri = new URI(trimmed);
        } catch (@SuppressWarnings("OverlyBroadCatchBlock") Exception e) {
            return null;
        }

        String host = uri.getHost();

        // java.net.URI leaves getHost() null for registry-style authorities such as underscore hosts
        if (host == null) {
            String authority = uri.getRawAuthority();

            if (authority == null) {
                return null;
            }

            authority = authority.substring(authority.lastIndexOf('@') + 1);
            int colon = authority.lastIndexOf(':');
            host = colon >= 0 ? authority.substring(0, colon) : authority;

            // No '[' check: java.net.URI accepts '[' only in an IPv6 literal, which always has a host
            if (host.isEmpty() || host.indexOf('%') >= 0) {
                return null;
            }
        }

        host = host.strip().toLowerCase(Locale.ROOT);

        // Strip surrounding brackets from IPv6 literals
        if (host.startsWith("[")) {
            host = host.substring(1, host.length() - 1);
        }

        // Strip trailing dots and a single leading www., mirroring the extension's canonicalization
        host = RequestUtil.stripTrailing(host, '.', 0);

        if (host.startsWith("www.")) {
            host = host.substring(4);
        }

        boolean ipv6 = host.indexOf(':') >= 0;

        // A colon host must be a well-formed IPv6 literal; any other host needs at least one dot
        if (host.length() > 253 || (ipv6 ? !NetworkUtil.isIpv6Literal(host) : !host.contains("."))) {
            return null;
        }

        // IDN-encode registrable hostnames; leave IP literals (which contain ':' or are dotted quads) alone
        if (!ipv6) {
            try {
                host = NetworkUtil.toAsciiHost(host);
            } catch (IllegalArgumentException e) {
                return null;
            }
        }

        // Reject private, internal, and loopback hosts
        if (NetworkUtil.isPrivateHost(host)) {
            return null;
        }

        String path = uri.getRawPath();

        // Drop a trailing slash so the canonical form matches the extension's normalized URL
        path = RequestUtil.stripTrailing(path, '/', 1);

        if ("/".equals(path)) {
            path = "";
        }

        // Brackets IPv6 literal hosts so the authority is valid, as RequestUtil.reconstructURI does
        String authorityHost = ipv6 ? ("[" + host + "]") : host;
        String canonicalUrl = "https://" + authorityHost + path + RequestUtil.retainedQuery(host, path, uri.getRawQuery());
        String bareHost = RequestUtil.getBareHost(host);
        boolean hasRegistrable = RequestUtil.hasRegistrableDomain(host);
        return new PreparedUrl(host, bareHost, canonicalUrl, hasRegistrable);
    }

    /**
     * Fetches a per-IP bucket, creating it from the given bandwidth on first use.
     *
     * @param cache The bucket cache.
     * @param key The hashed IP key.
     * @param bandwidth The bandwidth to build a new bucket from.
     * @return The bucket for this IP.
     */
    private static @NonNull Bucket bucket(@NonNull Cache<String, Bucket> cache,
                                          @NonNull String key,
                                          @NonNull Bandwidth bandwidth) {
        return cache.get(key, ignored -> Bucket.builder().addLimit(bandwidth).build());
    }

    /**
     * Retrieves a completed future's value, translating failures into {@code null}.
     *
     * @param future The completed future.
     * @return The value, or {@code null} on failure.
     */
    private static @Nullable IndexedVerdict safeGet(@NonNull Future<IndexedVerdict> future) {
        try {
            return future.get();
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            return null;
        } catch (@SuppressWarnings("OverlyBroadCatchBlock") Exception e) {
            return null;
        }
    }
}
