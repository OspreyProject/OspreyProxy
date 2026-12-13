package net.foulest.ospreyproxy.handlers;

import com.sun.net.httpserver.HttpServer;
import jakarta.servlet.http.HttpServletRequest;
import net.foulest.ospreyproxy.TestHttpServer;
import net.foulest.ospreyproxy.exceptions.StatusCodeException;
import net.foulest.ospreyproxy.providers.Provider;
import net.foulest.ospreyproxy.result.LookupResult;
import net.foulest.ospreyproxy.result.LookupVerdict;
import net.foulest.ospreyproxy.store.ScanRecord;
import net.foulest.ospreyproxy.store.ScanStore;
import net.foulest.ospreyproxy.util.check.CheckRequest;
import net.foulest.ospreyproxy.util.check.IndexedVerdict;
import net.foulest.ospreyproxy.util.check.PreparedUrl;
import org.assertj.core.api.Assertions;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.http.ResponseEntity;
import org.springframework.web.servlet.mvc.method.annotation.StreamingResponseBody;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.lang.reflect.Method;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Properties;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.Future;
import java.util.concurrent.FutureTask;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;

import static org.mockito.Mockito.*;

class CheckHandlerTest {

    // Deadline tests use a short scan deadline and a provider call that clearly outlasts it
    private static final Duration SHORT_DEADLINE = Duration.ofMillis(50);
    private static final long STRAGGLER_MILLIS = 300L;

    @Test
    void theAsyncTimeoutOutlastsTheScanDeadlinePlusTheLongestPersist() throws IOException {
        // A scan streams until its deadline and then persists, which can wait for a pooled store
        // connection and then for SQLite's busy timeout. Spring interrupts a streaming body that
        // outlives the async timeout, which would drop that persist.
        Properties properties = new Properties();

        try (InputStream in = CheckHandler.class.getResourceAsStream("/application.properties")) {
            Assertions.assertThat(in).isNotNull();
            properties.load(in);
        }

        long deadlineMillis = Long.parseLong(properties.getProperty("osprey.check.deadline-seconds", "12")) * 1000L;
        long busyMillis = Long.parseLong(properties.getProperty("osprey.store.busy-timeout-millis", "5000"));
        long connectionWaitMillis = Math.max(250L, busyMillis);
        long asyncTimeoutMillis = Long.parseLong(properties.getProperty("spring.mvc.async.request-timeout"));

        Assertions.assertThat(asyncTimeoutMillis).isGreaterThan(deadlineMillis + connectionWaitMillis + busyMillis);
    }

    @Test
    void prepareNormalizesPublicUrlsAndRejectsUnsafeInputs() {
        PreparedUrl prepared = CheckHandler.prepare("HTTP://WWW.Example.COM/path///?ignored=yes#fragment");
        Assertions.assertThat(prepared.host()).isEqualTo("example.com");
        Assertions.assertThat(prepared.bareHost()).isEqualTo("example.com");
        Assertions.assertThat(prepared.canonicalUrl()).isEqualTo("https://example.com/path");
        Assertions.assertThat(prepared.hasRegistrableDomain()).isTrue();
        Assertions.assertThat(CheckHandler.prepare("example.com")).isNotNull();
        Assertions.assertThat(CheckHandler.prepare(null)).isNull();
        Assertions.assertThat(CheckHandler.prepare("  ")).isNull();
        Assertions.assertThat(CheckHandler.prepare("ftp://example.com")).isNull();
        Assertions.assertThat(CheckHandler.prepare("http://localhost")).isNull();
        Assertions.assertThat(CheckHandler.prepare("http://127.0.0.1")).isNull();
        Assertions.assertThat(CheckHandler.prepare("http://[::1]")).isNull();
        Assertions.assertThat(CheckHandler.prepare("http:///missing")).isNull();
        Assertions.assertThat(CheckHandler.prepare("http://a")).isNull();
        Assertions.assertThat(CheckHandler.prepare("http://exa mple.com")).isNull();
        Assertions.assertThat(CheckHandler.prepare("http:")).isNull();
        Assertions.assertThat(CheckHandler.prepare("https://localhost")).isNull();
        Assertions.assertThat(CheckHandler.prepare("https://example.com.")).isNotNull();
        Assertions.assertThat(CheckHandler.prepare("https://example.com/")).isNotNull();

        PreparedUrl documentation = CheckHandler.prepare("https://[2001:db8::1]");
        Assertions.assertThat(documentation).isNotNull();
        Assertions.assertThat(documentation.host()).isEqualTo("2001:db8::1");
        Assertions.assertThat(documentation.canonicalUrl()).isEqualTo("https://[2001:db8::1]");

        PreparedUrl mapped = CheckHandler.prepare("https://[::ffff:8.8.8.8]");
        Assertions.assertThat(mapped).isNotNull();
        Assertions.assertThat(mapped.host()).isEqualTo("::ffff:8.8.8.8");
        Assertions.assertThat(mapped.canonicalUrl()).isEqualTo("https://[::ffff:8.8.8.8]");
    }

    @Test
    void prepareCapsTheInputAndHostLengthsOnOtherwiseValidUrls() {
        // Each over-limit input is valid apart from its length, so only the cap can reject it
        String inputAtLimit = "example.com/" + "a".repeat(8192 - "example.com/".length());
        Assertions.assertThat(CheckHandler.prepare(inputAtLimit)).isNotNull();
        Assertions.assertThat(CheckHandler.prepare(inputAtLimit + "a")).isNull();

        // Three 63-character labels keep every label under the DNS limit while the host reaches 253 characters
        String labels = ("a".repeat(63) + ".").repeat(3);
        String hostAtLimit = labels + "a".repeat(57) + ".com";
        Assertions.assertThat(hostAtLimit).hasSize(253);
        Assertions.assertThat(CheckHandler.prepare("https://" + hostAtLimit)).isNotNull();
        Assertions.assertThat(CheckHandler.prepare("https://" + labels + "a".repeat(58) + ".com")).isNull();
    }

    @Test
    void prepareAcceptsPublicIpv6LiteralsAndBracketsThemInTheCanonicalUrl() {
        PreparedUrl ipv6 = CheckHandler.prepare("https://[2606:4700::1111]/x");
        Assertions.assertThat(ipv6).isNotNull();
        Assertions.assertThat(ipv6.host()).isEqualTo("2606:4700::1111");
        Assertions.assertThat(ipv6.canonicalUrl()).isEqualTo("https://[2606:4700::1111]/x");

        PreparedUrl mapped = CheckHandler.prepare("https://[::ffff:8.8.8.8]/x");
        Assertions.assertThat(mapped).isNotNull();
        Assertions.assertThat(mapped.canonicalUrl()).isEqualTo("https://[::ffff:8.8.8.8]/x");

        // A registry authority whose host part contains a colon is not an IPv6 literal
        Assertions.assertThat(CheckHandler.prepare("https://a_b:c:443/x")).isNull();
    }

    @Test
    void checkRejectsMissingUrlAndExhaustedBurstBudget() {
        CheckHandler handler = handler(null, List.of(), 1);
        HttpServletRequest request = request();

        StatusCodeException missingUrl = Assertions.catchThrowableOfType(
                () -> handler.check(null, request), StatusCodeException.class);
        Assertions.assertThat(missingUrl.getStatus().getStatusCode().value()).isEqualTo(400);

        StatusCodeException limited = Assertions.catchThrowableOfType(
                () -> handler.check(new CheckRequest("example.com", null, false), request), StatusCodeException.class);
        Assertions.assertThat(limited.getStatus().getStatusCode().value()).isEqualTo(429);
    }

    @Test
    void checkStreamsOnlyEnabledProvidersAndConvertsResolverFailureToFailed() throws Exception {
        Provider enabled = mock(Provider.class);
        when(enabled.isEnabled()).thenReturn(true);
        when(enabled.getEndpointName()).thenReturn("enabled");
        when(enabled.getDisplayName()).thenReturn("Enabled");
        Provider disabled = mock(Provider.class);
        when(disabled.isEnabled()).thenReturn(false);

        ProxyHandler proxy = mock(ProxyHandler.class);
        when(proxy.resolveForCheck(eq(enabled), any())).thenThrow(new IllegalStateException("upstream unavailable"));
        CheckHandler handler = handler(null, List.of(enabled, disabled), 5, proxy);

        ResponseEntity<StreamingResponseBody> response =
                handler.check(new CheckRequest("example.com", null, false), request());
        ByteArrayOutputStream output = new ByteArrayOutputStream();
        response.getBody().writeTo(output);

        String lines = output.toString(StandardCharsets.UTF_8);
        Assertions.assertThat(lines)
                .contains("\"count\":1", "\"provider\":\"enabled\"", "\"result\":\"failed\"", "\"flagged\":0");
        verify(proxy).resolveForCheck(eq(enabled), any());
        verify(disabled, never()).getEndpointName();
    }

    @Test
    void checkReplaysFreshStoredScanUnlessForced() throws Exception {
        ScanStore store = mock(ScanStore.class);
        ScanRecord record = record(System.currentTimeMillis(), Map.of("cached", List.of("malicious")));
        when(store.get("https://example.com")).thenReturn(record);
        CheckHandler handler = handler(store, List.of(), 5);

        ResponseEntity<StreamingResponseBody> response =
                handler.check(new CheckRequest("example.com", null, false), request());
        ByteArrayOutputStream output = new ByteArrayOutputStream();
        response.getBody().writeTo(output);

        Assertions.assertThat(output.toString(StandardCharsets.UTF_8))
                .contains("\"provider\":\"cached\"", "\"cached\":true");
        handler.check(new CheckRequest("example.com", null, true), request());
        verify(store).get("https://example.com");
    }

    @Test
    void aFreshRecordWithoutAPublicPageIsScannedLiveRatherThanReplayed() throws Exception {
        // Like GET /result, /check must not reveal that an exact non-public URL was scanned recently
        Provider allowed = provider("allowed");
        ProxyHandler proxy = mock(ProxyHandler.class);
        when(proxy.resolveForCheck(allowed, CheckHandler.prepare("example.com"))).thenReturn(LookupVerdict.ALLOWED);
        long now = System.currentTimeMillis();
        ScanStore store = mock(ScanStore.class);
        when(store.get("https://example.com")).thenReturn(new ScanRecord("https://example.com", "example.com",
                "example.com", "allowed", Map.of("cached", List.of("allowed")), 0, 1, now, now, 1, false, null));
        ByteArrayOutputStream output = new ByteArrayOutputStream();

        handler(store, List.of(allowed), 10, proxy).check(new CheckRequest("example.com", null, false), request())
                .getBody().writeTo(output);

        Assertions.assertThat(output.toString(StandardCharsets.UTF_8))
                .doesNotContain("\"cached\":true", "\"provider\":\"cached\"")
                .contains("\"provider\":\"allowed\"");
        verify(proxy).resolveForCheck(allowed, CheckHandler.prepare("example.com"));
    }

    @Test
    void checkStreamsThreatsAndRepresentsEmptyStoredProviderValuesAsFailures() throws Exception {
        Provider allowed = provider("allowed");
        Provider malicious = provider("malicious");
        Provider limited = provider("limited");
        ProxyHandler proxy = mock(ProxyHandler.class);

        when(proxy.resolveForCheck(allowed, CheckHandler.prepare("example.com")))
                .thenReturn(LookupVerdict.ALLOWED);
        when(proxy.resolveForCheck(malicious, CheckHandler.prepare("example.com")))
                .thenReturn(LookupVerdict.of(LookupResult.MALICIOUS));
        when(proxy.resolveForCheck(limited, CheckHandler.prepare("example.com")))
                .thenReturn(LookupVerdict.RATE_LIMITED);

        CheckHandler live = handler(null, List.of(allowed, malicious, limited), 10, proxy);
        ByteArrayOutputStream liveOutput = new ByteArrayOutputStream();
        live.check(new CheckRequest("example.com", null, false), request()).getBody().writeTo(liveOutput);
        Assertions.assertThat(liveOutput.toString(StandardCharsets.UTF_8))
                .contains("\"provider\":\"malicious\"", "\"flagged\":1");

        ScanStore store = mock(ScanStore.class);
        when(store.get("https://example.com")).thenReturn(record(System.currentTimeMillis(), Map.of("cached", List.of())));
        CheckHandler cached = handler(store, List.of(), 10);
        ByteArrayOutputStream cachedOutput = new ByteArrayOutputStream();
        cached.check(new CheckRequest("example.com", null, false), request()).getBody().writeTo(cachedOutput);
        Assertions.assertThat(cachedOutput.toString(StandardCharsets.UTF_8))
                .contains("\"provider\":\"cached\"", "\"result\":\"failed\"");
    }

    @Test
    void checkPreservesThreatResultsAndFiltersLegacyStoredCategories() throws Exception {
        Provider allowed = provider("allowed");
        Provider mixed = provider("mixed");
        ProxyHandler proxy = mock(ProxyHandler.class);
        when(proxy.resolveForCheck(allowed, CheckHandler.prepare("example.com")))
                .thenReturn(LookupVerdict.ALLOWED);
        when(proxy.resolveForCheck(mixed, CheckHandler.prepare("example.com")))
                .thenReturn(LookupVerdict.of(List.of(LookupResult.PHISHING, LookupResult.MALICIOUS)));

        CheckHandler live = handler(null, List.of(allowed, mixed), 10, proxy);
        ByteArrayOutputStream liveOutput = new ByteArrayOutputStream();
        live.check(new CheckRequest("example.com", null, false), request()).getBody().writeTo(liveOutput);

        Assertions.assertThat(liveOutput.toString(StandardCharsets.UTF_8))
                .contains("\"provider\":\"allowed\",\"result\":\"allowed\",\"results\":[\"allowed\"]")
                .contains("\"provider\":\"mixed\",\"result\":\"phishing\",\"results\":[\"phishing\",\"malicious\"]");

        ScanStore store = mock(ScanStore.class);
        when(store.get("https://example.com")).thenReturn(record(System.currentTimeMillis(), Map.of(
                "content-only", List.of("shopping_auctions"),
                "mixed", List.of("phishing", "parked")
        )));
        CheckHandler cached = handler(store, List.of(), 10);
        ByteArrayOutputStream cachedOutput = new ByteArrayOutputStream();
        cached.check(new CheckRequest("example.com", null, false), request()).getBody().writeTo(cachedOutput);

        Assertions.assertThat(cachedOutput.toString(StandardCharsets.UTF_8))
                .contains("\"provider\":\"content-only\",\"result\":\"allowed\",\"results\":[\"allowed\"]")
                .contains("\"provider\":\"mixed\",\"result\":\"phishing\",\"results\":[\"phishing\"]")
                .doesNotContain("shopping_auctions", "parked");
    }

    @Test
    void storedReplayDoesNotCountLegacyContentOnlyProvidersAsFlagged() throws Exception {
        // Stored before /check filtered results, when a content-only provider counted as flagged
        Map<String, List<String>> results = new LinkedHashMap<>();
        results.put("content-only", List.of("shopping_auctions"));
        results.put("mixed", List.of("phishing", "parked"));
        ScanStore store = mock(ScanStore.class);
        when(store.get("https://example.com")).thenReturn(new ScanRecord("https://example.com", "example.com",
                "example.com", "phishing", results, 2, 2, System.currentTimeMillis(),
                System.currentTimeMillis(), 1, true, null));
        ByteArrayOutputStream output = new ByteArrayOutputStream();

        handler(store, List.of(), 10).check(new CheckRequest("example.com", null, false), request())
                .getBody().writeTo(output);

        Assertions.assertThat(output.toString(StandardCharsets.UTF_8)).contains("\"flagged\":1");
    }

    @Test
    void storedRecordsCountOnlyRealDetectionsAfterFiltering() {
        Map<String, List<String>> results = new LinkedHashMap<>();
        results.put("empty", List.of());
        results.put("allowed", List.of("allowed"));
        results.put("failed", List.of("failed"));
        results.put("rateLimited", List.of("rate_limited"));
        results.put("legacy", List.of("parked"));
        results.put("suspicious", List.of("suspicious"));
        results.put("multiple", List.of("phishing", "malicious"));
        ScanRecord stored = new ScanRecord("https://example.com", "example.com", "example.com", "phishing",
                results, 7, 7, 1, 2, 3, true, 4L);

        ScanRecord filtered = CheckHandler.forCheck(stored);

        Assertions.assertThat(filtered.flaggedCount()).isEqualTo(2);
        Assertions.assertThat(filtered.results().get("legacy")).containsExactly("allowed");
        Assertions.assertThat(filtered.results().get("empty")).isEmpty();
        Assertions.assertThat(filtered.results().keySet()).containsExactlyElementsOf(results.keySet());
        Assertions.assertThat(filtered).usingRecursiveComparison().ignoringFields("results", "flaggedCount")
                .isEqualTo(stored);
    }

    @Test
    void turnstileVerificationSlowerThanTheConfiguredTimeoutIsRejected() throws Exception {
        // Siteverify would succeed, but only after the configured one-second timeout has passed
        HttpServer server = TestHttpServer.start(TestHttpServer.respondAfter(2500, 200, "{\"success\":true}"));

        try {
            CheckHandler handler = new CheckHandler(mock(ProxyHandler.class), List.of(), storeProvider(null), 60,
                    true, "secret", TestHttpServer.url(server), 1, 5, 20, 40, 3600, 12);

            Assertions.assertThatThrownBy(() -> handler.check(new CheckRequest("example.com", "token", false), request()))
                    .isInstanceOfSatisfying(StatusCodeException.class,
                            e -> Assertions.assertThat(e.getStatus().getStatusCode().value()).isEqualTo(403));
        } finally {
            server.stop(0);
        }
    }

    @Test
    void checkFailsClosedWhenTurnstileIsEnabledWithoutASecret() {
        ObjectProvider<ScanStore> storeProvider = mock(ObjectProvider.class);
        when(storeProvider.getIfAvailable()).thenReturn(null);
        CheckHandler handler = new CheckHandler(mock(ProxyHandler.class), List.of(), storeProvider, 60,
                true, "", "http://unused", 1, 10, 3600, 100, 3600, 1);

        StatusCodeException exception = Assertions.catchThrowableOfType(
                () -> handler.check(new CheckRequest("example.com", "token", false), request()),
                StatusCodeException.class);
        Assertions.assertThat(exception.getStatus().getStatusCode().value()).isEqualTo(403);
    }

    @Test
    void checkAppliesTheSustainedRateLimitAfterTheBurstLimitPasses() {
        ObjectProvider<ScanStore> storeProvider = storeProvider(null);
        CheckHandler handler = new CheckHandler(mock(ProxyHandler.class), List.of(), storeProvider, 60,
                false, "", "http://unused", 5, 2, 3600, 1, 3600, Duration.ofSeconds(1), mock(HttpClient.class));
        HttpServletRequest request = request();
        handler.check(new CheckRequest("example.com", null, false), request);

        StatusCodeException exception = Assertions.catchThrowableOfType(
                () -> handler.check(new CheckRequest("example.com", null, false), request), StatusCodeException.class);
        Assertions.assertThat(exception.getStatus().getStatusCode().value()).isEqualTo(429);
    }

    @Test
    void turnstileClientHandlesRemoteIpStatusAndTransportOutcomes() throws Exception {
        HttpClient client = mock(HttpClient.class);
        @SuppressWarnings("unchecked")
        HttpResponse<String> response = mock(HttpResponse.class);
        when(response.statusCode()).thenReturn(200);
        when(response.body()).thenReturn("{\"success\":true}");
        when(client.send(any(HttpRequest.class), any(HttpResponse.BodyHandler.class))).thenReturn(response);
        CheckHandler handler = handler(null, List.of(), 5, mock(ProxyHandler.class), true, "secret", client, Duration.ofSeconds(1));
        HttpServletRequest request = request();
        // X-Real-IP is honored only from a trusted (loopback by default) proxy peer
        when(request.getRemoteAddr()).thenReturn("127.0.0.1");
        when(request.getHeader("X-Real-IP")).thenReturn(" 2001:db8::1 ");

        Assertions.assertThat(invokeInstance(handler, "verifyTurnstile",
                new Class[]{String.class, HttpServletRequest.class}, "captcha", request)).isEqualTo(true);
        ArgumentCaptor<HttpRequest> sent = ArgumentCaptor.forClass(HttpRequest.class);
        verify(client).send(sent.capture(), any(HttpResponse.BodyHandler.class));
        Assertions.assertThat(sent.getValue().bodyPublisher().orElseThrow().contentLength())
                .isEqualTo("secret=secret&response=captcha&remoteip=2001%3Adb8%3A%3A1".length());
        Assertions.assertThat(sent.getValue().timeout()).contains(Duration.ofSeconds(7));

        // Each hint below fails exactly one check, so only that check can keep remoteip out of the form
        long withoutHint = "secret=secret&response=captcha".length();
        when(request.getHeader("X-Real-IP")).thenReturn("not-an-ip");
        Assertions.assertThat(sentFormLength(handler, client, request)).as("non-IP characters").isEqualTo(withoutHint);
        when(request.getHeader("X-Real-IP")).thenReturn("1".repeat(46));
        Assertions.assertThat(sentFormLength(handler, client, request)).as("over 45 characters").isEqualTo(withoutHint);
        when(request.getHeader("X-Real-IP")).thenReturn("1".repeat(45));
        Assertions.assertThat(sentFormLength(handler, client, request)).as("exactly 45 characters")
                .isEqualTo(withoutHint + "&remoteip=".length() + 45);
        when(request.getRemoteAddr()).thenReturn("8.8.8.8");
        when(request.getHeader("X-Real-IP")).thenReturn("2001:db8::1");
        Assertions.assertThat(sentFormLength(handler, client, request)).as("untrusted peer").isEqualTo(withoutHint);
        when(request.getRemoteAddr()).thenReturn("127.0.0.1");

        // The token length cap rejects before any request, so test it while Cloudflare would still accept
        Assertions.assertThat(invokeInstance(handler, "verifyTurnstile",
                new Class[]{String.class, HttpServletRequest.class}, "x".repeat(2048), request)).isEqualTo(true);
        Assertions.assertThat(invokeInstance(handler, "verifyTurnstile",
                new Class[]{String.class, HttpServletRequest.class}, "x".repeat(2049), request)).isEqualTo(false);

        when(response.statusCode()).thenReturn(400);
        Assertions.assertThat(invokeInstance(handler, "verifyTurnstile",
                new Class[]{String.class, HttpServletRequest.class}, "captcha", request)).isEqualTo(false);
        Assertions.assertThat(invokeInstance(handler, "verifyTurnstile",
                new Class[]{String.class, HttpServletRequest.class}, null, request)).isEqualTo(false);
        Assertions.assertThat(invokeInstance(handler, "verifyTurnstile",
                new Class[]{String.class, HttpServletRequest.class}, " ", request)).isEqualTo(false);

        HttpClient interruptedClient = mock(HttpClient.class);
        when(interruptedClient.send(any(HttpRequest.class), any(HttpResponse.BodyHandler.class)))
                .thenThrow(new InterruptedException("interrupted"));
        CheckHandler interrupted = handler(null, List.of(), 5, mock(ProxyHandler.class),
                true, "secret", interruptedClient, Duration.ofSeconds(1));
        try {
            Assertions.assertThat(invokeInstance(interrupted, "verifyTurnstile",
                    new Class[]{String.class, HttpServletRequest.class}, "captcha", request())).isEqualTo(false);
            Assertions.assertThat(Thread.interrupted()).isTrue();
        } finally {
            Thread.interrupted();
        }

        HttpClient failedClient = mock(HttpClient.class);
        when(failedClient.send(any(HttpRequest.class), any(HttpResponse.BodyHandler.class)))
                .thenThrow(new IOException("unavailable"));
        CheckHandler failed = handler(null, List.of(), 5, mock(ProxyHandler.class), true, "secret", failedClient, Duration.ofSeconds(1));
        Assertions.assertThat(invokeInstance(failed, "verifyTurnstile",
                new Class[]{String.class, HttpServletRequest.class}, "captcha", request())).isEqualTo(false);
    }

    private static long sentFormLength(CheckHandler handler, HttpClient client, HttpServletRequest request)
            throws Exception {
        Assertions.assertThat(invokeInstance(handler, "verifyTurnstile",
                new Class[]{String.class, HttpServletRequest.class}, "captcha", request)).isEqualTo(true);
        ArgumentCaptor<HttpRequest> sent = ArgumentCaptor.forClass(HttpRequest.class);
        verify(client, atLeastOnce()).send(sent.capture(), any(HttpResponse.BodyHandler.class));
        return sent.getValue().bodyPublisher().orElseThrow().contentLength();
    }

    @Test
    void streamingHandlesDeadlineFailedFuturesAndPersistenceOutcomes() throws Exception {
        Provider deadlineProvider = provider("deadline");
        ProxyHandler slowProxy = mock(ProxyHandler.class);
        when(slowProxy.resolveForCheck(eq(deadlineProvider), any())).thenAnswer(ignored -> {
            Thread.sleep(STRAGGLER_MILLIS);
            return LookupVerdict.ALLOWED;
        });
        CheckHandler deadline = handler(null, List.of(deadlineProvider), 5, slowProxy, false, "", mock(HttpClient.class), SHORT_DEADLINE);
        deadline.check(new CheckRequest("example.com", null, false), request()).getBody().writeTo(new ByteArrayOutputStream());

        Provider failingProvider = provider("failed-future");
        when(failingProvider.getDisplayName()).thenThrow(new IllegalStateException("display unavailable"));
        ProxyHandler failingProxy = mock(ProxyHandler.class);
        when(failingProxy.resolveForCheck(eq(failingProvider), any())).thenThrow(new IllegalStateException("upstream unavailable"));
        CheckHandler failedFuture = handler(null, List.of(failingProvider), 5, failingProxy, false, "", mock(HttpClient.class), Duration.ofSeconds(1));
        failedFuture.check(new CheckRequest("example.com", null, false), request()).getBody().writeTo(new ByteArrayOutputStream());

        ScanStore store = mock(ScanStore.class);
        Provider allowedProvider = provider("allowed");
        ProxyHandler allowedProxy = mock(ProxyHandler.class);
        when(allowedProxy.resolveForCheck(eq(allowedProvider), any()))
                .thenReturn(LookupVerdict.ALLOWED);
        CheckHandler persistent = handler(store, List.of(allowedProvider), 5, allowedProxy, false, "", mock(HttpClient.class), Duration.ofSeconds(1));
        persistent.check(new CheckRequest("example.com", null, true), request()).getBody().writeTo(new ByteArrayOutputStream());
        verify(store).upsert(any(ScanRecord.class));

        CheckHandler degraded = handler(store, List.of(), 5, mock(ProxyHandler.class), false, "", mock(HttpClient.class), Duration.ZERO);
        degraded.check(new CheckRequest("example.com", null, true), request()).getBody().writeTo(new ByteArrayOutputStream());
        verify(store, times(1)).upsert(any(ScanRecord.class));
    }

    @Test
    void deadlineDoesNotInterruptAStragglingProviderCall() throws Exception {
        Provider slowProvider = provider("straggler");
        AtomicBoolean interrupted = new AtomicBoolean();
        CountDownLatch finished = new CountDownLatch(1);
        ProxyHandler slowProxy = mock(ProxyHandler.class);
        when(slowProxy.resolveForCheck(eq(slowProvider), any())).thenAnswer(ignored -> {
            try {
                Thread.sleep(STRAGGLER_MILLIS);
            } catch (InterruptedException e) {
                interrupted.set(true);
            } finally {
                finished.countDown();
            }
            return LookupVerdict.ALLOWED;
        });

        CheckHandler handler = handler(null, List.of(slowProvider), 5, slowProxy, false, "", mock(HttpClient.class), SHORT_DEADLINE);
        ByteArrayOutputStream output = new ByteArrayOutputStream();
        handler.check(new CheckRequest("example.com", null, false), request()).getBody().writeTo(output);

        // The scan was cut off at the deadline, but the shared call is left to finish undisturbed
        Assertions.assertThat(output.toString(StandardCharsets.UTF_8)).contains("\"result\":\"failed\"");
        Assertions.assertThat(finished.await(5, TimeUnit.SECONDS)).isTrue();
        Assertions.assertThat(interrupted).isFalse();
    }

    @Test
    void streamingWithAnImmediateDeadlineMarksProvidersAsFailed() throws Exception {
        Provider provider = provider("immediate");
        CheckHandler handler = handler(null, List.of(provider), 5, mock(ProxyHandler.class),
                false, "", mock(HttpClient.class), Duration.ZERO);
        ByteArrayOutputStream output = new ByteArrayOutputStream();

        handler.check(new CheckRequest("example.com", null, false), request()).getBody().writeTo(output);

        Assertions.assertThat(output.toString(StandardCharsets.UTF_8))
                .contains("\"provider\":\"immediate\"", "\"result\":\"failed\"");
    }

    @Test
    void staleAndMissingStoredRecordsFallThroughToLiveScanning() {
        ScanStore store = mock(ScanStore.class);
        when(store.get("https://example.com"))
                .thenReturn(record(System.currentTimeMillis() - 61_000L, Map.of("stale", List.of("allowed"))),
                        (ScanRecord) null);
        CheckHandler handler = handler(store, List.of(), 5);
        handler.check(new CheckRequest("example.com", null, false), request());
        handler.check(new CheckRequest("example.com", null, false), request());
        verify(store, times(2)).get("https://example.com");
    }

    @Test
    void privateHelpersHandleInvalidIpCharactersAndFailedFutures() throws Exception {
        Assertions.assertThat(invokeStatic("isIpLiteral", new Class[]{String.class}, "")).isEqualTo(false);
        Assertions.assertThat(invokeStatic("isIpLiteral", new Class[]{String.class}, "2001:db8:A.1")).isEqualTo(true);
        Assertions.assertThat(invokeStatic("isIpLiteral", new Class[]{String.class}, "1.2.3.x")).isEqualTo(false);
        Assertions.assertThat(invokeStatic("isFlagged",
                new Class[]{LookupVerdict.class},
                LookupVerdict.ALLOWED)).isEqualTo(false);
        Assertions.assertThat(invokeStatic("isFlagged",
                new Class[]{LookupVerdict.class},
                LookupVerdict.of(LookupResult.PHISHING))).isEqualTo(true);

        FutureTask<IndexedVerdict> failed = new FutureTask<>(() -> {
            throw new IllegalStateException("failed");
        });
        failed.run();
        Assertions.assertThat(invokeStatic("safeGet", new Class[]{Future.class}, failed)).isNull();
    }

    @Test
    void containsStreamingAndPersistenceFailures() throws Exception {
        Method write = CheckHandler.class.getDeclaredMethod("writeLine", OutputStream.class, Map.class);
        write.setAccessible(true);
        write.invoke(null, new OutputStream() {
            @Override
            public void write(int value) throws IOException {
                throw new IOException("closed");
            }
        }, Map.of("type", "result"));

        ScanStore store = mock(ScanStore.class);
        doThrow(new IllegalStateException("offline")).when(store).upsert(any());
        CheckHandler handler = failureHandler(store);
        Method persist = CheckHandler.class.getDeclaredMethod("persist", PreparedUrl.class, Map.class);
        persist.setAccessible(true);
        persist.invoke(handler, new PreparedUrl("example.com", "example.com", "https://example.com", true),
                Map.of("provider", LookupVerdict.ALLOWED));

        Method safeGet = CheckHandler.class.getDeclaredMethod("safeGet", Future.class);
        safeGet.setAccessible(true);
        FutureTask<Object> task = new FutureTask<>(() -> null);
        Thread.currentThread().interrupt();
        try {
            Assertions.assertThat(safeGet.invoke(null, task)).isNull();
        } finally {
            Thread.interrupted();
        }
    }

    @Test
    void interruptedScansRestoreTheFlagAndReportStragglersAsFailed() throws Exception {
        ProxyHandler proxy = mock(ProxyHandler.class);
        when(proxy.resolveForCheck(any(), any()))
                .thenReturn(LookupVerdict.ALLOWED);

        Provider provider = mock(Provider.class);
        when(provider.getEndpointName()).thenReturn("provider");
        when(provider.getDisplayName()).thenReturn("Provider");

        CheckHandler handler = failureHandler(mock(ScanStore.class), proxy);
        Method stream = CheckHandler.class.getDeclaredMethod("streamResults",
                OutputStream.class, List.class, PreparedUrl.class);
        stream.setAccessible(true);

        ByteArrayOutputStream out = new ByteArrayOutputStream();
        PreparedUrl prepared = new PreparedUrl("example.com", "example.com", "https://example.com", true);

        boolean interrupted;
        Thread.currentThread().interrupt();
        try {
            stream.invoke(handler, out, List.of(provider), prepared);
        } finally {
            interrupted = Thread.interrupted();
        }

        Assertions.assertThat(interrupted).isTrue();
        String body = out.toString(StandardCharsets.UTF_8);
        Assertions.assertThat(body).contains("\"type\":\"meta\"")
                .contains("\"provider\":\"provider\"")
                .contains("\"type\":\"done\"");
    }

    @Test
    void prepareHandlesRegistryAuthoritiesWithoutAPortEmptyHostsAndEscapes() {
        Assertions.assertThat(CheckHandler.prepare("https://a_b/x")).isNull();
        Assertions.assertThat(CheckHandler.prepare("https://:443/x")).isNull();
        Assertions.assertThat(CheckHandler.prepare("https://u@/x")).isNull();
        Assertions.assertThat(CheckHandler.prepare("https://a%41_b.example/x")).isNull();
    }

    @Test
    void aLiveVerdictWithNoCheckerResultIsShownAsAllowed() throws Exception {
        Provider provider = provider("empty");
        LookupVerdict empty = mock(LookupVerdict.class);
        when(empty.results()).thenReturn(List.of());
        ProxyHandler proxy = mock(ProxyHandler.class);
        when(proxy.resolveForCheck(eq(provider), any())).thenReturn(empty);

        ByteArrayOutputStream output = new ByteArrayOutputStream();
        handler(null, List.of(provider), 10, proxy)
                .check(new CheckRequest("example.com", null, false), request()).getBody().writeTo(output);

        Assertions.assertThat(output.toString(StandardCharsets.UTF_8))
                .contains("\"provider\":\"empty\",\"result\":\"allowed\",\"results\":[\"allowed\"]");
    }

    @Test
    void prepareRejectsHostsThatCannotBeIdnEncoded() {
        Assertions.assertThat(CheckHandler.prepare("https://" + "a".repeat(64) + ".example")).isNull();
        Assertions.assertThat(CheckHandler.prepare("https://example.com")).isNotNull();
    }

    @SuppressWarnings("unchecked")
    private static CheckHandler failureHandler(ScanStore store) {
        return failureHandler(store, mock(ProxyHandler.class));
    }

    @SuppressWarnings("unchecked")
    private static CheckHandler failureHandler(ScanStore store, ProxyHandler proxyHandler) {
        ObjectProvider<ScanStore> provider = mock(ObjectProvider.class);
        when(provider.getIfAvailable()).thenReturn(store);
        return new CheckHandler(proxyHandler, List.of(), provider,
                60, false, "", "http://unused", 1, 1, 60, 1, 60, 1);
    }

    private static CheckHandler handler(ScanStore store, List<Provider> providers, long capacity) {
        return handler(store, providers, capacity, mock(ProxyHandler.class));
    }

    @SuppressWarnings("unchecked")
    private static CheckHandler handler(ScanStore store, List<Provider> providers, long capacity, ProxyHandler proxy) {
        return handler(store, providers, capacity, proxy, false, "", mock(HttpClient.class), Duration.ofSeconds(1));
    }

    private static CheckHandler handler(ScanStore store, List<Provider> providers, long capacity, ProxyHandler proxy,
                                        boolean turnstileEnabled, String turnstileSecret, HttpClient client,
                                        Duration deadline) {
        ObjectProvider<ScanStore> storeProvider = storeProvider(store);
        return new CheckHandler(proxy, providers, storeProvider, 60, turnstileEnabled, turnstileSecret, "http://unused",
                7, capacity, 3600, 100, 3600, deadline, client);
    }

    @SuppressWarnings("unchecked")
    private static ObjectProvider<ScanStore> storeProvider(ScanStore store) {
        ObjectProvider<ScanStore> storeProvider = mock(ObjectProvider.class);
        when(storeProvider.getIfAvailable()).thenReturn(store);
        return storeProvider;
    }

    private static HttpServletRequest request() {
        HttpServletRequest request = mock(HttpServletRequest.class);
        when(request.getRemoteAddr()).thenReturn("8.8.8.8");
        return request;
    }

    private static ScanRecord record(long scannedAt, Map<String, List<String>> results) {
        return new ScanRecord("https://example.com", "example.com", "example.com", "malicious", results,
                1, results.size(), scannedAt, scannedAt, 1, true, null);
    }

    private static Provider provider(String endpoint) {
        Provider provider = mock(Provider.class);
        when(provider.isEnabled()).thenReturn(true);
        when(provider.getEndpointName()).thenReturn(endpoint);
        when(provider.getDisplayName()).thenReturn(endpoint);
        return provider;
    }

    private static Object invokeStatic(String name, Class<?>[] types, Object... args) throws Exception {
        Method method = CheckHandler.class.getDeclaredMethod(name, types);
        method.setAccessible(true);
        return method.invoke(null, args);
    }

    private static Object invokeInstance(Object target, String name, Class<?>[] types, Object... args) throws Exception {
        Method method = target.getClass().getDeclaredMethod(name, types);
        method.setAccessible(true);
        return method.invoke(target, args);
    }
}
