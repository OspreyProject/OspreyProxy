/*
 * Copyright (C) 2026 Osprey Project LLC and contributors (https://osprey.ac)
 * SPDX-License-Identifier: GPL-3.0-or-later
 */
package net.foulest.ospreyproxy.util.list;

import com.google.common.net.InternetDomainName;
import net.foulest.ospreyproxy.result.LookupResult;
import net.foulest.ospreyproxy.util.NetworkUtil;
import org.apache.hc.client5.http.impl.classic.CloseableHttpClient;
import org.apache.hc.core5.http.ClassicHttpRequest;
import org.apache.hc.core5.http.ClassicHttpResponse;
import org.apache.hc.core5.http.Header;
import org.apache.hc.core5.http.HttpEntity;
import org.apache.hc.core5.http.io.HttpClientResponseHandler;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.mockito.MockedStatic;
import sun.misc.Unsafe;
import tools.jackson.core.JsonParser;
import tools.jackson.core.JsonToken;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.lang.reflect.Field;
import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Method;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.util.*;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicLong;
import java.util.concurrent.atomic.AtomicReference;
import java.util.regex.Pattern;

import static org.assertj.core.api.Assertions.*;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyLong;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.*;

class LocalListUtilTest {

    private Map<Descriptor, AtomicReference<ListSnapshot>> savedStateMap;
    private Map<Descriptor, Map<String, FetchResult>> savedPerUrlCache;
    private long savedNextFetchSlot;
    private CloseableHttpClient savedFetchClient;

    @BeforeEach
    void isolateStaticState() throws Exception {
        savedStateMap = new EnumMap<>(stateMap());
        savedPerUrlCache = new EnumMap<>(perUrlCache());
        savedNextFetchSlot = nextFetchSlot().get();
        savedFetchClient = staticField("FETCH_CLIENT", CloseableHttpClient.class);

        stateMap().clear();
        perUrlCache().clear();
    }

    @AfterEach
    void restoreStaticState() throws Exception {
        stateMap().clear();
        stateMap().putAll(savedStateMap);
        perUrlCache().clear();
        perUrlCache().putAll(savedPerUrlCache);
        nextFetchSlot().set(savedNextFetchSlot);
        setStaticFinalField("FETCH_CLIENT", savedFetchClient);
        Thread.interrupted();
    }

    @Test
    void endpointLookupAndLookupFailureStatesAreExplicit() {
        assertThat(LocalListUtil.findByEndpointName("openphish")).isEqualTo(Descriptor.OPEN_PHISH);
        assertThat(LocalListUtil.findByEndpointName("missing")).isNull();
        assertThat(LocalListUtil.lookup(Descriptor.OPEN_PHISH, "https://example.com"))
                .isEqualTo(LookupResult.FAILED);

        stateMap().put(Descriptor.OPEN_PHISH, new AtomicReference<>(ListSnapshot.EMPTY));
        assertThat(LocalListUtil.lookup(Descriptor.OPEN_PHISH, "https://example.com"))
                .isEqualTo(LookupResult.FAILED);
    }

    @Test
    void lookupHandlesInvalidUrisHostsDomainsPathsAndRetainedQueries() {
        putSnapshot(Descriptor.OPEN_PHISH, Set.of(
                "blocked.example.com",
                "malware.example.co.uk",
                "host.test/parent",
                "drive.google.com/uc?export=download&id=42"
        ));

        assertThat(LocalListUtil.lookup(Descriptor.OPEN_PHISH, "not a uri")).isEqualTo(LookupResult.ALLOWED);
        assertThat(LocalListUtil.lookup(Descriptor.OPEN_PHISH, "mailto:user@example.com"))
                .isEqualTo(LookupResult.ALLOWED);
        assertThat(LocalListUtil.lookup(Descriptor.OPEN_PHISH, "https://www.blocked.example.com/"))
                .isEqualTo(LookupResult.PHISHING);
        assertThat(LocalListUtil.lookup(Descriptor.OPEN_PHISH, "https://a.malware.example.co.uk"))
                .isEqualTo(LookupResult.PHISHING);
        assertThat(LocalListUtil.lookup(Descriptor.OPEN_PHISH, "https://host.test/parent/child///"))
                .isEqualTo(LookupResult.PHISHING);
        assertThat(LocalListUtil.lookup(Descriptor.OPEN_PHISH,
                "https://drive.google.com/uc?id=42&export=download&discarded=yes"))
                .isEqualTo(LookupResult.PHISHING);
        assertThat(LocalListUtil.lookup(Descriptor.OPEN_PHISH, "https://drive.google.com/uc?id=wrong"))
                .isEqualTo(LookupResult.ALLOWED);
        assertThat(LocalListUtil.lookup(Descriptor.OPEN_PHISH, "https://unblocked.example.com/path"))
                .isEqualTo(LookupResult.ALLOWED);
    }

    @Test
    void lookupStripsLongTrailingSlashRunsInLinearTime() {
        putSnapshot(Descriptor.OPEN_PHISH, Set.of("host.test/parent"));

        // A copy per stripped slash would move ~80 billion chars for this path
        String slashes = "/".repeat(400_000);
        long start = System.nanoTime();

        assertThat(LocalListUtil.lookup(Descriptor.OPEN_PHISH, "https://host.test/parent" + slashes))
                .isEqualTo(LookupResult.PHISHING);
        assertThat(System.nanoTime() - start).isLessThan(TimeUnit.SECONDS.toNanos(2));
    }

    @Test
    void lookupWalksOnlyParentPathsAsDeepAsTheDeepestEntry() {
        putSnapshot(Descriptor.OPEN_PHISH, Set.of("host.test/a/b", "other.test"));

        // 200,000 segments: hashing every parent path would move ~40 billion chars
        String deep = "/x".repeat(200_000);
        long start = System.nanoTime();

        assertThat(LocalListUtil.lookup(Descriptor.OPEN_PHISH, "https://host.test" + deep))
                .isEqualTo(LookupResult.ALLOWED);
        assertThat(LocalListUtil.lookup(Descriptor.OPEN_PHISH, "https://host.test/a/b" + deep))
                .isEqualTo(LookupResult.PHISHING);
        assertThat(System.nanoTime() - start).isLessThan(TimeUnit.SECONDS.toNanos(2));

        // Entries at the deepest level still match exactly and as parents; shallower prefixes do not
        assertThat(LocalListUtil.lookup(Descriptor.OPEN_PHISH, "https://host.test/a/b"))
                .isEqualTo(LookupResult.PHISHING);
        assertThat(LocalListUtil.lookup(Descriptor.OPEN_PHISH, "https://host.test/a/b/c"))
                .isEqualTo(LookupResult.PHISHING);
        assertThat(LocalListUtil.lookup(Descriptor.OPEN_PHISH, "https://host.test/a"))
                .isEqualTo(LookupResult.ALLOWED);
        assertThat(LocalListUtil.lookup(Descriptor.OPEN_PHISH, "https://host.test/a/c/b"))
                .isEqualTo(LookupResult.ALLOWED);
    }

    @Test
    void snapshotsRecordTheirDeepestEntry() {
        assertThat(ListSnapshot.EMPTY.maxPathSlashes()).isZero();
        assertThat(new ListSnapshot(Set.of("a.test")).maxPathSlashes()).isZero();
        assertThat(new ListSnapshot(Set.of("a.test", "b.test/x/y", "c.test/z")).maxPathSlashes()).isEqualTo(2);
    }

    @Test
    void lookupDoesNotTreatPublicSuffixesAsAncestors() {
        putSnapshot(Descriptor.RED_FLAG_DOMAINS, Set.of("com", "co.uk"));

        assertThat(LocalListUtil.lookup(Descriptor.RED_FLAG_DOMAINS, "https://safe.example.com"))
                .isEqualTo(LookupResult.ALLOWED);
        assertThat(LocalListUtil.lookup(Descriptor.RED_FLAG_DOMAINS, "https://safe.example.co.uk"))
                .isEqualTo(LookupResult.ALLOWED);
    }

    @Test
    void urlEntriesWithUnescapedSpecialCharactersAreKeptWithTheirPath() {
        assertThat(invoke("normalizeUrlEntry", new Class<?>[]{String.class},
                "http://evil.example.com/a|b/{kit}^x")).isEqualTo("evil.example.com/a%7cb/%7bkit%7d%5ex");
        assertThat(invoke("normalizeUrlEntry", new Class<?>[]{String.class}, "http://evil.example.com/%zz"))
                .isNotNull();
        assertThat(invoke("normalizeUrlEntry", new Class<?>[]{String.class}, "http://exa mple.com/\u0000")).isNull();
    }

    @Test
    void plainTextAndCsvParsersNormalizeSupportedFeedSyntax() {
        Set<String> text = (Set<String>) invoke("parsePlainText", new Class<?>[]{InputStream.class},
                stream("# comment\n\n0.0.0.0 Example.COM # note\n127.0.0.1 ignored.com extra\n"
                        + "https://www.Path.Test/One/?ignored=yes\nnot a host\n"));
        assertThat(text).containsExactlyInAnyOrder("example.com", "ignored.com", "path.test/one");

        Set<String> csv = (Set<String>) invoke("parseCsv", new Class<?>[]{InputStream.class},
                stream("# header\n\none,two,three,HTTP://WWW.EVIL.COM/a/,tag\nshort,line\n,,,,\n"));
        assertThat(csv).containsExactly("evil.com/a");
    }

    @Test
    void hostsFileLinesKeepEveryHostnameTheyList() {
        Set<String> text = (Set<String>) invoke("parsePlainText", new Class<?>[]{InputStream.class},
                stream("0.0.0.0 first.example second.example\tthird.example # trailing note\n"));

        assertThat(text).containsExactlyInAnyOrder("first.example", "second.example", "third.example");
    }

    @Test
    void aByteOrderMarkDoesNotCostTheFirstEntry() {
        String bom = String.valueOf((char) 0xFEFF);

        Set<String> hosts = (Set<String>) invoke("parsePlainText", new Class<?>[]{InputStream.class},
                stream(bom + "0.0.0.0 first.example\n0.0.0.0 second.example\n"));
        Set<String> urls = (Set<String>) invoke("parsePlainText", new Class<?>[]{InputStream.class},
                stream(bom + "https://first.example/kit\nhttps://second.example/kit\n"));
        Set<String> csv = (Set<String>) invoke("parseCsv", new Class<?>[]{InputStream.class},
                stream(bom + "t,s,url,https://first.example/kit\nt,s,url,https://second.example/kit\n"));

        assertThat(hosts).containsExactlyInAnyOrder("first.example", "second.example");
        assertThat(urls).containsExactlyInAnyOrder("first.example/kit", "second.example/kit");
        assertThat(csv).containsExactlyInAnyOrder("first.example/kit", "second.example/kit");

        // JSON feeds go through Jackson's byte-stream parser, which detects the BOM itself
        Set<String> json = (Set<String>) invoke("parseJson", new Class<?>[]{InputStream.class, String.class},
                stream(bom + "[\"first.example\",\"second.example\"]"), null);
        assertThat(json).containsExactlyInAnyOrder("first.example", "second.example");
    }

    @Test
    void jsonParserHandlesStringsObjectsNullsAndNestedValues() {
        Set<String> strings = (Set<String>) invoke("parseJson", new Class<?>[]{InputStream.class, String.class},
                stream("[null,\"WWW.Example.COM\",\"https://path.test/a/\"]"), null);
        assertThat(strings).containsExactlyInAnyOrder("example.com", "path.test/a");

        Set<String> objects = (Set<String>) invoke("parseJson", new Class<?>[]{InputStream.class, String.class},
                stream("[{\"ignored\":{\"nested\":[1]},\"Url\":\"https:\\/\\/www.evil.com\\/x\\/\"},"
                        + "{\"Url\":null},{\"Other\":\"missing\"}]"), "Url");
        assertThat(objects).containsExactly("evil.com/x");

        Set<String> nestedArray = (Set<String>) invoke("parseJson", new Class<?>[]{InputStream.class, String.class},
                stream("[{\"ignored\":[1],\"Url\":\"array.example\"}]"), "Url");
        assertThat(nestedArray).containsExactly("array.example");
    }

    @Test
    void parsersRejectMalformedJsonAndOversizedLines() throws IOException {
        assertReflectionCause(IllegalArgumentException.class,
                () -> invoke("parseJson", new Class<?>[]{InputStream.class, String.class}, stream("{}"), null));
        assertReflectionCause(IllegalArgumentException.class,
                () -> invoke("parseJson", new Class<?>[]{InputStream.class, String.class}, stream("[1]"), null));
        assertReflectionCause(IllegalArgumentException.class,
                () -> invoke("parseJson", new Class<?>[]{InputStream.class, String.class}, stream("[\"x\"]"), "Url"));
        String oversized = "a".repeat(10_249) + "\n";
        assertReflectionCause(IllegalArgumentException.class,
                () -> invoke("parsePlainText", new Class<?>[]{InputStream.class}, stream(oversized)));
        assertReflectionCause(IllegalArgumentException.class,
                () -> invoke("parseCsv", new Class<?>[]{InputStream.class}, stream(oversized)));

        JsonParser endedObject = mock(JsonParser.class);
        when(endedObject.nextToken()).thenReturn(null);
        assertReflectionCause(IllegalArgumentException.class,
                () -> invoke("extractObjectField", new Class<?>[]{JsonParser.class, String.class},
                        endedObject, "Url"));

        JsonParser invalidObject = mock(JsonParser.class);
        when(invalidObject.nextToken()).thenReturn(JsonToken.VALUE_STRING);
        assertReflectionCause(IllegalArgumentException.class,
                () -> invoke("extractObjectField", new Class<?>[]{JsonParser.class, String.class},
                        invalidObject, "Url"));
    }

    @Test
    void normalizationCoversUrlsHostsCommentsAndHostsFileAddresses() {
        assertThat(invoke("normalizeUrlForLookup", new Class<?>[]{String.class}, " HTTPS://WWW.Example.COM/a/// "))
                .isEqualTo("example.com/a");
        assertThat(invoke("normalizeUrlForLookup", new Class<?>[]{String.class}, " / ")).isNull();
        assertThat(invoke("normalizeUrlForLookup", new Class<?>[]{String.class}, "host\\path")).isNull();
        assertThat(invoke("normalizeListEntries", new Class<?>[]{String.class}, "# comment")).isEqualTo(List.of());
        assertThat(invoke("normalizeListEntries", new Class<?>[]{String.class}, "  .WWW.Example.COM.  # note"))
                .isEqualTo(List.of("example.com"));
        assertThat(invoke("normalizeListEntries", new Class<?>[]{String.class}, "127.0.0.1 host.test trailing"))
                .isEqualTo(List.of("host.test"));
        assertThat(invoke("normalizeListEntries", new Class<?>[]{String.class}, "127.00.0.1 host.test"))
                .isEqualTo(List.of("127.00.0.1"));
        assertThat(invoke("normalizeListEntries", new Class<?>[]{String.class}, "http:///missing-host"))
                .isEqualTo(List.of());
        assertThat(invoke("normalizeHostnameEntry", new Class<?>[]{String.class}, "com")).isNull();
        assertThat(invoke("normalizeHostnameEntry", new Class<?>[]{String.class}, "a".repeat(254) + ".com")).isNull();
        assertThat(invoke("normalizeUrlEntry", new Class<?>[]{String.class}, "https://www.example.com/"))
                .isEqualTo("example.com");
    }

    @Test
    void hostAddressAndMatchingHelpersCoverParentAndInvalidPaths() {
        assertThat(invoke("looksLikeHostsFileAddress", new Class<?>[]{String.class}, "localhost")).isEqualTo(true);
        assertThat(invoke("looksLikeHostsFileAddress", new Class<?>[]{String.class}, "fe80::1")).isEqualTo(true);
        assertThat(invoke("looksLikeHostsFileAddress", new Class<?>[]{String.class}, "255.255.255.255")).isEqualTo(true);
        assertThat(invoke("looksLikeHostsFileAddress", new Class<?>[]{String.class}, "256.0.0.1")).isEqualTo(false);
        assertThat(invoke("looksLikeHostsFileAddress", new Class<?>[]{String.class}, "01.0.0.1")).isEqualTo(false);
        assertThat(invoke("looksLikeHostsFileAddress", new Class<?>[]{String.class}, "one.two")).isEqualTo(false);
        assertThat(invoke("isHostInSet", new Class<?>[]{Collection.class, String.class},
                Set.of("example.co.uk"), "a.example.co.uk")).isEqualTo(true);
        assertThat(invoke("isHostInSet", new Class<?>[]{Collection.class, String.class},
                Set.of("co.uk"), "a.example.co.uk")).isEqualTo(false);
        assertThat(invoke("isUrlInSet", new Class<?>[]{Collection.class, String.class, int.class},
                Set.of("example.com/a"), "https://www.example.com/a/b/", 1)).isEqualTo(true);
        assertThat(invoke("isUrlInSet", new Class<?>[]{Collection.class, String.class, int.class},
                Set.of("example.com/a"), "example.com\\a", 1)).isEqualTo(false);
    }

    @Test
    void cappedStreamCountsSingleAndBulkReadsAndRejectsOversizeInput() throws Exception {
        InputStream capped = (InputStream) invoke("cappedInputStream", new Class<?>[]{InputStream.class}, stream("abc"));
        assertThat(capped.read()).isEqualTo('a');
        byte[] remainder = new byte[4];
        assertThat(capped.read(remainder, 1, 3)).isEqualTo(2);
        assertThat(capped.read(remainder, 0, remainder.length)).isEqualTo(-1);
        assertThat(capped.read()).isEqualTo(-1);

        InputStream tooLarge = (InputStream) invoke("cappedInputStream", new Class<?>[]{InputStream.class},
                new ByteArrayInputStream(new byte[16 * 1024 * 1024 + 1]));
        assertThatThrownBy(() -> {
            byte[] buffer = new byte[8192];
            while (tooLarge.read(buffer) != -1) {
                // Consume until the cap trips.
            }
        }).isInstanceOf(IOException.class).hasMessageContaining("List exceeds");
    }

    @Test
    void publicationAndThrottlingHandleEmptyStateMissingStateAndInterruption() throws Exception {
        putSnapshot(Descriptor.OPEN_PHISH, Set.of("existing.com"));
        invoke("applyContent", new Class<?>[]{Descriptor.class, Set.class}, Descriptor.OPEN_PHISH, Set.of());
        assertThat(snapshot(Descriptor.OPEN_PHISH)).containsExactly("existing.com");

        invoke("applyContent", new Class<?>[]{Descriptor.class, Set.class},
                Descriptor.OPEN_PHISH, Set.of("new.example.com"));
        assertThat(snapshot(Descriptor.OPEN_PHISH)).containsExactly("new.example.com");
        stateMap().clear();
        invoke("applyContent", new Class<?>[]{Descriptor.class, Set.class},
                Descriptor.OPEN_PHISH, Set.of("ignored.example.com"));

        nextFetchSlot().set(0L);
        invoke("throttleFetches", new Class<?>[0]);
        nextFetchSlot().set(System.currentTimeMillis());
        Thread.currentThread().interrupt();
        try {
            invoke("throttleFetches", new Class<?>[0]);
            assertThat(Thread.currentThread().isInterrupted()).isTrue();
        } finally {
            Thread.interrupted();
        }
    }

    @Test
    void responseHeaderHelpersHandleAllRetryHintForms() {
        ClassicHttpResponse response = mock(ClassicHttpResponse.class);
        assertThat(invoke("isRateLimited", new Class<?>[]{ClassicHttpResponse.class}, response)).isEqualTo(false);
        Header retry = mock(Header.class);
        when(retry.getValue()).thenReturn(" 2 ");
        when(response.getFirstHeader("Retry-After")).thenReturn(retry);
        assertThat(invoke("retryAfterMillis", new Class<?>[]{ClassicHttpResponse.class, boolean.class}, response, false))
                .isEqualTo(2_000L);

        Header negative = mock(Header.class);
        when(negative.getValue()).thenReturn("-1");
        Header reset = mock(Header.class);
        when(reset.getValue()).thenReturn("not-a-number");
        when(response.getFirstHeader("Retry-After")).thenReturn(negative);
        when(response.getFirstHeader("X-RateLimit-Reset")).thenReturn(reset);
        assertThat(invoke("retryAfterMillis", new Class<?>[]{ClassicHttpResponse.class, boolean.class}, response, false))
                .isEqualTo(0L);
        assertThat(invoke("retryAfterMillis", new Class<?>[]{ClassicHttpResponse.class, boolean.class}, response, true))
                .isEqualTo(0L);

        Header futureReset = mock(Header.class);
        when(futureReset.getValue()).thenReturn(Long.toString(System.currentTimeMillis() / 1_000L + 60L));
        when(response.getFirstHeader("X-RateLimit-Reset")).thenReturn(futureReset);
        assertThat((Long) invoke("retryAfterMillis", new Class<?>[]{ClassicHttpResponse.class, boolean.class},
                response, true)).isPositive();
        when(futureReset.getValue()).thenReturn(Long.toString(System.currentTimeMillis() / 1_000L - 60L));
        assertThat(invoke("retryAfterMillis", new Class<?>[]{ClassicHttpResponse.class, boolean.class}, response, true))
                .isEqualTo(0L);

        Header remaining = mock(Header.class);
        when(remaining.getValue()).thenReturn("0");
        when(response.getFirstHeader("X-RateLimit-Remaining")).thenReturn(remaining);
        assertThat(invoke("isRateLimited", new Class<?>[]{ClassicHttpResponse.class}, response)).isEqualTo(true);
        when(remaining.getValue()).thenReturn("1");
        assertThat(invoke("isRateLimited", new Class<?>[]{ClassicHttpResponse.class}, response)).isEqualTo(false);
    }

    @Test
    void initCreatesAllStateSlotsAndSchedulesFetchedFeeds() throws Exception {
        setStaticFinalField("FETCH_CLIENT", mock(CloseableHttpClient.class));
        LocalListUtil util = new LocalListUtil();

        // The real scheduler would run the refresh task on a background thread at an unpredictable
        // moment, so swap in one that hands the task back for the test to run deterministically.
        List<Runnable> scheduled = new ArrayList<>();
        ScheduledExecutorService capturing = mock(ScheduledExecutorService.class);
        when(capturing.scheduleWithFixedDelay(any(Runnable.class), anyLong(), anyLong(), any(TimeUnit.class)))
                .thenAnswer(invocation -> {
                    scheduled.add(invocation.getArgument(0));
                    return null;
                });

        ScheduledExecutorService original = instanceField(util, "scheduler");
        setInstanceField(util, "scheduler", capturing);

        try {
            // The real scheduler's thread factory only runs once its worker thread is started.
            AtomicReference<Thread> worker = new AtomicReference<>();
            original.submit(() -> worker.set(Thread.currentThread())).get(10L, TimeUnit.SECONDS);
            assertThat(worker.get().getName()).isEqualTo("local-list-refresh");
            assertThat(worker.get().isDaemon()).isTrue();

            util.init();

            assertThat(stateMap()).hasSize(Descriptor.values().length);
            assertThat(perUrlCache()).hasSize(Descriptor.values().length);
            assertThat(scheduled).isNotEmpty();

            // Dropping the cache slots makes the scheduled refresh bail out immediately instead of
            // reaching the network, so the scheduled task body itself stays cheap and deterministic.
            perUrlCache().clear();
            scheduled.getFirst().run();
            assertThat(perUrlCache()).isEmpty();
        } finally {
            original.shutdownNow();
            util.destroy();
        }
    }

    @Test
    void fetchAttemptsSetRequestHeadersAndParseSuccessfulResponses() {
        List<ClassicHttpResponse> responses = List.of(
                response(200, "text/plain", "https://www.example.com/path/\n", "etag-1", "modified-1"),
                response(200, "application/vnd.github.raw", "github.example\n", null, null),
                response(201, "application/json", "[{\"Url\":\"https://json.example/a\"}]", null, null)
        );
        List<ClassicHttpRequest> requests = new ArrayList<>();
        setStaticFinalField("FETCH_CLIENT", responseClient(requests, responses));

        FetchResult plain = fetchAttempt(Descriptor.PHISHUNT_IO, "https://feed.test/plain", "old-etag", "old-date");
        FetchResult github = fetchAttempt(Descriptor.VALIDIN, "https://feed.test/github", null, "old-date");
        FetchResult json = fetchAttempt(Descriptor.AA419, "https://feed.test/json", null, null);

        assertThat(plain.domainSet()).containsExactly("example.com/path");
        assertThat(plain.etag()).isEqualTo("etag-1");
        assertThat(plain.lastModified()).isEqualTo("modified-1");
        assertThat(github.domainSet()).containsExactly("github.example");
        assertThat(json.domainSet()).containsExactly("json.example/a");
        assertThat(requests.get(0).getFirstHeader("Accept").getValue()).contains("application/json");
        assertThat(requests.get(0).getFirstHeader("If-None-Match").getValue()).isEqualTo("old-etag");
        assertThat(requests.get(0).getFirstHeader("If-Modified-Since")).isNull();
        assertThat(requests.get(1).getFirstHeader("Accept").getValue()).isEqualTo("application/vnd.github.raw");
        assertThat(requests.get(1).getFirstHeader("X-GitHub-Api-Version").getValue()).isEqualTo("2022-11-28");
        assertThat(requests.get(1).getFirstHeader("User-Agent").getValue()).isEqualTo("OspreyProxy");
        assertThat(requests.get(1).getFirstHeader("If-Modified-Since").getValue()).isEqualTo("old-date");
    }

    @Test
    void fetchAttemptRejectsUnusableResponsesAndSignalsRetryableStatuses() {
        assertThat(fetchAttempt(Descriptor.OPEN_PHISH, "https://feed.test/not-modified", null, null,
                response(304, null, null, null, null))).isNull();

        assertReflectionCause(IllegalStateException.class, () -> fetchAttempt(
                Descriptor.OPEN_PHISH, "https://feed.test/not-found", null, null,
                response(404, null, null, null, null)));
        assertReflectionCause(IllegalStateException.class, () -> fetchAttempt(
                Descriptor.OPEN_PHISH, "https://feed.test/bad-type", null, null,
                response(200, "image/png", "example.com\n", null, null)));
        assertReflectionCause(IllegalStateException.class, () -> fetchAttempt(
                Descriptor.OPEN_PHISH, "https://feed.test/no-body", null, null,
                response(200, "text/plain", null, null, null)));
        assertReflectionCause(IllegalStateException.class, () -> fetchAttempt(
                Descriptor.OPEN_PHISH, "https://feed.test/bad-body", null, null,
                response(200, "application/json", "@", null, null)));
        assertReflectionCause(IllegalStateException.class, () -> fetchAttempt(
                Descriptor.OPEN_PHISH, "https://feed.test/empty", null, null,
                response(200, "text/plain", "\n# only comments\n", null, null)));
        assertThatThrownBy(() -> fetchAttempt(Descriptor.OPEN_PHISH, "https://feed.test/retry", null, null,
                response(429, null, null, null, null)))
                .isInstanceOf(ReflectionInvocationException.class)
                .hasCauseInstanceOf(RuntimeException.class)
                .hasMessageContaining("HTTP 429");
        assertThatThrownBy(() -> fetchAttempt(Descriptor.OPEN_PHISH, "https://feed.test/rate-limit", null, null,
                response(403, null, null, null, null, "X-RateLimit-Remaining", "0")))
                .isInstanceOf(ReflectionInvocationException.class)
                .hasCauseInstanceOf(RuntimeException.class)
                .hasMessageContaining("HTTP 403");
        assertThatThrownBy(() -> fetchAttempt(Descriptor.OPEN_PHISH, "https://feed.test/unavailable", null, null,
                response(503, null, null, null, null)))
                .isInstanceOf(ReflectionInvocationException.class)
                .hasCauseInstanceOf(RuntimeException.class)
                .hasMessageContaining("HTTP 503");
        assertReflectionCause(IllegalStateException.class, () -> fetchAttempt(
                Descriptor.OPEN_PHISH, "https://feed.test/forbidden", null, null,
                response(403, null, null, null, null, "X-RateLimit-Remaining", "1")));
        assertThatThrownBy(() -> fetchAttempt(Descriptor.OPEN_PHISH, "https://feed.test/bad-gateway", null, null,
                response(502, null, null, null, null)))
                .isInstanceOf(ReflectionInvocationException.class)
                .hasCauseInstanceOf(RuntimeException.class)
                .hasMessageContaining("HTTP 502");
        assertThatThrownBy(() -> fetchAttempt(Descriptor.OPEN_PHISH, "https://feed.test/gateway-timeout", null, null,
                response(504, null, null, null, null)))
                .isInstanceOf(ReflectionInvocationException.class)
                .hasCauseInstanceOf(RuntimeException.class)
                .hasMessageContaining("HTTP 504");
    }

    @Test
    void fetchRawAndRefreshPreserveCachedListsAndPublishChangedContent() {
        assertReflectionCause(IllegalStateException.class, () -> fetchRaw(
                Descriptor.OPEN_PHISH, "https://feed.test/slow", response(429, null, null, null, null,
                        "Retry-After", "11")));

        nextFetchSlot().set(0L);
        invoke("fetchAndUpdate", new Class<?>[]{Descriptor.class}, Descriptor.OPEN_PHISH);

        putSnapshot(Descriptor.OPEN_PHISH, Set.of("old.example"));
        perUrlCache().put(Descriptor.OPEN_PHISH, new HashMap<>());
        String url = Descriptor.OPEN_PHISH.getResolvedUrls().getFirst();
        perUrlCache().get(Descriptor.OPEN_PHISH).put(url, new FetchResult(Set.of("old.example"), "previous", null));
        setStaticFinalField("FETCH_CLIENT", responseClient(new ArrayList<>(),
                List.of(response(200, "text/plain", "new.example\n", "new-etag", null))));
        nextFetchSlot().set(0L);

        invoke("fetchAndUpdate", new Class<?>[]{Descriptor.class}, Descriptor.OPEN_PHISH);

        assertThat(snapshot(Descriptor.OPEN_PHISH)).containsExactly("new.example");
        assertThat(perUrlCache().get(Descriptor.OPEN_PHISH).get(url).etag()).isEqualTo("new-etag");
    }

    @Test
    void fetchAndUpdateKeepsCachedContentWhenTheSourceIsNotModified() {
        String url = Descriptor.OPEN_PHISH.getResolvedUrls().getFirst();
        putSnapshot(Descriptor.OPEN_PHISH, Set.of("old.example"));
        Map<String, FetchResult> cache = new HashMap<>();
        cache.put(url, new FetchResult(Set.of("old.example"), "previous", null));
        perUrlCache().put(Descriptor.OPEN_PHISH, cache);
        setStaticFinalField("FETCH_CLIENT", responseClient(new ArrayList<>(),
                List.of(response(304, null, null, null, null))));
        nextFetchSlot().set(0L);

        invoke("fetchAndUpdate", new Class<?>[]{Descriptor.class}, Descriptor.OPEN_PHISH);

        assertThat(snapshot(Descriptor.OPEN_PHISH)).containsExactly("old.example");
        assertThat(cache.get(url).etag()).isEqualTo("previous");
    }

    @Test
    void normalizationAndCollectionLimitsCoverRejectedEdgeCases() {
        assertThat(invoke("normalizeUrlForLookup", new Class<?>[]{String.class}, "")).isNull();
        assertThat(invoke("normalizeUrlForLookup", new Class<?>[]{String.class}, "http://Example.COM/a/"))
                .isEqualTo("example.com/a");
        assertThat(invoke("normalizeUrlForLookup", new Class<?>[]{String.class}, "http://")).isNull();
        assertThat(invoke("normalizeUrlForLookup", new Class<?>[]{String.class}, "example.com space")).isNull();
        assertThat(invoke("normalizeListEntries", new Class<?>[]{String.class}, "value.example # comment"))
                .isEqualTo(List.of("value.example"));
        assertThat(invoke("normalizeListEntries", new Class<?>[]{String.class}, "value.example#"))
                .isEqualTo(List.of("value.example"));
        assertThat(invoke("normalizeListEntries", new Class<?>[]{String.class}, "#")).isEqualTo(List.of());
        assertThat(invoke("normalizeListEntries", new Class<?>[]{String.class}, "localhost host.test"))
                .isEqualTo(List.of("host.test"));
        assertThat(invoke("normalizeUrlEntry", new Class<?>[]{String.class}, "https:///missing")).isNull();
        assertThat(invoke("normalizeUrlEntry", new Class<?>[]{String.class}, "https://example.com/"))
                .isEqualTo("example.com");
        assertThat(invoke("normalizeHostnameEntry", new Class<?>[]{String.class}, "...")).isNull();
        assertThat(invoke("normalizeHostnameEntry", new Class<?>[]{String.class}, "example.com/path")).isNull();
        assertThat(invoke("normalizeHostnameEntry", new Class<?>[]{String.class}, "bad_domain.com")).isEqualTo("bad_domain.com");
        assertThat(invoke("looksLikeHostsFileAddress", new Class<?>[]{String.class}, ".0.0.1")).isEqualTo(false);
        assertThat(invoke("looksLikeHostsFileAddress", new Class<?>[]{String.class}, "1000.0.0.1")).isEqualTo(false);
        assertThat(invoke("looksLikeHostsFileAddress", new Class<?>[]{String.class}, "1.a.0.1")).isEqualTo(false);
        assertThat(invoke("isUrlInSet", new Class<?>[]{Collection.class, String.class, int.class},
                Set.of("example.com/a"), "example.com/a", 1)).isEqualTo(true);

        Collection<String> fullSet = fullDomainSet();
        assertReflectionCause(IllegalStateException.class, () -> invoke(
                "addNormalizedEntry", new Class<?>[]{String.class, Collection.class}, "example.com", fullSet));
    }

    @Test
    void normalizationCoversEmptyPathsAndCharacterBoundaries() {
        putSnapshot(Descriptor.OPEN_PHISH, Set.of());
        assertThat(LocalListUtil.lookup(Descriptor.OPEN_PHISH, "https://unblocked.example.com"))
                .isEqualTo(LookupResult.ALLOWED);
        assertThat(LocalListUtil.lookup(Descriptor.OPEN_PHISH, "https://unblocked.example.com/"))
                .isEqualTo(LookupResult.ALLOWED);
        assertThat(LocalListUtil.lookup(Descriptor.OPEN_PHISH, "https://unblocked.example.com////"))
                .isEqualTo(LookupResult.ALLOWED);
        assertThat(invoke("normalizeUrlEntry", new Class<?>[]{String.class}, "https://example.org"))
                .isEqualTo("example.org");
        assertThat(invoke("normalizeUrlEntry", new Class<?>[]{String.class}, "https://example.org////"))
                .isEqualTo("example.org");
        assertThat(invoke("normalizeHostnameEntry", new Class<?>[]{String.class}, "example .org")).isNull();
        assertThat(invoke("normalizeHostnameEntry", new Class<?>[]{String.class}, "example.\\org")).isNull();
        assertThat(invoke("normalizeHostnameEntry", new Class<?>[]{String.class}, "valid.example"))
                .isEqualTo("valid.example");
        assertThat(invoke("normalizeHostnameEntry", new Class<?>[]{String.class}, "co.uk")).isNull();
        assertThat(invoke("looksLikeHostsFileAddress", new Class<?>[]{String.class}, "1./.0.1"))
                .isEqualTo(false);

        Set<String> destination = new HashSet<>(Set.of("existing.example"));
        invoke("addNormalizedEntry", new Class<?>[]{String.class, Collection.class}, "existing.example", destination);
        assertThat(destination).containsExactly("existing.example");
    }

    @Test
    void fetchAndUpdateCoversEveryAccumulateState() {
        Map<String, String> environment = mutableEnvironment();
        Map<String, String> caseInsensitiveEnvironment = caseInsensitiveEnvironment();
        String originalKey = environment.put("AA419_API_KEY", "test-key");
        String originalCaseInsensitiveKey = caseInsensitiveEnvironment.put("AA419_API_KEY", "test-key");

        try {
            perUrlCache().put(Descriptor.AA419, new HashMap<>());
            setStaticFinalField("FETCH_CLIENT", responseClient(new ArrayList<>(), List.of(
                    response(200, "application/json", "[{\"Url\":\"first.example\"}]", null, null),
                    response(200, "application/json", "[{\"Url\":\"second.example\"}]", null, null),
                    response(200, "application/json", "[{\"Url\":\"stable.example\"}]", null, null)
            )));

            nextFetchSlot().set(0L);
            invoke("fetchAndUpdate", new Class<?>[]{Descriptor.class}, Descriptor.AA419);

            putSnapshot(Descriptor.AA419, null);
            nextFetchSlot().set(0L);
            invoke("fetchAndUpdate", new Class<?>[]{Descriptor.class}, Descriptor.AA419);
            assertThat(snapshot(Descriptor.AA419)).containsExactly("second.example");

            putSnapshot(Descriptor.AA419, Set.of("stable.example"));
            nextFetchSlot().set(0L);
            invoke("fetchAndUpdate", new Class<?>[]{Descriptor.class}, Descriptor.AA419);
            assertThat(snapshot(Descriptor.AA419)).containsExactly("stable.example");
        } finally {
            restoreEnvironmentValue(environment, "AA419_API_KEY", originalKey);
            restoreEnvironmentValue(caseInsensitiveEnvironment, "AA419_API_KEY", originalCaseInsensitiveKey);
        }
    }

    @Test
    void singleSourceRefreshPublishesTheParsedSetWithoutCopyingIt() {
        assertThat(Descriptor.OPEN_PHISH.getResolvedUrls()).hasSize(1);
        String url = Descriptor.OPEN_PHISH.getResolvedUrls().getFirst();
        putSnapshot(Descriptor.OPEN_PHISH, null);
        perUrlCache().put(Descriptor.OPEN_PHISH, new HashMap<>());
        setStaticFinalField("FETCH_CLIENT", responseClient(new ArrayList<>(),
                List.of(response(200, "text/plain", "a.example\nb.example\n", "etag", null))));
        nextFetchSlot().set(0L);

        invoke("fetchAndUpdate", new Class<?>[]{Descriptor.class}, Descriptor.OPEN_PHISH);

        // The live snapshot is the per-URL cache's own set, not a second copy of it, and stays read-only
        Set<String> published = snapshot(Descriptor.OPEN_PHISH);
        assertThat(published).containsExactlyInAnyOrder("a.example", "b.example");
        assertThat(published).isSameAs(perUrlCache().get(Descriptor.OPEN_PHISH).get(url).domainSet());
        assertThatThrownBy(() -> published.add("c.example")).isInstanceOf(UnsupportedOperationException.class);
    }

    @Test
    void multiSourceOverwriteRefreshMergesEverySourceIntoANewSet() {
        String url = Descriptor.OPEN_PHISH.getResolvedUrls().getFirst();
        putSnapshot(Descriptor.OPEN_PHISH, null);
        Map<String, FetchResult> cache = new HashMap<>();
        // A second cached source stands in for a descriptor with several URLs
        cache.put("https://feed.test/second", new FetchResult(Set.of("kept.example"), null, null));
        perUrlCache().put(Descriptor.OPEN_PHISH, cache);
        setStaticFinalField("FETCH_CLIENT", responseClient(new ArrayList<>(),
                List.of(response(200, "text/plain", "new.example\n", "etag", null))));
        nextFetchSlot().set(0L);

        invoke("fetchAndUpdate", new Class<?>[]{Descriptor.class}, Descriptor.OPEN_PHISH);

        Set<String> published = snapshot(Descriptor.OPEN_PHISH);
        assertThat(published).containsExactlyInAnyOrder("new.example", "kept.example");
        assertThat(published).isNotSameAs(cache.get(url).domainSet());
    }

    @Test
    void accumulateRefreshKeepsTheSnapshotWhenNothingNewArrivesAndAddsWhatIsNew() {
        Map<String, String> environment = mutableEnvironment();
        Map<String, String> caseInsensitiveEnvironment = caseInsensitiveEnvironment();
        String originalKey = environment.put("AA419_API_KEY", "test-key");
        String originalCaseInsensitiveKey = caseInsensitiveEnvironment.put("AA419_API_KEY", "test-key");

        try {
            putSnapshot(Descriptor.AA419, Set.of("stable.example", "other.example"));
            Set<String> before = snapshot(Descriptor.AA419);
            perUrlCache().put(Descriptor.AA419, new HashMap<>());
            setStaticFinalField("FETCH_CLIENT", responseClient(new ArrayList<>(), List.of(
                    response(200, "application/json", "[{\"Url\":\"stable.example\"}]", null, null),
                    response(200, "application/json", "[{\"Url\":\"stable.example\"},{\"Url\":\"fresh.example\"}]", null, null)
            )));

            // Every fetched domain is already live: no copy, and the same snapshot stays published
            nextFetchSlot().set(0L);
            invoke("fetchAndUpdate", new Class<?>[]{Descriptor.class}, Descriptor.AA419);
            assertThat(snapshot(Descriptor.AA419)).isSameAs(before);

            nextFetchSlot().set(0L);
            invoke("fetchAndUpdate", new Class<?>[]{Descriptor.class}, Descriptor.AA419);
            assertThat(snapshot(Descriptor.AA419))
                    .containsExactlyInAnyOrder("stable.example", "other.example", "fresh.example");
        } finally {
            restoreEnvironmentValue(environment, "AA419_API_KEY", originalKey);
            restoreEnvironmentValue(caseInsensitiveEnvironment, "AA419_API_KEY", originalCaseInsensitiveKey);
        }
    }

    @Test
    void fetchAndUpdateKeepsTheCurrentSnapshotWhenTheMergedLimitIsExceeded() {
        Map<String, String> environment = mutableEnvironment();
        Map<String, String> caseInsensitiveEnvironment = caseInsensitiveEnvironment();
        String originalKey = environment.put("AA419_API_KEY", "test-key");
        String originalCaseInsensitiveKey = caseInsensitiveEnvironment.put("AA419_API_KEY", "test-key");

        try {
            putSnapshot(Descriptor.AA419, Set.of("stable.example"));
            Map<String, FetchResult> cache = new HashMap<>();
            cache.put("preserved-large-source", new FetchResult(overLimitDomainSet(), null, null));
            perUrlCache().put(Descriptor.AA419, cache);
            setStaticFinalField("FETCH_CLIENT", responseClient(new ArrayList<>(),
                    List.of(response(200, "application/json", "[{\"Url\":\"fresh.example\"}]", null, null))));

            nextFetchSlot().set(0L);
            invoke("fetchAndUpdate", new Class<?>[]{Descriptor.class}, Descriptor.AA419);

            assertThat(snapshot(Descriptor.AA419)).containsExactly("stable.example");
            cache.clear();
        } finally {
            restoreEnvironmentValue(environment, "AA419_API_KEY", originalKey);
            restoreEnvironmentValue(caseInsensitiveEnvironment, "AA419_API_KEY", originalCaseInsensitiveKey);
        }
    }

    @Test
    void fetchRawUsesBackoffBeforeGivingUpAfterTheFinalRetry() {
        setStaticFinalField("FETCH_CLIENT", responseClient(new ArrayList<>(), List.of(
                response(429, null, null, null, null),
                response(429, null, null, null, null),
                response(429, null, null, null, null)
        )));
        nextFetchSlot().set(0L);
        Thread.currentThread().interrupt();

        try {
            assertReflectionCause(IllegalStateException.class, () -> invoke(
                    "fetchRaw", new Class<?>[]{Descriptor.class, String.class, String.class, String.class},
                    Descriptor.OPEN_PHISH, "https://feed.test/retry", null, null));
        } finally {
            Thread.interrupted();
        }
    }

    @Test
    void fetchUsesGithubAuthenticationAndCsvParsingWhenConfigured() throws Exception {
        String githubToken = "GITHUB_API_TOKEN";
        String aa419Key = "AA419_API_KEY";
        Map<String, String> environment = mutableEnvironment();
        Map<String, String> caseInsensitiveEnvironment = caseInsensitiveEnvironment();
        String originalGithubToken = environment.remove(githubToken);
        String originalCaseInsensitiveGithubToken = caseInsensitiveEnvironment.remove(githubToken);
        String originalAa419Key = environment.put(aa419Key, "auth-key");
        String originalCaseInsensitiveAa419Key = caseInsensitiveEnvironment.put(aa419Key, "auth-key");
        Format originalFormat = descriptorField(Descriptor.PHISHUNT_IO, "format");

        try {
            List<ClassicHttpRequest> requests = new ArrayList<>();
            setStaticFinalField("FETCH_CLIENT", responseClient(requests, List.of(
                    response(200, "text/plain", "missing-token.example\n", null, null),
                    response(200, "text/plain", "blank-token.example\n", null, null),
                    response(200, "text/plain", "token.example\n", null, null),
                    response(200, "application/json", "[{\"Url\":\"authenticated.example\"}]", null, null),
                    response(200, "text/plain", "one,two,three,https://csv.example/path,tag\n", null, null)
            )));

            fetchAttempt(Descriptor.OPEN_PHISH, "https://feed.test/no-token", null, null);

            environment.put(githubToken, " ");
            caseInsensitiveEnvironment.put(githubToken, " ");
            fetchAttempt(Descriptor.OPEN_PHISH, "https://feed.test/blank-token", null, null);

            environment.put(githubToken, "token");
            caseInsensitiveEnvironment.put(githubToken, "token");
            fetchAttempt(Descriptor.OPEN_PHISH, "https://feed.test/token", null, null);
            FetchResult authenticated = fetchAttempt(Descriptor.AA419, "https://feed.test/authenticated", null, null);

            setDescriptorField(Descriptor.PHISHUNT_IO, "format", Format.CSV);
            FetchResult csv = fetchAttempt(Descriptor.PHISHUNT_IO, "https://feed.test/csv", null, null);

            assertThat(requests.get(0).getFirstHeader("Authorization")).isNull();
            assertThat(requests.get(1).getFirstHeader("Authorization")).isNull();
            assertThat(requests.get(2).getFirstHeader("Authorization").getValue()).isEqualTo("Bearer token");
            assertThat(requests.get(3).getFirstHeader("Auth-API-Id").getValue()).isEqualTo("auth-key");
            assertThat(authenticated.domainSet()).containsExactly("authenticated.example");
            assertThat(csv.domainSet()).containsExactly("csv.example/path");
        } finally {
            setDescriptorField(Descriptor.PHISHUNT_IO, "format", originalFormat);
            restoreEnvironmentValue(environment, githubToken, originalGithubToken);
            restoreEnvironmentValue(caseInsensitiveEnvironment, githubToken, originalCaseInsensitiveGithubToken);
            restoreEnvironmentValue(environment, aa419Key, originalAa419Key);
            restoreEnvironmentValue(caseInsensitiveEnvironment, aa419Key, originalCaseInsensitiveAa419Key);
        }
    }

    @Test
    void destroyLogsAFailureClosingTheSharedHttpClient() throws Exception {
        CloseableHttpClient client = mock(CloseableHttpClient.class);
        doThrow(new IOException("already closed")).when(client).close();
        setStaticFinalField("FETCH_CLIENT", client);

        new LocalListUtil().destroy();

        verify(client).close();
    }

    @Test
    void isHostInSetFallsBackToTwoLabelsWhenGuavaRejectsTheHost() {
        // "a..example.com" has an empty label, so InternetDomainName.from refuses it and the
        // ancestor walk falls back to the default two-label registrable domain.
        assertThat(invoke("isHostInSet", new Class<?>[]{Collection.class, String.class},
                Set.of("example.com"), "a..example.com")).isEqualTo(true);
        assertThat(invoke("isHostInSet", new Class<?>[]{Collection.class, String.class},
                Set.of("other.example"), "a..example.com")).isEqualTo(false);
        assertThat(invoke("isHostInSet", new Class<?>[]{Collection.class, String.class},
                Set.of(), "localhost")).isEqualTo(false);
    }

    @Test
    void hostOfChecksRegistryHostsWithOneCompiledPattern() {
        try (MockedStatic<Pattern> patterns = mockStatic(Pattern.class, CALLS_REAL_METHODS)) {
            assertThat(LocalListUtil.hostOf(URI.create("https://a_b.example.com/path"))).isEqualTo("a_b.example.com");
            assertThat(LocalListUtil.hostOf(URI.create("https://a_b.example.com:8443/"))).isEqualTo("a_b.example.com");
            assertThat(LocalListUtil.hostOf(URI.create("https://a_b!.example.com/"))).isNull();
            patterns.verify(() -> Pattern.compile(anyString()), never());
        }
    }

    @Test
    void isHostInSetParsesThePublicSuffixOnlyWhenAnAncestorIsListed() {
        try (MockedStatic<InternetDomainName> domains = mockStatic(InternetDomainName.class, CALLS_REAL_METHODS)) {
            // An unlisted host with several ancestors is the common lookup and needs no suffix parse
            assertThat(invoke("isHostInSet", new Class<?>[]{Collection.class, String.class},
                    Set.of("listed.example"), "a.b.example.co.uk")).isEqualTo(false);
            domains.verifyNoInteractions();

            // A listed ancestor still has to sit above the registry suffix to count
            assertThat(invoke("isHostInSet", new Class<?>[]{Collection.class, String.class},
                    Set.of("b.example.co.uk"), "a.b.example.co.uk")).isEqualTo(true);
            assertThat(invoke("isHostInSet", new Class<?>[]{Collection.class, String.class},
                    Set.of("co.uk"), "a.b.example.co.uk")).isEqualTo(false);
        }

        // A valid name with no known registry suffix falls back to a two-label registrable domain
        assertThat(invoke("isHostInSet", new Class<?>[]{Collection.class, String.class},
                Set.of("b.notarealtld"), "a.b.notarealtld")).isEqualTo(true);
    }

    @Test
    void fetchAndUpdateKeepsThePreviousSnapshotWhenASourceFetchFails() {
        putSnapshot(Descriptor.OPEN_PHISH, Set.of("old.example"));
        perUrlCache().put(Descriptor.OPEN_PHISH, new HashMap<>());
        setStaticFinalField("FETCH_CLIENT", responseClient(new ArrayList<>(),
                List.of(response(404, null, null, null, null))));
        nextFetchSlot().set(0L);

        invoke("fetchAndUpdate", new Class<?>[]{Descriptor.class}, Descriptor.OPEN_PHISH);

        assertThat(snapshot(Descriptor.OPEN_PHISH)).containsExactly("old.example");
        assertThat(perUrlCache().get(Descriptor.OPEN_PHISH)).isEmpty();
    }

    @Test
    void fetchAndUpdateKeepsThePreviousSnapshotWhenATextFeedAnswersWithAnHtmlPage() {
        String challengePage = """
                <!DOCTYPE html>
                <html lang="en-US"><head><title>Just a moment...</title>
                <script>
                window._cf_chl_opt.cType
                document.location.hash
                </script>
                </head></html>
                """;

        for (String contentType : new String[]{"text/html; charset=UTF-8", "text/plain"}) {
            putSnapshot(Descriptor.OPEN_PHISH, Set.of("old.example"));
            perUrlCache().put(Descriptor.OPEN_PHISH, new HashMap<>());
            setStaticFinalField("FETCH_CLIENT", responseClient(new ArrayList<>(),
                    List.of(response(200, contentType, "\ufeff\n  " + challengePage, null, null))));
            nextFetchSlot().set(0L);

            invoke("fetchAndUpdate", new Class<?>[]{Descriptor.class}, Descriptor.OPEN_PHISH);

            assertThat(snapshot(Descriptor.OPEN_PHISH)).as(contentType).containsExactly("old.example");
        }
    }

    @Test
    void unicodeFeedEntriesMatchTheirPunycodedLookups() {
        String host = NetworkUtil.toAsciiHost("bücher.example");
        String loginHost = NetworkUtil.toAsciiHost("bücher-login.example");
        putSnapshot(Descriptor.OPEN_PHISH, Set.of("old.example"));
        perUrlCache().put(Descriptor.OPEN_PHISH, new HashMap<>());
        setStaticFinalField("FETCH_CLIENT", responseClient(new ArrayList<>(), List.of(response(200, "text/plain",
                "bücher.example\nhttps://bücher-login.example/phish\nbü..example\nhttps://bü..example/x\n",
                null, null))));
        nextFetchSlot().set(0L);

        invoke("fetchAndUpdate", new Class<?>[]{Descriptor.class}, Descriptor.OPEN_PHISH);

        // Unicode entries IDN processing rejects (here an empty label) are dropped like any invalid entry
        assertThat(snapshot(Descriptor.OPEN_PHISH)).containsExactlyInAnyOrder(host, loginHost + "/phish");

        // Request hosts are always punycoded before a list lookup (RequestUtil.validateHost, CheckHandler.prepare)
        assertThat(LocalListUtil.lookup(Descriptor.OPEN_PHISH, "https://" + host + "/"))
                .isEqualTo(Descriptor.OPEN_PHISH.getResultType());
        assertThat(LocalListUtil.lookup(Descriptor.OPEN_PHISH, "https://" + loginHost + "/phish"))
                .isEqualTo(Descriptor.OPEN_PHISH.getResultType());
    }

    @Test
    void markupSniffingSkipsByteOrderMarksAndWhitespaceThenRewinds() {
        Class<?>[] types = {InputStream.class};
        InputStream framed = new ByteArrayInputStream("\ufeff \t\r\n<html>".getBytes(StandardCharsets.UTF_8));
        assertThat(invoke("startsWithMarkup", types, framed)).isEqualTo(true);
        assertThat(invoke("startsWithMarkup", types, new ByteArrayInputStream(
                "\ufeffa".getBytes(StandardCharsets.UTF_8)))).isEqualTo(false);

        InputStream padded = new ByteArrayInputStream((" ".repeat(1024) + "<html>").getBytes(StandardCharsets.UTF_8));
        assertThat(invoke("startsWithMarkup", types, padded)).isEqualTo(false);
        assertThat(invoke("startsWithMarkup", types, new ByteArrayInputStream(new byte[0]))).isEqualTo(false);

        InputStream plain = new ByteArrayInputStream("a.example\n".getBytes(StandardCharsets.UTF_8));
        assertThat(invoke("startsWithMarkup", types, plain)).isEqualTo(false);
        try {
            assertThat(plain.read()).isEqualTo('a');
        } catch (IOException e) {
            throw new AssertionError(e);
        }
    }

    @Test
    void attemptFetchReportsParseFailuresAsIoFailures() {
        assertReflectionCause(IOException.class, () -> fetchAttempt(Descriptor.OPEN_PHISH,
                "https://feed.test/oversized", null, null,
                response(200, "text/plain", "a".repeat(10_249) + '\n', null, null)));
    }

    @Test
    void retryAfterMillisIgnoresHttpDateHints() {
        Header httpDate = header("Wed, 21 Oct 2026 07:28:00 GMT");
        ClassicHttpResponse response = mock(ClassicHttpResponse.class);
        when(response.getFirstHeader("Retry-After")).thenReturn(httpDate);

        // The HTTP-date form is not parsed, and with no reset header there is no hint at all.
        assertThat(invoke("retryAfterMillis", new Class<?>[]{ClassicHttpResponse.class, boolean.class},
                response, false)).isEqualTo(0L);
        assertThat(invoke("retryAfterMillis", new Class<?>[]{ClassicHttpResponse.class, boolean.class},
                response, true)).isEqualTo(0L);
    }

    @Test
    void sleepMillisSleepsAndRestoresTheInterruptFlagWhenInterrupted() {
        invoke("sleepMillis", new Class<?>[]{long.class}, 1L);
        assertThat(Thread.currentThread().isInterrupted()).isFalse();

        Thread.currentThread().interrupt();

        try {
            invoke("sleepMillis", new Class<?>[]{long.class}, 60_000L);
            assertThat(Thread.currentThread().isInterrupted()).isTrue();
        } finally {
            Thread.interrupted();
        }
    }

    @Test
    void normalizeUrlEntryRejectsEntriesThatUriCannotParse() {
        assertThat(invoke("normalizeUrlEntry", new Class<?>[]{String.class}, "http://exa mple.com/path")).isNull();
        assertThat(invoke("normalizeUrlEntry", new Class<?>[]{String.class}, "https://example.com/path"))
                .isEqualTo("example.com/path");
    }

    private static Set<String> fullDomainSet() {
        return new AbstractSet<>() {
            @Override
            public Iterator<String> iterator() {
                return Collections.emptyIterator();
            }

            @Override
            public int size() {
                return 1_000_000;
            }
        };
    }

    private static Set<String> overLimitDomainSet() {
        return new AbstractSet<>() {
            @Override
            public Iterator<String> iterator() {
                return new Iterator<>() {
                    private int current;

                    @Override
                    public boolean hasNext() {
                        return current <= 1_000_000;
                    }

                    @Override
                    public String next() {
                        String s = "domain" + current + ".example";
                        current++;
                        return s;
                    }
                };
            }

            @Override
            public int size() {
                return 1_000_001;
            }
        };
    }

    private void putSnapshot(Descriptor descriptor, Set<String> domains) {
        stateMap().put(descriptor, new AtomicReference<>(new ListSnapshot(domains)));
    }

    private Set<String> snapshot(Descriptor descriptor) {
        return stateMap().get(descriptor).get().domainSet();
    }

    private FetchResult fetchAttempt(Descriptor descriptor, String url, String etag, String lastModified) {
        nextFetchSlot().set(0L);
        return (FetchResult) invoke("attemptFetch",
                new Class<?>[]{Descriptor.class, String.class, String.class, String.class},
                descriptor, url, etag, lastModified);
    }

    private Object fetchAttempt(Descriptor descriptor, String url, String etag, String lastModified,
                                ClassicHttpResponse response) {
        setStaticFinalField("FETCH_CLIENT", responseClient(new ArrayList<>(), List.of(response)));
        return fetchAttempt(descriptor, url, etag, lastModified);
    }

    private Object fetchRaw(Descriptor descriptor, String url, ClassicHttpResponse response) {
        setStaticFinalField("FETCH_CLIENT", responseClient(new ArrayList<>(), List.of(response)));
        nextFetchSlot().set(0L);
        return invoke("fetchRaw", new Class<?>[]{Descriptor.class, String.class, String.class, String.class},
                descriptor, url, null, null);
    }

    @SuppressWarnings({"rawtypes", "unchecked"})
    private static CloseableHttpClient responseClient(List<ClassicHttpRequest> requests,
                                                      List<ClassicHttpResponse> responses) {
        Deque<ClassicHttpResponse> queuedResponses = new ArrayDeque<>(responses);
        CloseableHttpClient client = mock(CloseableHttpClient.class);

        try {
            doAnswer(invocation -> {
                requests.add(invocation.getArgument(0));
                HttpClientResponseHandler handler = invocation.getArgument(1);
                return handler.handleResponse(queuedResponses.removeFirst());
            }).when(client).execute(any(ClassicHttpRequest.class),
                    any(HttpClientResponseHandler.class));
        } catch (IOException e) {
            throw new AssertionError("Could not stub fetch client", e);
        }
        return client;
    }

    private static ClassicHttpResponse response(int statusCode, String contentType, String body,
                                                String etag, String lastModified, String... extraHeader) {
        ClassicHttpResponse response = mock(ClassicHttpResponse.class);
        Map<String, Header> headers = new HashMap<>();

        if (contentType != null) {
            headers.put("Content-Type", header(contentType));
        }
        if (etag != null) {
            headers.put("ETag", header(etag));
        }
        if (lastModified != null) {
            headers.put("Last-Modified", header(lastModified));
        }
        if (extraHeader.length == 2) {
            headers.put(extraHeader[0], header(extraHeader[1]));
        }

        when(response.getCode()).thenReturn(statusCode);
        when(response.getFirstHeader(any(String.class)))
                .thenAnswer(invocation -> headers.get(invocation.getArgument(0)));

        if (body != null) {
            HttpEntity entity = mock(HttpEntity.class);
            try {
                when(entity.getContent()).thenAnswer(invocation -> stream(body));
            } catch (IOException e) {
                throw new AssertionError("Could not stub response body", e);
            }
            when(response.getEntity()).thenReturn(entity);
        }
        return response;
    }

    private static Header header(String value) {
        Header header = mock(Header.class);
        when(header.getValue()).thenReturn(value);
        return header;
    }

    private static InputStream stream(String value) {
        return new ByteArrayInputStream(value.getBytes(StandardCharsets.UTF_8));
    }

    @SuppressWarnings("unchecked")
    private static Map<Descriptor, AtomicReference<ListSnapshot>> stateMap() {
        return staticField("stateMap", Map.class);
    }

    @SuppressWarnings("unchecked")
    private static Map<Descriptor, Map<String, FetchResult>> perUrlCache() {
        return staticField("perUrlCache", Map.class);
    }

    private static AtomicLong nextFetchSlot() {
        return staticField("nextFetchSlotMillis", AtomicLong.class);
    }

    @SuppressWarnings("unchecked")
    private static Map<String, String> mutableEnvironment() {
        try {
            Map<String, String> environment = System.getenv();
            Field field = environment.getClass().getDeclaredField("m");
            return (Map<String, String>) UNSAFE.getObject(environment, UNSAFE.objectFieldOffset(field));
        } catch (ReflectiveOperationException e) {
            throw new AssertionError("Could not access the process environment", e);
        }
    }

    @SuppressWarnings("unchecked")
    private static Map<String, String> caseInsensitiveEnvironment() {
        try {
            Class<?> processEnvironment = Class.forName("java.lang.ProcessEnvironment");
            Field field = processEnvironment.getDeclaredField("theCaseInsensitiveEnvironment");
            return (Map<String, String>) UNSAFE.getObject(UNSAFE.staticFieldBase(field),
                    UNSAFE.staticFieldOffset(field));
        } catch (ReflectiveOperationException e) {
            throw new AssertionError("Could not access the process environment", e);
        }
    }

    private static void restoreEnvironmentValue(Map<String, String> environment, String key, String originalValue) {
        if (originalValue == null) {
            environment.remove(key);
        } else {
            environment.put(key, originalValue);
        }
    }

    @SuppressWarnings("unchecked")
    private static <T> T descriptorField(Descriptor descriptor, String name) {
        try {
            Field field = Descriptor.class.getDeclaredField(name);
            field.setAccessible(true);
            return (T) UNSAFE.getObject(descriptor, UNSAFE.objectFieldOffset(field));
        } catch (ReflectiveOperationException e) {
            throw new AssertionError("Could not read Descriptor." + name, e);
        }
    }

    private static void setDescriptorField(Descriptor descriptor, String name, Object value) {
        try {
            Field field = Descriptor.class.getDeclaredField(name);
            field.setAccessible(true);
            UNSAFE.putObject(descriptor, UNSAFE.objectFieldOffset(field), value);
        } catch (ReflectiveOperationException e) {
            throw new AssertionError("Could not set Descriptor." + name, e);
        }
    }

    @SuppressWarnings("unchecked")
    private static <T> T staticField(String name, Class<T> type) {
        try {
            Field field = LocalListUtil.class.getDeclaredField(name);
            field.setAccessible(true);
            return (T) field.get(null);
        } catch (ReflectiveOperationException e) {
            throw new AssertionError("Could not read LocalListUtil." + name, e);
        }
    }

    @SuppressWarnings("unchecked")
    private static <T> T instanceField(LocalListUtil target, String name) {
        try {
            Field field = LocalListUtil.class.getDeclaredField(name);
            field.setAccessible(true);
            return (T) UNSAFE.getObject(target, UNSAFE.objectFieldOffset(field));
        } catch (ReflectiveOperationException e) {
            throw new AssertionError("Could not read LocalListUtil." + name, e);
        }
    }

    private static void setInstanceField(LocalListUtil target, String name, Object value) {
        try {
            Field field = LocalListUtil.class.getDeclaredField(name);
            field.setAccessible(true);
            UNSAFE.putObject(target, UNSAFE.objectFieldOffset(field), value);
        } catch (ReflectiveOperationException e) {
            throw new AssertionError("Could not set LocalListUtil." + name, e);
        }
    }

    private static void setStaticField(String name, Object value) {
        try {
            Field field = LocalListUtil.class.getDeclaredField(name);
            field.setAccessible(true);
            field.set(null, value);
        } catch (ReflectiveOperationException e) {
            throw new AssertionError("Could not set LocalListUtil." + name, e);
        }
    }

    private static void setStaticFinalField(String name, Object value) {
        try {
            Field field = LocalListUtil.class.getDeclaredField(name);
            field.setAccessible(true);
            UNSAFE.putObject(UNSAFE.staticFieldBase(field), UNSAFE.staticFieldOffset(field), value);
        } catch (ReflectiveOperationException e) {
            throw new AssertionError("Could not set LocalListUtil." + name, e);
        }
    }

    private static Object invoke(String name, Class<?>[] parameterTypes, Object... arguments) {
        try {
            Method method = LocalListUtil.class.getDeclaredMethod(name, parameterTypes);
            method.setAccessible(true);
            return method.invoke(null, arguments);
        } catch (InvocationTargetException e) {
            throw new ReflectionInvocationException(e.getCause());
        } catch (ReflectiveOperationException e) {
            throw new AssertionError("Could not invoke LocalListUtil." + name, e);
        }
    }

    private static void assertReflectionCause(Class<? extends Throwable> type, Runnable invocation) {
        assertThatThrownBy(invocation::run)
                .isInstanceOf(ReflectionInvocationException.class)
                .hasCauseInstanceOf(type);
    }

    private static final class ReflectionInvocationException extends RuntimeException {

        ReflectionInvocationException(Throwable cause) {
            super(cause);
        }
    }

    private static final Unsafe UNSAFE = unsafe();

    private static Unsafe unsafe() {
        try {
            Field field = Unsafe.class.getDeclaredField("theUnsafe");
            field.setAccessible(true);
            return (Unsafe) field.get(null);
        } catch (ReflectiveOperationException e) {
            throw new AssertionError("Could not obtain Unsafe", e);
        }
    }
}
