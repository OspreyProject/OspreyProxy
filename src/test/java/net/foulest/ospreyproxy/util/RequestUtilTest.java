/*
 * Copyright (C) 2024-2026 Osprey Project LLC and contributors (https://osprey.ac)
 * SPDX-License-Identifier: GPL-3.0-or-later
 */
package net.foulest.ospreyproxy.util;

import ch.qos.logback.classic.Level;
import ch.qos.logback.classic.Logger;
import ch.qos.logback.classic.spi.ILoggingEvent;
import ch.qos.logback.core.read.ListAppender;
import io.github.bucket4j.Bucket;
import jakarta.servlet.http.HttpServletRequest;
import net.foulest.ospreyproxy.exceptions.StatusCodeException;
import net.foulest.ospreyproxy.providers.Provider;
import org.assertj.core.api.Assertions;
import org.assertj.core.api.ThrowableAssert;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentMatchers;
import org.mockito.MockedStatic;
import org.mockito.Mockito;
import org.slf4j.LoggerFactory;
import org.springframework.mock.web.MockHttpServletRequest;

import java.lang.reflect.Method;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.List;
import java.util.Map;
import java.util.regex.Pattern;

class RequestUtilTest {

    private static final String PROVIDER_NAME = "Test";
    private static final String HASHED_IP = "hashed-ip";

    @Test
    void hashClientIpPrefersValidProxyHeaderAndFallsBackForInvalidValues() {
        HttpServletRequest request = Mockito.mock(HttpServletRequest.class);
        Mockito.when(request.getRemoteAddr()).thenReturn("127.0.0.1");
        Mockito.when(request.getHeader("X-Real-IP")).thenReturn(" 2001:DB8::1 ");
        Assertions.assertThat(RequestUtil.hashClientIp(request, PROVIDER_NAME))
                .isEqualTo(HashUtil.hashIp("2001:db8:0:0::/64"));

        Mockito.when(request.getHeader("X-Real-IP")).thenReturn("not-an-ip");
        Mockito.when(request.getRemoteAddr()).thenReturn(" 127.0.0.1 ");
        Assertions.assertThat(RequestUtil.hashClientIp(request, PROVIDER_NAME))
                .isEqualTo(HashUtil.hashIp("127.0.0.1"));

        Mockito.when(request.getHeader("X-Real-IP")).thenReturn("::ffff:8.8.8.8");
        Assertions.assertThat(RequestUtil.hashClientIp(request, PROVIDER_NAME))
                .isEqualTo(HashUtil.hashIp("::ffff:8.8.8.8"));

        Mockito.when(request.getHeader("X-Real-IP")).thenReturn("1:2:3:4:5:6:7:8:9");
        Assertions.assertThat(RequestUtil.hashClientIp(request, PROVIDER_NAME))
                .isEqualTo(HashUtil.hashIp("127.0.0.1"));

        Mockito.when(request.getHeader("X-Real-IP")).thenReturn(null);
        Mockito.when(request.getRemoteAddr()).thenReturn(null);
        Assertions.assertThat(RequestUtil.hashClientIp(request, PROVIDER_NAME))
                .isEqualTo(HashUtil.hashIp("unknown"));
    }

    @Test
    void hashClientIpGroupsIpv6AddressesByTheirSlash64() {
        HttpServletRequest request = Mockito.mock(HttpServletRequest.class);
        Mockito.when(request.getRemoteAddr()).thenReturn("127.0.0.1");

        Mockito.when(request.getHeader("X-Real-IP")).thenReturn("2001:db8:1:2::1");
        String first = RequestUtil.hashClientIp(request, PROVIDER_NAME);
        Mockito.when(request.getHeader("X-Real-IP")).thenReturn("2001:db8:1:2:aaaa:bbbb:cccc:dddd");
        Assertions.assertThat(RequestUtil.hashClientIp(request, PROVIDER_NAME)).isEqualTo(first);

        Mockito.when(request.getHeader("X-Real-IP")).thenReturn("2001:db8:1:3::1");
        Assertions.assertThat(RequestUtil.hashClientIp(request, PROVIDER_NAME)).isNotEqualTo(first);

        // IPv4 and IPv4-mapped addresses are single hosts and keep their own identity
        Mockito.when(request.getHeader("X-Real-IP")).thenReturn("203.0.113.9");
        Assertions.assertThat(RequestUtil.hashClientIp(request, PROVIDER_NAME))
                .isEqualTo(HashUtil.hashIp("203.0.113.9"));
    }

    @Test
    void malformedUrlRejectionDoesNotLogTheClientControlledUrl() {
        Provider provider = Mockito.mock(Provider.class);
        Mockito.when(provider.isAbuseLimitingEnabled()).thenReturn(false);
        String injected = "http://a b\nFAKE LOG LINE";

        try (MockedStatic<RateLimitUtil> limits = Mockito.mockStatic(RateLimitUtil.class)) {
            assertStatus(400, () -> RequestUtil.validateURI(injected, provider, PROVIDER_NAME, HASHED_IP));

            limits.verify(() -> RateLimitUtil.rejectInvalidRequest(ArgumentMatchers.eq(provider), ArgumentMatchers.eq(HASHED_IP),
                    ArgumentMatchers.eq(PROVIDER_NAME), ArgumentMatchers.argThat(message -> !message.contains("FAKE")
                            && !message.contains("\n") && message.contains("malformed URL"))));
        }
    }

    @Test
    void hashClientIpIgnoresRealIpHeaderFromUntrustedPeers() {
        HttpServletRequest request = Mockito.mock(HttpServletRequest.class);
        Mockito.when(request.getRemoteAddr()).thenReturn("203.0.113.7");
        Mockito.when(request.getHeader("X-Real-IP")).thenReturn("198.51.100.1");

        Assertions.assertThat(RequestUtil.hashClientIp(request, PROVIDER_NAME))
                .isEqualTo(HashUtil.hashIp("203.0.113.7"));
        Assertions.assertThat(RequestUtil.trustedRealIpHeader(request)).isNull();
    }

    @Test
    void hashClientIpRejectsEveryMalformedProxyLiteralShape() {
        HttpServletRequest request = Mockito.mock(HttpServletRequest.class);
        Mockito.when(request.getRemoteAddr()).thenReturn("127.0.0.1");

        for (String malformed : new String[]{
                " ", "a".repeat(1_000), "8.8.8.8,1.1.1.1",
                "fe80::1%zone", "[::1]", "::1]", "2001::g", "2001::G", "2001::.g", "2001::_", "2001::/"}) {
            Mockito.when(request.getHeader("X-Real-IP")).thenReturn(malformed);
            Assertions.assertThat(RequestUtil.hashClientIp(request, PROVIDER_NAME))
                    .as("malformed header %s", malformed)
                    .isEqualTo(HashUtil.hashIp("127.0.0.1"));
        }

        Mockito.when(request.getHeader("X-Real-IP")).thenReturn("ABCD:EF01::1");
        Assertions.assertThat(RequestUtil.hashClientIp(request, PROVIDER_NAME))
                .isEqualTo(HashUtil.hashIp("abcd:ef01:0:0::/64"));
    }

    @Test
    void canonicalIpLiteralRejectsEveryNonLiteralShapeWithoutALookup() {
        Assertions.assertThat(RequestUtil.canonicalIpLiteral("[::1")).isNull();
        Assertions.assertThat(RequestUtil.canonicalIpLiteral("::1]")).isNull();
        Assertions.assertThat(RequestUtil.canonicalIpLiteral("[]")).isNull();
        Assertions.assertThat(RequestUtil.canonicalIpLiteral("  ")).isNull();
        Assertions.assertThat(RequestUtil.canonicalIpLiteral("1".repeat(46))).isNull();
        Assertions.assertThat(RequestUtil.canonicalIpLiteral("1.2.3")).isNull();
        Assertions.assertThat(RequestUtil.canonicalIpLiteral("1:2:3")).isNull();
        Assertions.assertThat(RequestUtil.canonicalIpLiteral("[::1]")).isEqualTo("0:0:0:0:0:0:0:1");
    }

    @Test
    void setTrustedProxiesDropsEntriesThatAreNotIpLiterals() {
        try {
            RequestUtil.setTrustedProxies(List.of("proxy.internal", "10.0.0.9"));
            Assertions.assertThat(RequestUtil.getTrustedProxies()).containsExactly("10.0.0.9");
        } finally {
            RequestUtil.setTrustedProxies(List.of("127.0.0.1", "::1"));
        }
    }

    @Test
    void setTrustedProxiesFailsWhenEveryConfiguredEntryIsRejected() {
        try {
            // A CIDR range and a hostname are both rejected, which would leave no proxy trusted
            Assertions.assertThatThrownBy(() -> RequestUtil.setTrustedProxies(List.of("10.0.0.0/8", "proxy.internal")))
                    .isInstanceOf(IllegalArgumentException.class)
                    .hasMessageContaining("10.0.0.0/8");
            Assertions.assertThat(RequestUtil.getTrustedProxies()).containsExactlyInAnyOrder("127.0.0.1", "0:0:0:0:0:0:0:1");

            // An empty setting still means "trust no proxy"
            RequestUtil.setTrustedProxies(List.of(" "));
            Assertions.assertThat(RequestUtil.getTrustedProxies()).isEmpty();
        } finally {
            RequestUtil.setTrustedProxies(List.of("127.0.0.1", "::1"));
        }
    }

    @Test
    void anAbsentRealIpHeaderIsTheNormalCaseAndIsNotLogged() {
        // A direct connection, or one from an untrusted peer, has no usable X-Real-IP on every request
        HttpServletRequest request = Mockito.mock(HttpServletRequest.class);
        Mockito.when(request.getRemoteAddr()).thenReturn("203.0.113.7");
        Logger logger = (Logger) LoggerFactory.getLogger(RequestUtil.class);
        ListAppender<ILoggingEvent> appender = new ListAppender<>();
        appender.start();
        logger.addAppender(appender);

        try {
            Assertions.assertThat(RequestUtil.hashClientIp(request, PROVIDER_NAME))
                    .isEqualTo(HashUtil.hashIp("203.0.113.7"));
            Assertions.assertThat(appender.list).isEmpty();

            // A request with no usable address at all is still reported
            Mockito.when(request.getRemoteAddr()).thenReturn(null);
            Assertions.assertThat(RequestUtil.hashClientIp(request, PROVIDER_NAME))
                    .isEqualTo(HashUtil.hashIp("unknown"));
            Assertions.assertThat(appender.list).extracting(ILoggingEvent::getFormattedMessage)
                    .containsExactly("[" + PROVIDER_NAME + "] Could not determine client IP; applying rate limits to 'unknown' IP");
        } finally {
            logger.detachAppender(appender);
        }
    }

    @Test
    void theClientIpIsResolvedAndHashedOncePerRequest() {
        // Tenant authentication and the provider's own rate limit both need the hash for the same request
        MockHttpServletRequest request = new MockHttpServletRequest();
        request.setRemoteAddr("203.0.113.8");

        try (MockedStatic<HashUtil> hashes = Mockito.mockStatic(HashUtil.class, Mockito.CALLS_REAL_METHODS)) {
            String first = RequestUtil.hashClientIp(request, "tenant-auth");

            Assertions.assertThat(RequestUtil.hashClientIp(request, PROVIDER_NAME)).isEqualTo(first);
            hashes.verify(() -> HashUtil.hashIp(ArgumentMatchers.anyString()), Mockito.times(1));
        }

        // A different request is hashed on its own
        MockHttpServletRequest other = new MockHttpServletRequest();
        other.setRemoteAddr("203.0.113.9");
        Assertions.assertThat(RequestUtil.hashClientIp(other, PROVIDER_NAME)).isEqualTo(HashUtil.hashIp("203.0.113.9"));
    }

    @Test
    void canonicalIpLiteralReusesOneCompiledPattern() {
        Assertions.assertThat(RequestUtil.canonicalIpLiteral("127.0.0.1")).isEqualTo("127.0.0.1");

        try (MockedStatic<Pattern> patterns = Mockito.mockStatic(Pattern.class, Mockito.CALLS_REAL_METHODS)) {
            Assertions.assertThat(RequestUtil.canonicalIpLiteral("[::1]")).isEqualTo("0:0:0:0:0:0:0:1");
            Assertions.assertThat(RequestUtil.canonicalIpLiteral("not-an-ip")).isNull();
            patterns.verify(() -> Pattern.compile(ArgumentMatchers.anyString()), Mockito.never());
        }
    }

    @Test
    void setTrustedProxiesWarnsAboutEachRejectedEntry() {
        Logger logger = (Logger) LoggerFactory.getLogger(RequestUtil.class);
        ListAppender<ILoggingEvent> appender = new ListAppender<>();
        appender.start();
        logger.addAppender(appender);

        try {
            RequestUtil.setTrustedProxies(List.of("10.0.0.0/8", "10.0.0.9"));

            Assertions.assertThat(RequestUtil.getTrustedProxies()).containsExactly("10.0.0.9");
            Assertions.assertThat(appender.list)
                    .anySatisfy(event -> {
                        Assertions.assertThat(event.getLevel()).isEqualTo(Level.WARN);
                        Assertions.assertThat(event.getFormattedMessage()).contains("10.0.0.0/8");
                    });
        } finally {
            logger.detachAppender(appender);
            RequestUtil.setTrustedProxies(List.of("127.0.0.1", "::1"));
        }
    }

    @Test
    void rateLimitKeyFallsBackToTheRawValueWhenItIsNotAParsableAddress() throws Exception {
        Method rateLimitKey = RequestUtil.class.getDeclaredMethod("rateLimitKey", String.class);
        rateLimitKey.setAccessible(true);

        Assertions.assertThat(rateLimitKey.invoke(null, "zz::zz")).isEqualTo("zz::zz");
    }

    @Test
    void validateIpUsesAnonymousAndTenantKeysAndRejectsEveryBlockStage() {
        HttpServletRequest request = Mockito.mock(HttpServletRequest.class);
        Mockito.when(request.getRemoteAddr()).thenReturn("8.8.8.8");
        Provider provider = unlimitedProvider();
        String expectedHash = HashUtil.hashIp("8.8.8.8");

        Assertions.assertThat(RequestUtil.validateIP(request, provider, PROVIDER_NAME, null)).isEqualTo(expectedHash);
        Assertions.assertThat(RequestUtil.validateIP(request, provider, PROVIDER_NAME, "  ")).isEqualTo(expectedHash);
        Assertions.assertThat(RequestUtil.validateIP(request, provider, PROVIDER_NAME, "tenant"))
                .isEqualTo("tenant\u0000" + expectedHash);

        Provider blocked = Mockito.mock(Provider.class);
        Mockito.when(blocked.isInvalidRequestBlocked(expectedHash)).thenReturn(true);
        assertStatus(429, () -> RequestUtil.validateIP(request, blocked, PROVIDER_NAME, null));

        Provider burstBlocked = Mockito.mock(Provider.class);
        Mockito.when(burstBlocked.isRateLimitingEnabled()).thenReturn(true);
        Mockito.when(burstBlocked.isBurstBlocked(expectedHash)).thenReturn(true);
        assertStatus(429, () -> RequestUtil.validateIP(request, burstBlocked, PROVIDER_NAME, null));

        Provider sustainedBlocked = Mockito.mock(Provider.class);
        Bucket burstBucket = Mockito.mock(Bucket.class);
        Mockito.when(sustainedBlocked.isRateLimitingEnabled()).thenReturn(true);
        Mockito.when(sustainedBlocked.getBurstBucket(expectedHash)).thenReturn(burstBucket);
        Mockito.when(burstBucket.tryConsume(1)).thenReturn(true);
        Mockito.when(sustainedBlocked.isSustainedBlocked(expectedHash)).thenReturn(true);
        assertStatus(429, () -> RequestUtil.validateIP(request, sustainedBlocked, PROVIDER_NAME, null));
    }

    @Test
    void validateBodyAcceptsOnlyOneOptionalStringUrlAndRejectsMalformedShapes() {
        Provider provider = unlimitedProvider();

        Assertions.assertThat(RequestUtil.validateBody("{}".getBytes(StandardCharsets.UTF_8), provider, PROVIDER_NAME, HASHED_IP)).isEmpty();
        Assertions.assertThat(RequestUtil.validateBody("{\"url\":null}".getBytes(StandardCharsets.UTF_8), provider, PROVIDER_NAME, HASHED_IP))
                .isEmpty();
        Assertions.assertThat(RequestUtil.validateBody("{\"url\":\"https://example.com\"}".getBytes(StandardCharsets.UTF_8),
                provider, PROVIDER_NAME, HASHED_IP)).isEqualTo(Map.of("url", "https://example.com"));

        assertStatus(400, () -> RequestUtil.validateBody(null, provider, PROVIDER_NAME, HASHED_IP));
        assertStatus(400, () -> RequestUtil.validateBody(new byte[0], provider, PROVIDER_NAME, HASHED_IP));
        assertStatus(400, () -> RequestUtil.validateBody("[]".getBytes(StandardCharsets.UTF_8), provider, PROVIDER_NAME, HASHED_IP));
        assertStatus(400, () -> RequestUtil.validateBody("{\"other\":\"x\"}".getBytes(StandardCharsets.UTF_8), provider, PROVIDER_NAME, HASHED_IP));
        assertStatus(400, () -> RequestUtil.validateBody("{\"url\":\"x\",\"other\":\"y\"}".getBytes(StandardCharsets.UTF_8),
                provider, PROVIDER_NAME, HASHED_IP));
        assertStatus(400, () -> RequestUtil.validateBody("{\"url\":1}".getBytes(StandardCharsets.UTF_8), provider, PROVIDER_NAME, HASHED_IP));
        assertStatus(400, () -> RequestUtil.validateBody("{".getBytes(StandardCharsets.UTF_8), provider, PROVIDER_NAME, HASHED_IP));
        assertStatus(400, () -> RequestUtil.validateBody("{}{}".getBytes(StandardCharsets.UTF_8), provider, PROVIDER_NAME, HASHED_IP));
    }

    @Test
    void validateUriCoversBoundarySyntaxNormalizationAndSchemelessInput() {
        Provider provider = unlimitedProvider();

        assertStatus(400, () -> RequestUtil.validateURI(" ", provider, PROVIDER_NAME, HASHED_IP));
        assertStatus(400, () -> RequestUtil.validateURI("a".repeat(8193), provider, PROVIDER_NAME, HASHED_IP));
        assertStatus(400, () -> RequestUtil.validateURI("http://example.com/\"", provider, PROVIDER_NAME, HASHED_IP));
        URI schemeless = RequestUtil.validateURI("Example.COM/a path", provider, PROVIDER_NAME, HASHED_IP);
        Assertions.assertThat(schemeless)
                .hasScheme("https")
                .hasHost("Example.COM");
        Assertions.assertThat(schemeless.getRawPath()).isEqualTo("/a%20path");
        Assertions.assertThat(RequestUtil.validateURI("HTTP://example.com/a/../b", provider, PROVIDER_NAME, HASHED_IP))
                .hasScheme("HTTP")
                .hasPath("/b");
    }

    @Test
    void validateSchemePermitsHttpAndHttpsOnly() {
        Provider provider = unlimitedProvider();

        Assertions.assertThat(RequestUtil.validateScheme(URI.create("HTTP://example.com"), provider,
                PROVIDER_NAME, HASHED_IP)).isEqualTo("http");
        Assertions.assertThat(RequestUtil.validateScheme(URI.create("https://example.com"), provider,
                PROVIDER_NAME, HASHED_IP)).isEqualTo("https");
        assertStatus(400, () -> RequestUtil.validateScheme(URI.create("ftp://example.com"), provider,
                PROVIDER_NAME, HASHED_IP));
    }

    @Test
    void validateHostNormalizesValidHostsAndHandlesAddressesAndIdn() throws Exception {
        Provider provider = unlimitedProvider();

        Assertions.assertThat(RequestUtil.validateHost(new URI("http://...Example.COM..."), provider,
                PROVIDER_NAME, HASHED_IP)).isEqualTo("example.com");
        Assertions.assertThat(RequestUtil.validateHost(new URI("http://8.8.8.8"), provider,
                PROVIDER_NAME, HASHED_IP)).isEqualTo("8.8.8.8");
        Assertions.assertThat(RequestUtil.validateHost(new URI("http://[2001:db8::1]"), provider,
                PROVIDER_NAME, HASHED_IP)).isEqualTo("2001:db8::1");
        Assertions.assertThat(RequestUtil.validateHost(new URI("http://good-1.example"), provider,
                PROVIDER_NAME, HASHED_IP)).isEqualTo("good-1.example");
        Assertions.assertThat(RequestUtil.validateHost(new URI("http://b\u00fccher.example"), provider,
                PROVIDER_NAME, HASHED_IP)).isEqualTo("xn--bcher-kva.example");
    }

    @Test
    void validateHostStripsLongDotRunsInLinearTime() throws Exception {
        Provider provider = unlimitedProvider();

        // Far past the 8,192-character URL cap, so a copy per stripped dot (~80 billion chars) cannot finish in time
        String dots = ".".repeat(400_000);
        long start = System.nanoTime();

        Assertions.assertThat(RequestUtil.validateHost(new URI("http://" + dots + "example.com" + dots), provider,
                PROVIDER_NAME, HASHED_IP)).isEqualTo("example.com");
        assertStatus(400, () -> RequestUtil.validateHost(new URI("http://" + dots), provider, PROVIDER_NAME, HASHED_IP));
        Assertions.assertThat(Duration.ofNanos(System.nanoTime() - start)).isLessThan(Duration.ofSeconds(2));
    }

    @Test
    void stripHelpersRemoveOnlyTheEdgeRunsAndKeepTheMinimumLength() {
        Assertions.assertThat(RequestUtil.stripLeading("..a.b..", '.')).isEqualTo("a.b..");
        Assertions.assertThat(RequestUtil.stripLeading("...", '.')).isEmpty();
        Assertions.assertThat(RequestUtil.stripLeading("", '.')).isEmpty();
        Assertions.assertThat(RequestUtil.stripTrailing("..a.b..", '.', 0)).isEqualTo("..a.b");
        Assertions.assertThat(RequestUtil.stripTrailing("...", '.', 0)).isEmpty();
        Assertions.assertThat(RequestUtil.stripTrailing("///", '/', 1)).isEqualTo("/");
        Assertions.assertThat(RequestUtil.stripTrailing("/a//", '/', 1)).isEqualTo("/a");
        Assertions.assertThat(RequestUtil.stripTrailing("", '/', 1)).isEmpty();
    }

    @Test
    void validateHostAcceptsRealUrlsWithIpv6LiteralsAndUnderscoreHosts() {
        Provider provider = unlimitedProvider();

        URI ipv6 = RequestUtil.validateURI("http://[2001:4860:4860::8888]/x", provider, PROVIDER_NAME, HASHED_IP);
        Assertions.assertThat(RequestUtil.validateHost(ipv6, provider, PROVIDER_NAME, HASHED_IP))
                .isEqualTo("2001:4860:4860::8888");

        URI underscore = RequestUtil.validateURI("http://A_b.example.com/x", provider, PROVIDER_NAME, HASHED_IP);
        Assertions.assertThat(RequestUtil.validateHost(underscore, provider, PROVIDER_NAME, HASHED_IP))
                .isEqualTo("a_b.example.com");

        // Userinfo before an underscore host must not let the userinfo become the checked host
        URI userinfo = RequestUtil.validateURI("http://good.example:x@evil_host.example/x", provider, PROVIDER_NAME, HASHED_IP);
        assertStatus(400, () -> RequestUtil.validateHost(userinfo, provider, PROVIDER_NAME, HASHED_IP));
    }

    @Test
    void validateHostRejectsMissingPrivateMalformedAndInvalidLabelValues() throws Exception {
        Provider provider = unlimitedProvider();

        assertStatus(400, () -> RequestUtil.validateHost(new URI("http:/no-authority"), provider, PROVIDER_NAME, HASHED_IP));
        assertStatus(400, () -> RequestUtil.validateHost(new URI("http://:8080"), provider, PROVIDER_NAME, HASHED_IP));
        assertStatus(400, () -> RequestUtil.validateHost(new URI("http://a"), provider, PROVIDER_NAME, HASHED_IP));
        assertStatus(400, () -> RequestUtil.validateHost(new URI("http://..."), provider, PROVIDER_NAME, HASHED_IP));
        assertStatus(400, () -> RequestUtil.validateHost(new URI("http://" + "a".repeat(254) + ".com"),
                provider, PROVIDER_NAME, HASHED_IP));
        assertStatus(400, () -> RequestUtil.validateHost(new URI("http://" + "a".repeat(64) + ".example"),
                provider, PROVIDER_NAME, HASHED_IP));
        assertStatus(400, () -> RequestUtil.validateHost(new URI("http://host"), provider, PROVIDER_NAME, HASHED_IP));
        assertStatus(400, () -> RequestUtil.validateHost(new URI("http://service.local"), provider, PROVIDER_NAME, HASHED_IP));
        assertStatus(400, () -> RequestUtil.validateHost(new URI("http://bad::address"), provider, PROVIDER_NAME, HASHED_IP));
        Assertions.assertThat(RequestUtil.validateHost(new URI("http://-bad.example"), provider,
                PROVIDER_NAME, HASHED_IP)).isEqualTo("-bad.example");
        Assertions.assertThat(RequestUtil.validateHost(new URI("http://bad-.example"), provider,
                PROVIDER_NAME, HASHED_IP)).isEqualTo("bad-.example");
        assertStatus(400, () -> RequestUtil.validateHost(new URI("http://user@bad_host.example"), provider,
                PROVIDER_NAME, HASHED_IP));
        Assertions.assertThat(RequestUtil.validateHost(new URI("http://bad_.example"), provider,
                PROVIDER_NAME, HASHED_IP)).isEqualTo("bad_.example");
        assertStatus(400, () -> RequestUtil.validateHost(new URI("http://bad$.example"), provider,
                PROVIDER_NAME, HASHED_IP));
        assertStatus(400, () -> RequestUtil.validateHost(new URI("http://example..com"), provider,
                PROVIDER_NAME, HASHED_IP));

        String idnOverlong = String.join(".", "\u00e9".repeat(57), "\u00e9".repeat(57),
                "\u00e9".repeat(57), "\u00e9".repeat(57));
        assertStatus(400, () -> RequestUtil.validateHost(new URI("http://" + idnOverlong), provider,
                PROVIDER_NAME, HASHED_IP));
    }

    @Test
    void registrableDomainHelpersCoverPublicSuffixInvalidAndIpCases() {
        Assertions.assertThat(RequestUtil.hasRegistrableDomain("sub.example.co.uk")).isTrue();
        Assertions.assertThat(RequestUtil.hasRegistrableDomain("co.uk")).isFalse();
        Assertions.assertThat(RequestUtil.hasRegistrableDomain("8.8.8.8")).isFalse();
        Assertions.assertThat(RequestUtil.hasRegistrableDomain("bad host")).isFalse();
        Assertions.assertThat(RequestUtil.getBareHost("sub.example.co.uk")).isEqualTo("example.co.uk");
        Assertions.assertThat(RequestUtil.getBareHost("co.uk")).isEqualTo("co.uk");
        Assertions.assertThat(RequestUtil.getBareHost("8.8.8.8")).isEqualTo("8.8.8.8");
        Assertions.assertThat(RequestUtil.getBareHost("bad host")).isEqualTo("bad host");
    }

    @Test
    void retainedQuerySelectsOrderedParametersAndDropsEverythingElse() {
        Assertions.assertThat(RequestUtil.retainedQuery("drive.google.com", "/uc",
                "id=first&junk=x&export=download&id=second&&bare")).isEqualTo("?export=download&id=first");
        Assertions.assertThat(RequestUtil.retainedQuery("drive.google.com", "/other", "id=first")).isEmpty();
        Assertions.assertThat(RequestUtil.retainedQuery("google.com", "/share.google", "q")).isEqualTo("?q");
        Assertions.assertThat(RequestUtil.retainedQuery("google.com", "/share.google", "junk=x")).isEmpty();
        Assertions.assertThat(RequestUtil.retainedQuery("other.example", "/uc", "id=first")).isEmpty();
        Assertions.assertThat(RequestUtil.retainedQuery("drive.google.com", "/uc", "")).isEmpty();
        Assertions.assertThat(RequestUtil.retainedQuery("drive.google.com", "/uc", null)).isEmpty();
    }

    @Test
    void reconstructUriKeepsTheIdentifyingQueryOfAWwwHost() throws Exception {
        // ProxyHandler passes the host as validateHost returns it, which keeps a leading www.
        URI input = new URI("https://www.google.com/share.google?q=AbC123&utm_source=x");

        Assertions.assertThat(RequestUtil.reconstructURI(input, "www.google.com", "https",
                        unlimitedProvider(), PROVIDER_NAME, HASHED_IP).toString())
                .isEqualTo("https://www.google.com/share.google?q=AbC123");
    }

    @Test
    void reconstructUriNormalizesPathsQueriesPortsAndIpv6Authorities() throws Exception {
        Provider provider = unlimitedProvider();

        URI input = new URI("http://drive.google.com/uc/?id=one&junk=x&export=download");
        Assertions.assertThat(RequestUtil.reconstructURI(input, "drive.google.com", "https",
                        provider, PROVIDER_NAME, HASHED_IP).toString())
                .isEqualTo("https://drive.google.com/uc?export=download&id=one");
        Assertions.assertThat(RequestUtil.reconstructURI(new URI("http://[2001:db8::1]:8443/path"),
                        "2001:db8::1", "https", provider, PROVIDER_NAME, HASHED_IP).toString())
                .isEqualTo("https://[2001:db8::1]:8443/path");
        Assertions.assertThat(RequestUtil.reconstructURI(new URI("urn:opaque"), "example.com", "https",
                provider, PROVIDER_NAME, HASHED_IP).toString()).isEqualTo("https://example.com");

        assertStatus(400, () -> RequestUtil.reconstructURI(new URI("http://example.com:0"), "example.com", "https",
                provider, PROVIDER_NAME, HASHED_IP));
        assertStatus(400, () -> RequestUtil.reconstructURI(new URI("http://example.com:65536"), "example.com", "https",
                provider, PROVIDER_NAME, HASHED_IP));
        assertStatus(502, () -> RequestUtil.reconstructURI(new URI("http://example.com"), "bad host", "https",
                provider, PROVIDER_NAME, HASHED_IP));
    }

    @Test
    void reconstructUriKeepsAndValidatesThePortOfRegistryAuthorities() {
        Provider provider = unlimitedProvider();

        // Mirrors ProxyHandler.proxyRequest: validateURI, validateHost, then reconstructURI twice
        // (once for the forwarded URL and once for the canonical https lookup key)
        for (String[] testCase : new String[][]{
                {"https://evil_x.example:8443/p", "evil_x.example", "https://evil_x.example:8443/p"},
                {"https://b\u00fccher.example:8443/p", "xn--bcher-kva.example", "https://xn--bcher-kva.example:8443/p"},
                {"https://evil_x.example:/p", "evil_x.example", "https://evil_x.example/p"}}) {
            URI parsed = RequestUtil.validateURI(testCase[0], provider, PROVIDER_NAME, HASHED_IP);
            String host = RequestUtil.validateHost(parsed, provider, PROVIDER_NAME, HASHED_IP);
            Assertions.assertThat(host).as(testCase[0]).isEqualTo(testCase[1]);

            URI forwarded = RequestUtil.reconstructURI(parsed, host, "https", provider, PROVIDER_NAME, HASHED_IP);
            Assertions.assertThat(forwarded.toString()).as(testCase[0]).isEqualTo(testCase[2]);
            Assertions.assertThat(RequestUtil.reconstructURI(forwarded, host, "https", provider, PROVIDER_NAME,
                    HASHED_IP).toString()).as(testCase[0]).isEqualTo(testCase[2]);
        }

        // Out-of-range, overflowing, and non-numeric ports are rejected like server-based ports
        for (String url : new String[]{"https://evil_x.example:0/p", "https://evil_x.example:65536/p",
                "https://evil.example:99999999999/p", "https://evil_x.example:84a3/p",
                "https://evil_x.example:8-3/p"}) {
            URI parsed = RequestUtil.validateURI(url, provider, PROVIDER_NAME, HASHED_IP);
            String host = RequestUtil.validateHost(parsed, provider, PROVIDER_NAME, HASHED_IP);
            assertStatus(400, () -> RequestUtil.reconstructURI(parsed, host, "https", provider,
                    PROVIDER_NAME, HASHED_IP));
        }
    }

    @Test
    void validateUriRejectsSchemelessInputThatCannotBeRepairedWithHttps() {
        Provider provider = unlimitedProvider();

        for (String input : new String[]{".", "./", "a/..", "./."}) {
            Assertions.assertThatThrownBy(() -> RequestUtil.validateURI(input, provider, PROVIDER_NAME, HASHED_IP))
                    .as("input '%s'", input)
                    .isInstanceOf(StatusCodeException.class)
                    .hasMessage("400");
        }
    }

    @Test
    void validateUriStillRepairsSchemelessHostsThatParse() {
        Provider provider = unlimitedProvider();
        Assertions.assertThat(RequestUtil.validateURI("example.com/path", provider, PROVIDER_NAME, HASHED_IP))
                .hasToString("https://example.com/path");
    }

    @Test
    void validateHostRejectsEveryInvalidHostShapeWithA400() throws Exception {
        Provider provider = unlimitedProvider();

        assertRejected(new URI("http:/no-authority"), provider);
        assertRejected(new URI("http://:8080"), provider);
        assertRejected(new URI("http://" + "a".repeat(250) + ".example"), provider);
        assertRejected(new URI("http://bad::address"), provider);
        assertRejected(new URI("http://localhost"), provider);
        assertRejected(new URI("http://service.local"), provider);
        assertRejected(new URI("http://" + "a".repeat(64) + ".example"), provider);
    }

    @Test
    void validateHostKeepsAcceptingValidHostsAfterRejectionHandling() throws Exception {
        Provider provider = unlimitedProvider();
        Assertions.assertThat(RequestUtil.validateHost(new URI("http://EXAMPLE.com."), provider,
                PROVIDER_NAME, HASHED_IP)).isEqualTo("example.com");
        Assertions.assertThat(RequestUtil.validateHost(new URI("http://[2001:db8::1]:8443"), provider,
                PROVIDER_NAME, HASHED_IP)).isEqualTo("2001:db8::1");
        Assertions.assertThat(RequestUtil.validateHost(new URI("http://8.8.8.8"), provider,
                PROVIDER_NAME, HASHED_IP)).isEqualTo("8.8.8.8");
    }

    private static void assertRejected(URI uri, Provider provider) {
        Assertions.assertThatThrownBy(() -> RequestUtil.validateHost(uri, provider, PROVIDER_NAME, HASHED_IP))
                .as("uri '%s'", uri)
                .isInstanceOf(StatusCodeException.class)
                .hasMessage("400");
    }

    private static Provider unlimitedProvider() {
        Provider provider = Mockito.mock(Provider.class);
        Mockito.when(provider.isRateLimitingEnabled()).thenReturn(false);
        Mockito.when(provider.isAbuseLimitingEnabled()).thenReturn(false);
        Mockito.when(provider.isInvalidRequestBlocked(ArgumentMatchers.anyString())).thenReturn(false);
        return provider;
    }

    private static void assertStatus(int status, ThrowableAssert.ThrowingCallable action) {
        Assertions.assertThatThrownBy(action)
                .isInstanceOf(StatusCodeException.class)
                .hasMessage(String.valueOf(status));
    }
}
