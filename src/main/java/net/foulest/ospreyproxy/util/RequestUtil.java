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
package net.foulest.ospreyproxy.util;

import com.google.common.base.Splitter;
import com.google.common.net.InternetDomainName;
import jakarta.servlet.http.HttpServletRequest;
import lombok.AccessLevel;
import lombok.Getter;
import lombok.NoArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import net.foulest.ospreyproxy.exceptions.StatusCodeException;
import net.foulest.ospreyproxy.providers.Provider;
import org.jetbrains.annotations.Contract;
import org.jetbrains.annotations.Nullable;
import org.jetbrains.annotations.Unmodifiable;
import org.jspecify.annotations.NonNull;
import tools.jackson.core.JsonParser;
import tools.jackson.core.JsonToken;

import java.net.Inet6Address;
import java.net.InetAddress;
import java.net.URI;
import java.util.*;
import java.util.regex.Pattern;

/**
 * Utility class for validating incoming requests to the proxy.
 */
@Slf4j
@NoArgsConstructor(access = AccessLevel.PRIVATE)
public final class RequestUtil {

    // Constants for validation limits
    private static final int MAX_IP_LITERAL_LENGTH = 45;
    private static final int MAX_HOST_LENGTH = 253;
    private static final Pattern PATTERN = Pattern.compile("/+$");
    private static final Pattern IP_LITERAL_CHARS = Pattern.compile("[0-9A-Fa-f:.]+");
    private static final Splitter QUERY_SPLITTER = Splitter.on('&');

    // Request attribute holding the client IP hash, so the filter and the handler share one resolution
    private static final String HASHED_IP_ATTRIBUTE = RequestUtil.class.getName() + ".hashedIp";

    // Each rule is {host, path, key1, key2, ...}; retained keys are emitted in listed order
    private static final String[][] QUERY_RETENTION_RULES = {
            {"drive.google.com", "/uc", "export", "id"},
            {"adclick.g.doubleclick.net", "/pcs/click", "adurl"},
            {"drive.usercontent.google.com", "/download", "id", "export"},
            {"google.com", "/share.google", "q"},
    };

    /**
     * Addresses allowed to set {@code X-Real-IP}. Defaults to loopback, matching the documented
     * deployment where the app is bound to 127.0.0.1 behind Nginx. Replaced at startup from
     * {@code osprey.proxy.trusted-addresses}.
     */
    @Getter
    private static volatile Set<String> trustedProxies = Set.of("127.0.0.1", "0:0:0:0:0:0:0:1");

    /**
     * Sets the addresses whose {@code X-Real-IP} header is trusted. Blank entries are skipped, and
     * an entry that is not an IP literal (a CIDR range or a hostname) is logged and skipped. When
     * every non-blank entry is rejected this fails instead, since trusting no proxy would put every
     * client behind it in the proxy's rate-limit buckets.
     *
     * @param addresses The trusted proxy IP literals.
     * @throws IllegalArgumentException If entries were given and none is an IP literal.
     */
    public static void setTrustedProxies(@NonNull Collection<String> addresses) {
        Set<String> normalized = new HashSet<>();
        List<String> rejected = new ArrayList<>();

        for (String address : addresses) {
            if (address.isBlank()) {
                continue;
            }

            String ip = canonicalIpLiteral(address);

            if (ip == null) {
                rejected.add(address.strip());
            } else {
                normalized.add(ip);
            }
        }

        if (!rejected.isEmpty()) {
            if (normalized.isEmpty()) {
                throw new IllegalArgumentException("osprey.proxy.trusted-addresses has no IP literal (CIDR ranges "
                        + "and hostnames are not supported): " + rejected);
            }

            log.warn("[security] Ignoring trusted proxy entries that are not IP literals (CIDR ranges and "
                    + "hostnames are not supported): {}", rejected);
        }

        trustedProxies = Set.copyOf(normalized);
    }

    /**
     * Canonicalizes an IP literal so textual variants compare equal ({@code ::1},
     * {@code 0:0:0:0:0:0:0:1}, {@code fd00::1} and Tomcat's expanded {@code fd00:0:0:0:0:0:0:1}).
     * Never performs a DNS lookup: anything that is not a literal yields null.
     *
     * @param value The candidate literal.
     * @return The JDK's canonical text form, or null.
     */
    static @Nullable String canonicalIpLiteral(@Nullable String value) {
        if (value == null) {
            return null;
        }

        String candidate = value.strip();

        if (candidate.startsWith("[") && candidate.endsWith("]")) {
            candidate = candidate.substring(1, candidate.length() - 1);
        }

        if (candidate.isEmpty() || candidate.length() > 45 || !IP_LITERAL_CHARS.matcher(candidate).matches()
                || !(candidate.indexOf(':') >= 0 || NetworkUtil.isIpLiteral(candidate))) {
            return null;
        }

        try {
            return InetAddress.getByName(candidate).getHostAddress().toLowerCase(Locale.ROOT);
        } catch (Exception ignored) {
            return null;
        }
    }

    /**
     * Returns the {@code X-Real-IP} header value, but only when the request arrived from a trusted
     * proxy. A direct connection from anywhere else could forge the header, so it is ignored.
     *
     * @param request The incoming request.
     * @return The raw header value, or {@code null} when absent or the peer is not trusted.
     */
    public static @Nullable String trustedRealIpHeader(@NonNull HttpServletRequest request) {
        String peer = request.getRemoteAddr();

        String canonicalPeer = canonicalIpLiteral(peer);

        if (canonicalPeer == null || !trustedProxies.contains(canonicalPeer)) {
            return null;
        }
        return request.getHeader("X-Real-IP");
    }

    /**
     * Resolves the client IP from the request and returns its salted hash, with no rate-limit side
     * effects. Prefers the {@code X-Real-IP} header set by the trusted reverse proxy (only honored when
     * the socket peer is a configured trusted proxy), falls back to
     * the socket remote address, and finally to a fixed {@code "unknown"} bucket.
     * <p>
     * This is the IP-resolution half of {@link #validateIP}, factored out so callers that run their
     * own rate limiting (for example the /check aggregator) can obtain the same hashed IP without
     * consuming any provider bucket tokens.
     *
     * @param request The incoming request.
     * @param context A short label for log correlation (for example a provider or endpoint name).
     * @return The salted hash of the resolved client IP.
     */
    public static @NonNull String hashClientIp(@NonNull HttpServletRequest request, @NonNull String context) {
        // Tenant authentication in the filter and the provider's rate limit both need this for one request
        if (request.getAttribute(HASHED_IP_ATTRIBUTE) instanceof String cached) {
            return cached;
        }

        String hashedIp = resolveAndHashClientIp(request, context);
        request.setAttribute(HASHED_IP_ATTRIBUTE, hashedIp);
        return hashedIp;
    }

    /**
     * Resolves the client IP from the request and returns its salted hash; see {@link #hashClientIp}.
     *
     * @param request The incoming request.
     * @param context A short label for log correlation.
     * @return The salted hash of the resolved client IP.
     */
    private static @NonNull String resolveAndHashClientIp(@NonNull HttpServletRequest request,
                                                          @NonNull String context) {
        String headerIp = trustedRealIpHeader(request);
        String realIp = normalizeClientIp(headerIp);

        // Checks if the X-Real-IP header is present but malformed
        if (headerIp != null && !headerIp.isBlank() && realIp == null) {
            log.warn("[{}] Ignoring malformed X-Real-IP header", context);
        }

        // Falls back to the remote address if X-Real-IP is missing or invalid
        if (realIp == null) {
            realIp = normalizeClientIp(request.getRemoteAddr());
        }

        // If the remote address is also invalid, treat the IP as "unknown" for rate limiting
        if (realIp == null) {
            realIp = "unknown";
            log.warn("[{}] Could not determine client IP; applying rate limits to 'unknown' IP", context);
        }
        return HashUtil.hashIp(rateLimitKey(realIp));
    }

    /**
     * Maps a client IP to the identity its rate limits are tracked under. IPv4 addresses (including
     * IPv4-mapped IPv6) are used as is. A native IPv6 address is reduced to its /64, since a single
     * subscriber is typically allocated at least a /64 and could otherwise rotate through addresses to
     * get a fresh set of buckets for each one.
     *
     * @param ip A validated, normalized client IP literal (or {@code "unknown"}).
     * @return The key to hash for rate limiting.
     */
    private static @NonNull String rateLimitKey(@NonNull String ip) {
        if (ip.indexOf(':') < 0) {
            return ip;
        }

        try {
            // The literal was validated by normalizeClientIp, so this parses without any DNS lookup.
            // An IPv4-mapped address comes back as an Inet4Address and is deliberately left unchanged.
            if (!(InetAddress.getByName(ip) instanceof Inet6Address ipv6)) {
                return ip;
            }

            byte[] bytes = ipv6.getAddress();
            StringBuilder prefix = new StringBuilder(24);

            for (int group = 0; group < 4; group++) {
                prefix.append(Integer.toHexString(((bytes[group * 2] & 0xFF) << 8) | (bytes[group * 2 + 1] & 0xFF)))
                        .append(':');
            }
            return prefix.append(":/64").toString();
        } catch (@SuppressWarnings("OverlyBroadCatchBlock") Exception ignored) {
            return ip;
        }
    }

    /**
     * Validates and rate-limits a request, returning the rate-limit key used for all subsequent bucket
     * operations on this request.
     * <p>
     * When a {@code tenant} is present the key is namespaced as {@code tenant + '\0' + hashedIp}, so each
     * tenant gets a disjoint bucket space per provider and one tenant's traffic cannot consume another's
     * budget. When {@code tenant} is {@code null} or blank (the anonymous public deployment) the key is
     * the hashed IP alone, preserving the original behaviour exactly. The returned key is what callers
     * pass to every later {@link RateLimitUtil#rejectInvalidRequest} call, so the invalid-request buckets
     * are namespaced by tenant too.
     *
     * @param request      The request to validate.
     * @param provider     The provider to lookup rate limits against.
     * @param providerName The name of the provider.
     * @param tenant       The resolved tenant id, or {@code null}/blank for the anonymous deployment.
     * @return The rate-limit key for this request (tenant-namespaced when a tenant is present).
     * @throws StatusCodeException If the IP address is found to be invalid/blocked.
     */
    public static @NonNull String validateIP(@NonNull HttpServletRequest request,
                                             @NonNull Provider provider,
                                             String providerName,
                                             @Nullable String tenant) {
        // Resolves and hashes the client IP without consuming any rate-limit tokens
        String hashedIp = hashClientIp(request, providerName);

        // Namespace the bucket key by tenant when one is present. The NUL separator cannot appear in a
        // tenant id or a hex IP hash, so the two parts stay unambiguous.
        String rateKey = (tenant == null || tenant.isBlank()) ? hashedIp : (tenant + '\u0000' + hashedIp);

        // Invalid-request block lookup (no token consumed here)
        if (provider.isInvalidRequestBlocked(rateKey)) {
            throw new StatusCodeException(ErrorUtil.RESP_429);
        }

        // Burst rate limit lookup (consumes one token)
        if (RateLimitUtil.isBurstBlocked(provider, rateKey, providerName)) {
            throw new StatusCodeException(ErrorUtil.RESP_429);
        }

        // Sustained rate limit lookup (consumes one token)
        if (RateLimitUtil.isSustainedBlocked(provider, rateKey, providerName)) {
            throw new StatusCodeException(ErrorUtil.RESP_429);
        }
        return rateKey;
    }

    /**
     * Normalizes a single client IP literal from servlet/proxy input.
     *
     * @param candidate The raw IP candidate.
     * @return A normalized IP literal, or {@code null} if invalid.
     */
    @Contract("null -> null")
    private static @Nullable String normalizeClientIp(@Nullable String candidate) {
        // Returns null for missing candidates. Not logged: X-Real-IP is absent on every request from a peer
        // that is not a trusted proxy, and hashClientIp reports a request with no usable address at all
        if (candidate == null) {
            return null;
        }

        String ip = candidate.strip();

        // Rejects empty, excessively long, or comma-containing candidates
        if (ip.isEmpty()
                || ip.length() > MAX_IP_LITERAL_LENGTH
                || ip.indexOf(',') >= 0
                || !isValidIpLiteral(ip)) {
            log.warn("Received invalid IP candidate ({} chars)", ip.length());
            return null;
        }
        return ip.toLowerCase(Locale.ROOT);
    }

    /**
     * Validates IPv4 and IPv6 literals without accepting hostnames.
     *
     * @param ip The candidate IP literal.
     * @return {@code true} if the candidate is a valid IP literal.
     */
    private static boolean isValidIpLiteral(@NonNull String ip) {
        // Quick check for valid IPv4 literals before the more expensive InetAddress parsing
        if (NetworkUtil.isDottedDecimalIpv4(ip)) {
            return true;
        }

        // Rejects candidates with characters invalid in IP literals or that contain IPv6 zone identifiers or brackets
        if (ip.indexOf(':') < 0
                || ip.indexOf('%') >= 0
                || ip.indexOf('[') >= 0
                || ip.indexOf(']') >= 0) {
            log.warn("Rejected IP candidate with invalid characters or unsupported IPv6 zone identifier ({} chars)", ip.length());
            return false;
        }

        // Validates that all characters are valid in IPv4 or IPv6 literals
        for (int i = 0; i < ip.length(); i++) {
            char c = ip.charAt(i);

            if (c != ':' && c != '.'
                    && !(c >= '0' && c <= '9')
                    && !(c >= 'a' && c <= 'f')
                    && !(c >= 'A' && c <= 'F')) {
                log.warn("Rejected IP candidate with invalid character at index {} ({} chars)", i, ip.length());
                return false;
            }
        }

        // Uses InetAddress parsing as a final check to confirm the
        // candidate is a valid IP literal and not a hostname
        try {
            InetAddress.getByName(ip);
            return true;
        } catch (@SuppressWarnings("OverlyBroadCatchBlock") Exception ignored) {
            log.warn("Rejected IP candidate that failed InetAddress parsing ({} chars)", ip.length());
            return false;
        }
    }

    /**
     * Validates a request's JSON body and extracts the "url" field if present.
     *
     * @param bodyBytes The raw request body bytes to validate and parse.
     * @param provider The provider to reject invalid requests with.
     * @param providerName The name of the provider.
     * @param hashedIp The hashed IP address of the sender for rate limiting purposes.
     * @return A map containing the extracted "url" field if present, or an empty map if not.
     */
    public static @NonNull @Unmodifiable Map<String, String> validateBody(byte[] bodyBytes, Provider provider,
                                                                          String providerName, String hashedIp) {
        byte[] bytes = (bodyBytes != null) ? bodyBytes : new byte[0];

        if (bytes.length == 0) {
            throw reject(provider, hashedIp, providerName, "Blocked request with empty body");
        }

        String url = null;

        try (JsonParser parser = JacksonUtil.MAPPER.createParser(bytes)) {
            if (parser.nextToken() != JsonToken.START_OBJECT) {
                throw reject(provider, hashedIp, providerName, "Blocked request with non-object JSON body");
            }

            int fieldCount = 0;

            while (parser.nextToken() != JsonToken.END_OBJECT) {
                ++fieldCount;

                if (fieldCount > 1) {
                    throw reject(provider, hashedIp, providerName, "Blocked request with unexpected fields");
                }

                String fieldName = parser.currentName();
                JsonToken valueToken = parser.nextToken();

                if (!"url".equals(fieldName)) {
                    throw reject(provider, hashedIp, providerName, "Blocked request with unexpected fields");
                }

                if (valueToken == JsonToken.VALUE_STRING) {
                    url = parser.getString();
                } else if (valueToken != JsonToken.VALUE_NULL) {
                    throw reject(provider, hashedIp, providerName,
                            "Blocked request with non-string url value: " + valueToken);
                }
            }

            // Reject trailing garbage after the closing brace (e.g. "{...}{...}")
            if (parser.nextToken() != null) {
                throw reject(provider, hashedIp, providerName, "Blocked request with trailing JSON content");
            }
        } catch (StatusCodeException e) {
            throw e; // includes the 429 that rejectInvalidRequest may raise
        } catch (@SuppressWarnings("OverlyBroadCatchBlock") Exception e) {
            throw reject(provider, hashedIp, providerName,
                    "Blocked request with malformed JSON body (" + e.getClass().getName() + ")");
        }
        return url != null ? Map.of("url", url) : Map.of();
    }

    /**
     * Records the invalid request against the abuse limiter and returns a 400 to throw.
     * Note: rejectInvalidRequest may itself throw a 429 if the IP is over the limit.
     *
     * @param provider The provider to reject invalid requests with.
     * @param hashedIp The hashed client IP.
     * @param providerName The provider name.
     * @param message The rejection log message.
     * @return A StatusCodeException with a 400 response code to throw.
     */
    private static @NonNull StatusCodeException reject(Provider provider, String hashedIp,
                                                       String providerName, String message) {
        RateLimitUtil.rejectInvalidRequest(provider, hashedIp, providerName, message);
        return new StatusCodeException(ErrorUtil.RESP_400);
    }

    /**
     * Validates a request's URI.
     *
     * @param url          The raw URL string to validate.
     * @param provider     The provider to reject invalid requests with.
     * @param providerName The name of the provider.
     * @param hashedIp     The hashed IP address of the sender.
     * @return A normalized URI object if the URL is valid.
     * @throws StatusCodeException If the URL is found to be invalid.
     */
    @SuppressWarnings({"ResultOfMethodCallIgnored", "NestedMethodCall"})
    public static URI validateURI(@NonNull String url, Provider provider, String providerName, String hashedIp) {
        // Rejects missing or empty URLs
        if (url.isBlank()) {
            RateLimitUtil.rejectInvalidRequest(provider, hashedIp, providerName,
                    "Blocked request with missing or empty URL"
            );
            throw new StatusCodeException(ErrorUtil.RESP_400);
        }

        // Rejects excessively long URLs
        int length = url.length();
        if (length > 8192) {
            RateLimitUtil.rejectInvalidRequest(provider, hashedIp, providerName,
                    "Blocked request with excessively long URL (" + length + " characters)"
            );
            throw new StatusCodeException(ErrorUtil.RESP_400);
        }

        // Normalizes and validates URL syntax
        URI parsedUri;
        try {
            String encoded = NetworkUtil.encodeIllegalUriChars(url);
            parsedUri = new URI(encoded).normalize();
        } catch (@SuppressWarnings("OverlyBroadCatchBlock") Exception e) {
            // The raw URL and the parser's message (which echoes it) are client-controlled and may carry
            // control characters, so neither is logged; only the length and exception type are
            RateLimitUtil.rejectInvalidRequest(provider, hashedIp, providerName,
                    "Rejected request with malformed URL (" + length + " chars, " + e.getClass().getName() + ")"
            );
            throw new StatusCodeException(ErrorUtil.RESP_400);
        }

        // Prepends https:// for schemeless URLs (e.g., "example.com" parses as a path, not a host)
        if (parsedUri.getScheme() == null) {
            try {
                parsedUri = new URI("https://" + parsedUri).normalize();
                parsedUri.toURL();
            } catch (@SuppressWarnings("OverlyBroadCatchBlock") Exception e) {
                RateLimitUtil.rejectInvalidRequest(provider, hashedIp, providerName,
                        "Blocked request with malformed URL (" + e.getClass().getName() + ")"
                );
                throw new StatusCodeException(ErrorUtil.RESP_400);
            }
        }
        return parsedUri;
    }

    /**
     * Validates a request's scheme.
     *
     * @param parsedUri    The parsed URI object to take the scheme from.
     * @param provider     The provider to reject invalid requests with.
     * @param providerName The name of the provider.
     * @param hashedIp     The hashed IP address of the sender.
     * @return The normalized scheme string if valid (e.g., "http" or "https").
     * @throws StatusCodeException If the scheme is found to be invalid.
     */
    public static @NonNull String validateScheme(@NonNull URI parsedUri, Provider provider,
                                                 String providerName, String hashedIp) {
        String scheme = parsedUri.getScheme().toLowerCase(Locale.ROOT);

        // Rejects unsupported schemes (only http and https allowed)
        if (!"http".equals(scheme) && !"https".equals(scheme)) {
            RateLimitUtil.rejectInvalidRequest(provider, hashedIp, providerName,
                    "Blocked request with disallowed URL scheme '" + scheme + "'"
            );
            throw new StatusCodeException(ErrorUtil.RESP_400);
        }
        return scheme;
    }

    /**
     * Validates a request's host.
     *
     * @param parsedUri    The parsed URI object to take the host from.
     * @param provider     The provider to reject invalid requests with.
     * @param providerName The name of the provider.
     * @param hashedIp     The hashed IP address of the sender.
     * @return The normalized host string if valid.
     * @throws StatusCodeException If the host is found to be invalid.
     */
    @SuppressWarnings("NestedMethodCall")
    public static @NonNull String validateHost(@NonNull URI parsedUri, Provider provider,
                                               String providerName, String hashedIp) {
        String host = parsedUri.getHost();

        // Extracts host from authority if getHost() is null
        if (host == null) {
            String authority = parsedUri.getRawAuthority();

            // Rejects requests with no authority/host component
            if (authority == null) {
                throw rejectInvalidHost(provider, providerName, hashedIp,
                        "Blocked request with no host"
                );
            }

            // Rejects userinfo, since browsers connect to the host after the last '@'. Splitting on
            // the last ':' would otherwise check "benign.example:x@evil_host.example" as "benign.example".
            if (authority.indexOf('@') >= 0) {
                throw rejectInvalidHost(provider, providerName, hashedIp,
                        "Blocked request with userinfo in an unparsed authority"
                );
            }

            int lastColon = authority.lastIndexOf(':');
            host = lastColon >= 0 ? authority.substring(0, lastColon) : authority;
        }

        host = host.strip().toLowerCase(Locale.ROOT);

        // Strips surrounding brackets that URI.getHost() returns for IPv6 literals
        if (host.startsWith("[")) {
            host = host.substring(1, host.length() - 1);
        }

        // Removes leading and trailing dot(s)
        host = stripTrailing(stripLeading(host, '.'), '.', 0);

        // Rejects hosts that are empty after normalization
        if (host.isBlank()) {
            throw rejectInvalidHost(provider, providerName, hashedIp,
                    "Blocked request with empty host"
            );
        }

        // Rejects excessively long hosts
        if (host.length() > MAX_HOST_LENGTH) {
            throw rejectInvalidHost(provider, providerName, hashedIp,
                    "Blocked request with excessively long host (" + host.length() + " characters)"
            );
        }

        // Handles IPv6 literals with colons without further processing
        if (host.indexOf(':') >= 0) {
            if (!NetworkUtil.isIpv6Literal(host)) {
                throw rejectInvalidHost(provider, providerName, hashedIp,
                        "Blocked request with invalid IPv6 literal host: '" + host + "'"
                );
            }
            return host;
        }

        // Rejects hosts without a . symbol
        if (!host.contains(".")) {
            throw rejectInvalidHost(provider, providerName, hashedIp, "");
        }

        // Returns IP literals as-is without IDN processing
        if (NetworkUtil.isIpLiteral(host)) {
            return host;
        }

        // Rejects private hosts
        if (NetworkUtil.isPrivateHost(host)) {
            throw rejectInvalidHost(provider, providerName, hashedIp,
                    "Blocked request with private/internal host"
            );
        }

        String asciiHost;

        // Converts the host to ASCII using IDN processing
        try {
            asciiHost = NetworkUtil.toAsciiHost(host);
        } catch (IllegalArgumentException e) {
            throw rejectInvalidHost(provider, providerName, hashedIp,
                    "Blocked request with invalid IDN host"
            );
        }

        // Rejects hosts that are empty after IDN normalization
        if (asciiHost.length() > MAX_HOST_LENGTH) {
            throw rejectInvalidHost(provider, providerName, hashedIp,
                    "Blocked request with invalid DNS host length"
            );
        }
        return asciiHost;
    }

    /**
     * Determines whether a host has a registrable domain (an eTLD+1) that can be extracted.
     * <p>
     * This is {@code false} for hosts that are themselves a public suffix ({@code gov.il},
     * {@code co.uk}, {@code com}), for hosts with no public suffix at all, and for IP literals,
     * since none of those can be reduced to a bare registrable domain via
     * {@link #getBareHost(String)}. Providers that key on the bare host (see
     * {@link Provider#isStripToBareHost()}) cannot meaningfully look up such a value, so callers
     * should skip the upstream request when this returns {@code false}.
     *
     * @param host The normalized, ASCII (punycode), lowercased host returned by
     *             {@link #validateHost(URI, Provider, String, String)}.
     * @return {@code true} if the host has a registrable domain, {@code false} otherwise.
     */
    public static boolean hasRegistrableDomain(@NonNull String host) {
        // IP literals have no registrable domain
        if (NetworkUtil.isIpLiteral(host)) {
            return false;
        }

        try {
            // isUnderPublicSuffix() is true only when there is at least one label beyond the
            // public suffix, which is exactly the condition under which topPrivateDomain() (and
            // therefore getBareHost()) can produce a registrable domain
            return InternetDomainName.from(host).isUnderPublicSuffix();
        } catch (IllegalArgumentException | IllegalStateException e) {
            log.warn("Unable to determine registrable domain for host '{}': {}", host, e.getMessage());
            return false;
        }
    }

    /**
     * Reduces an already-validated host to its bare registrable domain (eTLD+1), removing any
     * subdomains. For example, {@code test.google.com} becomes {@code google.com}, while
     * {@code foo.example.co.uk} correctly becomes {@code example.co.uk} rather than {@code co.uk},
     * because the reduction is driven by the Public Suffix List via {@link InternetDomainName}
     * instead of naively keeping the last two labels.
     *
     * @param host The normalized, ASCII (punycode), lowercased host returned by
     *             {@link #validateHost(URI, Provider, String, String)}.
     * @return The bare registrable domain, or the original host if it cannot be reduced.
     */
    public static @NonNull String getBareHost(@NonNull String host) {
        // IP literals have no registrable domain; forward them untouched
        if (NetworkUtil.isIpLiteral(host)) {
            return host;
        }

        try {
            InternetDomainName domain = InternetDomainName.from(host);

            // Only reduce when there is at least one label beyond the public suffix,
            // otherwise topPrivateDomain() would throw (e.g. "co.uk" or "localhost")
            if (domain.isUnderPublicSuffix()) {
                return domain.topPrivateDomain().toString();
            }
        } catch (IllegalArgumentException | IllegalStateException e) {
            log.warn("Unable to reduce host '{}' to a bare host: {}", host, e.getMessage());
        }
        return host;
    }

    /**
     * Records the invalid host against the abuse limiter and returns a 400 to throw.
     * Note: rejectInvalidRequest may itself throw a 429 if the IP is over the limit.
     *
     * @param provider The provider to reject invalid requests with.
     * @param providerName The provider name.
     * @param hashedIp The hashed client IP.
     * @param message The rejection log message.
     * @return A StatusCodeException with a 400 response code to throw.
     */
    private static @NonNull StatusCodeException rejectInvalidHost(@NonNull Provider provider,
                                                                  String providerName,
                                                                  String hashedIp,
                                                                  String message) {
        RateLimitUtil.rejectInvalidRequest(provider, hashedIp, providerName, message);
        return new StatusCodeException(ErrorUtil.RESP_400);
    }

    /**
     * Removes every leading occurrence of a character with a single copy, so a long run costs linear
     * time instead of one copy per removed character.
     *
     * @param value The string to strip.
     * @param c The character to remove from the start.
     * @return The string without its leading run of {@code c}.
     */
    public static @NonNull String stripLeading(@NonNull String value, char c) {
        int start = 0;

        while (start < value.length() && value.charAt(start) == c) {
            start++;
        }
        return value.substring(start);
    }

    /**
     * Removes trailing occurrences of a character with a single copy, keeping at least
     * {@code minLength} characters (so a path of slashes can keep its root {@code "/"}).
     *
     * @param value The string to strip.
     * @param c The character to remove from the end.
     * @param minLength The length the result is never shortened below.
     * @return The string without its trailing run of {@code c}, down to {@code minLength} characters.
     */
    public static @NonNull String stripTrailing(@NonNull String value, char c, int minLength) {
        int end = value.length();

        while (end > minLength && value.charAt(end - 1) == c) {
            end--;
        }
        return value.substring(0, end);
    }

    /**
     * Hard-coded exceptions to the query-stripping normalization for links whose query parameters
     * identify the specific resource being fetched. Each rule pins an exact host and path to an
     * ordered list of parameter keys to retain; every other parameter is dropped, and the retained
     * ones are emitted in the rule's key order so the canonical form stays stable regardless of the
     * input ordering.
     *
     * @param host     The lowercased host. A leading {@code www.} is ignored, since the extension
     *                 path passes the host as {@link #validateHost} returns it, with {@code www.} kept.
     * @param path     The normalized path with any trailing slash already removed.
     * @param rawQuery The raw (still percent-encoded) query string, or {@code null}.
     * @return The retained query suffix beginning with {@code ?} (e.g. {@code ?export=download&id=...}),
     * or an empty string when no rule applies or none of the rule's parameters are present.
     */
    public static @NonNull String retainedQuery(@NonNull String host, @NonNull String path,
                                                @Nullable String rawQuery) {
        if (rawQuery == null || rawQuery.isEmpty()) {
            return "";
        }

        String ruleHost = host.startsWith("www.") ? host.substring(4) : host;
        String[] keys = null;

        for (String[] rule : QUERY_RETENTION_RULES) {
            if (rule[0].equals(ruleHost) && rule[1].equals(path)) {
                keys = rule;
                break;
            }
        }

        if (keys == null) {
            return "";
        }

        Map<String, String> pairs = new HashMap<>();

        for (String pair : QUERY_SPLITTER.split(rawQuery)) {
            if (pair.isEmpty()) {
                continue;
            }

            int eq = pair.indexOf('=');
            String key = eq < 0 ? pair : pair.substring(0, eq);
            pairs.putIfAbsent(key, pair);
        }

        StringBuilder result = new StringBuilder(rawQuery.length() + 1).append('?');
        boolean any = false;

        // Index 0 is the host and index 1 is the path; retained keys start at index 2.
        for (int i = 2; i < keys.length; i++) {
            String pair = pairs.get(keys[i]);

            if (pair != null) {
                if (any) {
                    result.append('&');
                }

                result.append(pair);
                any = true;
            }
        }
        return any ? result.toString() : "";
    }

    /**
     * Returns the port of a URI's authority, including registry-based authorities.
     * <p>
     * {@link URI} falls back to a registry-based authority (with {@link URI#getHost()} null and
     * {@link URI#getPort()} -1) for hosts with underscores or non-ASCII characters and for ports
     * that overflow an int. {@link #validateHost} takes the host from the raw authority in that
     * case, so the port is taken from the same place: the text after the last {@code ':'}.
     *
     * @param parsedUri The parsed URI.
     * @return The port, {@code -1} if none is given (or the port is empty), or {@code 0} if the
     * port is not a decimal number that fits in an int, so the caller's range check rejects it.
     */
    private static int authorityPort(@NonNull URI parsedUri) {
        if (parsedUri.getHost() != null) {
            return parsedUri.getPort();
        }

        String authority = parsedUri.getRawAuthority();

        if (authority == null) {
            return -1;
        }

        int lastColon = authority.lastIndexOf(':');

        if (lastColon < 0 || lastColon == authority.length() - 1) {
            return -1;
        }

        String digits = authority.substring(lastColon + 1);

        for (int i = 0; i < digits.length(); i++) {
            char c = digits.charAt(i);

            if (c < '0' || c > '9') {
                return 0;
            }
        }

        try {
            return Integer.parseInt(digits);
        } catch (NumberFormatException e) {
            return 0;
        }
    }

    /**
     * Reconstructs a URI with the normalized host and scheme.
     *
     * @param parsedUri    The parsed URI to reconstruct from.
     * @param host         The normalized host.
     * @param scheme       The normalized scheme.
     * @param provider     The provider to reject invalid requests with.
     * @param providerName The name of the provider.
     * @param hashedIp     The hashed IP address of the sender.
     * @return The reconstructed URI.
     * @throws StatusCodeException If the port is found to be invalid.
     */
    @SuppressWarnings("NestedMethodCall")
    @Contract("_, _, _, _, _, _ -> new")
    public static @NonNull URI reconstructURI(@NonNull URI parsedUri, @NonNull String host, @NonNull String scheme,
                                              Provider provider, String providerName, String hashedIp) {
        try {
            int port = authorityPort(parsedUri);

            // Rejects ports outside the valid range (1-65535); -1 means no port specified
            if (port != -1 && (port < 1 || port > 65535)) {
                RateLimitUtil.rejectInvalidRequest(provider, hashedIp, providerName,
                        "Blocked request with invalid port: '" + port + "'"
                );
                throw new StatusCodeException(ErrorUtil.RESP_400);
            }

            // Brackets IPv6 literal hosts so the authority is valid
            String authorityHost = host.indexOf(':') >= 0 ? ("[" + host + "]") : host;
            String authority = port == -1 ? authorityHost : (authorityHost + ":" + port);

            String rawPath = parsedUri.getRawPath();

            // Removes trailing slashes from the path
            if (rawPath != null) {
                rawPath = PATTERN.matcher(rawPath).replaceAll("");
            }

            // Build from already-encoded (raw) components and parse with the single-arg
            // URI constructor, which preserves percent-escapes verbatim
            StringBuilder rebuilt = new StringBuilder(scheme.length() + authority.length() + 16)
                    .append(scheme).append("://").append(authority);

            if (rawPath != null) {
                rebuilt.append(rawPath);
            }

            rebuilt.append(retainedQuery(host, rawPath == null ? "" : rawPath, parsedUri.getRawQuery()));
            return new URI(rebuilt.toString());
        } catch (StatusCodeException e) {
            throw e;
        } catch (@SuppressWarnings("OverlyBroadCatchBlock") Exception e) {
            log.error("[{}] Unexpected URI reconstruction failure: {} ({})",
                    providerName, e.getMessage(), e.getClass().getName());
            throw new StatusCodeException(ErrorUtil.RESP_502);
        }
    }
}
