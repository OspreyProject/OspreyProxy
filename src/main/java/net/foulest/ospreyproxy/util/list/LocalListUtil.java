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
package net.foulest.ospreyproxy.util.list;

import com.google.common.base.Splitter;
import com.google.common.net.InternetDomainName;
import jakarta.annotation.PostConstruct;
import jakarta.annotation.PreDestroy;
import lombok.Getter;
import lombok.extern.slf4j.Slf4j;
import net.foulest.ospreyproxy.result.LookupResult;
import net.foulest.ospreyproxy.util.HttpClientFactory;
import net.foulest.ospreyproxy.util.JacksonUtil;
import net.foulest.ospreyproxy.util.NetworkUtil;
import net.foulest.ospreyproxy.util.RequestUtil;
import org.apache.hc.client5.http.classic.methods.HttpGet;
import org.apache.hc.client5.http.impl.classic.CloseableHttpClient;
import org.apache.hc.core5.http.ClassicHttpRequest;
import org.apache.hc.core5.http.ClassicHttpResponse;
import org.apache.hc.core5.http.Header;
import org.apache.hc.core5.http.HttpEntity;
import org.apache.hc.core5.http.io.entity.EntityUtils;
import org.jetbrains.annotations.Contract;
import org.jspecify.annotations.NonNull;
import org.jspecify.annotations.Nullable;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;
import tools.jackson.core.JsonParser;
import tools.jackson.core.JsonToken;

import java.io.*;
import java.net.URI;
import java.nio.ByteBuffer;
import java.nio.channels.FileChannel;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.time.Instant;
import java.util.*;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.ScheduledFuture;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicLong;
import java.util.concurrent.atomic.AtomicReference;

/**
 * Utility class for managing local lists of domains fetched from external providers.
 */
@Slf4j
@Component
@SuppressWarnings("NestedMethodCall")
public final class LocalListUtil {

    // Protocol-negotiating client for list fetches (prefers HTTP/2, falls back to HTTP/1.1 via ALPN)
    private static final CloseableHttpClient FETCH_CLIENT =
            HttpClientFactory.createNegotiatingClient(40, 40, 40, 45);

    // Minimum spacing between consecutive upstream list fetches
    private static final long MIN_FETCH_SPACING_MILLIS = 1000L;

    // Environment variable holding a GitHub token (PAT or fine-grained) for authenticated
    // Contents API fetches. Optional: if unset, GitHub feeds are fetched unauthenticated.
    private static final String GITHUB_TOKEN_ENV = "GITHUB_API_TOKEN";

    // Bounded retry for transient rate-limit/unavailable responses. The refresh runs on a single
    // thread, so we never inline-wait longer than the cap: a long cooldown (e.g. GitHub's 30-minute
    // penalty) exceeds it, and we bail to the next scheduled cycle rather than stalling every feed.
    private static final int MAX_FETCH_ATTEMPTS = 3;
    private static final long MAX_INLINE_RETRY_WAIT_MILLIS = 10_000L;

    // Epoch-millis of the next permitted fetch slot; advanced atomically by throttleFetches()
    private static final AtomicLong nextFetchSlotMillis = new AtomicLong(0L);

    // Minimum number of comma-separated fields required in a CSV threat-feed line
    private static final int MIN_CSV_FIELDS = 4;

    // Constants for parsing limits to prevent OOM or DoS from unexpectedly large lists
    private static final int MAX_LIST_BYTES = 16 * 1024 * 1024;
    private static final int MAX_DOMAINS = 1_000_000;
    private static final int MAX_LINE_CHARS = 10_248;
    private static final int MAX_DOMAIN_CHARS = 253;

    // Leading bytes inspected for a markup ('<') start before a body is parsed as a list
    private static final int MARKUP_SNIFF_BYTES = 1024;

    // Runtime state per descriptor, keyed by descriptor identity
    // Holds the live, merged domain set served to lookups (published for request threads to read)
    private static final Map<Descriptor, AtomicReference<ListSnapshot>> stateMap = new EnumMap<>(Descriptor.class);

    // Per-source-URL fetch cache, keyed by descriptor then by resolved URL
    // A descriptor may aggregate several source URLs; each is fetched and conditionally refreshed
    // independently (its own ETag) so a 304 on one source does not discard the others' domains
    private static final Map<Descriptor, Map<String, FetchResult>> perUrlCache = new EnumMap<>(Descriptor.class);

    // Descriptors keyed by endpoint name for O(1) routing in ProxyHandler
    private static final Map<String, Descriptor> descriptorsByEndpointName;

    // Directory holding one <endpointName>.txt file per submission feed; set from configuration
    private static volatile Path submissionsDir = Path.of("/var/lib/osprey/submissions");

    // Blast-radius limits for submission feeds, so a stolen token cannot fill the disk or exhaust the
    // 16 MB parse cap that would stop the file loading at all. Set from configuration.
    private static volatile int maxSubmissionEntryChars = 2048;
    private static volatile long maxSubmissionFileBytes = 8L * 1024L * 1024L;

    // Registrable domains that a submission may never list, in bare-host or path form. A poisoned feed
    // must not be able to block the platforms every user depends on. Set from configuration.
    private static volatile Set<String> protectedHosts = Set.of();

    // Scheduler for periodic list refreshes
    private final ScheduledExecutorService scheduler = Executors.newSingleThreadScheduledExecutor((Runnable r) -> {
        Thread thread = new Thread(r, "local-list-refresh");
        thread.setDaemon(true);
        return thread;
    });

    static {
        Map<String, Descriptor> map = new HashMap<>();

        for (Descriptor descriptor : Descriptor.values()) {
            map.put(descriptor.getEndpointName(), descriptor);
        }

        descriptorsByEndpointName = Collections.unmodifiableMap(map);
    }

    /**
     * Creates the component with the submission feed directory from configuration.
     *
     * @param submissionsPath Directory holding one text file per submission feed.
     * @param maxEntryChars Maximum characters per submitted entry (host or host/path).
     * @param maxFileBytes Maximum bytes per submission feed file.
     * @param protectedHostList Comma-separated list of bare hosts that may not be submitted.
     */
    @SuppressWarnings("StaticAssignmentInConstructor")
    public LocalListUtil(@Value("${osprey.submissions.path:/var/lib/osprey/submissions}") String submissionsPath,
                         @Value("${osprey.submissions.max-entry-chars:2048}") int maxEntryChars,
                         @Value("${osprey.submissions.max-file-bytes:8388608}") long maxFileBytes,
                         @Value("${osprey.submissions.protected-hosts:}") String protectedHostList) {
        if (!submissionsPath.isBlank()) {
            submissionsDir = Path.of(submissionsPath.strip());
        }

        maxSubmissionEntryChars = Math.clamp(maxEntryChars, 1, MAX_LINE_CHARS);
        maxSubmissionFileBytes = Math.clamp(maxFileBytes, 1L, MAX_LIST_BYTES);

        Set<String> hosts = new HashSet<>();

        for (String raw : Splitter.on(',').split(protectedHostList)) {
            String host = normalizeHostnameEntry(raw);

            if (host != null) {
                hosts.add(RequestUtil.getBareHost(host));
            }
        }

        protectedHosts = Set.copyOf(hosts);
    }

    /**
     * Initializes the state map and starts the periodic refresh tasks for each descriptor.
     */
    @PostConstruct
    public void init() {
        for (Descriptor descriptor : Descriptor.values()) {
            stateMap.put(descriptor, new AtomicReference<>(ListSnapshot.EMPTY));
            perUrlCache.put(descriptor, new HashMap<>());

            // Submission feeds have no upstream; load whatever has been persisted to disk so far
            if (descriptor.isSubmissionFeed()) {
                loadSubmissionFeed(descriptor);
                continue;
            }

            // If this descriptor has no usable source URLs (e.g. a required API key isn't
            // configured), skip scheduling and leave the state slot at EMPTY (fail-open for lookups).
            if (descriptor.getResolvedUrls().isEmpty()) {
                log.warn("[{}] Skipping list feed: no usable source URLs ({} environment variable is not set)",
                        descriptor.getShortName(), descriptor.getApiKeyEnvVar()
                );
                continue;
            }

            // Immediate fetch on startup, then repeat at this descriptor's configured interval
            ScheduledFuture<?> ignored = scheduler.scheduleWithFixedDelay(
                    () -> fetchAndUpdate(descriptor),
                    0L,
                    descriptor.getRefreshIntervalSeconds(),
                    TimeUnit.SECONDS
            );
        }
    }

    /**
     * Shuts down the scheduler and HTTP client on application shutdown.
     */
    @PreDestroy
    public void destroy() {
        scheduler.shutdownNow();

        try {
            FETCH_CLIENT.close();
        } catch (IOException e) {
            log.warn("Failed to close local-list HTTP client: {} ({})",
                    e.getMessage(), e.getClass().getName()
            );
        }
    }

    /**
     * Finds the descriptor corresponding to the given endpoint name, or returns {@code null} if no match is found.
     *
     * @param endpointName The endpoint name to look up, e.g. "quad9".
     * @return The matching {@link Descriptor}, or {@code null} if no match is found.
     */
    public static @Nullable Descriptor findByEndpointName(@NonNull String endpointName) {
        return descriptorsByEndpointName.get(endpointName);
    }

    /**
     * Returns a URI's host, including registry-style hosts such as {@code a_b.example.com} that
     * {@link URI#getHost()} reports as null. Browsers resolve such hosts, so feeds list them and
     * lookups must match them rather than treat them as hostless.
     *
     * @param uri The parsed URI.
     * @return The host, or null when the URI has none or it is not a plain hostname.
     */
    static @Nullable String hostOf(@NonNull URI uri) {
        String host = uri.getHost();

        if (host != null) {
            return host;
        }

        String authority = uri.getRawAuthority();

        if (authority == null) {
            return null;
        }

        authority = authority.substring(authority.lastIndexOf('@') + 1);

        if (authority.startsWith("[")) {
            return null;
        }

        int colon = authority.lastIndexOf(':');
        String candidate = colon >= 0 ? authority.substring(0, colon) : authority;
        return !candidate.isEmpty() && candidate.matches("[A-Za-z0-9._-]+") ? candidate : null;
    }

    /**
     * Looks up the given request URI against the live set for the specified descriptor.
     *
     * @param descriptor The list descriptor to look up against.
     * @param fullUri The full request URI including scheme (e.g. {@code https://example.com/path}).
     * @return The {@link LookupResult} for this URI: the descriptor's result type if listed,
     *         {@link LookupResult#ALLOWED} if not listed, or {@link LookupResult#FAILED}
     *         if the list has not yet been loaded.
     */
    public static @NonNull LookupResult lookup(@NonNull Descriptor descriptor, @NonNull String fullUri) {
        AtomicReference<ListSnapshot> ref = stateMap.get(descriptor);

        if (ref == null) {
            return LookupResult.FAILED;
        }

        ListSnapshot snapshot = Objects.requireNonNull(ref.get());
        Set<String> domainSet = snapshot.domainSet();

        if (domainSet == null) {
            return LookupResult.FAILED;
        }

        URI uri;

        try {
            uri = URI.create(fullUri);
        } catch (IllegalArgumentException ignored) {
            return LookupResult.ALLOWED;
        }

        String host = hostOf(uri);

        if (host == null) {
            return LookupResult.ALLOWED;
        }

        host = host.toLowerCase(Locale.ROOT);

        if (host.startsWith("www.")) {
            host = host.substring(4);
        }

        if (isHostInSet(domainSet, host)) {
            return descriptor.getResultType();
        }

        String rawPath = uri.getRawPath();
        boolean hasPath = !rawPath.isEmpty() && !"/".equals(rawPath);

        if (hasPath) {
            String path = rawPath.toLowerCase(Locale.ROOT);

            while (!path.isEmpty() && path.charAt(path.length() - 1) == '/') {
                path = path.substring(0, path.length() - 1);
            }

            // Honor the query-retention exclusions: for host/path combos whose query identifies the
            // resource, the retained parameters are part of the stored key, so match the exact
            // host+path+query and skip the parent-path walk, which would split on slashes inside the query
            String retained = RequestUtil.retainedQuery(host, path, uri.getRawQuery());

            if (!retained.isEmpty()) {
                if (domainSet.contains(host + path + retained)) {
                    return descriptor.getResultType();
                }
            } else if (isUrlInSet(domainSet, host + path)) {
                return descriptor.getResultType();
            }
        }
        return LookupResult.ALLOWED;
    }

    /**
     * Loads a submission feed's persisted text file into the live set. A missing file leaves the
     * feed empty, which is the normal state before the first submission.
     *
     * @param descriptor The submission feed descriptor to load.
     */
    private static void loadSubmissionFeed(@NonNull Descriptor descriptor) {
        Path file = submissionsDir.resolve(descriptor.getEndpointName() + ".txt");
        AtomicReference<ListSnapshot> state = stateMap.get(descriptor);

        // An empty feed is a loaded feed. Publish an empty set rather than leaving the EMPTY sentinel,
        // which would make every lookup report FAILED instead of ALLOWED until the first submission.
        if (state != null) {
            state.set(new ListSnapshot(Set.of()));
        }

        if (!Files.isRegularFile(file)) {
            log.warn("[{}] No submission file at {}; feed starts empty",
                    descriptor.getShortName(), file
            );
            return;
        }

        try {
            long size = Files.size(file);

            // The append path caps the file well below the parser's 16 MB ceiling, so a file past that
            // ceiling was not produced by this code. Refuse to read it into memory at all rather than
            // risk an out-of-memory at startup; the feed stays empty and the operator is told why.
            if (size > MAX_LIST_BYTES) {
                log.warn("[{}] Submission file {} is {} bytes, over the {} byte limit; not loading it",
                        descriptor.getShortName(), file, size, MAX_LIST_BYTES
                );
                return;
            }

            byte[] bytes = Files.readAllBytes(file);
            int length = bytes.length;

            // Every accepted entry is written with a trailing newline. A file that does not end in one was
            // torn by a crash or a full disk mid-write, and a truncated URL can name a different, benign
            // host (for example "paypal.com.evil.example" cut to "paypal.com"). Drop the unterminated tail.
            if (length > 0 && bytes[length - 1] != '\n') {
                int lastNewline = length - 1;

                while (lastNewline >= 0 && bytes[lastNewline] != '\n') {
                    lastNewline--;
                }

                log.warn("[{}] Submission file {} has an unterminated last line; ignoring it",
                        descriptor.getShortName(), file
                );

                length = lastNewline + 1;
            }

            Set<String> parsed;

            // Persisted entries may be "host/path", which the fetched-list parser would reject
            try (InputStream in = new ByteArrayInputStream(bytes, 0, length)) {
                parsed = parsePlainText(in, true);
            }

            // Re-run the submission gate so entries that no longer pass (a host added to the protected
            // list since, or a line hand-edited into the file) are dropped rather than served.
            Set<String> domains = new HashSet<>();

            for (String entry : parsed) {
                if (isAcceptableSubmission(entry)) {
                    domains.add(entry);
                }
            }

            if (domains.size() != parsed.size()) {
                log.warn("[{}] Dropped {} persisted entries that fail the submission gate",
                        descriptor.getShortName(), parsed.size() - domains.size()
                );
            }

            if (!domains.isEmpty()) {
                applyContent(descriptor, domains);
            }

            log.warn("[{}] Loaded {} submitted entries from {}",
                    descriptor.getShortName(), domains.size(), file
            );
        } catch (IOException | RuntimeException e) {
            log.warn("[{}] Failed to load submission file {}: {}",
                    descriptor.getShortName(), file, e.getClass().getName(), e
            );
        }
    }

    /**
     * Normalizes the given raw entries, appends every new one to the feed's text file, and
     * republishes the live set. Entries already present in the live set are never written again,
     * so the file stays de-duplicated. Entries that fail normalization, exceed the per-entry length,
     * resolve to a private or local host, sit under a protected registrable domain, or would push the
     * feed past {@link #MAX_DOMAINS} or the per-feed file size cap are rejected.
     * <p>
     * Each written batch is preceded by a comment line recording the time and the hashed source
     * address, so an operator can see exactly which lines arrived during a compromise window and cut
     * them out. Comment lines are ignored by the parser, so the file stays a valid list.
     *
     * @param descriptor The submission feed descriptor (must satisfy {@link Descriptor#isSubmissionFeed()}).
     * @param rawEntries The raw URLs or hostnames as submitted.
     * @param source A non-secret, log-safe source identifier for the batch (a hashed client address).
     * @return Counts under {@code accepted}, {@code duplicates}, and {@code rejected}.
     * @throws IOException If the entries could not be persisted; the live set is left unchanged.
     */
    public static @NonNull Map<String, Integer> submit(@NonNull Descriptor descriptor,
                                                       @NonNull Collection<String> rawEntries,
                                                       @NonNull String source) throws IOException {
        if (!descriptor.isSubmissionFeed()) {
            throw new IllegalArgumentException("Not a submission feed: " + descriptor.getEndpointName());
        }

        AtomicReference<ListSnapshot> state = stateMap.get(descriptor);

        if (state == null) {
            throw new IllegalStateException("No state slot exists for descriptor");
        }

        int accepted = 0;
        int duplicates = 0;
        int rejected = 0;

        // Serialize writers per feed so the file append and the snapshot swap are one atomic step
        synchronized (state) {
            ListSnapshot snapshot = Objects.requireNonNull(state.get());
            Set<String> existing = snapshot.domainSet();
            Set<String> current = existing == null ? Set.of() : existing;

            // The live set is read in place and copied only when there is something to add, so a token
            // holder replaying duplicates cannot force an O(n) copy of a large feed on every request.
            Set<String> added = new LinkedHashSet<>();
            Path file = submissionsDir.resolve(descriptor.getEndpointName() + ".txt");
            long fileBytes = Files.isRegularFile(file) ? Files.size(file) : 0L;

            // Provenance header written ahead of the batch. Only hex and digits from a trusted caller go
            // in, and any control character is stripped anyway so it can never break the line format.
            String cleanSource = source.replaceAll("[^0-9a-fA-F]", "");
            String header = "# " + Instant.now() + " source=" + cleanSource + '\n';
            long pendingBytes = header.length();

            for (String raw : rawEntries) {
                String normalized = raw == null || raw.length() > maxSubmissionEntryChars ? null : normalizeListEntry(raw);

                if (normalized == null || !isAcceptableSubmission(normalized)) {
                    rejected++;
                    continue;
                }

                if (current.contains(normalized) || added.contains(normalized)) {
                    duplicates++;
                    continue;
                }

                long entryBytes = normalized.length() + 1L;

                if (current.size() + added.size() >= MAX_DOMAINS
                        || fileBytes + pendingBytes + entryBytes > maxSubmissionFileBytes) {
                    rejected++;
                    continue;
                }

                added.add(normalized);
                pendingBytes += entryBytes;
                accepted++;
            }

            if (!added.isEmpty()) {
                Set<String> merged = new HashSet<>(current);
                merged.addAll(added);
                Files.createDirectories(submissionsDir);

                StringBuilder block = new StringBuilder(header.length() + added.size() * 40);

                // A file that does not end in a newline was torn mid-write (or hand-edited). The loader
                // ignores such an unterminated tail, so drop it here too: terminating it with a newline
                // would promote a truncated fragment (for example "paypal.com" cut from
                // "paypal.com.evil.example") into a valid entry.
                if (Files.isRegularFile(file) && Files.size(file) > 0L) {
                    dropUnterminatedTail(descriptor, file);
                }

                block.append(header);

                for (String entry : added) {
                    block.append(entry).append('\n');
                }

                // Measured after any torn tail was dropped, so a rollback restores exactly this size
                long sizeBeforeAppend = Files.isRegularFile(file) ? Files.size(file) : 0L;

                try {
                    Files.writeString(file, block, StandardCharsets.UTF_8,
                            StandardOpenOption.CREATE, StandardOpenOption.WRITE, StandardOpenOption.APPEND,
                            StandardOpenOption.DSYNC);
                } catch (IOException | RuntimeException e) {
                    // A partial write (e.g. disk full) must not leave a torn last line behind
                    rollbackSubmissionAppend(file, sizeBeforeAppend, e);
                    throw e;
                }

                applyContent(descriptor, merged);
            }
        }

        Map<String, Integer> counts = LinkedHashMap.newLinkedHashMap(3);
        counts.put("accepted", accepted);
        counts.put("duplicates", duplicates);
        counts.put("rejected", rejected);
        return counts;
    }

    /**
     * Truncates a submission file back to its pre-append size after a failed write.
     *
     * @param file The submission file.
     * @param originalBytes The file's size before the append began.
     * @param failure The write failure, which gets any rollback failure attached as suppressed.
     */
    private static void rollbackSubmissionAppend(@NonNull Path file, long originalBytes, @NonNull Exception failure) {
        try (FileChannel channel = FileChannel.open(file, StandardOpenOption.WRITE)) {
            if (channel.size() > originalBytes) {
                channel.truncate(originalBytes);
            }
        } catch (IOException | RuntimeException rollbackFailure) {
            failure.addSuppressed(rollbackFailure);
        }
    }

    /**
     * Truncates a submission file back to its last complete line when it does not end in a newline.
     * The last byte is checked first, so the common case reads a single byte.
     *
     * @param descriptor The submission feed descriptor, for logging.
     * @param file The submission file.
     * @throws IOException If the file could not be read or truncated.
     */
    private static void dropUnterminatedTail(@NonNull Descriptor descriptor,
                                             @NonNull Path file) throws IOException {
        try (FileChannel channel = FileChannel.open(file, StandardOpenOption.READ, StandardOpenOption.WRITE)) {
            long size = channel.size();

            if (size == 0L) {
                return;
            }

            ByteBuffer chunk = ByteBuffer.allocate(4096);
            long end = size;
            long keep = 0L;

            // Scan backwards in chunks for the last newline; no newline at all means the whole file is torn
            while (end > 0L) {
                int length = (int) Math.min(chunk.capacity(), end);
                long start = end - length;
                chunk.clear().limit(length);

                while (chunk.hasRemaining()) {
                    if (channel.read(chunk, start + chunk.position()) < 0) {
                        throw new IOException("Unexpected end of submission file");
                    }
                }

                int newline = -1;

                for (int i = length - 1; i >= 0; i--) {
                    if (chunk.get(i) == '\n') {
                        newline = i;
                        break;
                    }
                }

                if (newline >= 0) {
                    keep = start + newline + 1L;
                    break;
                }
                end = start;
            }

            if (keep == size) {
                return;
            }

            log.warn("[{}] Submission file {} ended mid-line; dropping {} unterminated byte(s) before appending",
                    descriptor.getShortName(), file, size - keep
            );
            channel.truncate(keep);
            channel.force(true);
        }
    }

    /**
     * Full acceptance gate for a normalized submission entry: well-formed characters, a public host
     * with a registrable domain, and not under a protected domain. Shared by the submit path and the
     * startup load so persisted entries are held to the same rule as fresh ones.
     *
     * @param entry The normalized entry ({@code host} or {@code host/path}).
     * @return {@code true} if the entry may be served.
     */
    private static boolean isAcceptableSubmission(@NonNull String entry) {
        int slash = entry.indexOf('/');
        String host = slash < 0 ? entry : entry.substring(0, slash);

        return isWellFormedSubmission(entry, slash)
                && !NetworkUtil.isPrivateHost(host)
                && RequestUtil.hasRegistrableDomain(host)
                && !protectedHosts.contains(RequestUtil.getBareHost(host));
    }

    /**
     * Strict character-level gate for submitted entries, applied after normalization. Fetched lists
     * are trusted sources; submissions are not, so an entry must be printable ASCII with a hostname
     * made of well-formed DNS labels and, if present, a path limited to URL-safe characters. This
     * keeps control characters, Unicode look-alikes, quotes, and stray delimiters out of the feed
     * file, and guarantees each entry is exactly one line. It uses no regular expressions.
     *
     * @param entry The normalized entry ({@code host} or {@code host/path}).
     * @param slash Index of the first {@code /} in the entry, or -1 for a bare host.
     * @return {@code true} if the entry is well-formed.
     */
    private static boolean isWellFormedSubmission(@NonNull String entry, int slash) {
        int hostEnd = slash < 0 ? entry.length() : slash;

        if (hostEnd == 0 || hostEnd > MAX_DOMAIN_CHARS) {
            return false;
        }

        int labelStart = 0;

        for (int i = 0; i <= hostEnd; i++) {
            if (i == hostEnd || entry.charAt(i) == '.') {
                int labelLength = i - labelStart;

                if (labelLength < 1
                        || labelLength > 63
                        || entry.charAt(labelStart) == '-'
                        || entry.charAt(i - 1) == '-') {
                    return false;
                }

                labelStart = i + 1;
                continue;
            }

            char c = entry.charAt(i);

            boolean ok = (c >= 'a' && c <= 'z')
                    || (c >= '0' && c <= '9')
                    || c == '-';

            if (!ok) {
                return false;
            }
        }

        for (int i = hostEnd; i < entry.length(); i++) {
            char c = entry.charAt(i);

            boolean ok = (c >= 'a' && c <= 'z')
                    || (c >= '0' && c <= '9')
                    || "-._~:/?#[]@!$&'()*+,;=%".indexOf(c) >= 0;

            if (!ok) {
                return false;
            }
        }
        return true;
    }

    /**
     * Checks whether the given hostname or any of its ancestor domains (up to but not including
     * the TLD) appears in the given domain set.
     *
     * @param domainSet The set of normalized hostnames to check against.
     * @param host The raw hostname to check.
     * @return {@code true} if the host or any ancestor domain is in the set.
     */
    private static boolean isHostInSet(@NonNull Collection<String> domainSet, @NonNull String host) {
        String normalized = host.strip().toLowerCase(Locale.ROOT);

        if (domainSet.contains(normalized)) {
            return true;
        }

        // Walk ancestors, but never below the registrable domain
        int minLabels = 2;
        try {
            InternetDomainName idn = InternetDomainName.from(normalized);
            InternetDomainName suffix = idn.registrySuffix();

            if (suffix != null) {
                minLabels = suffix.parts().size() + 1;
            }
        } catch (IllegalArgumentException ignored) {
            // ignored
        }

        String[] labels = normalized.split("\\.", -1);

        for (int i = 1; i <= labels.length - minLabels; i++) {
            String ancestor = String.join(".", Arrays.copyOfRange(labels, i, labels.length));

            if (domainSet.contains(ancestor)) {
                return true;
            }
        }
        return false;
    }

    /**
     * Checks whether the given URL path (or any parent path of it) appears in the given URL set.
     *
     * @param urlSet The set of normalized URL paths to check against.
     * @param urlPath The scheme-stripped, normalized URL path to check (e.g. {@code "host/path"}).
     * @return {@code true} if the URL path or any parent path is in the set.
     */
    private static boolean isUrlInSet(@NonNull Collection<String> urlSet, @NonNull String urlPath) {
        String normalized = normalizeUrlForLookup(urlPath);

        if (normalized == null) {
            return false;
        }

        if (urlSet.contains(normalized)) {
            return true;
        }

        // Check progressively shorter paths by removing trailing path segments
        int lastSlash = normalized.lastIndexOf('/');

        while (lastSlash > 0) {
            String parentPath = normalized.substring(0, lastSlash);

            if (urlSet.contains(parentPath)) {
                return true;
            }

            lastSlash = parentPath.lastIndexOf('/');
        }
        return false;
    }

    /**
     * Refreshes every source URL for the descriptor and republishes the merged domain set.
     * <p>
     * Each source is fetched independently using its own stored ETag ({@code If-None-Match}),
     * so a 304 Not Modified on one source keeps that source's previously parsed domains while
     * others may still update. A fetch failure on a single source is logged and that source
     * retains its last good domains rather than aborting the whole refresh. The merged set is
     * republished only when at least one source actually changed.
     *
     * @param descriptor The list descriptor to fetch and update.
     */
    private static void fetchAndUpdate(@NonNull Descriptor descriptor) {
        Map<String, FetchResult> cache = perUrlCache.get(descriptor);

        if (cache == null) {
            log.warn("[{}] No per-URL cache slot exists for descriptor", descriptor.getShortName());
            return;
        }

        boolean anyChanged = false;

        for (String url : descriptor.getResolvedUrls()) {
            FetchResult previous = cache.get(url);
            String previousEtag = previous == null ? null : previous.etag();
            String previousLastModified = previous == null ? null : previous.lastModified();

            try {
                FetchResult result = fetchRaw(descriptor, url, previousEtag, previousLastModified);

                if (result != null) {
                    cache.put(url, result);
                    anyChanged = true;
                }
            } catch (IOException | RuntimeException e) {
                // The resolved URL (and any message echoing it) can carry the API key, so it is redacted
                // and the throwable itself is not passed to the logger
                log.warn("[{}] Failed to fetch list source {}: {} ({})",
                        descriptor.getShortName(), descriptor.redact(url), e.getClass().getName(),
                        descriptor.redact(String.valueOf(e.getMessage())));
            }
        }

        if (!anyChanged) {
            return;
        }

        // Accumulate mode: union this fetch's domains into the existing live set and never
        // remove anything. Seed from the current published snapshot so domains that have dropped
        // out of the source's rolling window survive. The HashSet keeps the set de-duplicated.
        // Overwrite mode (default): rebuild the merged set purely from the current per-URL cache,
        // so a domain removed from a source is dropped on the next refresh.
        Set<String> merged = new HashSet<>();

        if (descriptor.isAccumulate()) {
            AtomicReference<ListSnapshot> state = stateMap.get(descriptor);

            if (state != null) {
                ListSnapshot snapshot = Objects.requireNonNull(state.get());
                Set<String> current = snapshot.domainSet();

                if (current != null) {
                    merged.addAll(current);
                }
            }
        }

        for (FetchResult result : cache.values()) {
            for (String domain : result.domainSet()) {
                if (merged.add(domain) && merged.size() > MAX_DOMAINS) {
                    log.warn("[{}] Merged list exceeds {} unique domains; keeping current snapshot",
                            descriptor.getShortName(), MAX_DOMAINS);
                    return;
                }
            }
        }

        applyContent(descriptor, merged);
    }

    /**
     * Blocks until the next permitted fetch slot, enforcing a minimum spacing of
     * {@link #MIN_FETCH_SPACING_MILLIS} between consecutive upstream fetches. Atomically reserves a
     * slot at least that far after the previously reserved one (and never in the past), so callers
     * are spaced out even if fetches ever run concurrently. In steady state the reserved slot is
     * already in the past and no wait is incurred; only the startup burst is throttled.
     */
    private static void throttleFetches() {
        long now = System.currentTimeMillis();
        long slot = nextFetchSlotMillis.accumulateAndGet(now,
                (previousSlot, currentTime) -> Math.max(previousSlot + MIN_FETCH_SPACING_MILLIS, currentTime));
        long waitMillis = slot - now;

        if (waitMillis > 0L) {
            try {
                Thread.sleep(waitMillis);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
        }
    }

    /**
     * Fetches and parses content from a single source URL, retrying transient rate-limit/unavailable
     * responses a bounded number of times.
     * <p>
     * Each attempt is delegated to {@link #attemptFetch}. On a {@link RetryableStatusException} the
     * call is retried after the server-specified delay (or an exponential backoff if none is given),
     * up to {@link #MAX_FETCH_ATTEMPTS}. Because the refresh runs on a single thread, a delay longer
     * than {@link #MAX_INLINE_RETRY_WAIT_MILLIS} is not waited out inline; instead the fetch fails for
     * this cycle (the previous list is kept) and the next scheduled refresh retries. A 304 propagates
     * through as {@code null}.
     *
     * @param descriptor The list descriptor being fetched (selects the parse format).
     * @param url The resolved source URL to fetch.
     * @param currentEtag The ETag from the last successful fetch of this source, or {@code null}.
     * @param currentLastModified The Last-Modified from the last successful fetch, or {@code null}.
     * @return A {@link FetchResult} with the parsed domains, ETag, and Last-Modified, or {@code null} on 304.
     */
    private static @Nullable FetchResult fetchRaw(@NonNull Descriptor descriptor,
                                                  @NonNull String url,
                                                  @Nullable String currentEtag,
                                                  @Nullable String currentLastModified) throws IOException {
        long backoffMillis = 1000L;
        int attempt = 1;

        while (true) {
            try {
                return attemptFetch(descriptor, url, currentEtag, currentLastModified);
            } catch (RetryableStatusException e) {
                long waitMillis = e.getRetryAfterMillis() > 0L ? e.getRetryAfterMillis() : backoffMillis;

                // Give up (and keep the previous list) if we're out of attempts, or if the server
                // wants us to wait longer than we're willing to block this single refresh thread.
                // A long cooldown (e.g. GitHub's 30-minute penalty) exceeds the cap and bails here.
                if (attempt >= MAX_FETCH_ATTEMPTS || waitMillis > MAX_INLINE_RETRY_WAIT_MILLIS) {
                    throw new IllegalStateException(descriptor.redact(String.valueOf(e.getMessage())));
                }

                log.warn("[{}] {} for {}; retrying in {} ms (attempt {}/{})",
                        descriptor.getShortName(), descriptor.redact(String.valueOf(e.getMessage())),
                        descriptor.redact(url), waitMillis, attempt, MAX_FETCH_ATTEMPTS);
                sleepMillis(waitMillis);
                backoffMillis *= 2L;
            }

            attempt++;
        }
    }

    /**
     * Performs a single fetch attempt for one source URL, sending conditional-request headers and
     * (for GitHub feeds) authentication headers, and parsing a 200 response. Returns {@code null} on
     * 304. Throws {@link RetryableStatusException} for transient rate-limit/unavailable statuses so
     * the caller can retry, or {@link IllegalStateException} for other non-success statuses.
     *
     * @param descriptor The list descriptor being fetched (selects the parse format).
     * @param url The resolved source URL to fetch.
     * @param currentEtag The ETag from the last successful fetch of this source, or {@code null}.
     * @param currentLastModified The Last-Modified from the last successful fetch, or {@code null}.
     * @return A {@link FetchResult} with the parsed domains, ETag, and Last-Modified, or {@code null} on 304.
     */
    @SuppressWarnings("NestedMethodCall")
    private static @Nullable FetchResult attemptFetch(@NonNull Descriptor descriptor,
                                                      @NonNull String url,
                                                      @Nullable String currentEtag,
                                                      @Nullable String currentLastModified) throws IOException {
        // Space out upstream hits so startup doesn't fire every feed at once (see throttleFetches)
        throttleFetches();

        ClassicHttpRequest request = new HttpGet(url);

        // GitHub Contents API feeds authenticate via header (raw.githubusercontent.com ignores auth),
        // moving them from the ~60/hour unauthenticated per-IP limit to 5,000/hour. The token is
        // optional: without it the same request still works, just unauthenticated.
        if (descriptor.isGithubApi()) {
            request.addHeader("Accept", "application/vnd.github.raw");
            request.addHeader("X-GitHub-Api-Version", "2022-11-28");
            request.addHeader("User-Agent", "OspreyProxy");

            String githubToken = System.getenv(GITHUB_TOKEN_ENV);

            if (githubToken != null && !githubToken.isBlank()) {
                request.addHeader("Authorization", "Bearer " + githubToken.strip());
            }
        } else {
            request.addHeader("Accept", "application/json, text/plain, */*");
        }

        // Header-based authentication, kept out of the URL so the secret never appears in logs
        String authHeaderName = descriptor.getAuthHeaderName();

        if (authHeaderName != null) {
            String authHeaderValue = descriptor.getAuthHeaderValue();

            if (authHeaderValue != null) {
                request.addHeader(authHeaderName, authHeaderValue);
            }
        }

        // Fall back to If-Modified-Since if no ETag is available
        if (currentEtag != null) {
            request.addHeader("If-None-Match", currentEtag);
        } else if (currentLastModified != null) {
            request.addHeader("If-Modified-Since", currentLastModified);
        }

        return FETCH_CLIENT.execute(request, (ClassicHttpResponse response) -> {
            int statusCode = response.getCode();

            if (statusCode == 304) {
                EntityUtils.consumeQuietly(response.getEntity());
                return null;
            }

            boolean rateLimited = statusCode == 429 || (statusCode == 403 && isRateLimited(response));
            boolean transientServerError = statusCode == 502 || statusCode == 503 || statusCode == 504;

            if (rateLimited || transientServerError) {
                long retryAfter = retryAfterMillis(response, rateLimited);
                EntityUtils.consumeQuietly(response.getEntity());
                throw new RetryableStatusException(statusCode, retryAfter);
            }

            if (statusCode != 200 && statusCode != 201) {
                EntityUtils.consumeQuietly(response.getEntity());
                throw new IllegalStateException("HTTP " + statusCode);
            }

            String contentType = Optional.ofNullable(response.getFirstHeader("Content-Type"))
                    .map(Header::getValue)
                    .orElse("")
                    .toLowerCase(Locale.ROOT);

            if (!contentType.contains("application/json") && !contentType.contains("text/")
                    && !contentType.contains("vnd.github")) {
                EntityUtils.consumeQuietly(response.getEntity());
                throw new IllegalStateException("Unexpected Content-Type: " + contentType);
            }

            HttpEntity entity = response.getEntity();

            // Checks if the entity is null, which should not happen with a 200 response
            if (entity == null) {
                throw new IllegalStateException("Response body was empty");
            }

            Set<String> domains;

            // Parses directly from the response stream with caps to prevent OOM or DoS from large lists
            try (InputStream body = new BufferedInputStream(entity.getContent())) {
                // An error, challenge, or captive-portal page can arrive as a 200 with a text/ type. Its
                // script lines would otherwise parse as entries and replace the source's previous list.
                if (startsWithMarkup(body)) {
                    throw new IllegalStateException("Response body is markup, not a list");
                }

                Format format = descriptor.getFormat();

                if (format == Format.TEXT) {
                    domains = parsePlainText(body);
                } else if (format == Format.CSV) {
                    domains = parseCsv(body);
                } else {
                    domains = parseJson(body, descriptor.getJsonObjectField());
                }
            } catch (IOException | RuntimeException e) {
                EntityUtils.consumeQuietly(entity);
                throw new IOException("Failed to parse list content: " + e.getMessage(), e);
            }

            // Checks if the parsed list is empty
            if (domains.isEmpty()) {
                throw new IllegalStateException("Parsed list was empty");
            }

            String etag = Optional.ofNullable(response.getFirstHeader("ETag"))
                    .map(Header::getValue)
                    .orElse(null);

            String lastModified = Optional.ofNullable(response.getFirstHeader("Last-Modified"))
                    .map(Header::getValue)
                    .orElse(null);
            return new FetchResult(domains, etag, lastModified);
        });
    }

    /**
     * Reports whether a response body begins with {@code '<'} after an optional UTF-8 byte order mark
     * and leading whitespace, which no supported list format (plain text, CSV, or JSON) does. The stream
     * is reset afterward, so parsing starts from the first byte.
     *
     * @param body The response body; must support {@link InputStream#mark(int)}.
     * @return {@code true} if the first significant byte is {@code '<'}.
     * @throws IOException If the stream cannot be read or reset.
     */
    private static boolean startsWithMarkup(@NonNull InputStream body) throws IOException {
        body.mark(MARKUP_SNIFF_BYTES);

        try {
            for (int i = 0; i < MARKUP_SNIFF_BYTES; i++) {
                int b = body.read();

                // Skips the UTF-8 byte order mark (EF BB BF) and ASCII whitespace
                if (b == 0xEF || b == 0xBB || b == 0xBF || b == ' ' || b == '\t' || b == '\r' || b == '\n') {
                    continue;
                }
                return b == '<';
            }
            return false;
        } finally {
            body.reset();
        }
    }

    /**
     * Returns {@code true} if the response reports an exhausted rate-limit budget
     * ({@code X-RateLimit-Remaining: 0}), used to tell a rate-limited 403 from a genuine one.
     *
     * @param response The upstream response to inspect.
     * @return {@code true} if the remaining budget header is present and zero.
     */
    private static boolean isRateLimited(@NonNull ClassicHttpResponse response) {
        Header remaining = response.getFirstHeader("X-RateLimit-Remaining");
        return remaining != null && "0".equals(remaining.getValue().strip());
    }

    /**
     * Extracts a retry delay in milliseconds from {@code Retry-After} (delta-seconds form) or, failing
     * that and only when {@code allowRateLimitReset} is set, from {@code X-RateLimit-Reset} (epoch
     * seconds). Returns 0 if neither yields a positive wait.
     * <p>
     * {@code Retry-After} is a genuine hint on any status and is always honored. {@code X-RateLimit-Reset}
     * is sent by GitHub on non-rate-limited responses too (including 5xx) and only marks when the quota
     * window resets, so it is consulted only for actual rate-limit statuses.
     *
     * @param response The upstream response to inspect.
     * @param allowRateLimitReset Whether {@code X-RateLimit-Reset} should be treated as a retry hint.
     * @return A non-negative retry delay in milliseconds, or 0 if no usable hint is present.
     */
    private static long retryAfterMillis(@NonNull ClassicHttpResponse response, boolean allowRateLimitReset) {
        Header retryAfter = response.getFirstHeader("Retry-After");

        if (retryAfter != null) {
            try {
                long seconds = Long.parseLong(retryAfter.getValue().strip());

                if (seconds >= 0L) {
                    return seconds * 1000L;
                }
            } catch (NumberFormatException ignored) {
                // HTTP-date form is not parsed here; fall through to the reset header
            }
        }

        if (!allowRateLimitReset) {
            return 0L;
        }

        Header reset = response.getFirstHeader("X-RateLimit-Reset");

        if (reset != null) {
            try {
                long deltaMillis = Long.parseLong(reset.getValue().strip()) * 1000L - System.currentTimeMillis();

                if (deltaMillis > 0L) {
                    return deltaMillis;
                }
            } catch (NumberFormatException ignored) {
                // Non-numeric reset header; treat as no hint
            }
        }
        return 0L;
    }

    /**
     * Sleeps for the given number of milliseconds, restoring the interrupt flag if interrupted.
     *
     * @param millis The duration to sleep, in milliseconds.
     */
    private static void sleepMillis(long millis) {
        try {
            Thread.sleep(millis);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        }
    }

    /**
     * Signals a transient, retryable upstream status (e.g. 429/503, or a rate-limited 403), carrying
     * any server-specified retry delay in milliseconds (0 if unknown).
     */
    private static final class RetryableStatusException extends RuntimeException {

        @Getter
        private final long retryAfterMillis;

        RetryableStatusException(int statusCode, long retryAfterMillis) {
            super("HTTP " + statusCode);
            this.retryAfterMillis = retryAfterMillis;
        }
    }

    /**
     * Applies a parsed (merged) domain set to the live snapshot for the given descriptor.
     *
     * @param descriptor The list descriptor to update.
     * @param domainSet The merged domain set.
     */
    private static void applyContent(@NonNull Descriptor descriptor,
                                     @NonNull Set<String> domainSet) {
        if (domainSet.isEmpty()) {
            log.warn("[{}] Refusing to apply empty parsed list; keeping current snapshot",
                    descriptor.getShortName());
            return;
        }

        AtomicReference<ListSnapshot> state = stateMap.get(descriptor);

        if (state == null) {
            log.warn("[{}] No state slot exists for descriptor", descriptor.getShortName());
            return;
        }

        state.set(new ListSnapshot(Collections.unmodifiableSet(domainSet)));
    }

    /**
     * Parses JSON content into a set of hostnames and URL paths.
     * <p>
     * When {@code objectField} is {@code null}, expects a JSON array of strings (each a URL or
     * hostname). When {@code objectField} is non-null, expects a JSON array of objects and extracts
     * that field's string value from each object (e.g. {@code Url} for AA419's
     * {@code [{"Url":"https:\/\/..."}]} responses). JSON string-unescaping (including {@code \/}
     * to {@code /}) is handled by the parser, so escaped slashes need no special treatment.
     * Null entries, empty strings, and objects lacking the field are ignored.
     *
     * @param rawJson The raw JSON stream from the list endpoint.
     * @param objectField The object field holding the URL/hostname, or {@code null} for a string array.
     * @return A set of normalized hostnames and URL paths.
     */
    @SuppressWarnings({"NestedMethodCall", "NestedAssignment"})
    private static @NonNull Set<String> parseJson(@NonNull InputStream rawJson,
                                                  @Nullable String objectField) {
        Set<String> set = new HashSet<>();

        try (JsonParser parser = JacksonUtil.MAPPER.createParser(cappedInputStream(rawJson))) {
            JsonToken token = parser.nextToken();

            if (token != JsonToken.START_ARRAY) {
                throw new IllegalArgumentException("Expected a JSON array");
            }

            while ((token = parser.nextToken()) != JsonToken.END_ARRAY) {
                if (token == JsonToken.VALUE_NULL) {
                    continue;
                }

                if (objectField == null) {
                    if (token != JsonToken.VALUE_STRING) {
                        throw new IllegalArgumentException("Expected JSON string entry but got " + token);
                    }

                    addNormalizedEntry(parser.getString(), set);
                } else {
                    if (token != JsonToken.START_OBJECT) {
                        throw new IllegalArgumentException("Expected JSON object entry but got " + token);
                    }

                    addNormalizedEntry(extractObjectField(parser, objectField), set);
                }
            }
        }
        return set;
    }

    /**
     * Reads a single JSON object from the parser (positioned on its {@code START_OBJECT} token)
     * and returns the string value of the named field, or {@code null} if absent or non-string.
     * The parser is always advanced past the matching {@code END_OBJECT}, including through any
     * nested arrays or objects, so iteration of the enclosing array continues cleanly.
     *
     * @param parser The JSON parser, positioned on the object's {@code START_OBJECT} token.
     * @param objectField The field name whose string value should be extracted.
     * @return The field's string value, or {@code null} if the field is missing or not a string.
     */
    @SuppressWarnings("NestedAssignment")
    private static @Nullable String extractObjectField(@NonNull JsonParser parser,
                                                       @NonNull String objectField) {
        String value = null;
        JsonToken token;

        while ((token = parser.nextToken()) != JsonToken.END_OBJECT) {
            if (token == null) {
                throw new IllegalArgumentException("Unexpected end of JSON object");
            }

            if (token != JsonToken.PROPERTY_NAME) {
                throw new IllegalArgumentException("Expected JSON property name but got " + token);
            }

            String fieldName = parser.currentName();
            token = parser.nextToken();

            // Skip over nested structures so the parser stays aligned with this object's fields
            if (token == JsonToken.START_OBJECT || token == JsonToken.START_ARRAY) {
                parser.skipChildren();
                continue;
            }

            if (objectField.equals(fieldName) && token == JsonToken.VALUE_STRING) {
                value = parser.getString();
            }
        }
        return value;
    }

    /**
     * Parses a comma-separated threat-feed into a set of hostnames and URL paths.
     * Expects lines with at least four fields: timestamp, source, type, indicator.
     * Lines starting with {@code #} and blank lines are ignored.
     *
     * @param rawCsv The raw CSV stream from the list endpoint.
     * @return A set of normalized hostnames and URL paths.
     */
    @SuppressWarnings("NestedAssignment")
    private static @NonNull Set<String> parseCsv(@NonNull InputStream rawCsv) throws IOException {
        Set<String> set = new HashSet<>();

        try (BufferedReader reader = new BufferedReader(
                new InputStreamReader(cappedInputStream(rawCsv), StandardCharsets.UTF_8))) {
            String line;

            while ((line = reader.readLine()) != null) {
                if (line.length() > MAX_LINE_CHARS) {
                    throw new IllegalArgumentException("List line exceeds " + MAX_LINE_CHARS + " characters");
                }

                String stripped = line.strip();

                if (stripped.isEmpty() || stripped.charAt(0) == '#') {
                    continue;
                }

                // Split on every comma so that optional trailing fields (tags, reference)
                // do not affect the position of the indicator at index 3
                String[] fields = stripped.split(",", -1);

                if (fields.length < MIN_CSV_FIELDS) {
                    continue;
                }

                addNormalizedEntry(fields[3].strip(), set);
            }
        }
        return set;
    }

    /**
     * Parses plain text content into a set of hostnames and URL paths.
     * Lines starting with {@code #} and blank lines are ignored.
     * Hosts-file format lines are supported.
     *
     * @param rawText The raw text stream from the list endpoint.
     * @return A set of normalized hostnames and URL paths.
     */
    @SuppressWarnings("NestedAssignment")
    private static @NonNull Set<String> parsePlainText(@NonNull InputStream rawText) throws IOException {
        return parsePlainText(rawText, false);
    }

    /**
     * Parses plain text content like {@link #parsePlainText(InputStream)}, optionally also accepting
     * scheme-less {@code host/path} lines, which is the form persisted submissions are written in.
     *
     * @param rawText The raw text stream.
     * @param allowSchemelessPaths Whether a line such as {@code evil.example/phish/kit} is accepted.
     * @return A set of normalized hostnames and URL paths.
     */
    @SuppressWarnings("NestedAssignment")
    private static @NonNull Set<String> parsePlainText(@NonNull InputStream rawText,
                                                       boolean allowSchemelessPaths) throws IOException {
        Set<String> set = new HashSet<>();

        try (BufferedReader reader = new BufferedReader(
                new InputStreamReader(cappedInputStream(rawText), StandardCharsets.UTF_8))) {
            String line;

            while ((line = reader.readLine()) != null) {
                if (line.length() > MAX_LINE_CHARS) {
                    throw new IllegalArgumentException("List line exceeds " + MAX_LINE_CHARS + " characters");
                }

                addNormalizedEntry(line, set, allowSchemelessPaths);
            }
        }
        return set;
    }

    /**
     * Normalizes and adds one list entry to the destination set.
     *
     * @param rawEntry The raw list entry or line.
     * @param destination The destination set.
     */
    private static void addNormalizedEntry(@Nullable String rawEntry,
                                           @NonNull Collection<? super String> destination) {
        addNormalizedEntry(rawEntry, destination, false);
    }

    /**
     * Normalizes and adds one list entry to the destination set.
     *
     * @param rawEntry The raw list entry or line.
     * @param destination The destination set.
     * @param allowSchemelessPaths Whether a scheme-less {@code host/path} entry is accepted.
     */
    private static void addNormalizedEntry(@Nullable String rawEntry,
                                           @NonNull Collection<? super String> destination,
                                           boolean allowSchemelessPaths) {
        if (rawEntry == null) {
            return;
        }

        String normalized = normalizeListEntry(rawEntry, allowSchemelessPaths);

        if (normalized == null) {
            return;
        }

        if (!destination.contains(normalized) && destination.size() >= MAX_DOMAINS) {
            throw new IllegalStateException("List exceeds " + MAX_DOMAINS + " unique domains");
        }

        destination.add(normalized);
    }

    /**
     * Normalizes a URL for lookup purposes, stripping protocol, www prefix, and trailing slashes,
     * but keeping the path portion.
     *
     * @param url The raw URL string.
     * @return The normalized URL/path, or {@code null} if the URL is invalid.
     */
    private static @Nullable String normalizeUrlForLookup(@NonNull String url) {
        String normalized = url.strip().toLowerCase(Locale.ROOT);

        if (normalized.isEmpty()) {
            return null;
        }

        // Strip protocol
        if (normalized.startsWith("https://")) {
            normalized = normalized.substring(8);
        } else if (normalized.startsWith("http://")) {
            normalized = normalized.substring(7);
        }

        // Strip www. prefix
        if (normalized.startsWith("www.")) {
            normalized = normalized.substring(4);
        }

        // Strip trailing slashes
        while (!normalized.isEmpty() && normalized.charAt(normalized.length() - 1) == '/') {
            normalized = normalized.substring(0, normalized.length() - 1);
        }

        if (normalized.isEmpty() || normalized.contains(" ") || normalized.contains("\\")) {
            return null;
        }
        return normalized;
    }

    /**
     * Normalizes one plain list entry, URL, or hosts-file line.
     *
     * @param rawEntry The raw entry.
     * @return The normalized hostname or URL path, or {@code null} if the entry should be ignored.
     */
    private static @Nullable String normalizeListEntry(@NonNull String rawEntry) {
        return normalizeListEntry(rawEntry, false);
    }

    /**
     * Normalizes one plain list entry, URL, or hosts-file line.
     *
     * @param rawEntry The raw entry.
     * @param allowSchemelessPaths Whether a scheme-less {@code host/path} entry is parsed as a URL
     *                             instead of being rejected as an invalid hostname.
     * @return The normalized hostname or URL path, or {@code null} if the entry should be ignored.
     */
    private static @Nullable String normalizeListEntry(@NonNull String rawEntry, boolean allowSchemelessPaths) {
        String entry = rawEntry.strip();

        if (entry.isEmpty() || entry.charAt(0) == '#') {
            return null;
        }

        int commentIndex = entry.indexOf('#');

        if (commentIndex >= 0) {
            entry = entry.substring(0, commentIndex).strip();
        }

        int whitespaceIndex = firstWhitespaceIndex(entry);

        if (whitespaceIndex >= 0) {
            String first = entry.substring(0, whitespaceIndex);
            String remainder = entry.substring(whitespaceIndex).strip();

            if (looksLikeHostsFileAddress(first)) {
                int nextWhitespace = firstWhitespaceIndex(remainder);
                entry = nextWhitespace >= 0 ? remainder.substring(0, nextWhitespace) : remainder;
            } else {
                entry = first;
            }
        }
        if (entry.contains("://")) {
            return normalizeUrlEntry(entry);
        }

        if (allowSchemelessPaths && entry.indexOf('/') > 0) {
            return normalizeUrlEntry("https://" + entry);
        }
        return normalizeHostnameEntry(entry);
    }

    /**
     * Normalizes a URL entry, storing it either as a bare hostname or as {@code host/path}
     * depending on whether the URL carries a meaningful path.
     *
     * @param entry The URL entry string (must contain {@code ://}).
     * @return The normalized hostname or URL path, or {@code null} if the entry is invalid.
     */
    private static @Nullable String normalizeUrlEntry(@NonNull String entry) {
        URI uri;

        try {
            uri = URI.create(entry);
        } catch (IllegalArgumentException e) {
            // Feeds sometimes carry unescaped characters such as '|', '^', '{' or '}'. Retry with the same
            // escaping lookups apply to request URLs, so the entry keeps its path and still matches.
            try {
                uri = URI.create(NetworkUtil.encodeIllegalUriChars(entry));
            } catch (IllegalArgumentException ignored) {
                return null;
            }
        }

        String host = hostOf(uri);

        if (host == null) {
            return null;
        }

        host = host.toLowerCase(Locale.ROOT);

        if (host.startsWith("www.")) {
            host = host.substring(4);
        }

        String rawPath = uri.getRawPath();
        boolean hasPath = !rawPath.isEmpty() && !"/".equals(rawPath);

        if (!hasPath) {
            return normalizeHostnameEntry(host);
        }

        String path = rawPath.toLowerCase(Locale.ROOT);

        while (!path.isEmpty() && path.charAt(path.length() - 1) == '/') {
            path = path.substring(0, path.length() - 1);
        }

        // Preserve the query for host/path combos in the retention exclusions so a list entry keyed
        // by its query (e.g. an adurl redirect) is stored as host+path+query rather than collapsing
        // to the bare path, which would over-block every benign request sharing that path
        return host + path + RequestUtil.retainedQuery(host, path, uri.getRawQuery());
    }

    /**
     * Normalizes a bare hostname entry, lowercasing it, stripping leading/trailing dots
     * and the {@code www.} prefix, and validating that the result is a usable hostname.
     *
     * @param entry The raw hostname string (must not contain {@code ://}).
     * @return The normalized hostname, or {@code null} if the entry is invalid.
     */
    private static @Nullable String normalizeHostnameEntry(@NonNull String entry) {
        String normalized = entry.strip().toLowerCase(Locale.ROOT);

        while (!normalized.isEmpty() && normalized.charAt(0) == '.') {
            normalized = normalized.substring(1);
        }

        while (!normalized.isEmpty() && normalized.charAt(normalized.length() - 1) == '.') {
            normalized = normalized.substring(0, normalized.length() - 1);
        }

        if (normalized.startsWith("www.")) {
            normalized = normalized.substring(4);
        }

        if (!normalized.contains(".")
                || normalized.length() > MAX_DOMAIN_CHARS
                || normalized.contains(" ")
                || normalized.contains("/")
                || normalized.contains("\\")) {
            return null;
        }

        // Refuse entries that are registry suffixes, since they would cause every possible
        // subdomain to match and are unlikely to be intentional list entries
        try {
            if (InternetDomainName.from(normalized).isRegistrySuffix()) {
                return null;
            }
        } catch (IllegalArgumentException ignored) {
            // ignored
        }
        return normalized;
    }

    /**
     * Finds the first whitespace character in a string.
     *
     * @param value The value to inspect.
     * @return The first whitespace index, or -1 if none exists.
     */
    private static int firstWhitespaceIndex(@NonNull CharSequence value) {
        for (int i = 0; i < value.length(); i++) {
            if (Character.isWhitespace(value.charAt(i))) {
                return i;
            }
        }
        return -1;
    }

    /**
     * Checks whether a token looks like the address column in a hosts-file line.
     * Accepts "localhost", IPv6 addresses (containing ':'), and dotted-decimal IPv4
     * addresses whose four octets are each a valid decimal integer in [0, 255] with
     * no leading zeros (except the bare value "0").
     *
     * @param value The token to inspect.
     * @return {@code true} if the token looks like an IP address placeholder.
     */
    private static boolean looksLikeHostsFileAddress(@NonNull String value) {
        if ("localhost".equalsIgnoreCase(value) || value.indexOf(':') >= 0) {
            return true;
        }

        String[] parts = value.split("\\.", -1);

        if (parts.length != 4) {
            return false;
        }

        for (String part : parts) {
            if (part.isEmpty() || part.length() > 3) {
                return false;
            }

            if (part.length() > 1 && part.charAt(0) == '0') {
                return false;
            }

            for (int i = 0; i < part.length(); i++) {
                char c = part.charAt(i);

                if (c < '0' || c > '9') {
                    return false;
                }
            }

            if (Integer.parseInt(part) > 255) {
                return false;
            }
        }
        return true;
    }

    /**
     * Wraps an input stream and fails once more than MAX_LIST_BYTES are read.
     *
     * @param delegate The stream to wrap.
     * @return A capped stream.
     */
    @Contract(value = "_ -> new", pure = true)
    private static @NonNull InputStream cappedInputStream(@NonNull InputStream delegate) {
        return new FilterInputStream(delegate) {
            private long bytesRead;

            @Override
            public int read() throws IOException {
                int value = super.read();

                if (value != -1) {
                    countBytes(1);
                }
                return value;
            }

            @Override
            public int read(byte @NonNull [] b, int off, int len) throws IOException {
                int count = super.read(b, off, len);
                countBytes(count);
                return count;
            }

            @Contract(mutates = "this")
            private void countBytes(int count) throws IOException {
                if (count <= 0) {
                    return;
                }

                bytesRead += count;

                if (bytesRead > MAX_LIST_BYTES) {
                    throw new IOException("List exceeds " + MAX_LIST_BYTES + " bytes");
                }
            }
        };
    }
}
