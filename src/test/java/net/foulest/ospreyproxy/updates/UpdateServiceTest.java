/*
 * Copyright (C) 2024-2026 Osprey Project LLC and contributors (https://osprey.ac)
 * SPDX-License-Identifier: GPL-3.0-or-later
 */
package net.foulest.ospreyproxy.updates;

import org.assertj.core.api.Assertions;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.mockito.MockedStatic;
import org.mockito.Mockito;

import java.io.IOException;
import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Method;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.FileTime;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicReference;

class UpdateServiceTest {

    @TempDir
    Path updatesDirectory;

    @Test
    void startupFailsWhenBaseUrlIsBlank() {
        UpdateService service = new UpdateService(updatesDirectory.toString(), " ", "");

        Assertions.assertThatThrownBy(service::init).isInstanceOf(IllegalStateException.class);
    }

    @Test
    void missingCatalogUsesStableLatestDefaultAndConfiguredAppId() {
        UpdateService service = new UpdateService(updatesDirectory.toString(), "https://updates.example/", "configured");

        service.init();

        Assertions.assertThat(service.getBaseUrl()).isEqualTo("https://updates.example");
        Assertions.assertThat(service.catalog().channelPins()).containsEntry("stable", "latest");
        Assertions.assertThat(service.resolve("stable")).isNull();
        Assertions.assertThat(service.effectiveAppId(null)).isEqualTo("configured");
        Assertions.assertThat(service.effectiveAppId("request")).isEqualTo("configured");
    }

    @Test
    void parsesSortsAndResolvesCatalogEntriesWhileSkippingInvalidOnes() throws Exception {
        Files.writeString(updatesDirectory.resolve("releases.json"), """
                {"app_id":" document-app ","releases":[
                  {"version":"2.0.9","crx":" old.crx ","notes":"old"},
                  {"version":"2.0.10","crx":"new.crx","date":"2026-01-01"},
                  {"version":"","crx":"invalid.crx"},
                  "invalid"
                ]}
                """);
        Files.writeString(updatesDirectory.resolve("channels.json"), """
                {"channels":{"Stable":"latest","rollback":{"version":"2.0.9"},
                "empty":"","bad":3," ":"latest"}}
                """);
        UpdateService service = new UpdateService(updatesDirectory.toString(), "https://updates.example", "");

        service.init();

        Assertions.assertThat(service.effectiveAppId(null)).isEqualTo("");
        Assertions.assertThat(service.catalog().appId()).isEqualTo("document-app");
        Assertions.assertThat(service.catalog().releases()).extracting(Release::version)
                .containsExactly("2.0.10", "2.0.9");
        Assertions.assertThat(service.resolve("stable").version()).isEqualTo("2.0.10");
        Assertions.assertThat(service.resolve("rollback").crx()).isEqualTo("old.crx");
    }

    @Test
    void commentKeysInsideTheChannelsObjectAreNotChannels() throws Exception {
        Files.writeString(updatesDirectory.resolve("releases.json"), """
                {"releases":[{"version":"2.0.6","crx":"osprey-2.0.6.crx"}]}
                """);
        Files.writeString(updatesDirectory.resolve("channels.json"), """
                {"channels":{"//":"Pin stable to roll back.","//1":{"version":"2.0.6"},"stable":"latest"}}
                """);
        UpdateService service = new UpdateService(updatesDirectory.toString(), "https://updates.example", "");

        service.init();

        Assertions.assertThat(service.catalog().channelPins()).containsOnlyKeys("stable");
        Assertions.assertThat(service.resolve("stable").version()).isEqualTo("2.0.6");
    }

    @Test
    void aChannelsObjectHoldingOnlyCommentsFallsBackToTheDefaultChannel() throws Exception {
        Files.writeString(updatesDirectory.resolve("channels.json"), """
                {"channels":{"//":"No channels configured yet."}}
                """);
        UpdateService service = new UpdateService(updatesDirectory.toString(), "https://updates.example", "");

        service.init();

        Assertions.assertThat(service.catalog().channelPins()).containsOnly(Map.entry("stable", "latest"));
    }

    @Test
    void releasesWhoseCrxTheDownloadEndpointRejectsAreNeverOffered() throws Exception {
        Files.createDirectories(updatesDirectory.resolve("builds"));
        Files.write(updatesDirectory.resolve("builds").resolve("osprey-2.0.6.crx"), new byte[]{1});
        Files.write(updatesDirectory.resolve("osprey-2.0.7.CRX"), new byte[]{1});
        Files.write(updatesDirectory.resolve("osprey-2.0.5.crx"), new byte[]{1});
        Files.writeString(updatesDirectory.resolve("releases.json"), """
                {"releases":[
                  {"version":"2.0.5","crx":"osprey-2.0.5.crx"},
                  {"version":"2.0.6","crx":"builds/osprey-2.0.6.crx"},
                  {"version":"2.0.7","crx":"osprey-2.0.7.CRX"}
                ]}
                """);
        UpdateService service = new UpdateService(updatesDirectory.toString(), "https://updates.example", "");

        service.init();

        // The manifest's codebase comes from the resolved release's crx; download() serves only CRX_NAME names
        Assertions.assertThat(service.resolve("stable").crx()).isEqualTo("osprey-2.0.5.crx");
        Assertions.assertThat(service.catalog().releases()).extracting(Release::crx)
                .containsExactly("osprey-2.0.5.crx");
    }

    @Test
    void nonNumericVersionsNeverBecomeLatest() throws Exception {
        Files.writeString(updatesDirectory.resolve("releases.json"), """
                {"releases":[
                  {"version":"2.0.9","crx":"osprey-2.0.9.crx"},
                  {"version":"v2.0.6","crx":"osprey-v2.0.6.crx"},
                  {"version":"2.0.7-hotfix","crx":"osprey-2.0.7-hotfix.crx"},
                  {"version":"1.2.3.4.5","crx":"osprey-five.crx"},
                  {"version":"2.01","crx":"osprey-leading-zero.crx"},
                  {"version":"65536","crx":"osprey-too-big.crx"},
                  {"version":"0.0","crx":"osprey-zero.crx"}
                ]}
                """);
        UpdateService service = new UpdateService(updatesDirectory.toString(), "https://updates.example", "");

        service.init();

        Assertions.assertThat(service.resolve("stable").version()).isEqualTo("2.0.9");
        Assertions.assertThat(service.catalog().releases()).extracting(Release::version)
                .containsExactly("2.0.9");
    }

    @Test
    void validatesCrxPathsAndCachesMetadataByFileIdentity() throws Exception {
        Path crx = updatesDirectory.resolve("package.crx");
        Files.write(crx, new byte[]{1, 2, 3});
        UpdateService service = new UpdateService(updatesDirectory.toString(), "https://updates.example", "");

        Assertions.assertThat(service.crxPath("package.crx")).isEqualTo(crx);
        Assertions.assertThat(service.crxPath("missing.crx")).isNull();
        Assertions.assertThat(service.crxPath("../outside.crx")).isNull();
        CRXMeta first = service.crxMeta("package.crx");
        CRXMeta cached = service.crxMeta("package.crx");
        Assertions.assertThat(first).isNotNull();
        Assertions.assertThat(cached).isSameAs(first);
        Assertions.assertThat(first.size()).isEqualTo(3);
        Assertions.assertThat(first.sha256()).hasSize(64);
    }

    @Test
    void crxMetadataIsStattedAtMostOncePerSecondPerFile() throws Exception {
        Path crx = updatesDirectory.resolve("package.crx");
        Files.write(crx, new byte[]{1, 2, 3});
        UpdateService service = new UpdateService(updatesDirectory.toString(), "https://updates.example", "");
        CRXMeta first;

        // A release-feed burst right after the first serve answers from the cache without touching the disk.
        // The mock is opened before the first serve, since setting it up can take longer than the window
        try (MockedStatic<Files> files = Mockito.mockStatic(Files.class, Mockito.CALLS_REAL_METHODS)) {
            first = service.crxMeta("package.crx");
            files.clearInvocations();
            Assertions.assertThat(service.crxMeta("package.crx")).isSameAs(first);
            files.verify(() -> Files.isRegularFile(Mockito.any(Path.class)), Mockito.never());
            files.verify(() -> Files.size(Mockito.any(Path.class)), Mockito.never());
            files.verify(() -> Files.getLastModifiedTime(Mockito.any(Path.class)), Mockito.never());
        }

        // Once the throttle window passes, an unchanged file is re-stat'ed but keeps its cached hash...
        expireCrxStats(service);
        Assertions.assertThat(service.crxMeta("package.crx")).isSameAs(first);

        // ...and a changed file is noticed and re-hashed
        Files.write(crx, new byte[]{1, 2, 3, 4});
        expireCrxStats(service);
        CRXMeta changed = service.crxMeta("package.crx");
        Assertions.assertThat(changed).isNotNull();
        Assertions.assertThat(changed.size()).isEqualTo(4);
        Assertions.assertThat(changed.sha256()).isNotEqualTo(first.sha256());
    }

    @Test
    void reloadsChangedCatalogsAndRecomputesChangedCrxMetadata() throws Exception {
        Path releases = updatesDirectory.resolve("releases.json");
        Path crx = updatesDirectory.resolve("package.crx");
        Files.writeString(releases, """
                {"releases":[{"version":"1.0.0","crx":"package.crx"}]}
                """);
        Files.write(crx, new byte[]{1});
        UpdateService service = new UpdateService(updatesDirectory.toString(), "https://plain.example", "");

        service.init();

        Assertions.assertThat(service.effectiveAppId("requested")).isEqualTo("requested");
        Assertions.assertThat(service.getBaseUrl()).isEqualTo("https://plain.example");
        CRXMeta original = service.crxMeta("package.crx");
        Assertions.assertThat(service.crxMeta("missing.crx")).isNull();

        Files.writeString(releases, """
                {"app_id":4,"releases":[{"version":"2.0.0","crx":"package.crx"}]}
                """);
        Files.setLastModifiedTime(releases, FileTime.fromMillis(System.currentTimeMillis() + 10_000));
        setLastStatNanos(service, System.nanoTime() - 2_000_000_000L);

        Assertions.assertThat(service.catalog().releases()).extracting(Release::version).containsExactly("2.0.0");

        setLastStatNanos(service, System.nanoTime() - 2_000_000_000L);
        service.catalog();
        Files.write(crx, new byte[]{1, 2});
        expireCrxStats(service);

        CRXMeta resized = service.crxMeta("package.crx");
        Files.setLastModifiedTime(crx, FileTime.fromMillis(resized.modifiedMillis() + 1_000));
        expireCrxStats(service);

        Assertions.assertThat(resized).isNotSameAs(original);
        Assertions.assertThat(service.crxMeta("package.crx")).isNotSameAs(resized);

        Files.writeString(updatesDirectory.resolve("channels.json"), """
                {"channels":{"stable":"2.0.0"}}
                """);
        setLastStatNanos(service, System.nanoTime() - 2_000_000_000L);
        Assertions.assertThat(service.resolve("stable").version()).isEqualTo("2.0.0");
    }

    @Test
    void unreadableChannelsFileKeepsThePreviousPins() throws Exception {
        Files.writeString(updatesDirectory.resolve("releases.json"), """
                {"releases":[{"version":"2.0.0","crx":"a.crx"},{"version":"2.0.1","crx":"b.crx"}]}
                """);
        Path channels = updatesDirectory.resolve("channels.json");
        Files.writeString(channels, "{\"channels\":{\"stable\":\"2.0.0\"}}");
        UpdateService service = new UpdateService(updatesDirectory.toString(), "https://updates.example", "");
        service.init();
        Assertions.assertThat(service.resolve("stable").version()).isEqualTo("2.0.0");

        Files.writeString(channels, "{not-json");
        Files.setLastModifiedTime(channels, FileTime.fromMillis(System.currentTimeMillis() + 5_000));
        setLastStatNanos(service, System.nanoTime() - 2_000_000_000L);

        Assertions.assertThat(service.resolve("stable").version()).isEqualTo("2.0.0");
    }

    @Test
    void parseableButMisshapenCatalogEditsKeepThePreviousCatalog() throws Exception {
        Path releases = updatesDirectory.resolve("releases.json");
        Path channels = updatesDirectory.resolve("channels.json");
        String goodReleases = """
                {"releases":[{"version":"2.0.0","crx":"a.crx"},{"version":"2.0.1","crx":"b.crx"}]}
                """;
        Files.writeString(releases, goodReleases);
        Files.writeString(channels, "{\"channels\":{\"stable\":\"2.0.0\"}}");
        UpdateService service = new UpdateService(updatesDirectory.toString(), "https://updates.example", "");
        service.init();
        Assertions.assertThat(service.resolve("stable").version()).isEqualTo("2.0.0");

        long stamp = System.currentTimeMillis();

        for (String badChannels : new String[]{
                "{\"chanels\":{\"stable\":\"2.0.0\"}}",
                "{\"channels\":{\"stable\":2.1}}",
                "{\"channels\":[\"stable\"]}"}) {
            stamp += 5_000;
            rewrite(service, channels, badChannels, stamp);

            Assertions.assertThat(service.catalog().channelPins()).as(badChannels)
                    .containsExactly(Map.entry("stable", "2.0.0"));
            Assertions.assertThat(service.resolve("stable").version()).as(badChannels).isEqualTo("2.0.0");
        }

        for (String badReleases : new String[]{
                "{\"release\":[{\"version\":\"2.0.0\",\"crx\":\"a.crx\"}]}",
                "{\"releases\":{\"version\":\"2.0.0\",\"crx\":\"a.crx\"}}",
                "{\"releases\":[{\"version\":\"2.0.0\"},{\"crx\":\"b.crx\"}]}"}) {
            stamp += 5_000;
            rewrite(service, releases, badReleases, stamp);

            Assertions.assertThat(service.catalog().releases()).as(badReleases)
                    .extracting(Release::version).containsExactly("2.0.1", "2.0.0");
            Assertions.assertThat(service.resolve("stable").version()).as(badReleases).isEqualTo("2.0.0");
        }

        // Well-formed edits still apply, including the documented empty-channels default
        rewrite(service, releases, goodReleases, stamp + 5_000);
        rewrite(service, channels, "{\"channels\":{\"stable\":\"2.0.1\"}}", stamp + 10_000);
        Assertions.assertThat(service.resolve("stable").version()).isEqualTo("2.0.1");

        rewrite(service, channels, "{\"channels\":{}}", stamp + 15_000);
        Assertions.assertThat(service.catalog().channelPins()).containsExactly(Map.entry("stable", "latest"));

        rewrite(service, channels, "{\"channels\":{\"stable\":\"2.0.0\"}}", stamp + 20_000);
        rewrite(service, channels, "{}", stamp + 25_000);
        Assertions.assertThat(service.catalog().channelPins()).containsExactly(Map.entry("stable", "latest"));

        rewrite(service, releases, "{\"releases\":[]}", stamp + 30_000);
        Assertions.assertThat(service.catalog().releases()).isEmpty();

        // An empty document is an empty catalog, not a misshapen one
        rewrite(service, releases, goodReleases, stamp + 35_000);
        rewrite(service, releases, "{}", stamp + 40_000);
        Assertions.assertThat(service.catalog().releases()).isEmpty();
    }

    private static void rewrite(UpdateService service, Path file, String content, long modifiedMillis) throws Exception {
        Files.writeString(file, content);
        Files.setLastModifiedTime(file, FileTime.fromMillis(modifiedMillis));
        setLastStatNanos(service, System.nanoTime() - 2_000_000_000L);
    }

    @Test
    void servesCrxFromNonNormalizedUpdatesDirectory() throws Exception {
        Files.write(updatesDirectory.resolve("package.crx"), new byte[]{1});
        Path nonNormalized = updatesDirectory.resolve("sub").resolve("..");
        UpdateService service = new UpdateService(nonNormalized.toString(), "https://updates.example", "");

        Assertions.assertThat(service.crxPath("package.crx")).isEqualTo(updatesDirectory.resolve("package.crx"));
        Assertions.assertThat(service.crxPath("../package.crx")).isNull();
    }

    @Test
    void keepsPreviousChannelPinsWhenChannelsFileBecomesUnparseable() throws Exception {
        Files.writeString(updatesDirectory.resolve("releases.json"), """
                {"releases":[{"version":"2.0.0","crx":"a.crx"},{"version":"2.0.1","crx":"b.crx"}]}
                """);
        Path channels = updatesDirectory.resolve("channels.json");
        Files.writeString(channels, """
                {"channels":{"stable":"2.0.0","beta":"latest"}}
                """);
        UpdateService service = new UpdateService(updatesDirectory.toString(), "https://updates.example", "");
        service.init();

        Files.writeString(channels, "{truncated");
        Files.setLastModifiedTime(channels, FileTime.fromMillis(System.currentTimeMillis() + 5_000));
        setLastStatNanos(service, System.nanoTime() - 2_000_000_000L);

        Assertions.assertThat(service.resolve("stable").version()).isEqualTo("2.0.0");
        Assertions.assertThat(service.resolve("beta").version()).isEqualTo("2.0.1");
    }

    @Test
    void keepsLastGoodCatalogAndSkipsMalformedCatalogEntries() throws Exception {
        Path releases = updatesDirectory.resolve("releases.json");
        Files.writeString(releases, "{not-json");
        UpdateService unreadable = new UpdateService(updatesDirectory.toString(), "https://updates.example", "");

        unreadable.init();

        Assertions.assertThat(unreadable.catalog().releases()).isEmpty();
        Assertions.assertThat(unreadable.catalog().channelPins()).isEmpty();

        Files.writeString(releases, """
                {"app_id":4,"releases":{"version":"not-an-array"}}
                """);
        Files.writeString(updatesDirectory.resolve("channels.json"), """
                {"channels":{"empty-object":{},"blank-object":{"version":" "}}}
                """);
        UpdateService nonList = new UpdateService(updatesDirectory.toString(), "https://updates.example", "");

        nonList.init();

        // Misshapen files are treated as unreadable, so the (empty) startup catalog is kept
        Assertions.assertThat(nonList.catalog().releases()).isEmpty();
        Assertions.assertThat(nonList.catalog().channelPins()).isEmpty();

        Files.writeString(releases, """
                {"releases":[{"crx":"missing-version.crx"},{"version":"missing-crx"},
                {"version":"blank-crx","crx":" "}]}
                """);
        UpdateService invalidEntries = new UpdateService(updatesDirectory.toString(), "https://updates.example", "");

        invalidEntries.init();

        Assertions.assertThat(invalidEntries.catalog().releases()).isEmpty();
        Assertions.assertThat(invalidEntries.catalog().channelPins()).isEmpty();

        Files.writeString(releases, """
                {"app_id":"document-app","releases":[]}
                """);
        Files.delete(updatesDirectory.resolve("channels.json"));
        UpdateService configured = new UpdateService(updatesDirectory.toString(), "https://updates.example", "configured");
        configured.init();

        Assertions.assertThat(configured.catalog().appId()).isEqualTo("configured");
    }

    @Test
    void concurrentStaleChecksAllowOnlyTheFirstCallerToReload() throws Exception {
        Path releases = updatesDirectory.resolve("releases.json");
        Files.writeString(releases, """
                {"releases":[{"version":"1.0.0","crx":"one.crx"}]}
                """);
        UpdateService service = new UpdateService(updatesDirectory.toString(), "https://updates.example", "");
        service.init();
        Files.writeString(releases, """
                {"releases":[{"version":"2.0.0","crx":"two.crx"}]}
                """);
        Files.setLastModifiedTime(releases, FileTime.fromMillis(System.currentTimeMillis() + 10_000));

        Object reloadLock = privateField(service, "reloadLock");
        AtomicReference<Throwable> failure = new AtomicReference<>();
        Thread first = catalogThread(service, failure);
        Thread second = catalogThread(service, failure);
        UpdateCatalog alreadyReloaded = new UpdateCatalog("", List.of(new Release("2.0.0", "two.crx",
                null, null, null, null, null)), Map.of("stable", UpdateCatalog.LATEST));

        // Both callers read stale metadata before either can enter the double-check lock.
        synchronized (reloadLock) {
            setLastStatNanos(service, System.nanoTime() - 2_000_000_000L);
            first.start();
            awaitBlocked(first);
            setLastStatNanos(service, System.nanoTime() - 2_000_000_000L);
            second.start();
            awaitBlocked(second);

            // Stand in for a reload that finished while both waited: the catalog is current and its
            // stamps match the files, so neither waiting caller may read the files again
            setPrivateField(service, "catalog", alreadyReloaded);
            setPrivateField(service, "releasesModifiedMillis", Files.getLastModifiedTime(releases).toMillis());
        }

        first.join();
        second.join();

        Assertions.assertThat(failure.get()).isNull();
        Assertions.assertThat(service.catalog()).as("no redundant reload replaced the catalog").isSameAs(alreadyReloaded);
    }

    @Test
    void returnsSafeResultsForCatalogFileFailures() throws Exception {
        Path crx = updatesDirectory.resolve("package.crx");
        Files.writeString(crx, "content");
        UpdateService service = new UpdateService(updatesDirectory.toString(), "https://updates.example", "");
        service.init();

        try (MockedStatic<Files> files = Mockito.mockStatic(Files.class, Mockito.CALLS_REAL_METHODS)) {
            files.when(() -> Files.size(crx)).thenThrow(new IOException("unavailable"));
            Assertions.assertThat(service.crxMeta("package.crx")).isNull();
        }
        try (MockedStatic<Files> files = Mockito.mockStatic(Files.class, Mockito.CALLS_REAL_METHODS)) {
            files.when(() -> Files.newInputStream(crx)).thenThrow(new IOException("unavailable"));
            Assertions.assertThat(service.crxMeta("package.crx")).isNull();
        }
    }

    @Test
    void reportsUnavailableDigestAlgorithm() throws Exception {
        Path crx = Files.write(updatesDirectory.resolve("package.crx"), new byte[0]);
        Method sha256 = UpdateService.class.getDeclaredMethod("sha256Hex", Path.class);
        sha256.setAccessible(true);
        try (MockedStatic<MessageDigest> digests = Mockito.mockStatic(MessageDigest.class)) {
            digests.when(() -> MessageDigest.getInstance("SHA-256"))
                    .thenThrow(new NoSuchAlgorithmException("missing"));
            Assertions.assertThatThrownBy(() -> sha256.invoke(null, crx))
                    .isInstanceOf(InvocationTargetException.class)
                    .hasCauseInstanceOf(IllegalStateException.class);
        }
    }

    @Test
    void streamedCrxHashMatchesTheWholeFileDigest() throws Exception {
        // Larger than the read buffer and not a multiple of it, so the hash spans several partial reads
        byte[] content = new byte[200_003];

        for (int i = 0; i < content.length; i++) {
            content[i] = (byte) (i * 31);
        }

        Files.write(updatesDirectory.resolve("package.crx"), content);
        UpdateService service = new UpdateService(updatesDirectory.toString(), "https://updates.example", "");
        String expected = HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(content));

        CRXMeta meta = service.crxMeta("package.crx");

        Assertions.assertThat(meta).isNotNull();
        Assertions.assertThat(meta.sha256()).isEqualTo(expected);
        Assertions.assertThat(meta.size()).isEqualTo(content.length);
    }

    @Test
    void treatsUnreadableModificationTimesAsMissing() throws Exception {
        Path file = updatesDirectory.resolve("catalog.json");
        Files.writeString(file, "{}");

        Method lastModified = UpdateService.class.getDeclaredMethod("lastModified", Path.class);
        lastModified.setAccessible(true);

        Assertions.assertThat((long) lastModified.invoke(null, file)).isPositive();
        Assertions.assertThat((long) lastModified.invoke(null, updatesDirectory.resolve("absent.json"))).isEqualTo(-1L);

        try (MockedStatic<Files> files = Mockito.mockStatic(Files.class, Mockito.CALLS_REAL_METHODS)) {
            files.when(() -> Files.getLastModifiedTime(file))
                    .thenThrow(new IOException("unavailable"));
            Assertions.assertThat((long) lastModified.invoke(null, file)).isEqualTo(-1L);
        }
    }

    private static void setLastStatNanos(UpdateService service, long value) throws Exception {
        var field = UpdateService.class.getDeclaredField("lastStatNanos");
        field.setAccessible(true);
        field.setLong(service, value);
    }

    /**
     * Backdates every cached CRX's last stat past the one-second throttle, so the next lookup re-stats it.
     */
    @SuppressWarnings("unchecked")
    private static void expireCrxStats(UpdateService service) throws Exception {
        Map<String, Object> cache = (Map<String, Object>) privateField(service, "crxMetaCache");

        for (Map.Entry<String, Object> entry : cache.entrySet()) {
            Object cached = entry.getValue();
            var constructor = cached.getClass().getDeclaredConstructors()[0];
            var meta = cached.getClass().getDeclaredMethod("meta");
            constructor.setAccessible(true);
            meta.setAccessible(true);
            entry.setValue(constructor.newInstance(meta.invoke(cached), System.nanoTime() - 2_000_000_000L));
        }
    }

    private static Object privateField(UpdateService service, String name) throws Exception {
        var field = UpdateService.class.getDeclaredField(name);
        field.setAccessible(true);
        return field.get(service);
    }

    private static void setPrivateField(UpdateService service, String name, Object value) throws Exception {
        var field = UpdateService.class.getDeclaredField(name);
        field.setAccessible(true);
        field.set(service, value);
    }

    private static Thread catalogThread(UpdateService service, AtomicReference<Throwable> failure) {
        return new Thread(() -> {
            try {
                service.catalog();
            } catch (Throwable throwable) {
                failure.set(throwable);
            }
        });
    }

    private static void awaitBlocked(Thread thread) throws InterruptedException {
        for (int attempt = 0; attempt < 100 && thread.getState() != Thread.State.BLOCKED; attempt++) {
            Thread.sleep(10);
        }
        Assertions.assertThat(thread.getState()).isEqualTo(Thread.State.BLOCKED);
    }

    @Test
    void relativeUpdatesPathStillServesCrxFiles() throws Exception {
        Path relative = Path.of("build", "tmp", "updates-relative-" + System.nanoTime());
        Files.createDirectories(relative);

        try {
            Path crx = Files.writeString(relative.resolve("package.crx"), "crx");
            UpdateService service = new UpdateService("./" + relative, "https://updates.example", "");

            Assertions.assertThat(service.crxPath("package.crx")).isEqualTo(crx.toAbsolutePath().normalize());
            Assertions.assertThat(service.crxPath("../outside.crx")).isNull();
        } finally {
            Files.deleteIfExists(relative.resolve("package.crx"));
            Files.deleteIfExists(relative);
        }
    }
}
