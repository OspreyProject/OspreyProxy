/*
 * Copyright (C) 2024-2026 Osprey Project LLC and contributors (https://osprey.ac)
 * SPDX-License-Identifier: GPL-3.0-or-later
 */
package net.foulest.ospreyproxy.store;

import com.zaxxer.hikari.HikariDataSource;
import org.assertj.core.api.Assertions;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.mockito.Mockito;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.core.RowMapper;

import java.lang.reflect.Method;
import java.sql.ResultSet;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;

import static org.mockito.ArgumentMatchers.*;

class ScanStoreTest {

    private static final ScanRecord RECORD = new ScanRecord(
            "https://example.com/path", "example.com", "example.com", "malicious",
            Map.of("provider", List.of("malicious")), 1, 1, 10, 20, 1, true, null);

    @Test
    void initializesSchemaAndUsesRetentionConfigurationBranches() {
        JdbcTemplate jdbc = Mockito.mock(JdbcTemplate.class);

        new ScanStore(jdbc, 0, 4).init();
        new ScanStore(jdbc, -1, 4).pruneScheduled();
        new ScanStore(jdbc, 1, 4).pruneScheduled();

        Mockito.verify(jdbc, Mockito.times(3)).execute(anyString());
        Mockito.verify(jdbc).update(anyString(), anyLong(), eq(4));
    }

    @Test
    void initRetiresPathLevelRecordsAndAZeroPruneLimitDeletesNothing() {
        JdbcTemplate jdbc = Mockito.mock(JdbcTemplate.class);
        Mockito.when(jdbc.update(Mockito.startsWith("UPDATE scan_result SET indexable = 0"))).thenReturn(2);

        new ScanStore(jdbc, 0, 4).init();
        Mockito.verify(jdbc).update(Mockito.startsWith("UPDATE scan_result SET indexable = 0"));

        JdbcTemplate pruned = Mockito.mock(JdbcTemplate.class);
        new ScanStore(pruned, 1, 0).pruneScheduled();
        Mockito.verify(pruned, Mockito.never()).update(anyString(), anyLong(), Mockito.anyInt());
    }

    @Test
    void scheduledPruningLogsWhenItDeletesRecords() {
        JdbcTemplate jdbc = Mockito.mock(JdbcTemplate.class);
        Mockito.when(jdbc.update(anyString(), anyLong(), eq(4))).thenReturn(1);

        new ScanStore(jdbc, 1, 4).pruneScheduled();

        Mockito.verify(jdbc).update(anyString(), anyLong(), eq(4));
    }

    @Test
    void scheduledPruningDrainsABacklogLargerThanOneBatch() {
        JdbcTemplate jdbc = Mockito.mock(JdbcTemplate.class);
        Mockito.when(jdbc.update(anyString(), anyLong(), eq(4))).thenReturn(4, 4, 1);

        new ScanStore(jdbc, 1, 4).pruneScheduled();

        Mockito.verify(jdbc, Mockito.times(3)).update(anyString(), anyLong(), eq(4));
    }

    @Test
    void scheduledPruningStopsAfterThePassCap() {
        JdbcTemplate jdbc = Mockito.mock(JdbcTemplate.class);
        Mockito.when(jdbc.update(anyString(), anyLong(), eq(4))).thenReturn(4);

        new ScanStore(jdbc, 1, 4).pruneScheduled();

        Mockito.verify(jdbc, Mockito.times(200)).update(anyString(), anyLong(), eq(4));
    }

    @Test
    void getReturnsNullForNoRowsAndDatabaseFailure() {
        JdbcTemplate jdbc = Mockito.mock(JdbcTemplate.class);
        ScanStore store = new ScanStore(jdbc, 1, 2);

        Mockito.when(jdbc.query(anyString(), any(RowMapper.class), eq("url"))).thenReturn(List.of());
        Assertions.assertThat(store.get("url")).isNull();
        Mockito.when(jdbc.query(anyString(), any(RowMapper.class), eq("broken"))).thenThrow(new RuntimeException("db"));
        Assertions.assertThat(store.get("broken")).isNull();
    }

    @Test
    void getMapsStoredRecordIncludingNullAndMalformedResults() throws Exception {
        JdbcTemplate jdbc = Mockito.mock(JdbcTemplate.class);
        ScanStore store = new ScanStore(jdbc, 1, 2);
        ArgumentCaptor<RowMapper<ScanRecord>> mapper = ArgumentCaptor.forClass(RowMapper.class);
        Mockito.when(jdbc.query(anyString(), mapper.capture(), eq("url"))).thenAnswer(invocation -> {
            ResultSet resultSet = Mockito.mock(ResultSet.class);
            Mockito.when(resultSet.getString("results_json")).thenReturn("{not-json");
            Mockito.when(resultSet.getLong("published_at")).thenReturn(0L);
            Mockito.when(resultSet.wasNull()).thenReturn(true);
            Mockito.when(resultSet.getString(anyString())).thenReturn("value");
            Mockito.when(resultSet.getInt(anyString())).thenReturn(1);
            return List.of(mapper.getValue().mapRow(resultSet, 0));
        });

        ScanRecord mapped = store.get("url");

        Assertions.assertThat(mapped.results()).isEmpty();
        Assertions.assertThat(mapped.publishedAt()).isNull();
    }

    @Test
    void getMapsPublishedRecordAndUpsertsNonIndexableRecords() throws Exception {
        JdbcTemplate jdbc = Mockito.mock(JdbcTemplate.class);
        ScanStore store = new ScanStore(jdbc, 1, 2);
        ArgumentCaptor<RowMapper<ScanRecord>> mapper = ArgumentCaptor.forClass(RowMapper.class);
        Mockito.when(jdbc.query(anyString(), mapper.capture(), eq("published"))).thenAnswer(invocation -> {
            ResultSet resultSet = Mockito.mock(ResultSet.class);
            Mockito.when(resultSet.getLong("published_at")).thenReturn(25L);
            Mockito.when(resultSet.wasNull()).thenReturn(false);
            Mockito.when(resultSet.getString(anyString())).thenReturn("value");
            Mockito.when(resultSet.getString("results_json")).thenReturn("{\"provider\":[\"allowed\"]}");
            Mockito.when(resultSet.getInt(anyString())).thenReturn(1);
            return List.of(mapper.getValue().mapRow(resultSet, 0));
        });

        ScanRecord mapped = store.get("published");
        ScanRecord nonIndexable = new ScanRecord(
                RECORD.canonicalUrl(), RECORD.host(), RECORD.bareHost(), RECORD.primaryResult(),
                RECORD.results(), RECORD.flaggedCount(), RECORD.totalCount(), RECORD.firstScannedAt(),
                RECORD.lastScannedAt(), RECORD.scanCount(), false, RECORD.publishedAt());
        store.upsert(nonIndexable);

        Assertions.assertThat(mapped.publishedAt()).isEqualTo(25);
        Assertions.assertThat(mapped.results()).containsEntry("provider", List.of("allowed"));
        Mockito.verify(jdbc).update(anyString(), any(Object[].class));
    }

    @Test
    void getMapsMissingAndBlankStoredResultsToEmptyMaps() {
        for (String json : new String[]{null, ""}) {
            JdbcTemplate jdbc = Mockito.mock(JdbcTemplate.class);
            ScanStore store = new ScanStore(jdbc, 1, 2);
            ArgumentCaptor<RowMapper<ScanRecord>> mapper = ArgumentCaptor.forClass(RowMapper.class);
            Mockito.when(jdbc.query(anyString(), mapper.capture(), eq("url"))).thenAnswer(invocation -> {
                ResultSet resultSet = Mockito.mock(ResultSet.class);
                Mockito.when(resultSet.getString(anyString())).thenReturn("value");
                Mockito.when(resultSet.getString("results_json")).thenReturn(json);
                Mockito.when(resultSet.getInt(anyString())).thenReturn(1);
                Mockito.when(resultSet.getInt("indexable")).thenReturn(0);
                return List.of(mapper.getValue().mapRow(resultSet, 0));
            });

            ScanRecord record = store.get("url");
            Assertions.assertThat(record.results()).isEmpty();
            Assertions.assertThat(record.indexable()).isFalse();
        }
    }

    @Test
    void upsertAndQueriesUseJdbcAndFailSoftly() {
        JdbcTemplate jdbc = Mockito.mock(JdbcTemplate.class);
        ScanStore store = new ScanStore(jdbc, 1, 2);

        store.upsert(RECORD);
        Mockito.verify(jdbc).update(anyString(), any(Object[].class));

        Mockito.when(jdbc.query(anyString(), any(RowMapper.class), eq(5))).thenReturn(List.of(RECORD));
        Assertions.assertThat(store.findUnpublished(5)).containsExactly(RECORD);

        Mockito.when(jdbc.query(anyString(), any(RowMapper.class), eq("example.com"), eq(5))).thenReturn(List.of(RECORD));
        Assertions.assertThat(store.findUnpublishedForHost("example.com", 5)).containsExactly(RECORD);

        Mockito.when(jdbc.query(anyString(), any(RowMapper.class), eq(10L), eq(5))).thenReturn(List.of(RECORD));
        Assertions.assertThat(store.findIndexableSince(10, 5)).containsExactly(RECORD);

        Mockito.when(jdbc.update(anyString(), eq(10L), eq(2))).thenReturn(3);
        Assertions.assertThat(store.pruneStale(10, 2)).isEqualTo(3);

        Mockito.doThrow(new RuntimeException("db")).when(jdbc).batchUpdate(anyString(), anyList());
        store.markPublished(List.of(RECORD), 20);
        store.markPublished(List.of(), 20);
        Mockito.verify(jdbc, Mockito.times(1)).batchUpdate(anyString(), anyList());
    }

    @Test
    void queryAndUpdateFailuresReturnSafeDefaults() {
        JdbcTemplate jdbc = Mockito.mock(JdbcTemplate.class);
        ScanStore store = new ScanStore(jdbc, 1, 2);
        Mockito.when(jdbc.query(anyString(), any(RowMapper.class), anyInt())).thenThrow(new RuntimeException("db"));
        Mockito.when(jdbc.query(anyString(), any(RowMapper.class), anyLong(), anyInt())).thenThrow(new RuntimeException("db"));
        Mockito.when(jdbc.query(anyString(), any(RowMapper.class), anyString(), anyInt())).thenThrow(new RuntimeException("db"));
        Mockito.when(jdbc.update(anyString(), anyLong(), anyInt())).thenThrow(new RuntimeException("db"));
        Mockito.doThrow(new RuntimeException("db")).when(jdbc).update(anyString(), any(Object[].class));

        Assertions.assertThat(store.findUnpublished(1)).isEmpty();
        Assertions.assertThat(store.findUnpublishedForHost("example.com", 1)).isEmpty();
        Assertions.assertThat(store.findIndexableSince(1, 1)).isEmpty();
        Assertions.assertThat(store.pruneStale(1, 1)).isZero();
        Assertions.assertThatCode(() -> store.upsert(RECORD)).doesNotThrowAnyException();
    }

    @Test
    void failsSoftlyWhenPublicationOrSerializationFails() throws Exception {
        JdbcTemplate jdbc = Mockito.mock(JdbcTemplate.class);
        Mockito.doThrow(new IllegalStateException("offline")).when(jdbc).batchUpdate(anyString(), anyList());
        new ScanStore(jdbc, 1, 1).markPublished(List.of(RECORD), 1);

        Method write = ScanStore.class.getDeclaredMethod("writeResults", Map.class);
        write.setAccessible(true);
        Map<String, List<String>> cyclic = new HashMap<>();
        cyclic.put("self", (List) List.of(cyclic));
        Assertions.assertThat(write.invoke(null, cyclic)).isEqualTo("{}");
    }

    @Test
    void marksPublishedRowsInOneBatchAndSkipsEmptyBatches() {
        JdbcTemplate jdbc = Mockito.mock(JdbcTemplate.class);
        ScanStore store = new ScanStore(jdbc, 1, 1);

        store.markPublished(List.of(), 5L);
        Mockito.verify(jdbc, Mockito.never()).batchUpdate(anyString(), anyList());

        ScanRecord first = new ScanRecord("https://a.example", "a.example", "a.example", "malicious",
                Map.of(), 1, 1, 1, 30, 1, true, null);
        ScanRecord second = new ScanRecord("https://b.example", "b.example", "b.example", "malicious",
                Map.of(), 1, 1, 1, 40, 1, true, null);
        store.markPublished(List.of(first, second), 7L);

        // Each row is matched on the scan time it was read with, so a rescan since then stays unpublished
        ArgumentCaptor<List<Object[]>> batch = ArgumentCaptor.forClass(List.class);
        Mockito.verify(jdbc).batchUpdate(
                eq("UPDATE scan_result SET published_at = ? "
                        + "WHERE canonical_url = ? AND last_scanned_at = ? AND published_at IS NULL"),
                batch.capture());
        Assertions.assertThat(batch.getValue()).hasSize(2);
        Assertions.assertThat(batch.getValue().getFirst()).containsExactly(7L, "https://a.example", 30L);
        Assertions.assertThat(batch.getValue().get(1)).containsExactly(7L, "https://b.example", 40L);
    }

    // The tests below run the store's SQL against a real in-memory SQLite database, through the same
    // single-connection pool StoreConfig builds, since the fail-soft catches would hide a broken statement

    @Test
    void sqliteUpsertCountsRescansKeepsFirstScanAndClearsPublishTimeOnlyForIndexableRescans() {
        try (HikariDataSource dataSource = sqlite()) {
            ScanStore store = new ScanStore(new JdbcTemplate(dataSource), 1, 10);
            store.init();

            store.upsert(sqliteRecord("https://a.example", "a.example", 100, true));
            store.markPublished(List.of(Objects.requireNonNull(store.get("https://a.example"))), 300L);

            store.upsert(new ScanRecord("https://a.example", "a.example", "a.example", "safe",
                    Map.of("p", List.of("safe")), 0, 2, 999, 400, 1, false, null));
            ScanRecord rescanned = Objects.requireNonNull(store.get("https://a.example"));

            Assertions.assertThat(rescanned.primaryResult()).isEqualTo("safe");
            Assertions.assertThat(rescanned.results()).containsExactly(Map.entry("p", List.of("safe")));
            Assertions.assertThat(rescanned.flaggedCount()).isZero();
            Assertions.assertThat(rescanned.totalCount()).isEqualTo(2);
            Assertions.assertThat(rescanned.firstScannedAt()).isEqualTo(100);
            Assertions.assertThat(rescanned.lastScannedAt()).isEqualTo(400);
            Assertions.assertThat(rescanned.scanCount()).isEqualTo(2);
            Assertions.assertThat(rescanned.indexable()).isFalse();
            Assertions.assertThat(rescanned.publishedAt()).isEqualTo(300L);

            store.upsert(sqliteRecord("https://a.example", "a.example", 500, true));
            ScanRecord republished = Objects.requireNonNull(store.get("https://a.example"));

            Assertions.assertThat(republished.scanCount()).isEqualTo(3);
            Assertions.assertThat(republished.indexable()).isTrue();
            Assertions.assertThat(republished.publishedAt()).isNull();
            Assertions.assertThat(store.get("https://missing.example")).isNull();
        }
    }

    @Test
    void sqliteQueriesFilterOnIndexableAndPublishTimeAndMarkOnlyUnchangedRows() {
        try (HikariDataSource dataSource = sqlite()) {
            ScanStore store = new ScanStore(new JdbcTemplate(dataSource), 1, 10);
            store.init();
            store.upsert(sqliteRecord("https://a.example", "a.example", 10, true));
            store.upsert(sqliteRecord("https://b.example", "b.example", 20, true));
            store.upsert(sqliteRecord("https://c.example", "c.example", 30, false));
            store.upsert(sqliteRecord("https://d.example", "d.example", 40, true));
            store.markPublished(List.of(Objects.requireNonNull(store.get("https://d.example"))), 50L);

            Assertions.assertThat(store.findUnpublished(10)).extracting(ScanRecord::canonicalUrl)
                    .containsExactly("https://a.example", "https://b.example");
            Assertions.assertThat(store.findUnpublished(1)).extracting(ScanRecord::canonicalUrl)
                    .containsExactly("https://a.example");
            Assertions.assertThat(store.findUnpublishedForHost("b.example", 10)).extracting(ScanRecord::canonicalUrl)
                    .containsExactly("https://b.example");
            Assertions.assertThat(store.findUnpublishedForHost("d.example", 10)).isEmpty();
            Assertions.assertThat(store.findIndexableSince(20, 10)).extracting(ScanRecord::canonicalUrl)
                    .containsExactly("https://d.example", "https://b.example");

            // b is rescanned after the publisher read it, so marking the stale read must leave it unpublished
            ScanRecord staleRead = Objects.requireNonNull(store.get("https://b.example"));
            store.upsert(sqliteRecord("https://b.example", "b.example", 25, true));
            store.markPublished(List.of(staleRead), 60L);

            Assertions.assertThat(Objects.requireNonNull(store.get("https://b.example")).publishedAt()).isNull();
        }
    }

    @Test
    void sqlitePruneDeletesOnlyOldNonIndexableRecordsOldestFirstWithinTheLimit() {
        try (HikariDataSource dataSource = sqlite()) {
            ScanStore store = new ScanStore(new JdbcTemplate(dataSource), 1, 10);
            store.init();
            store.upsert(sqliteRecord("https://old1.example", "old1.example", 1, false));
            store.upsert(sqliteRecord("https://old2.example", "old2.example", 2, false));
            store.upsert(sqliteRecord("https://recent.example", "recent.example", 100, false));
            store.upsert(sqliteRecord("https://kept.example", "kept.example", 0, true));

            Assertions.assertThat(store.pruneStale(50, 1)).isEqualTo(1);
            Assertions.assertThat(store.get("https://old1.example")).isNull();
            Assertions.assertThat(store.get("https://old2.example")).isNotNull();

            Assertions.assertThat(store.pruneStale(50, 10)).isEqualTo(1);
            Assertions.assertThat(store.get("https://old2.example")).isNull();
            Assertions.assertThat(store.get("https://recent.example")).isNotNull();
            Assertions.assertThat(store.get("https://kept.example")).isNotNull();
        }
    }

    @Test
    void sqliteInitRetiresIndexablePathRecordsButKeepsHostRoots() {
        try (HikariDataSource dataSource = sqlite()) {
            JdbcTemplate jdbc = new JdbcTemplate(dataSource);
            ScanStore store = new ScanStore(jdbc, 1, 10);
            store.init();
            store.upsert(sqliteRecord("https://a.example", "a.example", 10, true));
            store.upsert(sqliteRecord("https://a.example/login", "a.example", 20, true));
            store.markPublished(store.findUnpublished(10), 5L);

            // Restarting runs the migration again against the existing table
            new ScanStore(jdbc, 1, 10).init();

            ScanRecord root = Objects.requireNonNull(store.get("https://a.example"));
            ScanRecord path = Objects.requireNonNull(store.get("https://a.example/login"));
            Assertions.assertThat(root.indexable()).isTrue();
            Assertions.assertThat(root.publishedAt()).isEqualTo(5L);
            Assertions.assertThat(path.indexable()).isFalse();
            Assertions.assertThat(path.publishedAt()).isNull();
        }
    }

    private static HikariDataSource sqlite() {
        return (HikariDataSource) new StoreConfig().scanDataSource(":memory:", 1000);
    }

    private static ScanRecord sqliteRecord(String url, String host, long scannedAt, boolean indexable) {
        return new ScanRecord(url, host, host, "malicious", Map.of("provider", List.of("malicious")),
                1, 1, scannedAt, scannedAt, 1, indexable, null);
    }
}
