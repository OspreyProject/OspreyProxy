/*
 * Copyright (C) 2024-2026 Osprey Project LLC and contributors (https://osprey.ac)
 * SPDX-License-Identifier: GPL-3.0-or-later
 */
package net.foulest.ospreyproxy.services;

import com.sun.net.httpserver.HttpServer;
import com.zaxxer.hikari.HikariDataSource;
import net.foulest.ospreyproxy.TestHttpServer;
import net.foulest.ospreyproxy.store.ScanRecord;
import net.foulest.ospreyproxy.store.ScanStore;
import net.foulest.ospreyproxy.store.StoreConfig;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.mockito.Mockito;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.test.util.ReflectionTestUtils;

import java.io.IOException;
import java.lang.reflect.Field;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CopyOnWriteArrayList;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.*;

class IndexingServiceTest {

    private static final ScanRecord RECORD = new ScanRecord(
            "https://example.com/path", "example.com", "example.com", "malicious",
            Map.of(), 1, 1, 1, 1, 1, true, null);

    @AfterEach
    void clearInterruptedStatus() {
        Thread.interrupted();
    }

    @Test
    void configuredTimeoutBoundsTheWholeSubmission() throws Exception {
        ScanStore store = Mockito.mock(ScanStore.class);
        Mockito.when(store.findUnpublished(10)).thenReturn(List.of(RECORD));
        // The endpoint answers 200, but only after the configured one-second timeout has passed
        HttpServer server = TestHttpServer.start(TestHttpServer.respondAfter(2500, 200, ""));

        try {
            new IndexingService(store, "key", "", TestHttpServer.url(server), "", 10, 1).publish();
        } finally {
            server.stop(0);
        }

        Mockito.verify(store, Mockito.never()).markPublished(anyList(), anyLong());
    }

    @Test
    void rescanDuringSubmissionKeepsTheRecordQueuedForReannouncement() throws Exception {
        try (HikariDataSource dataSource = (HikariDataSource) new StoreConfig().scanDataSource(":memory:", 1000)) {
            ScanStore store = new ScanStore(new JdbcTemplate(dataSource), 0, 10);
            store.init();
            store.upsert(rootRecord("rescanned.example", 1000));

            // The rescan lands while IndexNow is handling the batch that still holds the older verdict
            HttpServer server = TestHttpServer.start(exchange -> {
                store.upsert(rootRecord("rescanned.example", 2000));
                TestHttpServer.respondAfter(0, 200, "").handle(exchange);
            });

            try {
                new IndexingService(store, "key", "", TestHttpServer.url(server), "", 10, 5).publish();
            } finally {
                server.stop(0);
            }

            ScanRecord stored = store.get("https://rescanned.example");
            assertThat(stored).isNotNull();
            assertThat(stored.lastScannedAt()).isEqualTo(2000);
            assertThat(stored.publishedAt()).isNull();
        }
    }

    @Test
    void testingModeSubmitsTheTestHostEvenBehindAFullBatchOfOtherHosts() throws Exception {
        try (HikariDataSource dataSource = (HikariDataSource) new StoreConfig().scanDataSource(":memory:", 1000)) {
            ScanStore store = new ScanStore(new JdbcTemplate(dataSource), 0, 10);
            store.init();
            store.upsert(rootRecord("older-one.example", 1));
            store.upsert(rootRecord("older-two.example", 2));
            store.upsert(rootRecord("target.example", 3));

            List<String> bodies = new CopyOnWriteArrayList<>();
            HttpServer server = TestHttpServer.start(exchange -> {
                bodies.add(new String(exchange.getRequestBody().readAllBytes(), StandardCharsets.UTF_8));
                TestHttpServer.respondAfter(0, 200, "").handle(exchange);
            });

            try {
                // A batch limit of two is filled by older records for other hosts
                new IndexingService(store, "key", "", TestHttpServer.url(server), "TARGET.example", 2, 5).publish();
            } finally {
                server.stop(0);
            }

            assertThat(bodies).singleElement().asString()
                    .contains("https://osprey.ac/check/target.example/")
                    .doesNotContain("older-one.example", "older-two.example");
            assertThat(store.get("https://target.example").publishedAt()).isNotNull();
            assertThat(store.get("https://older-one.example").publishedAt()).isNull();
        }
    }

    private static ScanRecord rootRecord(String host, long scannedAt) {
        return new ScanRecord("https://" + host, host, host, "malicious", Map.of("provider", List.of("malicious")),
                1, 1, scannedAt, scannedAt, 1, true, null);
    }

    @Test
    void skipsWhenKeyIsBlankOrNoRecordsArePending() {
        ScanStore store = Mockito.mock(ScanStore.class);
        new IndexingService(store, "", "", "https://index.invalid", "", 10, 1).publish();
        Mockito.verifyNoInteractions(store);

        Mockito.when(store.findUnpublished(10)).thenReturn(List.of());
        new IndexingService(store, "key", "", "https://index.invalid", "", 10, 1).publish();
        Mockito.verify(store).findUnpublished(10);
        Mockito.verify(store, Mockito.never()).markPublished(anyList(), anyLong());
    }

    @Test
    void testingHostOnlyAsksTheStoreForThatHost() {
        ScanStore store = Mockito.mock(ScanStore.class);
        Mockito.when(store.findUnpublishedForHost("other.example", 10)).thenReturn(List.of());

        new IndexingService(store, "key", "", "https://index.invalid", " Other.Example ", 10, 1).publish();

        Mockito.verify(store).findUnpublishedForHost("other.example", 10);
        Mockito.verify(store, Mockito.never()).findUnpublished(anyInt());
        Mockito.verify(store, Mockito.never()).markPublished(anyList(), anyLong());
    }

    @Test
    void acceptedSubmissionMarksExactlySubmittedRecords() throws Exception {
        ScanStore store = Mockito.mock(ScanStore.class);
        Mockito.when(store.findUnpublishedForHost("example.com", 10)).thenReturn(List.of(RECORD));
        IndexingService service = new IndexingService(store, "key", "", "https://index.invalid", "EXAMPLE.COM", 10, 1);
        HttpClient client = mockClientWithStatus(200);
        setClient(service, client);

        service.publish();

        ArgumentCaptor<List<ScanRecord>> records = ArgumentCaptor.forClass(List.class);
        Mockito.verify(store).markPublished(records.capture(), anyLong());
        assertThat(records.getValue()).containsExactly(RECORD);
        ArgumentCaptor<HttpRequest> request = ArgumentCaptor.forClass(HttpRequest.class);
        Mockito.verify(client).send(request.capture(), any(HttpResponse.BodyHandler.class));
        assertThat(request.getValue().uri()).hasToString("https://index.invalid");
        assertThat(request.getValue().headers().firstValue("Content-Type")).contains("application/json; charset=utf-8");
    }

    @Test
    void queuedSubmissionIsAcceptedButErrorAndInterruptedRequestsAreNot() throws Exception {
        ScanStore queuedStore = Mockito.mock(ScanStore.class);
        Mockito.when(queuedStore.findUnpublished(10)).thenReturn(List.of(RECORD));
        IndexingService queued = new IndexingService(queuedStore, "key", "https://key.example/key.txt",
                "https://index.invalid", "", 10, 1);
        setClient(queued, mockClientWithStatus(202));
        queued.publish();
        Mockito.verify(queuedStore).markPublished(anyList(), anyLong());

        ScanStore rejectedStore = Mockito.mock(ScanStore.class);
        Mockito.when(rejectedStore.findUnpublished(10)).thenReturn(List.of(RECORD));
        IndexingService rejected = new IndexingService(rejectedStore, "key", "", "https://index.invalid", "", 10, 1);
        setClient(rejected, mockClientWithStatus(500));
        rejected.publish();
        Mockito.verify(rejectedStore, Mockito.never()).markPublished(anyList(), anyLong());

        ScanStore interruptedStore = Mockito.mock(ScanStore.class);
        Mockito.when(interruptedStore.findUnpublished(10)).thenReturn(List.of(RECORD));
        IndexingService interrupted = new IndexingService(interruptedStore, "key", "", "https://index.invalid", "", 10, 1);
        HttpClient interruptedClient = Mockito.mock(HttpClient.class);
        Mockito.when(interruptedClient.send(any(HttpRequest.class), any(HttpResponse.BodyHandler.class)))
                .thenThrow(new InterruptedException("stop"));
        setClient(interrupted, interruptedClient);
        interrupted.publish();
        Mockito.verify(interruptedStore, Mockito.never()).markPublished(anyList(), anyLong());
        assertThat(Thread.currentThread().isInterrupted()).isTrue();
    }

    @Test
    void preservesRecordsWhenSubmittingToIndexNowFails() throws Exception {
        ScanStore store = Mockito.mock(ScanStore.class);
        ScanRecord record = new ScanRecord("https://example.com", "example.com", "example.com",
                "malicious", Map.of(), 1, 1, 1, 1, 1, true, null);
        Mockito.when(store.findUnpublished(10)).thenReturn(List.of(record));
        IndexingService service = new IndexingService(store, "key", "", "https://index.example", "", 10, 1);
        HttpClient client = Mockito.mock(HttpClient.class);
        Mockito.when(client.send(any(HttpRequest.class), any(HttpResponse.BodyHandler.class)))
                .thenThrow(new IOException("offline"));
        ReflectionTestUtils.setField(service, "client", client);

        service.publish();

        Mockito.verify(store, Mockito.never()).markPublished(anyList(), anyLong());
    }

    @SuppressWarnings("unchecked")
    private static HttpClient mockClientWithStatus(int status) throws Exception {
        HttpClient client = Mockito.mock(HttpClient.class);
        HttpResponse<Void> response = Mockito.mock(HttpResponse.class);
        Mockito.when(response.statusCode()).thenReturn(status);
        Mockito.when(client.send(any(HttpRequest.class), any(HttpResponse.BodyHandler.class))).thenReturn(response);
        return client;
    }

    private static void setClient(IndexingService service, HttpClient client) throws Exception {
        Field field = IndexingService.class.getDeclaredField("client");
        field.setAccessible(true);
        field.set(service, client);
    }
}
