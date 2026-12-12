/*
 * Copyright (C) 2024-2026 Osprey Project LLC and contributors (https://osprey.ac)
 * SPDX-License-Identifier: GPL-3.0-or-later
 */
package net.foulest.ospreyproxy;

import com.sun.net.httpserver.HttpHandler;
import com.sun.net.httpserver.HttpServer;

import java.io.IOException;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;

/**
 * A loopback HTTP server for tests that exercise real outbound requests (timeouts, races).
 */
public final class TestHttpServer {

    private TestHttpServer() {
    }

    /**
     * Starts a loopback server that sends every request to the given handler.
     *
     * @param handler The handler for every path.
     * @return The started server; stop it with {@code stop(0)}.
     * @throws IOException If the server cannot bind.
     */
    public static HttpServer start(HttpHandler handler) throws IOException {
        HttpServer server = HttpServer.create(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0), 0);
        server.createContext("/", handler);
        server.start();
        return server;
    }

    /**
     * Builds the base URL of a started server.
     *
     * @param server The started server.
     * @return {@code http://127.0.0.1:<port>}.
     */
    public static String url(HttpServer server) {
        return "http://" + server.getAddress().getAddress().getHostAddress() + ":" + server.getAddress().getPort();
    }

    /**
     * Builds a handler that waits, then answers with the given status and body.
     *
     * @param delayMillis How long to wait before answering.
     * @param status The response status.
     * @param body The response body.
     * @return The handler.
     */
    public static HttpHandler respondAfter(long delayMillis, int status, String body) {
        return exchange -> {
            try {
                Thread.sleep(delayMillis);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }

            byte[] bytes = body.getBytes(StandardCharsets.UTF_8);
            exchange.sendResponseHeaders(status, bytes.length == 0 ? -1 : bytes.length);

            try (OutputStream out = exchange.getResponseBody()) {
                out.write(bytes);
            } catch (IOException ignored) {
                // The client may have given up already
            }
        };
    }
}
