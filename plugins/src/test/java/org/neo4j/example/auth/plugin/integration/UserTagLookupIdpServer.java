/**
 * Copyright (c) 2002-2017 "Neo Technology,"
 * Network Engine for Objects in Lund AB [http://neotechnology.com]
 *
 * This file is part of Neo4j.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package org.neo4j.example.auth.plugin.integration;

import static java.nio.charset.StandardCharsets.UTF_8;

import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import java.io.IOException;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.net.URI;
import java.net.URLDecoder;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CopyOnWriteArrayList;

/**
 * Stub identity provider for {@link UserTagLookupAuthorizationPluginIT}: an HTTP server on a loopback port whose
 * {@code /tags} endpoint returns one tag per line for the known subjects {@code alice} and {@code bob},
 * and {@code 404} for any other principal.
 */
public class UserTagLookupIdpServer implements AutoCloseable {
    private static final Map<String, List<String>> TAGS = Map.of(
            "alice", List.of("research-analyst", "eu-banks", "emea"),
            "bob", List.of("us-banks", "americas"));

    private final HttpServer server;
    private final String baseUri;
    private final List<Request> requests = new CopyOnWriteArrayList<>();

    public UserTagLookupIdpServer() throws IOException {
        server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        baseUri = "http://127.0.0.1:" + server.getAddress().getPort();
        server.createContext("/tags", this::handleTags);
        server.start();
    }

    public URI tagsEndpoint() {
        return URI.create(baseUri + "/tags");
    }

    public List<Request> requests() {
        return List.copyOf(requests);
    }

    @Override
    public void close() {
        server.stop(0);
    }

    private void handleTags(HttpExchange exchange) throws IOException {
        requests.add(new Request(
                exchange.getRequestMethod(),
                exchange.getRequestURI().toString(),
                exchange.getRequestHeaders().getFirst("Accept")));

        String principal = parseQuery(exchange.getRequestURI().getRawQuery()).get("principal");
        List<String> tags = principal == null ? null : TAGS.get(principal);
        if (tags == null) {
            respond(exchange, 404);
            return;
        }
        respond(exchange, 200, String.join("\n", tags) + "\n");
    }

    private static Map<String, String> parseQuery(String rawQuery) {
        Map<String, String> parameters = new HashMap<>();
        if (rawQuery == null || rawQuery.isEmpty()) {
            return parameters;
        }
        for (String pair : rawQuery.split("&")) {
            String[] parts = pair.split("=", 2);
            String name = URLDecoder.decode(parts[0], UTF_8);
            String value = parts.length > 1 ? URLDecoder.decode(parts[1], UTF_8) : "";
            parameters.put(name, value);
        }
        return parameters;
    }

    private static void respond(HttpExchange exchange, int status) throws IOException {
        exchange.sendResponseHeaders(status, -1);
        exchange.close();
    }

    private static void respond(HttpExchange exchange, int status, String body) throws IOException {
        byte[] bytes = body.getBytes(UTF_8);
        exchange.getResponseHeaders().set("Content-Type", "text/plain; charset=utf-8");
        exchange.sendResponseHeaders(status, bytes.length);
        try (OutputStream responseBody = exchange.getResponseBody()) {
            responseBody.write(bytes);
        }
    }

    public record Request(String method, String uri, String accept) {}
}
