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
package org.neo4j.example.auth.plugin.idp;

import static java.nio.charset.StandardCharsets.UTF_8;

import com.neo4j.server.security.enterprise.auth.plugin.api.AuthProviderOperations;
import com.neo4j.server.security.enterprise.auth.plugin.spi.AuthorizationInfo;
import com.neo4j.server.security.enterprise.auth.plugin.spi.AuthorizationPlugin;
import java.io.BufferedReader;
import java.io.IOException;
import java.net.URI;
import java.net.URISyntaxException;
import java.net.URLEncoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.Collection;
import java.util.List;
import java.util.Objects;
import java.util.Optional;
import java.util.Properties;

/**
 * This example models an authorization plugin that assigns additional user tags fetched from an external identity
 * provider over HTTP.
 *
 * <p>The plugin requires two settings to be configured in {@code conf/idp.conf}:
 * <ul>
 *   <li>{@code tags.endpoint}: the endpoint of the external identity provider server that the plugin queries</li>
 *   <li>{@code tags.provider}: the name of the authentication provider whose principal representation the external
 *       identity provider shares</li>
 * </ul>
 *
 * <p>The plugin calls the endpoint as {@code GET <tags.endpoint>?principal=<principal>} and expects a plain-text
 * response body holding the principal's tags, one per line.
 */
public class UserTagLookupAuthorizationPlugin extends AuthorizationPlugin.Adapter {
    public static final String PLUGIN_NAME = "idp-user-tag-lookup";

    public static final String CONFIG_PATH = "conf/idp.conf";
    public static final String TAGS_ENDPOINT_SETTING = "tags.endpoint";
    public static final String TAGS_PROVIDER_SETTING = "tags.provider";
    private static final Duration TIMEOUT = Duration.ofSeconds(5);

    private AuthProviderOperations api;
    private URI tagsEndpoint;
    private String tagsProvider;
    private HttpClient httpClient;

    @Override
    public String name() {
        return PLUGIN_NAME;
    }

    @Override
    public void initialize(AuthProviderOperations authProviderOperations) {
        api = authProviderOperations;

        Path configPath = api.neo4jHome().resolve(CONFIG_PATH);
        Properties properties = new Properties();
        try (BufferedReader reader = Files.newBufferedReader(configPath)) {
            properties.load(reader);
        } catch (IOException e) {
            throw new IllegalStateException("Failed loading properties: " + e.getMessage(), e);
        }

        tagsEndpoint = parseTagsEndpoint(properties);
        tagsProvider = requiredSetting(properties, TAGS_PROVIDER_SETTING);
        httpClient = HttpClient.newBuilder().connectTimeout(TIMEOUT).build();
    }

    @Override
    public void shutdown() {
        if (httpClient != null) {
            httpClient.close();
        }
    }

    @Override
    public AuthorizationInfo authorize(Collection<PrincipalAndProvider> principals) {
        Optional<String> subject = principals.stream()
                .filter(principalAndProvider -> tagsProvider.equals(principalAndProvider.provider()))
                .map(PrincipalAndProvider::principal)
                .filter(Objects::nonNull)
                .map(Object::toString)
                .findFirst();
        return subject.map(this::authorizeSubject).orElse(null);
    }

    private AuthorizationInfo authorizeSubject(String subject) {
        return switch (lookupTags(subject)) {
            case Found found -> AuthorizationInfo.of(List.of(), found.tags());
            case UnknownPrincipal ignored -> AuthorizationInfo.of(List.of(), List.of());
            case Failed failed -> {
                api.log()
                        .warn("User tag lookup for principal '" + subject + "' failed: " + failed.reason()
                                + "; granting no plugin authorization.");
                yield null;
            }
        };
    }

    private TagLookupResult lookupTags(String subject) {
        try {
            URI requestUri = URI.create(tagsEndpoint + "?principal=" + URLEncoder.encode(subject, UTF_8));
            HttpRequest request = HttpRequest.newBuilder(requestUri)
                    .header("Accept", "text/plain")
                    .timeout(TIMEOUT)
                    .GET()
                    .build();
            HttpResponse<String> response = httpClient.send(request, HttpResponse.BodyHandlers.ofString(UTF_8));

            if (response.statusCode() == 404) {
                return new UnknownPrincipal();
            }
            if (response.statusCode() != 200) {
                return new Failed("HTTP status " + response.statusCode());
            }

            List<String> tags = response.body()
                    .lines()
                    .map(String::strip)
                    .filter(tag -> !tag.isEmpty())
                    .distinct()
                    .toList();
            return new Found(tags);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            return new Failed(e.toString());
        } catch (IOException | RuntimeException e) {
            return new Failed(e.toString());
        }
    }

    private URI parseTagsEndpoint(Properties properties) {
        String value = requiredSetting(properties, TAGS_ENDPOINT_SETTING);
        URI endpoint;
        try {
            endpoint = new URI(value);
        } catch (URISyntaxException e) {
            throw new IllegalStateException(
                    "Invalid '" + TAGS_ENDPOINT_SETTING + "' URI '" + value + "': " + e.getMessage(), e);
        }

        String scheme = endpoint.getScheme();
        boolean httpScheme = "http".equalsIgnoreCase(scheme) || "https".equalsIgnoreCase(scheme);
        if (!endpoint.isAbsolute()
                || !httpScheme
                || endpoint.getHost() == null
                || endpoint.getRawQuery() != null
                || endpoint.getRawFragment() != null) {
            throw new IllegalStateException("Setting '" + TAGS_ENDPOINT_SETTING
                    + "' must be an absolute HTTP(S) URI with a host and without query or fragment: " + value);
        }
        return endpoint;
    }

    private static String requiredSetting(Properties properties, String setting) {
        String value = properties.getProperty(setting);
        if (value == null || value.isBlank()) {
            throw new IllegalStateException("Missing required setting '" + setting + "' in " + CONFIG_PATH);
        }
        return value.trim();
    }

    private sealed interface TagLookupResult permits Found, UnknownPrincipal, Failed {}

    private record Found(List<String> tags) implements TagLookupResult {}

    private record UnknownPrincipal() implements TagLookupResult {}

    private record Failed(String reason) implements TagLookupResult {}
}
