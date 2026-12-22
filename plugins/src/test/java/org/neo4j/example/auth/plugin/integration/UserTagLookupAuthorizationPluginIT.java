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
import static org.hamcrest.MatcherAssert.assertThat;
import static org.hamcrest.Matchers.containsInAnyOrder;
import static org.hamcrest.Matchers.equalTo;
import static org.hamcrest.Matchers.hasItems;

import com.neo4j.configuration.SecuritySettings;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.neo4j.configuration.GraphDatabaseSettings;
import org.neo4j.driver.AuthTokens;
import org.neo4j.driver.Config;
import org.neo4j.driver.Driver;
import org.neo4j.driver.GraphDatabase;
import org.neo4j.driver.Logging;
import org.neo4j.driver.Record;
import org.neo4j.driver.Session;
import org.neo4j.driver.SessionConfig;
import org.neo4j.driver.Value;
import org.neo4j.example.auth.plugin.idp.UserTagLookupAuthorizationPlugin;
import org.neo4j.harness.Neo4j;
import org.neo4j.io.layout.Neo4jLayout;
import org.neo4j.test.extension.Inject;
import org.neo4j.test.extension.testdirectory.TestDirectoryExtension;
import org.neo4j.test.utils.TestDirectory;

@TestDirectoryExtension
public class UserTagLookupAuthorizationPluginIT {
    private static final String PLUGIN_PROVIDER = "plugin-" + UserTagLookupAuthorizationPlugin.PLUGIN_NAME;

    private static final String ADMIN_PASSWORD = "neo4jTestAdminPassword";
    private static final String ALICE_PASSWORD = "aliceTestPassword";
    private static final String BOB_PASSWORD = "bobTestPassword01";

    private static final Config config =
            Config.builder().withLogging(Logging.none()).withoutEncryption().build();

    @Inject
    private TestDirectory testDirectory;

    private Neo4j databases;
    private UserTagLookupIdpServer idpServer;

    @BeforeEach
    public void setUp() throws Exception {
        idpServer = new UserTagLookupIdpServer();

        PluginInProcessNeo4jBuilder builder = new PluginInProcessNeo4jBuilder(testDirectory.homePath());
        Neo4jLayout home = Neo4jLayout.of(builder.getRealServerPath());

        // Create directories and write out test config file
        Path configFile = home.homeDirectory().resolve(UserTagLookupAuthorizationPlugin.CONFIG_PATH);
        Files.createDirectories(configFile.getParent());
        Files.write(
                configFile,
                List.of(
                        UserTagLookupAuthorizationPlugin.TAGS_ENDPOINT_SETTING + "=" + idpServer.tagsEndpoint(),
                        UserTagLookupAuthorizationPlugin.TAGS_PROVIDER_SETTING + "=native"),
                UTF_8);

        // Start up server with authentication and ABAC authorization enabled
        databases = builder.withConfig(GraphDatabaseSettings.auth_enabled, true)
                .withConfig(SecuritySettings.authentication_providers, List.of("native"))
                .withConfig(SecuritySettings.authorization_providers, List.of(PLUGIN_PROVIDER, "native"))
                .withConfig(SecuritySettings.abac_authorization_providers, List.of(PLUGIN_PROVIDER))
                .build();

        try (Driver driver = GraphDatabase.driver(databases.boltURI(), AuthTokens.basic("neo4j", "neo4j"), config);
                Session session = driver.session(SessionConfig.forDatabase("system"))) {
            session.run(
                            "ALTER CURRENT USER SET PASSWORD FROM $currentPassword TO $newPassword",
                            Map.of("currentPassword", "neo4j", "newPassword", ADMIN_PASSWORD))
                    .consume();
        }
    }

    @AfterEach
    public void tearDown() {
        if (databases != null) {
            databases.close();
        }
        if (idpServer != null) {
            idpServer.close();
        }
    }

    /**
     * Alice and Bob both authenticate through the native provider and receive tags from the plugin. Only Alice has the
     * {@code research-analyst} tag, so the auth rule grants {@code researchAnalyst} to Alice and not to Bob.
     */
    @Test
    public void authRuleGrantsResearchAnalystOnlyToAlice() {
        try (Driver admin = adminDriver();
                Session system = admin.session(SessionConfig.forDatabase("system"))) {
            execute(
                    system,
                    "CREATE USER alice SET PASSWORD '%s' CHANGE NOT REQUIRED".formatted(ALICE_PASSWORD),
                    "CREATE USER bob SET PASSWORD '%s' CHANGE NOT REQUIRED".formatted(BOB_PASSWORD),
                    "CREATE ROLE researchAnalyst",
                    "GRANT ACCESS ON DATABASE neo4j TO researchAnalyst");

            execute(system, """
                    CYPHER 25 CREATE AUTH RULE researchAnalystRule
                    SET CONDITION 'research-analyst' IN abac.plugin.user_tags()
                    """, "CYPHER 25 GRANT ROLE researchAnalyst TO AUTH RULE researchAnalystRule");
        }

        // Alice's tags satisfy the rule condition, so the rule adds researchAnalyst to her PUBLIC role
        try (Driver alice = driver("alice", ALICE_PASSWORD);
                Session session = alice.session()) {
            Record currentUser = session.run("SHOW CURRENT USER").single();
            assertThat(currentUser.get("user").asString(), equalTo("alice"));
            assertThat(
                    currentUser.get("roles").asList(Value::asString), containsInAnyOrder("PUBLIC", "researchAnalyst"));
        }

        // Bob receives tags too, but none satisfy the rule condition, so he keeps only PUBLIC
        try (Driver bob = driver("bob", BOB_PASSWORD);
                Session session = bob.session()) {
            Record currentUser = session.run("SHOW CURRENT USER").single();
            assertThat(currentUser.get("user").asString(), equalTo("bob"));
            assertThat(currentUser.get("roles").asList(Value::asString), containsInAnyOrder("PUBLIC"));
        }

        // Make sure both users' tags were fetched, so Bob's role check didn't vacuously pass because his lookup failed
        assertThat(
                idpServer.requests(),
                hasItems(
                        new UserTagLookupIdpServer.Request("GET", "/tags?principal=alice", "text/plain"),
                        new UserTagLookupIdpServer.Request("GET", "/tags?principal=bob", "text/plain")));
    }

    /**
     * Alice's tags include {@code eu-banks} and Bob's include {@code us-banks}, so the property rule shows only
     * {@code EU outlook} to Alice and only {@code US outlook} to Bob.
     */
    @Test
    public void propertyRuleShowsOnlyEntitledReportsToEachUser() {
        try (Driver admin = adminDriver();
                Session system = admin.session(SessionConfig.forDatabase("system"));
                Session defaultDb = admin.session()) {
            execute(
                    system,
                    "CREATE USER alice SET PASSWORD '%s' CHANGE NOT REQUIRED".formatted(ALICE_PASSWORD),
                    "CREATE USER bob SET PASSWORD '%s' CHANGE NOT REQUIRED".formatted(BOB_PASSWORD),
                    "CREATE ROLE employee",
                    "GRANT ACCESS ON DATABASE neo4j TO employee",
                    "GRANT ROLE employee TO alice",
                    "GRANT ROLE employee TO bob");

            execute(system, """
                    CYPHER 25 GRANT MATCH {*} ON GRAPH neo4j FOR (n:ResearchReport)
                    WHERE coll.hasAnyOf(n.entitlements, abac.plugin.user_tags())
                    TO employee
                    """);

            execute(defaultDb, """
                    CREATE
                      (:ResearchReport {title: 'EU outlook', entitlements: ['banking', 'eu-banks']}),
                      (:ResearchReport {title: 'US outlook', entitlements: ['banking', 'us-banks']})
                    """);
        }

        // Alice's eu-banks tag matches only the EU outlook node, so she can only see that report
        try (Driver alice = driver("alice", ALICE_PASSWORD);
                Session session = alice.session()) {
            List<String> titles = session.run("MATCH (n:ResearchReport) RETURN n.title AS title ORDER BY title")
                    .list(record -> record.get("title").asString());
            assertThat(titles, equalTo(List.of("EU outlook")));
        }

        // Bob's us-banks tag matches only the US outlook node, so he can only see that report
        try (Driver bob = driver("bob", BOB_PASSWORD);
                Session session = bob.session()) {
            List<String> titles = session.run("MATCH (n:ResearchReport) RETURN n.title AS title ORDER BY title")
                    .list(record -> record.get("title").asString());
            assertThat(titles, equalTo(List.of("US outlook")));
        }
    }

    private static void execute(Session session, String... statements) {
        for (String statement : statements) {
            session.run(statement).consume();
        }
    }

    private Driver adminDriver() {
        return driver("neo4j", ADMIN_PASSWORD);
    }

    private Driver driver(String username, String password) {
        return GraphDatabase.driver(databases.boltURI(), AuthTokens.basic(username, password), config);
    }
}
