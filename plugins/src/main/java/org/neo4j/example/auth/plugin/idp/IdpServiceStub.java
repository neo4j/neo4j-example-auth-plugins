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

import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.ConcurrentHashMap;

/** In-memory stand-in representing an external identity provider service that supplies user tags. */
public final class IdpServiceStub {
    private static final Map<String, List<String>> usernameToTags = new ConcurrentHashMap<>();

    private IdpServiceStub() {}

    public static void setTags(String username, List<String> tags) {
        usernameToTags.put(username, List.copyOf(tags));
    }

    public static Optional<List<String>> tagsFor(String username) {
        return Optional.ofNullable(usernameToTags.get(username));
    }

    /** Used to reset the tag mappings during tests. */
    public static void reset() {
        usernameToTags.clear();
    }
}
