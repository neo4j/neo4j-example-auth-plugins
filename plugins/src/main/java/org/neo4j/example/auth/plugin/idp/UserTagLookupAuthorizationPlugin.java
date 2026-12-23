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

import com.neo4j.server.security.enterprise.auth.plugin.spi.AuthorizationInfo;
import com.neo4j.server.security.enterprise.auth.plugin.spi.AuthorizationPlugin;
import java.util.Collection;
import java.util.List;
import java.util.Objects;

/**
 * This example models an authorization plugin that assigns additional user tags fetched from an
 * external identity provider.
 */
public class UserTagLookupAuthorizationPlugin extends AuthorizationPlugin.Adapter {
    public static final String PLUGIN_NAME = "idp-user-tag-lookup";

    @Override
    public String name() {
        return PLUGIN_NAME;
    }

    @Override
    public AuthorizationInfo authorize(Collection<PrincipalAndProvider> principals) {
        return principals.stream()
                .map(PrincipalAndProvider::principal)
                .filter(Objects::nonNull)
                .map(Object::toString)
                .flatMap(principal -> IdpServiceStub.tagsFor(principal).stream())
                .findFirst()
                .map(tags -> AuthorizationInfo.of(List.of(), tags))
                .orElse(null);
    }
}
