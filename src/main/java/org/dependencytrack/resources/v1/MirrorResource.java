/*
 * This file is part of Dependency-Track.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *   http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 *
 * SPDX-License-Identifier: Apache-2.0
 * Copyright (c) OWASP Foundation. All Rights Reserved.
 */
package org.dependencytrack.resources.v1;

import alpine.event.framework.Event;
import alpine.server.auth.PermissionRequired;
import alpine.server.resources.AlpineResource;
import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.Parameter;
import io.swagger.v3.oas.annotations.responses.ApiResponse;
import io.swagger.v3.oas.annotations.responses.ApiResponses;
import io.swagger.v3.oas.annotations.security.SecurityRequirement;
import io.swagger.v3.oas.annotations.security.SecurityRequirements;
import io.swagger.v3.oas.annotations.tags.Tag;
import jakarta.ws.rs.POST;
import jakarta.ws.rs.Path;
import jakarta.ws.rs.PathParam;
import jakarta.ws.rs.Produces;
import jakarta.ws.rs.core.MediaType;
import jakarta.ws.rs.core.Response;
import org.dependencytrack.auth.Permissions;
import org.dependencytrack.event.EpssMirrorEvent;
import org.dependencytrack.event.GitHubAdvisoryMirrorEvent;
import org.dependencytrack.event.NistApiMirrorEvent;
import org.dependencytrack.event.OsvMirrorEvent;

import java.util.Collections;

/**
 * JAX-RS resource for manually triggering vulnerability mirror synchronization.
 */
@Path("/v1/mirror")
@Tag(name = "mirror")
@SecurityRequirements({
        @SecurityRequirement(name = "ApiKeyAuth"),
        @SecurityRequirement(name = "BearerAuth")
})
public class MirrorResource extends AlpineResource {

    @POST
    @Path("/{source}")
    @Produces(MediaType.APPLICATION_JSON)
    @Operation(
            summary = "Triggers a manual mirror synchronization for the specified vulnerability source",
            description = "<p>Supported sources: <code>nvd</code>, <code>osv</code>, <code>github</code>, <code>epss</code></p>" +
                    "<p>Requires permission <strong>SYSTEM_CONFIGURATION</strong></p>"
    )
    @ApiResponses(value = {
            @ApiResponse(responseCode = "200", description = "Mirror sync triggered successfully"),
            @ApiResponse(responseCode = "400", description = "Unknown vulnerability source"),
            @ApiResponse(responseCode = "401", description = "Unauthorized"),
            @ApiResponse(responseCode = "403", description = "Access denied")
    })
    @PermissionRequired(Permissions.Constants.SYSTEM_CONFIGURATION)
    public Response triggerMirror(
            @Parameter(description = "The vulnerability source to mirror (nvd, osv, github, epss)", required = true)
            @PathParam("source") String source) {

        switch (source.toLowerCase()) {
            case "nvd": {
                final NistApiMirrorEvent event = new NistApiMirrorEvent();
                Event.dispatch(event);
                return Response.ok(Collections.singletonMap("token", event.getChainIdentifier().toString())).build();
            }
            case "osv": {
                final OsvMirrorEvent event = new OsvMirrorEvent();
                Event.dispatch(event);
                return Response.ok(Collections.singletonMap("token", event.getChainIdentifier().toString())).build();
            }
            case "github": {
                final GitHubAdvisoryMirrorEvent event = new GitHubAdvisoryMirrorEvent();
                Event.dispatch(event);
                return Response.ok(Collections.singletonMap("token", event.getChainIdentifier().toString())).build();
            }
            case "epss": {
                final EpssMirrorEvent event = new EpssMirrorEvent();
                Event.dispatch(event);
                return Response.ok(Collections.singletonMap("token", event.getChainIdentifier().toString())).build();
            }
            default:
                return Response.status(Response.Status.BAD_REQUEST)
                        .entity("Unknown vulnerability source: " + source + ". Supported: nvd, osv, github, epss")
                        .build();
        }
    }
}
