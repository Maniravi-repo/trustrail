package com.trustrail.api.security;

import java.util.UUID;

public record IntegrationActor(UUID tenantId, UUID integrationId, String clientId) {
}
