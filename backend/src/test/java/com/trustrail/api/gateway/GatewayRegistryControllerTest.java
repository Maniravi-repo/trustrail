package com.trustrail.api.gateway;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

import java.util.UUID;

import com.trustrail.api.security.TenantActor;
import com.trustrail.api.security.TenantActorResolver;
import com.trustrail.api.security.TenantContext;
import org.junit.jupiter.api.Test;
import org.springframework.http.HttpStatus;
import org.springframework.web.server.ResponseStatusException;

class GatewayRegistryControllerTest {

    @Test
    void rejectsNonHttpsGatewayEndpointUrlsOnRegistration() {
        UUID tenantId = UUID.randomUUID();
        TenantActor actor = new TenantActor(tenantId, UUID.randomUUID(), "admin", "ADMIN");
        TenantActorResolver resolver = new TenantActorResolver(null, null) {
            @Override
            public TenantActor requireActor(UUID requestedTenantId) {
                return actor;
            }
        };
        TenantContext tenantContext = new TenantContext(null) {
            @Override
            public void setTenant(UUID id) { }
        };
        GatewayRegistryController controller = new GatewayRegistryController(resolver, null, null, tenantContext);

        ResponseStatusException httpErr = assertThrows(ResponseStatusException.class, () ->
                controller.register(tenantId, new GatewayRegistryController.RegisterGatewayRequest(
                        "gw-http", "Plain HTTP GW", "http://gateway.example.com")));
        assertEquals(HttpStatus.UNPROCESSABLE_ENTITY, httpErr.getStatusCode());

        ResponseStatusException ftpErr = assertThrows(ResponseStatusException.class, () ->
                controller.register(tenantId, new GatewayRegistryController.RegisterGatewayRequest(
                        "gw-ftp", "FTP GW", "ftp://gateway.example.com")));
        assertEquals(HttpStatus.UNPROCESSABLE_ENTITY, ftpErr.getStatusCode());
    }
}
