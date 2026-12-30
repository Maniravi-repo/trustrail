package com.trustrail.api.security;

import java.util.Map;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.ApplicationArguments;
import org.springframework.boot.ApplicationRunner;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Component;

/**
 * Fail-closed startup guard enforcing PostgreSQL tenant isolation (F-05).
 * When {@code trustrail.production-mode=true}, verifies the active runtime
 * database role is neither a superuser ({@code rolsuper}) nor granted
 * {@code BYPASSRLS} ({@code rolbypassrls}), because either privilege silently
 * bypasses {@code FORCE ROW LEVEL SECURITY} policies.
 */
@Component
public class RuntimeDbRoleGuard implements ApplicationRunner {

    private static final Logger LOGGER = LoggerFactory.getLogger(RuntimeDbRoleGuard.class);

    private final JdbcTemplate jdbcTemplate;
    private final boolean productionMode;

    @Autowired
    public RuntimeDbRoleGuard(
            JdbcTemplate jdbcTemplate,
            @Value("${trustrail.production-mode:false}") boolean productionMode) {
        this.jdbcTemplate = jdbcTemplate;
        this.productionMode = productionMode;
    }

    @Override
    public void run(ApplicationArguments args) {
        verifyRuntimeRole();
    }

    public void verifyRuntimeRole() {
        if (!productionMode) {
            return;
        }
        Map<String, Object> role = jdbcTemplate.queryForMap("""
                SELECT current_user AS role_name, rolsuper, rolbypassrls
                FROM pg_roles
                WHERE rolname = current_user
                """);
        String roleName = String.valueOf(role.get("role_name"));
        boolean isSuper = Boolean.TRUE.equals(role.get("rolsuper"));
        boolean bypassRls = Boolean.TRUE.equals(role.get("rolbypassrls"));
        if (isSuper || bypassRls) {
            throw new IllegalStateException(
                    "Production database role '" + roleName
                            + "' violates tenant RLS isolation (rolsuper=" + isSuper
                            + ", rolbypassrls=" + bypassRls
                            + "). Configure a dedicated NOSUPERUSER NOBYPASSRLS runtime role (F-05).");
        }
        LOGGER.info("Verified PostgreSQL runtime role '{}' is NOSUPERUSER and NOBYPASSRLS", roleName);
    }
}
