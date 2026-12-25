package com.trustrail.gateway;

import java.io.IOException;
import java.math.BigDecimal;
import java.nio.channels.FileChannel;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.nio.file.StandardOpenOption;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.Collection;
import java.util.HashMap;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.ConcurrentHashMap;

import com.fasterxml.jackson.core.type.TypeReference;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.SerializationFeature;
import com.fasterxml.jackson.datatype.jsr310.JavaTimeModule;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.stereotype.Component;

/**
 * Single-writer durable one-time execution ledger with epoch floors and
 * atomic daily-ceiling reservation. Swap this file-backed implementation for
 * JdbcExecutionLedger (trustrail.gateway.ledger-mode=postgres) in multi-node HA.
 */
@Component
@ConditionalOnProperty(name = "trustrail.gateway.ledger-mode", havingValue = "file", matchIfMissing = true)
public class DurableExecutionLedger implements ExecutionLedger {

    private final Path ledgerPath;
    private final ObjectMapper objectMapper;
    private final Map<String, GatewayModels.LedgerEntry> entries = new ConcurrentHashMap<>();
    private final Map<String, Long> tenantEpochFloors = new ConcurrentHashMap<>();
    private final Map<String, Long> mandateEpochFloors = new ConcurrentHashMap<>();

    public DurableExecutionLedger(
            @Value("${trustrail.gateway.ledger-path:./data/gateway-ledger.json}") String ledgerPath) {
        this.ledgerPath = Path.of(ledgerPath);
        this.objectMapper = new ObjectMapper()
                .registerModule(new JavaTimeModule())
                .disable(SerializationFeature.WRITE_DATES_AS_TIMESTAMPS);
        load();
    }

    public synchronized boolean tryReserve(
            GatewayModels.LedgerEntry candidate, BigDecimal dailyCeiling, Instant now) {
        if (entries.containsKey(candidate.jti())) {
            return false;
        }
        Instant windowStart = now.minus(24, ChronoUnit.HOURS);
        BigDecimal reservedLast24h = entries.values().stream()
                .filter(e -> e.tenantId().equals(candidate.tenantId()))
                .filter(e -> e.currency().equals(candidate.currency()))
                .filter(e -> e.consumedAt().isAfter(windowStart))
                .filter(e -> !"FAILED".equals(e.status()))
                .map(GatewayModels.LedgerEntry::amount)
                .reduce(BigDecimal.ZERO, BigDecimal::add);
        if (reservedLast24h.add(candidate.amount()).compareTo(dailyCeiling) > 0) {
            throw new IllegalStateException("Local customer daily spending ceiling exceeded");
        }
        Map<String, GatewayModels.LedgerEntry> nextEntries = new HashMap<>(entries);
        nextEntries.put(candidate.jti(), candidate);
        persistSnapshot(nextEntries, tenantEpochFloors, mandateEpochFloors);
        entries.put(candidate.jti(), candidate);
        return true;
    }

    public synchronized GatewayModels.LedgerEntry updateOutcome(
            String jti, String status, String executionReference) {
        GatewayModels.LedgerEntry existing = entries.get(jti);
        if (existing == null) {
            throw new IllegalStateException("Ledger entry missing for jti=" + jti);
        }
        GatewayModels.LedgerEntry updated = new GatewayModels.LedgerEntry(
                existing.jti(), existing.tenantId(), existing.mandateId(), existing.transactionHash(),
                existing.amount(), existing.currency(), executionReference, status,
                existing.localCoSignature(), existing.localKeyId(), existing.consumedAt(), Instant.now());
        Map<String, GatewayModels.LedgerEntry> nextEntries = new HashMap<>(entries);
        nextEntries.put(jti, updated);
        persistSnapshot(nextEntries, tenantEpochFloors, mandateEpochFloors);
        entries.put(jti, updated);
        return updated;
    }

    public synchronized void advanceEpochs(String tenantId, long tenantEpoch, String mandateId, long mandateEpoch) {
        Map<String, Long> nextTenant = new HashMap<>(tenantEpochFloors);
        Map<String, Long> nextMandate = new HashMap<>(mandateEpochFloors);
        if (tenantId != null && !tenantId.isBlank() && tenantEpoch > 0) {
            nextTenant.merge(tenantId, tenantEpoch, Math::max);
        }
        if (mandateId != null && !mandateId.isBlank() && mandateEpoch > 0) {
            nextMandate.merge(mandateId, mandateEpoch, Math::max);
        }
        persistSnapshot(entries, nextTenant, nextMandate);
        tenantEpochFloors.putAll(nextTenant);
        mandateEpochFloors.putAll(nextMandate);
    }

    public long tenantEpochFloor(String tenantId) {
        return tenantEpochFloors.getOrDefault(tenantId, 1L);
    }

    public long mandateEpochFloor(String mandateId) {
        return mandateEpochFloors.getOrDefault(mandateId, 1L);
    }

    public Map<String, Long> allTenantEpochs() {
        return Map.copyOf(tenantEpochFloors);
    }

    public Map<String, Long> allMandateEpochs() {
        return Map.copyOf(mandateEpochFloors);
    }

    public Optional<GatewayModels.LedgerEntry> find(String jti) {
        return Optional.ofNullable(entries.get(jti));
    }

    public Collection<GatewayModels.LedgerEntry> allEntries() {
        return entries.values();
    }

    private void load() {
        if (!Files.exists(ledgerPath)) {
            return;
        }
        try {
            Map<String, Object> snapshot = objectMapper.readValue(
                    ledgerPath.toFile(), new TypeReference<>() { });
            if (snapshot.containsKey("entries")) {
                Map<String, GatewayModels.LedgerEntry> loaded = objectMapper.convertValue(
                        snapshot.get("entries"), new TypeReference<>() { });
                entries.putAll(loaded);
            }
            if (snapshot.containsKey("tenantEpochs")) {
                Map<String, Long> loaded = objectMapper.convertValue(
                        snapshot.get("tenantEpochs"), new TypeReference<>() { });
                tenantEpochFloors.putAll(loaded);
            }
            if (snapshot.containsKey("mandateEpochs")) {
                Map<String, Long> loaded = objectMapper.convertValue(
                        snapshot.get("mandateEpochs"), new TypeReference<>() { });
                mandateEpochFloors.putAll(loaded);
            }
        } catch (IOException exception) {
            throw new IllegalStateException("Failed to load durable gateway ledger", exception);
        }
    }

    private void persistSnapshot(
            Map<String, GatewayModels.LedgerEntry> snapshotEntries,
            Map<String, Long> snapshotTenantEpochs,
            Map<String, Long> snapshotMandateEpochs) {
        Path temp = null;
        try {
            Path parent = ledgerPath.toAbsolutePath().getParent();
            if (parent != null) {
                Files.createDirectories(parent);
            }
            temp = Files.createTempFile(parent, "gateway-ledger-", ".tmp");
            Map<String, Object> snapshot = Map.of(
                    "entries", snapshotEntries,
                    "tenantEpochs", snapshotTenantEpochs,
                    "mandateEpochs", snapshotMandateEpochs);
            byte[] bytes = objectMapper.writeValueAsBytes(snapshot);
            try (FileChannel channel = FileChannel.open(temp, StandardOpenOption.WRITE)) {
                channel.write(java.nio.ByteBuffer.wrap(bytes));
                channel.force(true);
            }
            Files.move(temp, ledgerPath, StandardCopyOption.REPLACE_EXISTING, StandardCopyOption.ATOMIC_MOVE);
        } catch (IOException exception) {
            if (temp != null) {
                try {
                    Files.deleteIfExists(temp);
                } catch (IOException ignored) {
                    // best effort cleanup
                }
            }
            throw new IllegalStateException("Failed to persist durable gateway ledger", exception);
        }
    }
}
