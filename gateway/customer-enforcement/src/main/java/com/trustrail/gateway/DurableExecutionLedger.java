package com.trustrail.gateway;

import java.io.Closeable;
import java.io.IOException;
import java.math.BigDecimal;
import java.nio.channels.FileChannel;
import java.nio.channels.FileLock;
import java.nio.channels.OverlappingFileLockException;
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
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.stereotype.Component;

/**
 * Single-writer durable one-time execution ledger with epoch floors, exclusive
 * OS file locking, fail-closed missing-file protection, and hierarchical
 * GLOBAL / ENTITY / TENANT daily spending ceiling enforcement.
 */
@Component
@ConditionalOnProperty(name = "trustrail.gateway.ledger-mode", havingValue = "file", matchIfMissing = true)
public class DurableExecutionLedger implements ExecutionLedger, Closeable {

    private final Path ledgerPath;
    private final boolean allowNewFile;
    private final ConfirmationOutbox outbox;
    private final ObjectMapper objectMapper;
    private final FileChannel lockChannel;
    private final FileLock fileLock;
    private final Map<String, GatewayModels.LedgerEntry> entries = new ConcurrentHashMap<>();
    private final Map<String, Long> tenantEpochFloors = new ConcurrentHashMap<>();
    private final Map<String, Long> mandateEpochFloors = new ConcurrentHashMap<>();
    private final Map<String, GatewayModels.BeneficiaryState> beneficiaryStates = new ConcurrentHashMap<>();

    @Autowired
    public DurableExecutionLedger(
            @Value("${trustrail.gateway.ledger-path:./data/gateway-ledger.json}") String ledgerPath,
            @Value("${trustrail.gateway.allow-ephemeral-file-ledger:false}") boolean allowNewFile,
            ConfirmationOutbox outbox) {
        this.ledgerPath = Path.of(ledgerPath);
        this.allowNewFile = allowNewFile;
        this.outbox = outbox;
        this.objectMapper = new ObjectMapper()
                .registerModule(new JavaTimeModule())
                .disable(SerializationFeature.WRITE_DATES_AS_TIMESTAMPS);
        try {
            Path parent = this.ledgerPath.toAbsolutePath().getParent();
            if (parent != null) {
                Files.createDirectories(parent);
            }
            Path lockPath = Path.of(this.ledgerPath.toAbsolutePath() + ".lock");
            this.lockChannel = FileChannel.open(
                    lockPath, StandardOpenOption.CREATE, StandardOpenOption.WRITE);
            FileLock acquired = this.lockChannel.tryLock();
            if (acquired == null) {
                this.lockChannel.close();
                throw new IllegalStateException("Gateway ledger file is already locked by another process: " + lockPath);
            }
            this.fileLock = acquired;
        } catch (OverlappingFileLockException exception) {
            throw new IllegalStateException("Gateway ledger file is already locked in this JVM: " + ledgerPath, exception);
        } catch (IOException exception) {
            throw new IllegalStateException("Failed to acquire exclusive gateway ledger lock", exception);
        }
        load();
    }

    DurableExecutionLedger(String ledgerPath, boolean allowNewFile) {
        this(ledgerPath, allowNewFile, new InMemoryConfirmationOutbox());
    }

    @Override
    public synchronized boolean tryReserve(
            GatewayModels.LedgerEntry candidate,
            GatewayModels.SpendingCeilingPolicy ceilings,
            Instant now) {
        if (entries.containsKey(candidate.jti())) {
            return false;
        }
        String entityId = candidate.entityId() == null || candidate.entityId().isBlank()
                ? "default" : candidate.entityId();
        Instant windowStart = now.minus(24, ChronoUnit.HOURS);

        BigDecimal globalSpent = entries.values().stream()
                .filter(e -> e.currency().equals(candidate.currency()))
                .filter(e -> e.consumedAt().isAfter(windowStart))
                .map(GatewayModels.LedgerEntry::amount)
                .reduce(BigDecimal.ZERO, BigDecimal::add);
        if (globalSpent.add(candidate.amount()).compareTo(ceilings.globalDailyCeiling()) > 0) {
            throw new IllegalStateException("Local GLOBAL daily spending ceiling exceeded");
        }

        BigDecimal entitySpent = entries.values().stream()
                .filter(e -> entityId.equals(e.entityId() == null ? "default" : e.entityId()))
                .filter(e -> e.currency().equals(candidate.currency()))
                .filter(e -> e.consumedAt().isAfter(windowStart))
                .map(GatewayModels.LedgerEntry::amount)
                .reduce(BigDecimal.ZERO, BigDecimal::add);
        if (entitySpent.add(candidate.amount()).compareTo(ceilings.entityDailyCeiling()) > 0) {
            throw new IllegalStateException("Local ENTITY daily spending ceiling exceeded for " + entityId);
        }

        BigDecimal tenantSpent = entries.values().stream()
                .filter(e -> candidate.tenantId().equals(e.tenantId()))
                .filter(e -> e.currency().equals(candidate.currency()))
                .filter(e -> e.consumedAt().isAfter(windowStart))
                .map(GatewayModels.LedgerEntry::amount)
                .reduce(BigDecimal.ZERO, BigDecimal::add);
        if (tenantSpent.add(candidate.amount()).compareTo(ceilings.tenantDailyCeiling()) > 0) {
            throw new IllegalStateException("Local TENANT daily spending ceiling exceeded for " + candidate.tenantId());
        }

        Map<String, GatewayModels.LedgerEntry> nextEntries = new HashMap<>(entries);
        nextEntries.put(candidate.jti(), candidate);
        persistSnapshot(nextEntries, tenantEpochFloors, mandateEpochFloors);
        entries.put(candidate.jti(), candidate);
        return true;
    }

    @Override
    public synchronized GatewayModels.LedgerEntry updateOutcome(
            String jti, String status, String executionReference) {
        GatewayModels.LedgerEntry existing = entries.get(jti);
        if (existing == null) {
            throw new IllegalStateException("Ledger entry missing for jti=" + jti);
        }
        GatewayModels.LedgerEntry updated = new GatewayModels.LedgerEntry(
                existing.jti(), existing.tenantId(), existing.entityId(), existing.mandateId(),
                existing.transactionHash(), existing.amount(), existing.currency(),
                executionReference, status, existing.localCoSignature(), existing.localKeyId(),
                existing.consumedAt(), Instant.now());
        Map<String, GatewayModels.LedgerEntry> nextEntries = new HashMap<>(entries);
        nextEntries.put(jti, updated);
        persistSnapshot(nextEntries, tenantEpochFloors, mandateEpochFloors);
        entries.put(jti, updated);
        return updated;
    }

    @Override
    public synchronized GatewayModels.LedgerEntry updateOutcomeAndEnqueueConfirm(
            String jti, String decisionId, String status, String executionReference, boolean enqueueConfirm) {
        GatewayModels.LedgerEntry updated = updateOutcome(jti, status, executionReference);
        if (enqueueConfirm && outbox != null) {
            outbox.enqueue(jti, decisionId, executionReference, status);
        }
        return updated;
    }

    @Override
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

    @Override
    public long tenantEpochFloor(String tenantId) {
        return tenantEpochFloors.getOrDefault(tenantId, 1L);
    }

    @Override
    public long mandateEpochFloor(String mandateId) {
        return mandateEpochFloors.getOrDefault(mandateId, 1L);
    }

    @Override
    public Map<String, Long> allTenantEpochs() {
        return Map.copyOf(tenantEpochFloors);
    }

    @Override
    public Map<String, Long> allMandateEpochs() {
        return Map.copyOf(mandateEpochFloors);
    }

    @Override
    public synchronized void recordBeneficiaryState(String tenantId, GatewayModels.BeneficiaryState state) {
        String key = beneficiaryKey(tenantId, state.bankAccountId());
        GatewayModels.BeneficiaryState existing = beneficiaryStates.get(key);
        if (existing != null) {
            boolean exactDuplicate = existing.accountVersion() == state.accountVersion()
                    && existing.supplierId().equals(state.supplierId())
                    && existing.accountFingerprint().equals(state.accountFingerprint())
                    && existing.status().equals(state.status())
                    && existing.activatesAtEpochSeconds() == state.activatesAtEpochSeconds();
            if (exactDuplicate) {
                return;
            }
            if ("REVOKED".equals(existing.status()) && !"REVOKED".equals(state.status())) {
                throw new IllegalStateException("Cannot revert a REVOKED beneficiary bank account");
            }
            if (state.accountVersion() < existing.accountVersion()) {
                throw new IllegalStateException("Stale beneficiary accountVersion rejected (cannot roll back)");
            }
            if (state.accountVersion() == existing.accountVersion() && !"REVOKED".equals(state.status())) {
                throw new IllegalStateException(
                        "Conflicting beneficiary update at same accountVersion=" + state.accountVersion());
            }
        }
        Map<String, GatewayModels.BeneficiaryState> next = new HashMap<>(beneficiaryStates);
        next.put(key, state);
        persistSnapshot(entries, tenantEpochFloors, mandateEpochFloors, next);
        beneficiaryStates.put(key, state);
    }

    @Override
    public Optional<GatewayModels.BeneficiaryState> findBeneficiaryState(String tenantId, String bankAccountId) {
        return Optional.ofNullable(beneficiaryStates.get(beneficiaryKey(tenantId, bankAccountId)));
    }

    @Override
    public Map<String, GatewayModels.BeneficiaryState> allBeneficiaryStates(String tenantId) {
        String prefix = tenantId + ":";
        Map<String, GatewayModels.BeneficiaryState> out = new java.util.LinkedHashMap<>();
        beneficiaryStates.forEach((k, v) -> {
            if (k.startsWith(prefix)) {
                out.put(v.bankAccountId(), v);
            }
        });
        return Map.copyOf(out);
    }

    private static String beneficiaryKey(String tenantId, String bankAccountId) {
        return tenantId + ":" + bankAccountId;
    }

    @Override
    public Optional<GatewayModels.LedgerEntry> find(String jti) {
        return Optional.ofNullable(entries.get(jti));
    }

    @Override
    public Collection<GatewayModels.LedgerEntry> allEntries() {
        return entries.values();
    }

    @Override
    public void close() throws IOException {
        try {
            if (fileLock != null && fileLock.isValid()) {
                fileLock.release();
            }
        } finally {
            if (lockChannel != null && lockChannel.isOpen()) {
                lockChannel.close();
            }
        }
    }

    private void load() {
        if (!Files.exists(ledgerPath)) {
            if (!allowNewFile) {
                releaseSilently();
                throw new IllegalStateException(
                        "Gateway ledger file is missing (" + ledgerPath
                                + "). Failing closed to prevent replay/epoch reset. "
                                + "Set trustrail.gateway.allow-ephemeral-file-ledger=true only for initial local dev.");
            }
            persistSnapshot(entries, tenantEpochFloors, mandateEpochFloors);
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
            if (snapshot.containsKey("beneficiaryStates")) {
                Map<String, GatewayModels.BeneficiaryState> loaded = objectMapper.convertValue(
                        snapshot.get("beneficiaryStates"), new TypeReference<>() { });
                beneficiaryStates.putAll(loaded);
            }
        } catch (IOException exception) {
            releaseSilently();
            throw new IllegalStateException("Failed to load durable gateway ledger", exception);
        }
    }

    private void releaseSilently() {
        try {
            close();
        } catch (IOException ignored) {
            // best effort cleanup
        }
    }

    private void persistSnapshot(
            Map<String, GatewayModels.LedgerEntry> snapshotEntries,
            Map<String, Long> snapshotTenantEpochs,
            Map<String, Long> snapshotMandateEpochs) {
        persistSnapshot(snapshotEntries, snapshotTenantEpochs, snapshotMandateEpochs, beneficiaryStates);
    }

    private void persistSnapshot(
            Map<String, GatewayModels.LedgerEntry> snapshotEntries,
            Map<String, Long> snapshotTenantEpochs,
            Map<String, Long> snapshotMandateEpochs,
            Map<String, GatewayModels.BeneficiaryState> snapshotBeneficiaries) {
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
                    "mandateEpochs", snapshotMandateEpochs,
                    "beneficiaryStates", snapshotBeneficiaries);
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
