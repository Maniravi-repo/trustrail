package com.trustrail.api.authorization;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.math.BigDecimal;
import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.Signature;
import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.Statement;
import java.sql.Timestamp;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.Base64;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.SerializationFeature;
import com.fasterxml.jackson.datatype.jsr310.JavaTimeModule;
import com.trustrail.api.agent.AgentAssertionVerifier;
import com.trustrail.api.agent.AgentCredentialCreateRequest;
import com.trustrail.api.agent.AgentCredentialRepository;
import com.trustrail.api.agent.AgentCredentialResponse;
import com.trustrail.api.agent.AgentCredentialService;
import com.trustrail.api.agent.AgentPassportRepository;
import com.trustrail.api.audit.AuditChainWriter;
import com.trustrail.api.audit.AuditCheckpointService;
import com.trustrail.api.audit.AuditEventRepository;
import com.trustrail.api.audit.AuditEventResponse;
import com.trustrail.api.mandate.HumanApproval;
import com.trustrail.api.mandate.MandateRepository;
import com.trustrail.api.policy.DefaultPolicyEvaluator;
import com.trustrail.api.policy.PolicySetCreateRequest;
import com.trustrail.api.policy.PolicySetRepository;
import com.trustrail.api.policy.PolicySetResponse;
import com.trustrail.api.policy.PolicySetService;
import com.trustrail.api.reconciliation.BankFeedBatchRequest;
import com.trustrail.api.reconciliation.ReconciliationBatchResponse;
import com.trustrail.api.reconciliation.ReconciliationRepository;
import com.trustrail.api.reconciliation.ReconciliationService;
import com.trustrail.api.security.EmergencyFreezeRequest;
import com.trustrail.api.security.EmergencyFreezeResponse;
import com.trustrail.api.security.EmergencyLockdownService;
import com.trustrail.api.security.GatewayRevocationPushService;
import com.trustrail.api.security.IntegrationActor;
import com.trustrail.api.security.SecurityIncidentService;
import com.trustrail.api.security.TenantActor;
import com.trustrail.api.security.TenantContext;
import com.trustrail.api.supplier.BankAccountCreateRequest;
import com.trustrail.api.supplier.BankAccountResponse;
import com.trustrail.api.supplier.SupplierAuditRepository;
import com.trustrail.api.supplier.SupplierPassportService;
import com.trustrail.api.supplier.SupplierRepository;
import com.trustrail.api.webauthn.VerifiedWebAuthnAssertion;
import com.trustrail.api.webauthn.WebAuthnChallengeResponse;
import com.trustrail.api.webauthn.WebAuthnEnrollmentGrantResponse;
import com.trustrail.api.webauthn.WebAuthnService;
import org.flywaydb.core.Flyway;
import org.junit.jupiter.api.Assumptions;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.http.HttpStatus;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.datasource.DataSourceTransactionManager;
import org.springframework.jdbc.datasource.DriverManagerDataSource;
import org.springframework.transaction.support.TransactionTemplate;
import org.springframework.web.server.ResponseStatusException;

class TrustRailAcceptanceIntegrationTest {

    private static final String PG_HOST = System.getProperty("trustrail.test.pg.host", "localhost");
    private static final String PG_PORT = System.getProperty("trustrail.test.pg.port", "5432");
    private static final String ADMIN_USER = System.getProperty("trustrail.test.pg.admin-user", "trustrail");
    private static final String ADMIN_PASS = System.getProperty("trustrail.test.pg.admin-password", "trustrail_local_only");
    private static final String TEST_DB = "trustrail_test";
    private static final String APP_ROLE = "trustrail_test_app";
    private static final String APP_PASS = "trustrail_test_app_local";

    private static DriverManagerDataSource adminDataSource;
    private static DriverManagerDataSource appDataSource;
    private static JdbcTemplate adminJdbc;
    private static JdbcTemplate appJdbc;
    private static TransactionTemplate appTx;
    private static ObjectMapper objectMapper;

    private TenantContext tenantContext;
    private AuditChainWriter auditChainWriter;
    private AuditCheckpointService auditCheckpointService;
    private SecurityIncidentService securityIncidentService;
    private AuditEventRepository auditEventRepository;
    private MandateRepository mandateRepository;
    private PolicySetRepository policySetRepository;
    private PolicySetService policySetService;
    private DefaultPolicyEvaluator policyEvaluator;
    private AgentPassportRepository agentPassportRepository;
    private AgentCredentialRepository agentCredentialRepository;
    private AgentCredentialService agentCredentialService;
    private AgentAssertionVerifier agentAssertionVerifier;
    private AuthorizationDecisionRepository decisionRepository;
    private SigningKeyRepository signingKeyRepository;
    private ReceiptRepository receiptRepository;
    private ApprovalWorkflowRepository approvalRepository;
    private ConsumeRepository consumeRepository;
    private ExecutionRepository executionRepository;
    private IntegrationClientRepository integrationClientRepository;
    private StubWebAuthnService webAuthnService;

    private DecisionSigningService keyV1;
    private AuthorizationDecisionService decisionService;
    private ApprovalService approvalService;
    private ExecutionConsumeService consumeService;
    private ExecutionConfirmationService confirmationService;
    private ReceiptService receiptService;

    private Fixture fixture;

    @BeforeAll
    static void setUpDatabase() {
        String adminBaseUrl = "jdbc:postgresql://" + PG_HOST + ":" + PG_PORT + "/postgres";
        try (Connection connection = DriverManager.getConnection(adminBaseUrl, ADMIN_USER, ADMIN_PASS);
             Statement statement = connection.createStatement()) {
            statement.execute("SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname = '"
                    + TEST_DB + "' AND pid <> pg_backend_pid()");
            statement.execute("DROP DATABASE IF EXISTS " + TEST_DB);
            statement.execute("CREATE DATABASE " + TEST_DB);
        } catch (Exception exception) {
            Assumptions.assumeTrue(false, "PostgreSQL test server not available: " + exception.getMessage());
        }

        String testDbUrl = "jdbc:postgresql://" + PG_HOST + ":" + PG_PORT + "/" + TEST_DB;
        adminDataSource = new DriverManagerDataSource(testDbUrl, ADMIN_USER, ADMIN_PASS);
        Flyway.configure()
                .dataSource(adminDataSource)
                .locations("classpath:db/migration")
                .load()
                .migrate();

        try (Connection connection = adminDataSource.getConnection();
             Statement statement = connection.createStatement()) {
            statement.execute("DROP ROLE IF EXISTS " + APP_ROLE);
            statement.execute("CREATE ROLE " + APP_ROLE + " LOGIN PASSWORD '" + APP_PASS
                    + "' NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS");
            statement.execute("GRANT USAGE ON SCHEMA public TO " + APP_ROLE);
            statement.execute("GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO " + APP_ROLE);
            statement.execute("REVOKE UPDATE, DELETE ON audit_events FROM " + APP_ROLE);
            statement.execute("GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO " + APP_ROLE);
        } catch (Exception exception) {
            throw new IllegalStateException("Failed to configure restricted RLS test role", exception);
        }

        appDataSource = new DriverManagerDataSource(testDbUrl, APP_ROLE, APP_PASS);
        adminJdbc = new JdbcTemplate(adminDataSource);
        appJdbc = new JdbcTemplate(appDataSource);
        appTx = new TransactionTemplate(new DataSourceTransactionManager(appDataSource));
        objectMapper = new ObjectMapper()
                .registerModule(new JavaTimeModule())
                .disable(SerializationFeature.WRITE_DATES_AS_TIMESTAMPS);
    }

    @BeforeEach
    void setUpServicesAndFixture() {
        adminJdbc.execute("""
                TRUNCATE TABLE
                  execution_confirm_idempotency, execution_consume_idempotency, execution_resolution_requests, execution_receipts,
                  decision_receipts, authorization_tokens, approval_requests,
                  authorization_idempotency, authorization_requests, mandates,
                  supplier_bank_accounts, suppliers, agent_credentials, agents,
                  integration_clients, webauthn_enrollment_grants, webauthn_challenges, webauthn_credentials,
                  audit_checkpoints, audit_events, policy_sets, reconciliation_events, reconciliation_feeds,
                  security_alerts, security_incidents, gateway_instances, business_obligations, agent_assertion_jtis,
                  users, tenants, decision_signing_keys
                CASCADE
                """);

        tenantContext = new TenantContext(appJdbc);
        auditChainWriter = new AuditChainWriter(appJdbc, objectMapper);
        securityIncidentService = new SecurityIncidentService(appJdbc, auditChainWriter, tenantContext, objectMapper);
        auditEventRepository = new AuditEventRepository(appJdbc, objectMapper);
        mandateRepository = new MandateRepository(appJdbc, objectMapper);
        policySetRepository = new PolicySetRepository(appJdbc, objectMapper);
        policySetService = new PolicySetService(policySetRepository, auditChainWriter, tenantContext);
        policyEvaluator = new DefaultPolicyEvaluator();
        agentPassportRepository = new AgentPassportRepository(appJdbc);
        agentCredentialRepository = new AgentCredentialRepository(appJdbc);
        agentCredentialService = new AgentCredentialService(
                agentPassportRepository, agentCredentialRepository, auditChainWriter, tenantContext);
        agentAssertionVerifier = new AgentAssertionVerifier(
                agentCredentialRepository, appJdbc, objectMapper, "trustrail-api");
        decisionRepository = new AuthorizationDecisionRepository(appJdbc, objectMapper);
        signingKeyRepository = new SigningKeyRepository(appJdbc);
        receiptRepository = new ReceiptRepository(appJdbc, objectMapper);
        approvalRepository = new ApprovalWorkflowRepository(appJdbc, objectMapper);
        consumeRepository = new ConsumeRepository(appJdbc);
        executionRepository = new ExecutionRepository(appJdbc, objectMapper);
        integrationClientRepository = new IntegrationClientRepository(appJdbc);
        webAuthnService = new StubWebAuthnService(appJdbc, objectMapper, auditChainWriter, tenantContext);

        keyV1 = generateSigner("test-key-v1");
        signingKeyRepository.registerCurrent(keyV1);
        auditCheckpointService = new AuditCheckpointService(appJdbc, keyV1, tenantContext, objectMapper);
        wireServices(keyV1);

        fixture = seedFixture();
    }

    private void wireServices(DecisionSigningService signer) {
        decisionService = new AuthorizationDecisionService(
                decisionRepository, mandateRepository, policySetRepository, policyEvaluator,
                agentAssertionVerifier, tenantContext, signer,
                auditChainWriter, objectMapper, "trustrail-test");
        approvalService = new ApprovalService(
                approvalRepository, decisionRepository, mandateRepository, webAuthnService,
                signer, decisionService, auditChainWriter, tenantContext, objectMapper);
        consumeService = new ExecutionConsumeService(
                consumeRepository, decisionRepository, decisionService, signingKeyRepository,
                mandateRepository, auditChainWriter, tenantContext, objectMapper);
        confirmationService = new ExecutionConfirmationService(
                executionRepository, decisionRepository, integrationClientRepository,
                auditChainWriter, tenantContext, objectMapper);
        receiptService = new ReceiptService(
                receiptRepository, signingKeyRepository, tenantContext, objectMapper);
    }

    @Test
    void allowsValidActionVerifiesReceiptAndPreventsReplayAndDoubleConsume() {
        AuthorizationEvaluationRequest req = paymentRequest(
                fixture.agentId, fixture.mandateId, fixture.supplierId, fixture.verifiedAccountId,
                new BigDecimal("1200.00"), "INV-ALLOW-1");

        AuthorizationDecisionResponse decision = inTx(() ->
                decisionService.evaluate(fixture.principal, "idem-allow-0001", req));

        assertEquals("ALLOW", decision.decision());
        assertTrue(decision.reasonCodes().isEmpty());
        assertNotNull(decision.authorizationToken());
        assertNotNull(decision.receipt());

        // Idempotent replay with same key & payload returns same decision without duplicates.
        AuthorizationDecisionResponse replay = inTx(() ->
                decisionService.evaluate(fixture.principal, "idem-allow-0001", req));
        assertEquals(decision.decisionId(), replay.decisionId());
        assertEquals(decision.authorizationToken(), replay.authorizationToken());

        // Idempotency key reused for different payload returns 409.
        AuthorizationEvaluationRequest tampered = paymentRequest(
                fixture.agentId, fixture.mandateId, fixture.supplierId, fixture.verifiedAccountId,
                new BigDecimal("1201.00"), "INV-ALLOW-1");
        ResponseStatusException conflict = assertThrows(ResponseStatusException.class, () ->
                inTx(() -> decisionService.evaluate(fixture.principal, "idem-allow-0001", tampered)));
        assertEquals(HttpStatus.CONFLICT, conflict.getStatusCode());

        // Receipt signature verifies independently with retained public key.
        ReceiptVerificationResponse verification = inTx(() ->
                receiptService.verify(fixture.auditor, decision.receipt().receiptId()));
        assertTrue(verification.verified());
        assertEquals("VALID", verification.message());

        // Confirm before consume fails closed with 409.
        ExecutionConfirmationRequest confirmReq = new ExecutionConfirmationRequest(
                decision.decisionId(), "PAY-EXEC-1", "SUCCEEDED", objectMapper.createObjectNode());
        ResponseStatusException prematureConfirm = assertThrows(ResponseStatusException.class, () ->
                inTx(() -> confirmationService.confirm(fixture.integration, "idem-confirm-early", confirmReq)));
        assertEquals(HttpStatus.CONFLICT, prematureConfirm.getStatusCode());

        // Consume succeeds once.
        ConsumeRequest consumeReq = new ConsumeRequest(
                decision.authorizationToken(), decision.transactionHash(), fixture.integration.clientId());
        ConsumeResponse consumed = inTx(() ->
                consumeService.consume(fixture.integration, "idem-consume-0001", consumeReq));
        assertEquals(decision.decisionId(), consumed.decisionId());

        // Consuming the same token with a NEW idempotency key fails with 409.
        ResponseStatusException doubleConsume = assertThrows(ResponseStatusException.class, () ->
                inTx(() -> consumeService.consume(fixture.integration, "idem-consume-0002", consumeReq)));
        assertEquals(HttpStatus.CONFLICT, doubleConsume.getStatusCode());

        // Execution confirmation SUCCEEDED creates execution receipt and updates request status to EXECUTED.
        ExecutionReceiptResponse execReceipt = inTx(() ->
                confirmationService.confirm(fixture.integration, "idem-confirm-0001", confirmReq));
        assertEquals("SUCCEEDED", execReceipt.executionStatus());
        String requestStatus = adminJdbc.queryForObject(
                "SELECT status FROM authorization_requests WHERE id = ?", String.class, decision.decisionId());
        assertEquals("EXECUTED", requestStatus);

        // Audit hash chain is strictly ordered by monotonic chain_seq and links previousEventHash.
        List<AuditEventResponse> events = inTx(() -> {
            tenantContext.setTenant(fixture.tenantA);
            return auditEventRepository.search(fixture.tenantA, null, null, null, 50);
        });
        assertTrue(events.size() >= 3);
        for (int i = 0; i < events.size() - 1; i++) {
            assertTrue(events.get(i).chainSeq() > events.get(i + 1).chainSeq());
            assertEquals(events.get(i + 1).eventHash(), events.get(i).previousEventHash());
        }
    }

    @Test
    void deniesMismatchedUnverifiedSupplierAccountUnknownSupplierRevokedAgentExpiredMandateAndOverLimit() {
        // Unverified bank account.
        AuthorizationDecisionResponse unverified = inTx(() -> decisionService.evaluate(
                fixture.principal, "idem-deny-unverified",
                paymentRequest(fixture.agentId, fixture.mandateId, fixture.supplierId,
                        fixture.unverifiedAccountId, new BigDecimal("500.00"), "INV-UNVER")));
        assertEquals("DENY", unverified.decision());
        assertTrue(unverified.reasonCodes().contains("BANK_ACCOUNT_UNVERIFIED"));

        // Bank account belonging to a DIFFERENT supplier.
        AuthorizationDecisionResponse mismatchedAccount = inTx(() -> decisionService.evaluate(
                fixture.principal, "idem-deny-mismatch",
                paymentRequest(fixture.agentId, fixture.mandateId, fixture.supplierId,
                        fixture.otherSupplierAccountId, new BigDecimal("500.00"), "INV-MISMATCH")));
        assertEquals("DENY", mismatchedAccount.decision());
        assertTrue(mismatchedAccount.reasonCodes().contains("BANK_ACCOUNT_SUPPLIER_MISMATCH"));

        // Unknown / unlisted supplier outside mandate scope.
        AuthorizationDecisionResponse unknownSupplier = inTx(() -> decisionService.evaluate(
                fixture.principal, "idem-deny-supplier",
                paymentRequest(fixture.agentId, fixture.mandateId, fixture.otherSupplierId,
                        fixture.otherSupplierAccountId, new BigDecimal("500.00"), "INV-OTHER-SUP")));
        assertEquals("DENY", unknownSupplier.decision());
        assertTrue(unknownSupplier.reasonCodes().contains("SUPPLIER_NOT_AUTHORIZED_BY_MANDATE"));

        // Amount exceeds mandate per-transaction and total limit.
        AuthorizationDecisionResponse overLimit = inTx(() -> decisionService.evaluate(
                fixture.principal, "idem-deny-overlimit",
                paymentRequest(fixture.agentId, fixture.mandateId, fixture.supplierId,
                        fixture.verifiedAccountId, new BigDecimal("6000.00"), "INV-OVER")));
        assertEquals("DENY", overLimit.decision());
        assertTrue(overLimit.reasonCodes().contains("AMOUNT_EXCEEDS_MANDATE_LIMIT"));

        // Expired mandate.
        AuthorizationDecisionResponse expiredMandate = inTx(() -> decisionService.evaluate(
                fixture.principal, "idem-deny-expired",
                paymentRequest(fixture.agentId, fixture.expiredMandateId, fixture.supplierId,
                        fixture.verifiedAccountId, new BigDecimal("100.00"), "INV-EXP")));
        assertEquals("DENY", expiredMandate.decision());
        assertTrue(expiredMandate.reasonCodes().contains("MANDATE_EXPIRED"));

        // Revoked agent.
        adminJdbc.update("UPDATE agents SET status = 'REVOKED', revoked_at = now() WHERE id = ?", fixture.agentId);
        AuthorizationDecisionResponse revokedAgent = inTx(() -> decisionService.evaluate(
                fixture.principal, "idem-deny-revoked",
                paymentRequest(fixture.agentId, fixture.mandateId, fixture.supplierId,
                        fixture.verifiedAccountId, new BigDecimal("100.00"), "INV-REV")));
        assertEquals("DENY", revokedAgent.decision());
        assertTrue(revokedAgent.reasonCodes().contains("AGENT_INACTIVE"));
    }

    @Test
    void handlesHumanApprovalSeparationOfDutiesUnauthorizedRoleAndChallengeBinding() {
        // Amount above humanApprovalAbove (3000) but within mandate max (5000).
        AuthorizationDecisionResponse pending = inTx(() -> decisionService.evaluate(
                fixture.principal, "idem-approval-0001",
                paymentRequest(fixture.agentId, fixture.mandateId, fixture.supplierId,
                        fixture.verifiedAccountId, new BigDecimal("3500.00"), "INV-APP-1")));
        assertEquals("REQUIRE_APPROVAL", pending.decision());
        assertNotNull(pending.approvalRequestId());
        assertNull(pending.authorizationToken());

        // Appears in GET /approvals/pending list.
        List<ApprovalSummary> pendingList = inTx(() -> approvalService.listPending(fixture.approver, 20));
        assertEquals(1, pendingList.size());
        assertEquals(pending.approvalRequestId(), pendingList.getFirst().id());

        // Unauthorized role (AUDITOR) cannot list or approve.
        ResponseStatusException auditorList = assertThrows(ResponseStatusException.class, () ->
                inTx(() -> approvalService.listPending(fixture.auditor, 20)));
        assertEquals(HttpStatus.FORBIDDEN, auditorList.getStatusCode());
        ResponseStatusException auditorChallenge = assertThrows(ResponseStatusException.class, () ->
                inTx(() -> approvalService.startChallenge(fixture.auditor, pending.approvalRequestId(), "APPROVE")));
        assertEquals(HttpStatus.FORBIDDEN, auditorChallenge.getStatusCode());

        // Requester cannot approve their own action (separation of duties).
        ResponseStatusException selfApproval = assertThrows(ResponseStatusException.class, () ->
                inTx(() -> approvalService.startChallenge(fixture.principal, pending.approvalRequestId(), "APPROVE")));
        assertEquals(HttpStatus.FORBIDDEN, selfApproval.getStatusCode());

        // Independent approver starts challenge bound to APPROVE + exact transactionHash.
        WebAuthnChallengeResponse challenge = inTx(() ->
                approvalService.startChallenge(fixture.approver, pending.approvalRequestId(), "APPROVE"));

        // Trying to reuse an APPROVE challenge for REJECT fails with 409/422.
        HumanApproval forgedReject = new HumanApproval(challenge.challengeId(), objectMapper.createObjectNode());
        ResponseStatusException mismatch = assertThrows(ResponseStatusException.class, () ->
                inTx(() -> approvalService.reject(fixture.approver, pending.approvalRequestId(), forgedReject)));
        assertEquals(HttpStatus.CONFLICT, mismatch.getStatusCode());

        // Valid independent approval succeeds and emits ALLOW + signed token.
        AuthorizationDecisionResponse approved = inTx(() ->
                approvalService.approve(fixture.approver, pending.approvalRequestId(), forgedReject));
        assertEquals("ALLOW", approved.decision());
        assertTrue(approved.reasonCodes().contains("HUMAN_APPROVED"));
        assertNotNull(approved.authorizationToken());
        assertTrue(inTx(() -> approvalService.listPending(fixture.approver, 20)).isEmpty());
    }

    @Test
    void preservesOldKeyConsumptionAndOmitsTokenOnReplayAfterKeyRotation() {
        AuthorizationEvaluationRequest req = paymentRequest(
                fixture.agentId, fixture.mandateId, fixture.supplierId, fixture.verifiedAccountId,
                new BigDecimal("900.00"), "INV-ROTATE-1");
        AuthorizationDecisionResponse issuedUnderV1 = inTx(() ->
                decisionService.evaluate(fixture.principal, "idem-rotate-0001", req));
        assertEquals("ALLOW", issuedUnderV1.decision());
        assertEquals("test-key-v1", issuedUnderV1.receipt().keyId());
        assertNotNull(issuedUnderV1.authorizationToken());

        // Rotate active signing key to v2 (retaining v1 public key in decision_signing_keys).
        DecisionSigningService keyV2 = generateSigner("test-key-v2");
        signingKeyRepository.registerCurrent(keyV2);
        wireServices(keyV2);

        // Idempotent replay after key rotation must NOT silently re-sign under v2.
        AuthorizationDecisionResponse replayedAfterRotation = inTx(() ->
                decisionService.evaluate(fixture.principal, "idem-rotate-0001", req));
        assertEquals(issuedUnderV1.decisionId(), replayedAfterRotation.decisionId());
        assertNull(replayedAfterRotation.authorizationToken());
        assertEquals("test-key-v1", replayedAfterRotation.receipt().keyId());

        // Original v1 token is STILL verifiable and consumable via retained public key.
        ConsumeResponse consumed = inTx(() -> consumeService.consume(
                fixture.integration, "idem-consume-v1",
                new ConsumeRequest(issuedUnderV1.authorizationToken(),
                        issuedUnderV1.transactionHash(), fixture.integration.clientId())));
        assertEquals(issuedUnderV1.decisionId(), consumed.decisionId());

        // Original v1 receipt STILL verifies.
        ReceiptVerificationResponse verification = inTx(() ->
                receiptService.verify(fixture.auditor, issuedUnderV1.receipt().receiptId()));
        assertTrue(verification.verified());
    }

    @Test
    void rejectsExpiredTokenAndReleasesReservationOnExpiryAndExecutionFailure() {
        // Decision 1 consumes 4,000 of 5,000 mandate limit.
        AuthorizationDecisionResponse d1 = inTx(() -> decisionService.evaluate(
                fixture.principal, "idem-budget-0001",
                paymentRequest(fixture.agentId, fixture.mandateId, fixture.supplierId,
                        fixture.verifiedAccountId, new BigDecimal("2500.00"), "INV-B1")));
        assertEquals("ALLOW", d1.decision());

        // Second request for 2,600 exceeds remaining 2,500 while d1 is live.
        AuthorizationDecisionResponse deniedWhileLive = inTx(() -> decisionService.evaluate(
                fixture.principal, "idem-budget-0002",
                paymentRequest(fixture.agentId, fixture.mandateId, fixture.supplierId,
                        fixture.verifiedAccountId, new BigDecimal("2600.00"), "INV-B2")));
        assertEquals("DENY", deniedWhileLive.decision());
        assertTrue(deniedWhileLive.reasonCodes().contains("AMOUNT_EXCEEDS_REMAINING_MANDATE_LIMIT"));

        // Expire d1 token without consumption -> cannot be consumed AND reservation releases.
        adminJdbc.update("UPDATE authorization_tokens SET expires_at = ? WHERE authorization_request_id = ?",
                Timestamp.from(Instant.now().minusSeconds(10)), d1.decisionId());
        ResponseStatusException expiredConsume = assertThrows(ResponseStatusException.class, () ->
                inTx(() -> consumeService.consume(
                        fixture.integration, "idem-consume-expired",
                        new ConsumeRequest(d1.authorizationToken(), d1.transactionHash(),
                                fixture.integration.clientId()))));
        assertEquals(HttpStatus.CONFLICT, expiredConsume.getStatusCode());

        // Now 2,600 fits within the restored 5,000 budget (within 3,000 approval threshold).
        AuthorizationDecisionResponse d2 = inTx(() -> decisionService.evaluate(
                fixture.principal, "idem-budget-0003",
                paymentRequest(fixture.agentId, fixture.mandateId, fixture.supplierId,
                        fixture.verifiedAccountId, new BigDecimal("2600.00"), "INV-B3")));
        assertEquals("ALLOW", d2.decision());

        // Consume d2 and confirm FAILED -> F-15: stays CONSUMED (reservation held until bank reconciliation / dual-control resolution).
        inTx(() -> consumeService.consume(
                fixture.integration, "idem-consume-d2",
                new ConsumeRequest(d2.authorizationToken(), d2.transactionHash(), fixture.integration.clientId())));
        inTx(() -> confirmationService.confirm(
                fixture.integration, "idem-confirm-d2-fail",
                new ExecutionConfirmationRequest(d2.decisionId(), "PAY-FAIL-1", "FAILED",
                        objectMapper.createObjectNode())));
        String failedStatus = adminJdbc.queryForObject(
                "SELECT status FROM authorization_requests WHERE id = ?", String.class, d2.decisionId());
        assertEquals("CONSUMED", failedStatus);

        // With reservation still held, requesting $2,600 exceeds remaining $2,400 -> DENY.
        AuthorizationDecisionResponse d3 = inTx(() -> decisionService.evaluate(
                fixture.principal, "idem-budget-0004",
                paymentRequest(fixture.agentId, fixture.mandateId, fixture.supplierId,
                        fixture.verifiedAccountId, new BigDecimal("2600.00"), "INV-B4")));
        assertEquals("DENY", d3.decision());
    }

    @Test
    void appliesActivePolicySetAndRecordsVersionOnDecisionAndReceipt() {
        // Create & activate policy v1 tightening humanApprovalAbove from 3000 -> 1000.
        PolicySetResponse v1 = inTx(() -> policySetService.create(
                fixture.principal,
                new PolicySetCreateRequest("finance-controls", Map.of("humanApprovalAbove", 1000))));
        assertEquals("DRAFT", v1.status());
        assertEquals(1, v1.version());
        // F-14: Author cannot activate their own policy (403); independent approver activates.
        ResponseStatusException selfActivate = assertThrows(ResponseStatusException.class, () ->
                inTx(() -> policySetService.activate(fixture.principal, v1.id())));
        assertEquals(HttpStatus.FORBIDDEN, selfActivate.getStatusCode());
        PolicySetResponse v1Active = inTx(() -> policySetService.activate(fixture.approver, v1.id()));
        assertEquals("ACTIVE", v1Active.status());

        // $1,500 is under mandate threshold ($3,000) but above policy v1 threshold ($1,000) -> REQUIRE_APPROVAL.
        AuthorizationDecisionResponse r1 = inTx(() -> decisionService.evaluate(
                fixture.principal, "idem-policy-v1",
                paymentRequest(fixture.agentId, fixture.mandateId, fixture.supplierId,
                        fixture.verifiedAccountId, new BigDecimal("1500.00"), "INV-POL-1")));
        assertEquals("REQUIRE_APPROVAL", r1.decision());
        assertEquals(1, r1.receipt().payload().get("policyVersion"));
        assertEquals(v1.id().toString(), r1.receipt().payload().get("policySetId"));

        // Create & activate policy v2 capping maxPerTransaction at 800; v1 should archive.
        PolicySetResponse v2 = inTx(() -> policySetService.create(
                fixture.principal,
                new PolicySetCreateRequest("finance-controls", Map.of("maxPerTransaction", 800))));
        assertEquals(2, v2.version());
        inTx(() -> policySetService.activate(fixture.approver, v2.id()));
        String v1Status = adminJdbc.queryForObject("SELECT status FROM policy_sets WHERE id = ?", String.class, v1.id());
        assertEquals("ARCHIVED", v1Status);

        AuthorizationDecisionResponse r2 = inTx(() -> decisionService.evaluate(
                fixture.principal, "idem-policy-v2",
                paymentRequest(fixture.agentId, fixture.mandateId, fixture.supplierId,
                        fixture.verifiedAccountId, new BigDecimal("1000.00"), "INV-POL-2")));
        assertEquals("DENY", r2.decision());
        assertTrue(r2.reasonCodes().contains("AMOUNT_EXCEEDS_POLICY_LIMIT"));
        assertEquals(2, r2.receipt().payload().get("policyVersion"));
        assertEquals(v2.id().toString(), r2.receipt().payload().get("policySetId"));
    }

    @Test
    void authenticatesAgentDirectlyWithPrivateKeyJwtAndBlocksRotatedOrRevokedKeys() throws Exception {
        KeyPair agentKeyV1 = KeyPairGenerator.getInstance("Ed25519").generateKeyPair();
        KeyPair agentKeyV2 = KeyPairGenerator.getInstance("Ed25519").generateKeyPair();
        KeyPair forgedKey = KeyPairGenerator.getInstance("Ed25519").generateKeyPair();

        AgentCredentialResponse credV1 = inTx(() -> agentCredentialService.register(
                fixture.principal, fixture.agentId,
                new AgentCredentialCreateRequest("PRIVATE_KEY_JWT", "agent-k1",
                        Base64.getEncoder().encodeToString(agentKeyV1.getPublic().getEncoded()),
                        Instant.now().plusSeconds(3600))));
        assertEquals("ACTIVE", credV1.status());

        // Non-principal user (approver) presenting a valid agent assertion succeeds.
        String validV1Assertion = signAgentAssertion(fixture.agentId, "agent-k1", agentKeyV1);
        AuthorizationDecisionResponse allowed = inTx(() -> decisionService.evaluate(
                fixture.approver, "idem-agent-jwt-1",
                paymentRequest(fixture.agentId, fixture.mandateId, fixture.supplierId,
                        fixture.verifiedAccountId, new BigDecimal("400.00"), "INV-AGT-1"),
                validV1Assertion));
        assertEquals("ALLOW", allowed.decision());

        // Forged key claiming agent-k1 is rejected with 401.
        String forgedAssertion = signAgentAssertion(fixture.agentId, "agent-k1", forgedKey);
        ResponseStatusException forgedErr = assertThrows(ResponseStatusException.class, () ->
                inTx(() -> decisionService.evaluate(
                        fixture.approver, "idem-agent-jwt-forged",
                        paymentRequest(fixture.agentId, fixture.mandateId, fixture.supplierId,
                                fixture.verifiedAccountId, new BigDecimal("400.00"), "INV-AGT-2"),
                        forgedAssertion)));
        assertEquals(HttpStatus.UNAUTHORIZED, forgedErr.getStatusCode());

        // Rotate to agent-k2 -> old agent-k1 is rejected; agent-k2 succeeds.
        inTx(() -> agentCredentialService.rotate(
                fixture.principal, fixture.agentId,
                new AgentCredentialCreateRequest("PRIVATE_KEY_JWT", "agent-k2",
                        Base64.getEncoder().encodeToString(agentKeyV2.getPublic().getEncoded()),
                        Instant.now().plusSeconds(3600))));
        ResponseStatusException rotatedErr = assertThrows(ResponseStatusException.class, () ->
                inTx(() -> decisionService.evaluate(
                        fixture.approver, "idem-agent-jwt-old",
                        paymentRequest(fixture.agentId, fixture.mandateId, fixture.supplierId,
                                fixture.verifiedAccountId, new BigDecimal("400.00"), "INV-AGT-3"),
                        validV1Assertion)));
        assertEquals(HttpStatus.UNAUTHORIZED, rotatedErr.getStatusCode());

        String validV2Assertion = signAgentAssertion(fixture.agentId, "agent-k2", agentKeyV2);
        AuthorizationDecisionResponse allowedV2 = inTx(() -> decisionService.evaluate(
                fixture.approver, "idem-agent-jwt-2",
                paymentRequest(fixture.agentId, fixture.mandateId, fixture.supplierId,
                        fixture.verifiedAccountId, new BigDecimal("400.00"), "INV-AGT-4"),
                validV2Assertion));
        assertEquals("ALLOW", allowedV2.decision());
    }

    private String signAgentAssertion(UUID agentId, String keyId, KeyPair pair) throws Exception {
        long now = Instant.now().getEpochSecond();
        String header = Base64.getUrlEncoder().withoutPadding().encodeToString(
                objectMapper.writeValueAsBytes(Map.of("alg", "EdDSA", "typ", "JWT", "kid", keyId)));
        String payload = Base64.getUrlEncoder().withoutPadding().encodeToString(
                objectMapper.writeValueAsBytes(Map.of(
                        "iss", agentId.toString(),
                        "sub", agentId.toString(),
                        "aud", "trustrail-api",
                        "jti", UUID.randomUUID().toString(),
                        "iat", now,
                        "exp", now + 120)));
        String signingInput = header + "." + payload;
        Signature signer = Signature.getInstance("Ed25519");
        signer.initSign(pair.getPrivate());
        signer.update(signingInput.getBytes(StandardCharsets.US_ASCII));
        String signature = Base64.getUrlEncoder().withoutPadding().encodeToString(signer.sign());
        return signingInput + "." + signature;
    }

    @Test
    void enforcesCrossTenantIsolationViaServiceChecksAndPostgresRls() {
        AuthorizationDecisionResponse tenantADecision = inTx(() -> decisionService.evaluate(
                fixture.principal, "idem-tenant-a-1",
                paymentRequest(fixture.agentId, fixture.mandateId, fixture.supplierId,
                        fixture.verifiedAccountId, new BigDecimal("400.00"), "INV-TA-1")));
        assertEquals("ALLOW", tenantADecision.decision());

        // Tenant B cannot read Tenant A's receipt via ReceiptService.
        ResponseStatusException receiptNotFound = assertThrows(ResponseStatusException.class, () ->
                inTx(() -> receiptService.get(fixture.tenantBAdmin, tenantADecision.receipt().receiptId())));
        assertEquals(HttpStatus.NOT_FOUND, receiptNotFound.getStatusCode());

        // Restricted non-superuser role with app.tenant_id set to Tenant B sees zero Tenant A rows in RLS tables.
        Integer visibleRows = inTx(() -> {
            tenantContext.setTenant(fixture.tenantB);
            return appJdbc.queryForObject(
                    "SELECT COUNT(*) FROM authorization_requests WHERE id = ?",
                    Integer.class, tenantADecision.decisionId());
        });
        assertEquals(0, visibleRows);

        List<AuditEventResponse> tenantBAudit = inTx(() -> {
            tenantContext.setTenant(fixture.tenantB);
            return auditEventRepository.search(fixture.tenantB, null, null, null, 50);
        });
        assertTrue(tenantBAudit.isEmpty());
        assertFalse(inTx(() -> {
            tenantContext.setTenant(fixture.tenantA);
            return auditEventRepository.search(fixture.tenantA, null, null, null, 50);
        }).isEmpty());
    }

    @Test
    void tr001BlocksRoguePasskeyEnrollmentAndAuditsGrantLifecycle() {
        WebAuthnService realWebAuthn = new WebAuthnService(
                appJdbc, objectMapper, null, auditChainWriter, tenantContext,
                "localhost", "TrustRail", "http://localhost:8081", true);

        // First enrollment without an admin-issued grant is rejected (403).
        ResponseStatusException noGrant = assertThrows(ResponseStatusException.class, () ->
                inTx(() -> {
                    realWebAuthn.verifyEnrollmentAuthorization(fixture.approver, null, true);
                    return null;
                }));
        assertEquals(HttpStatus.FORBIDDEN, noGrant.getStatusCode());

        // Self-grant by admin to self is rejected (403).
        ResponseStatusException selfGrant = assertThrows(ResponseStatusException.class, () ->
                inTx(() -> realWebAuthn.issueEnrollmentGrant(fixture.tenantBAdmin, fixture.tenantBAdmin.userId())));
        assertEquals(HttpStatus.FORBIDDEN, selfGrant.getStatusCode());

        // Admin issuing grant to a different user succeeds once and rejects replay.
        UUID adminAId = UUID.randomUUID();
        adminJdbc.update("""
                INSERT INTO users (id, tenant_id, external_subject, email, display_name, role)
                VALUES (?, ?, 'sub-admin-a', 'admin@a.test', 'Admin A', 'ADMIN')
                """, adminAId, fixture.tenantA);
        TenantActor adminA = new TenantActor(fixture.tenantA, adminAId, "sub-admin-a", "ADMIN");
        WebAuthnEnrollmentGrantResponse grant = inTx(() ->
                realWebAuthn.issueEnrollmentGrant(adminA, fixture.approver.userId()));
        assertNotNull(grant.enrollmentToken());

        inTx(() -> {
            realWebAuthn.verifyEnrollmentAuthorization(fixture.approver, grant.enrollmentToken(), true);
            return null;
        });
        ResponseStatusException replayedGrant = assertThrows(ResponseStatusException.class, () ->
                inTx(() -> {
                    realWebAuthn.verifyEnrollmentAuthorization(fixture.approver, grant.enrollmentToken(), true);
                    return null;
                }));
        assertEquals(HttpStatus.FORBIDDEN, replayedGrant.getStatusCode());
    }

    @Test
    void tr002BlocksConsumingTokenAfterBankAccountFingerprintSwap() {
        AuthorizationDecisionResponse allowed = inTx(() -> decisionService.evaluate(
                fixture.principal, "idem-tr002-fp",
                paymentRequest(fixture.agentId, fixture.mandateId, fixture.supplierId,
                        fixture.verifiedAccountId, new BigDecimal("500.00"), "INV-TR002-1")));
        assertEquals("ALLOW", allowed.decision());
        assertTrue(allowed.transactionHash().startsWith("sha256:"));

        // Simulate attacker/insider swapping account_fingerprint behind the same UUID.
        adminJdbc.update("UPDATE supplier_bank_accounts SET account_fingerprint = 'fp-swapped-999' WHERE id = ?",
                fixture.verifiedAccountId);

        ResponseStatusException swappedErr = assertThrows(ResponseStatusException.class, () ->
                inTx(() -> consumeService.consume(
                        fixture.integration, "idem-tr002-consume",
                        new ConsumeRequest(allowed.authorizationToken(), allowed.transactionHash(),
                                fixture.integration.clientId()))));
        assertEquals(HttpStatus.CONFLICT, swappedErr.getStatusCode());
    }

    @Test
    void tr003EnforcesSupplierMakerCheckerAndCoolingOffPeriod() {
        SupplierPassportService supplierService = new SupplierPassportService(
                new SupplierRepository(appJdbc), new SupplierAuditRepository(auditChainWriter),
                tenantContext, 86_400);

        BankAccountResponse added = inTx(() -> supplierService.addBankAccount(
                fixture.principal, fixture.supplierId,
                new BankAccountCreateRequest(
                        "0123456789abcdef0123456789abcdef0123456789abcdef",
                        "****8888", "US", "USD", "maker-test")));
        assertEquals("PENDING", added.verificationStatus());
        assertEquals(fixture.principal.userId(), added.createdBy());

        // Same user who added the account cannot verify it (403).
        ResponseStatusException selfVerify = assertThrows(ResponseStatusException.class, () ->
                inTx(() -> supplierService.verifyBankAccount(fixture.principal, added.id())));
        assertEquals(HttpStatus.FORBIDDEN, selfVerify.getStatusCode());

        // Different user verifies -> enters 24h cooling-off period.
        BankAccountResponse verified = inTx(() ->
                supplierService.verifyBankAccount(fixture.approver, added.id()));
        assertEquals("VERIFIED", verified.verificationStatus());
        assertNotNull(verified.activatesAt());

        // Payment during cooling-off is DENIED.
        AuthorizationDecisionResponse coolingDenied = inTx(() -> decisionService.evaluate(
                fixture.principal, "idem-tr003-cool",
                paymentRequest(fixture.agentId, fixture.mandateId, fixture.supplierId,
                        added.id(), new BigDecimal("100.00"), "INV-TR003-1")));
        assertEquals("DENY", coolingDenied.decision());
        assertTrue(coolingDenied.reasonCodes().contains("BANK_ACCOUNT_IN_COOLING_OFF"));
    }

    @Test
    void tr004BlocksDuplicateNormalizedInvoicesFlagsHomoglyphsEnforcesVelocityAndUnknownCircuitBreaker() {
        // 1. Authorized invoice INV-DEDUP-1.
        AuthorizationDecisionResponse first = inTx(() -> decisionService.evaluate(
                fixture.principal, "idem-tr004-1",
                paymentRequest(fixture.agentId, fixture.mandateId, fixture.supplierId,
                        fixture.verifiedAccountId, new BigDecimal("400.00"), "INV-DEDUP-1")));
        assertEquals("ALLOW", first.decision());

        // Variant with lowercase, whitespace, and zero-width char collides -> DENY DUPLICATE_INVOICE_REFERENCE.
        AuthorizationDecisionResponse dup = inTx(() -> decisionService.evaluate(
                fixture.principal, "idem-tr004-dup",
                paymentRequest(fixture.agentId, fixture.mandateId, fixture.supplierId,
                        fixture.verifiedAccountId, new BigDecimal("400.00"), "  inv-dedup-1\u200B ")));
        assertEquals("DENY", dup.decision());
        assertTrue(dup.reasonCodes().contains("DUPLICATE_INVOICE_REFERENCE"));

        // 2. Suspicious non-ASCII Cyrillic homoglyph and zero-width-only invoice are DENIED (fail closed).
        AuthorizationDecisionResponse homoglyph = inTx(() -> decisionService.evaluate(
                fixture.principal, "idem-tr004-homo",
                paymentRequest(fixture.agentId, fixture.mandateId, fixture.supplierId,
                        fixture.verifiedAccountId, new BigDecimal("200.00"), "\u0406NV-HOMO-9")));
        assertEquals("DENY", homoglyph.decision());
        assertTrue(homoglyph.reasonCodes().contains("SUSPICIOUS_INVOICE_CHARACTERS"));

        // 2b. Unauthorized user (AUDITOR) cannot replay another principal's idempotency key to steal ALLOW token.
        ResponseStatusException stolenReplay = assertThrows(ResponseStatusException.class, () ->
                inTx(() -> decisionService.evaluate(
                        fixture.auditor, "idem-tr004-1",
                        paymentRequest(fixture.agentId, fixture.mandateId, fixture.supplierId,
                                fixture.verifiedAccountId, new BigDecimal("400.00"), "INV-DEDUP-1"))));
        assertEquals(HttpStatus.FORBIDDEN, stolenReplay.getStatusCode());

        // 2c. Two pending approvals for the same invoice: approving the 2nd fails closed with 409.
        AuthorizationDecisionResponse pendingA = inTx(() -> decisionService.evaluate(
                fixture.principal, "idem-tr004-dup-app-1",
                paymentRequest(fixture.agentId, fixture.mandateId, fixture.supplierId,
                        fixture.verifiedAccountId, new BigDecimal("3500.00"), "INV-DUP-APPROVAL")));
        AuthorizationDecisionResponse pendingB = inTx(() -> decisionService.evaluate(
                fixture.principal, "idem-tr004-dup-app-2",
                paymentRequest(fixture.agentId, fixture.mandateId, fixture.supplierId,
                        fixture.verifiedAccountId, new BigDecimal("3500.00"), "inv-dup-approval ")));
        assertEquals("REQUIRE_APPROVAL", pendingA.decision());
        assertEquals("REQUIRE_APPROVAL", pendingB.decision());
        WebAuthnChallengeResponse chA = inTx(() -> approvalService.startChallenge(
                fixture.approver, pendingA.approvalRequestId(), "APPROVE"));
        inTx(() -> approvalService.approve(
                fixture.approver, pendingA.approvalRequestId(),
                new HumanApproval(chA.challengeId(), objectMapper.createObjectNode())));
        WebAuthnChallengeResponse chB = inTx(() -> approvalService.startChallenge(
                fixture.approver, pendingB.approvalRequestId(), "APPROVE"));
        ResponseStatusException dupApproveErr = assertThrows(ResponseStatusException.class, () ->
                inTx(() -> approvalService.approve(
                        fixture.approver, pendingB.approvalRequestId(),
                        new HumanApproval(chB.challengeId(), objectMapper.createObjectNode()))));
        assertEquals(HttpStatus.CONFLICT, dupApproveErr.getStatusCode());

        // 3. Sliding 24h supplierDailyLimit catches split payments crossing threshold.
        PolicySetResponse velPolicy = inTx(() -> policySetService.create(
                fixture.principal,
                new PolicySetCreateRequest("velocity-controls", Map.of("supplierDailyLimit", 1000))));
        inTx(() -> policySetService.activate(fixture.approver, velPolicy.id()));

        // Already spent $400 -> requesting $700 totals $1,100 > $1,000 -> REQUIRE_APPROVAL.
        AuthorizationDecisionResponse velocityHit = inTx(() -> decisionService.evaluate(
                fixture.principal, "idem-tr004-vel",
                paymentRequest(fixture.agentId, fixture.mandateId, fixture.supplierId,
                        fixture.verifiedAccountId, new BigDecimal("700.00"), "INV-VEL-2")));
        assertEquals("REQUIRE_APPROVAL", velocityHit.decision());
        assertTrue(velocityHit.reasonCodes().contains("SUPPLIER_DAILY_VELOCITY_EXCEEDED"));

        // 4. Spike UNKNOWN execution receipts (4/4 = 100% >= 50%) -> circuit breaker blocks new requests.
        PolicySetResponse normalPolicy = inTx(() -> policySetService.create(
                fixture.principal,
                new PolicySetCreateRequest("velocity-controls", Map.of("supplierDailyLimit", 50000))));
        inTx(() -> policySetService.activate(fixture.approver, normalPolicy.id()));

        for (int i = 1; i <= 4; i++) {
            int idx = i;
            AuthorizationDecisionResponse d = inTx(() -> decisionService.evaluate(
                    fixture.principal, "idem-tr004-cb-req-" + idx,
                    paymentRequest(fixture.agentId, fixture.mandateId, fixture.supplierId,
                            fixture.verifiedAccountId, new BigDecimal("10.00"), "INV-CB-" + idx)));
            assertEquals("ALLOW", d.decision());
            inTx(() -> consumeService.consume(
                    fixture.integration, "idem-tr004-cb-con-" + idx,
                    new ConsumeRequest(d.authorizationToken(), d.transactionHash(), fixture.integration.clientId())));
            inTx(() -> confirmationService.confirm(
                    fixture.integration, "idem-tr004-cb-cnf-" + idx,
                    new ExecutionConfirmationRequest(d.decisionId(), "REF-UNK-" + idx, "UNKNOWN",
                            objectMapper.createObjectNode())));
        }
        AuthorizationDecisionResponse blockedByCircuit = inTx(() -> decisionService.evaluate(
                fixture.principal, "idem-tr004-cb-blocked",
                paymentRequest(fixture.agentId, fixture.mandateId, fixture.supplierId,
                        fixture.verifiedAccountId, new BigDecimal("10.00"), "INV-CB-AFTER")));
        assertEquals("DENY", blockedByCircuit.decision());
        assertTrue(blockedByCircuit.reasonCodes().contains("INTEGRATION_CIRCUIT_OPEN_UNKNOWN_RATE"));
    }

    @Test
    void tr005EpochsAndIndependentBankFeedReconciliationFreezesRail() {
        // 1. Authorized execution produces epochs in receipt.
        AuthorizationDecisionResponse allowed = inTx(() -> decisionService.evaluate(
                fixture.principal, "idem-tr005-allow",
                paymentRequest(fixture.agentId, fixture.mandateId, fixture.supplierId,
                        fixture.verifiedAccountId, new BigDecimal("300.00"), "INV-TR005-1")));
        assertEquals("ALLOW", allowed.decision());
        assertEquals(1, allowed.receipt().payload().get("tenantEpoch"));
        assertEquals(1, allowed.receipt().payload().get("mandateEpoch"));

        inTx(() -> consumeService.consume(
                fixture.integration, "idem-tr005-consume",
                new ConsumeRequest(allowed.authorizationToken(), allowed.transactionHash(), fixture.integration.clientId())));
        inTx(() -> confirmationService.confirm(
                fixture.integration, "idem-tr005-confirm",
                new ExecutionConfirmationRequest(allowed.decisionId(), "BANK-MATCH-1", "SUCCEEDED",
                        objectMapper.createObjectNode())));

        // 2. Bank feed contains: 1 matched debit, 1 unmatched SFTP debit, 1 mismatched beneficiary debit.
        ReconciliationService reconciliationService = new ReconciliationService(
                new ReconciliationRepository(appJdbc, objectMapper), auditChainWriter, securityIncidentService, tenantContext);
        ReconciliationBatchResponse batch = inTx(() -> reconciliationService.ingestBankFeed(
                fixture.principal,
                new BankFeedBatchRequest(
                        "BANK_TRANSFER", "USD", "cur-1", null,
                        new BigDecimal("10000.00"), new BigDecimal("9000.00"),
                        List.of(
                                new BankFeedBatchRequest.BankFeedEntry(
                                        "TX-1", "BANK-MATCH-1", "DEBIT", new BigDecimal("300.00"),
                                        "USD", "fp-verified-001", Instant.now()),
                                new BankFeedBatchRequest.BankFeedEntry(
                                        "TX-SFTP-2", null, "DEBIT", new BigDecimal("500.00"),
                                        "USD", "fp-attacker-999", Instant.now()),
                                new BankFeedBatchRequest.BankFeedEntry(
                                        "TX-MISMATCH-3", "BANK-MATCH-1", "DEBIT", new BigDecimal("200.00"),
                                        "USD", "fp-other-888", Instant.now())))));
        assertTrue(batch.balanceReconciled());
        assertEquals(1, batch.matchedCount());
        assertEquals(1, batch.unmatchedCount());
        assertEquals(1, batch.mismatchedCount());
        assertEquals("FAILED", batch.feedHealth());

        // Auto-created CRITICAL security incidents and queued alerts for UNMATCHED and MISMATCHED debits.
        List<Map<String, Object>> reconIncidents = inTx(() -> securityIncidentService.listIncidents(fixture.principal, 20));
        assertEquals(2, reconIncidents.size());
        assertTrue(reconIncidents.stream().allMatch(i -> "CRITICAL".equals(i.get("severity"))));
        List<Map<String, Object>> reconAlerts = inTx(() -> securityIncidentService.listAlerts(fixture.principal, 20));
        assertEquals(2, reconAlerts.size());

        // 2b. An empty balanced batch must NOT auto-reset FAILED -> HEALTHY.
        ReconciliationBatchResponse emptyRetry = inTx(() -> reconciliationService.ingestBankFeed(
                fixture.principal,
                new BankFeedBatchRequest(
                        "BANK_TRANSFER", "USD", "cur-2", "cur-1",
                        new BigDecimal("9000.00"), new BigDecimal("9000.00"), List.of())));
        assertEquals("FAILED", emptyRetry.feedHealth());

        // 2c. A suppressed debit (balance mismatch with 0 entries) must auto-create a CRITICAL integrity incident.
        ReconciliationBatchResponse suppressed = inTx(() -> reconciliationService.ingestBankFeed(
                fixture.principal,
                new BankFeedBatchRequest(
                        "BANK_TRANSFER", "USD", "cur-3", "cur-2",
                        new BigDecimal("9000.00"), new BigDecimal("8500.00"), List.of())));
        assertFalse(suppressed.balanceReconciled());
        assertEquals("FAILED", suppressed.feedHealth());
        List<Map<String, Object>> afterSuppressed = inTx(() -> securityIncidentService.listIncidents(fixture.principal, 20));
        assertTrue(afterSuppressed.stream().anyMatch(i -> "RECONCILIATION_FEED_INTEGRITY".equals(i.get("category"))));

        // 3. Frozen rail blocks subsequent authorization requests.
        AuthorizationDecisionResponse frozen = inTx(() -> decisionService.evaluate(
                fixture.principal, "idem-tr005-frozen",
                paymentRequest(fixture.agentId, fixture.mandateId, fixture.supplierId,
                        fixture.verifiedAccountId, new BigDecimal("100.00"), "INV-TR005-AFTER")));
        assertEquals("DENY", frozen.decision());
        assertTrue(frozen.reasonCodes().contains("INTEGRATION_CIRCUIT_OPEN_UNKNOWN_RATE"));

        // 4. Revoking the mandate atomically increments both mandate and tenant revocation epochs.
        inTx(() -> {
            tenantContext.setTenant(fixture.tenantA);
            return mandateRepository.updateStatus(fixture.tenantA, fixture.mandateId, "REVOKED");
        });
        Long mandateEpoch = adminJdbc.queryForObject(
                "SELECT revocation_epoch FROM mandates WHERE id = ?", Long.class, fixture.mandateId);
        Long tenantEpoch = adminJdbc.queryForObject(
                "SELECT revocation_epoch FROM tenants WHERE id = ?", Long.class, fixture.tenantA);
        // F-27: Single-mandate revocation increments ONLY mandate_epoch (tenant_epoch stays 1).
        assertEquals(2L, mandateEpoch);
        assertEquals(1L, tenantEpoch);
    }

    @Test
    void trackBEmergencyLockdownAndDualControlUnknownResolution() {
        UUID adminAId = UUID.randomUUID();
        UUID secondApproverId = UUID.randomUUID();
        adminJdbc.update("""
                INSERT INTO users (id, tenant_id, external_subject, email, display_name, role)
                VALUES (?, ?, 'sub-admin-lock', 'admin-lock@a.test', 'Admin Lock', 'ADMIN'),
                       (?, ?, 'sub-approver-2', 'approver2@a.test', 'Second Approver', 'APPROVER')
                """, adminAId, fixture.tenantA, secondApproverId, fixture.tenantA);
        TenantActor adminA = new TenantActor(fixture.tenantA, adminAId, "sub-admin-lock", "ADMIN");

        // 1. Create an UNKNOWN execution and verify manual resolution enforces dual control + blocks requester.
        AuthorizationDecisionResponse unk = inTx(() -> decisionService.evaluate(
                fixture.principal, "idem-resolve-1",
                paymentRequest(fixture.agentId, fixture.mandateId, fixture.supplierId,
                        fixture.verifiedAccountId, new BigDecimal("250.00"), "INV-RES-1")));
        assertEquals("ALLOW", unk.decision());
        inTx(() -> consumeService.consume(
                fixture.integration, "idem-resolve-consume",
                new ConsumeRequest(unk.authorizationToken(), unk.transactionHash(), fixture.integration.clientId())));
        inTx(() -> confirmationService.confirm(
                fixture.integration, "idem-resolve-confirm",
                new ExecutionConfirmationRequest(unk.decisionId(), "BANK-UNK-99", "UNKNOWN",
                        objectMapper.createObjectNode())));

        ExecutionResolutionService resolutionService = new ExecutionResolutionService(
                appJdbc, webAuthnService, auditChainWriter, tenantContext);
        // Original requester cannot even start a resolution challenge for their own UNKNOWN execution (403).
        ResponseStatusException requesterChallenge = assertThrows(ResponseStatusException.class, () ->
                inTx(() -> resolutionService.startChallenge(
                        fixture.principal, unk.decisionId(), "CONFIRMED_FAILED", "BANK-STMT-001")));
        assertEquals(HttpStatus.FORBIDDEN, requesterChallenge.getStatusCode());

        // Step 1: First approver (adminA) signs passkey assertion -> PENDING_SECOND_APPROVAL (budget NOT released yet).
        WebAuthnChallengeResponse firstChallenge = inTx(() -> resolutionService.startChallenge(
                adminA, unk.decisionId(), "CONFIRMED_FAILED", "BANK-STMT-001"));
        Map<String, Object> step1 = inTx(() -> resolutionService.resolve(
                adminA, unk.decisionId(),
                new ExecutionResolutionRequest("CONFIRMED_FAILED", "BANK-STMT-001",
                        firstChallenge.challengeId(), objectMapper.createObjectNode())));
        assertEquals("PENDING_SECOND_APPROVAL", step1.get("status"));

        // Same user trying to complete Step 2 fails with 403!
        WebAuthnChallengeResponse selfSecondChallenge = inTx(() -> resolutionService.startChallenge(
                adminA, unk.decisionId(), "CONFIRMED_FAILED", "BANK-STMT-001"));
        ResponseStatusException selfSecond = assertThrows(ResponseStatusException.class, () ->
                inTx(() -> resolutionService.resolve(adminA, unk.decisionId(),
                        new ExecutionResolutionRequest("CONFIRMED_FAILED", "BANK-STMT-001",
                                selfSecondChallenge.challengeId(), objectMapper.createObjectNode()))));
        assertEquals(HttpStatus.FORBIDDEN, selfSecond.getStatusCode());

        // Step 2: Distinct second authenticated approver signs passkey assertion -> COMPLETED (EXECUTION_FAILED).
        TenantActor secondApprover = new TenantActor(fixture.tenantA, secondApproverId, "sub-approver-2", "FINANCE");
        WebAuthnChallengeResponse secondChallenge = inTx(() -> resolutionService.startChallenge(
                secondApprover, unk.decisionId(), "CONFIRMED_FAILED", "BANK-STMT-001"));
        Map<String, Object> resolved = inTx(() -> resolutionService.resolve(
                secondApprover, unk.decisionId(),
                new ExecutionResolutionRequest("CONFIRMED_FAILED", "BANK-STMT-001",
                        secondChallenge.challengeId(), objectMapper.createObjectNode())));
        assertEquals("COMPLETED", resolved.get("status"));
        assertEquals("EXECUTION_FAILED", resolved.get("requestStatus"));
        assertEquals("FAILED", resolved.get("executionStatus"));

        // 2. Emergency Lockdown revokes active mandates, bumps tenant epoch, and blocks new authorizations.
        GatewayRevocationPushService pushService = new GatewayRevocationPushService(appJdbc, objectMapper, "");
        EmergencyLockdownService lockdownService = new EmergencyLockdownService(
                appJdbc, auditChainWriter, securityIncidentService, pushService, tenantContext);
        EmergencyFreezeResponse freeze = inTx(() -> lockdownService.freeze(
                adminA, new EmergencyFreezeRequest("TENANT", null, null, "Suspected credential leak")));
        assertTrue(freeze.newTenantRevocationEpoch() >= 2L);
        assertTrue(freeze.affectedRecords() >= 1);

        AuthorizationDecisionResponse afterFreeze = inTx(() -> decisionService.evaluate(
                fixture.principal, "idem-after-freeze",
                paymentRequest(fixture.agentId, fixture.mandateId, fixture.supplierId,
                        fixture.verifiedAccountId, new BigDecimal("50.00"), "INV-FROZEN-1")));
        assertEquals("DENY", afterFreeze.decision());
        assertTrue(afterFreeze.reasonCodes().contains("MANDATE_NOT_ACTIVE"));

        // Freeze incident created and can only be resolved by ADMIN.
        List<Map<String, Object>> freezeIncidents = inTx(() -> securityIncidentService.listIncidents(adminA, 10));
        assertFalse(freezeIncidents.isEmpty());
        UUID incidentId = (UUID) freezeIncidents.getFirst().get("id");
        ResponseStatusException financeResolve = assertThrows(ResponseStatusException.class, () ->
                inTx(() -> securityIncidentService.resolveIncident(fixture.principal, incidentId, "nope")));
        assertEquals(HttpStatus.FORBIDDEN, financeResolve.getStatusCode());
        Map<String, Object> resolvedIncident = inTx(() ->
                securityIncidentService.resolveIncident(adminA, incidentId, "Investigated and cleared"));
        assertEquals("RESOLVED", resolvedIncident.get("status"));
    }

    @Test
    void v9CoversAssertionJtiReplaySignedAuditCheckpointsAndRlsTables() throws Exception {
        // 1. Agent assertion with jti rejects replay (401).
        KeyPair agentKey = KeyPairGenerator.getInstance("Ed25519").generateKeyPair();
        inTx(() -> agentCredentialService.register(
                fixture.principal, fixture.agentId,
                new AgentCredentialCreateRequest("PRIVATE_KEY_JWT", "agent-jti-k1",
                        Base64.getEncoder().encodeToString(agentKey.getPublic().getEncoded()),
                        Instant.now().plusSeconds(3600))));
        long now = Instant.now().getEpochSecond();
        String header = Base64.getUrlEncoder().withoutPadding().encodeToString(
                objectMapper.writeValueAsBytes(Map.of("alg", "EdDSA", "typ", "JWT", "kid", "agent-jti-k1")));
        String payload = Base64.getUrlEncoder().withoutPadding().encodeToString(
                objectMapper.writeValueAsBytes(Map.of(
                        "iss", fixture.agentId.toString(),
                        "sub", fixture.agentId.toString(),
                        "aud", "trustrail-api",
                        "iat", now,
                        "exp", now + 120,
                        "jti", "once-only-jti-001")));
        String signingInput = header + "." + payload;
        Signature signer = Signature.getInstance("Ed25519");
        signer.initSign(agentKey.getPrivate());
        signer.update(signingInput.getBytes(StandardCharsets.US_ASCII));
        String jwtWithJti = signingInput + "." + Base64.getUrlEncoder().withoutPadding().encodeToString(signer.sign());

        AuthorizationDecisionResponse firstUse = inTx(() -> decisionService.evaluate(
                fixture.approver, "idem-v9-jti-1",
                paymentRequest(fixture.agentId, fixture.mandateId, fixture.supplierId,
                        fixture.verifiedAccountId, new BigDecimal("100.00"), "INV-V9-JTI-1"),
                jwtWithJti));
        assertEquals("ALLOW", firstUse.decision());
        ResponseStatusException jtiReplay = assertThrows(ResponseStatusException.class, () ->
                inTx(() -> decisionService.evaluate(
                        fixture.approver, "idem-v9-jti-2",
                        paymentRequest(fixture.agentId, fixture.mandateId, fixture.supplierId,
                                fixture.verifiedAccountId, new BigDecimal("100.00"), "INV-V9-JTI-2"),
                        jwtWithJti)));
        assertEquals(HttpStatus.UNAUTHORIZED, jtiReplay.getStatusCode());

        // 2. Signed audit checkpoint creation, idempotency, signature verification, and tenant isolation.
        Map<String, Object> cp1 = inTx(() -> auditCheckpointService.createCheckpoint(fixture.auditor));
        Map<String, Object> cp2 = inTx(() -> auditCheckpointService.createCheckpoint(fixture.auditor));
        assertEquals(cp1.get("chainSeq"), cp2.get("chainSeq"));
        assertEquals(cp1.get("eventHash"), cp2.get("eventHash"));
        String cpJson = objectMapper.writeValueAsString(cp1.get("payload"));
        assertTrue(DecisionSigningService.verifyEd25519(
                keyV1.publicKeyX509Base64(), cpJson.getBytes(StandardCharsets.UTF_8), String.valueOf(cp1.get("signature"))));
        assertEquals(1, inTx(() -> auditCheckpointService.listCheckpoints(fixture.auditor, 10)).size());
        assertTrue(inTx(() -> auditCheckpointService.listCheckpoints(fixture.tenantBAdmin, 10)).isEmpty());

        // 3. Business obligations distinguish billing periods and isolate across tenants via RLS.
        UUID obId = inTx(() -> {
            tenantContext.setTenant(fixture.tenantA);
            return appJdbc.queryForObject("""
                    INSERT INTO business_obligations (
                        tenant_id, supplier_id, normalized_invoice_ref, billing_period,
                        milestone_key, original_amount, currency, created_by
                    ) VALUES (?, ?, 'inv-sub-001', '2026-12', 'FULL', 150.00, 'USD', ?)
                    RETURNING id
                    """, UUID.class, fixture.tenantA, fixture.supplierId, fixture.principal.userId());
        });
        assertNotNull(obId);
        Integer obVisibleToB = inTx(() -> {
            tenantContext.setTenant(fixture.tenantB);
            return appJdbc.queryForObject("SELECT COUNT(*) FROM business_obligations WHERE id = ?", Integer.class, obId);
        });
        assertEquals(0, obVisibleToB);

        // 4. Gateway registry isolates across tenants via RLS.
        UUID gwId = inTx(() -> {
            tenantContext.setTenant(fixture.tenantA);
            return appJdbc.queryForObject("""
                    INSERT INTO gateway_instances (tenant_id, gateway_id, name, created_by)
                    VALUES (?, 'gw-prod-1', 'Primary Customer Gateway', ?)
                    RETURNING id
                    """, UUID.class, fixture.tenantA, fixture.principal.userId());
        });
        assertNotNull(gwId);
        Integer gwVisibleToB = inTx(() -> {
            tenantContext.setTenant(fixture.tenantB);
            return appJdbc.queryForObject("SELECT COUNT(*) FROM gateway_instances WHERE id = ?", Integer.class, gwId);
        });
        assertEquals(0, gwVisibleToB);
    }

    private <T> T inTx(java.util.function.Supplier<T> work) {
        return appTx.execute(status -> work.get());
    }

    private AuthorizationEvaluationRequest paymentRequest(
            UUID agentId, UUID mandateId, UUID supplierId, UUID bankAccountId,
            BigDecimal amount, String invoiceRef) {
        return new AuthorizationEvaluationRequest(
                agentId,
                mandateId,
                fixture.integration.clientId(),
                new PaymentActionRequest("INVOICE_PAYMENT", supplierId, bankAccountId,
                        invoiceRef, amount, "USD", invoiceRef),
                Map.of("source", "acceptance-test"));
    }

    private Fixture seedFixture() {
        UUID tenantA = UUID.randomUUID();
        UUID tenantB = UUID.randomUUID();
        UUID principalId = UUID.randomUUID();
        UUID approverId = UUID.randomUUID();
        UUID auditorId = UUID.randomUUID();
        UUID tenantBAdminId = UUID.randomUUID();
        UUID agentId = UUID.randomUUID();
        UUID supplierId = UUID.randomUUID();
        UUID otherSupplierId = UUID.randomUUID();
        UUID verifiedAccountId = UUID.randomUUID();
        UUID unverifiedAccountId = UUID.randomUUID();
        UUID otherSupplierAccountId = UUID.randomUUID();
        UUID integrationRowId = UUID.randomUUID();
        String integrationClientId = "test-integration-client";
        UUID mandateId = UUID.randomUUID();
        UUID expiredMandateId = UUID.randomUUID();

        adminJdbc.update("INSERT INTO tenants (id, name, slug) VALUES (?, 'Tenant A', 'tenant-a'), (?, 'Tenant B', 'tenant-b')",
                tenantA, tenantB);
        adminJdbc.update("""
                INSERT INTO users (id, tenant_id, external_subject, email, display_name, role)
                VALUES (?, ?, 'sub-principal', 'principal@a.test', 'Principal', 'FINANCE'),
                       (?, ?, 'sub-approver', 'approver@a.test', 'Approver', 'FINANCE'),
                       (?, ?, 'sub-auditor', 'auditor@a.test', 'Auditor', 'AUDITOR'),
                       (?, ?, 'sub-b-admin', 'admin@b.test', 'Tenant B Admin', 'ADMIN')
                """, principalId, tenantA, approverId, tenantA, auditorId, tenantA, tenantBAdminId, tenantB);
        adminJdbc.update("""
                INSERT INTO agents (id, tenant_id, agent_key, name, owner_user_id, environment, status)
                VALUES (?, ?, 'ap-agent-1', 'AP Agent', ?, 'DEV', 'ACTIVE')
                """, agentId, tenantA, principalId);
        adminJdbc.update("""
                INSERT INTO suppliers (id, tenant_id, supplier_key, name, country_code, status)
                VALUES (?, ?, 'sup-abc', 'ABC Supplies', 'US', 'ACTIVE'),
                       (?, ?, 'sup-other', 'Other Corp', 'US', 'ACTIVE')
                """, supplierId, tenantA, otherSupplierId, tenantA);
        adminJdbc.update("""
                INSERT INTO supplier_bank_accounts (
                    id, tenant_id, supplier_id, account_fingerprint, masked_account, bank_country, currency,
                    verification_status, verified_by, verified_at, status
                ) VALUES
                  (?, ?, ?, 'fp-verified-001', '****1111', 'US', 'USD', 'VERIFIED', ?, now(), 'ACTIVE'),
                  (?, ?, ?, 'fp-unverified-002', '****2222', 'US', 'USD', 'PENDING', NULL, NULL, 'ACTIVE'),
                  (?, ?, ?, 'fp-other-003', '****3333', 'US', 'USD', 'VERIFIED', ?, now(), 'ACTIVE')
                """,
                verifiedAccountId, tenantA, supplierId, approverId,
                unverifiedAccountId, tenantA, supplierId,
                otherSupplierAccountId, tenantA, otherSupplierId, approverId);
        adminJdbc.update("""
                INSERT INTO integration_clients (id, tenant_id, client_id, name, status, created_by)
                VALUES (?, ?, ?, 'Test Integration', 'ACTIVE', ?)
                """, integrationRowId, tenantA, integrationClientId, principalId);

        String supplierScope = "{\"allowedSupplierIds\":[\"" + supplierId + "\"]}";
        String constraints = "{\"humanApprovalAbove\":3000}";
        Instant now = Instant.now().truncatedTo(ChronoUnit.SECONDS);
        adminJdbc.update("""
                INSERT INTO mandates (
                    id, tenant_id, mandate_key, agent_id, principal_user_id, action_type, status,
                    max_amount, max_per_transaction, currency, supplier_scope, constraints,
                    valid_from, expires_at, signed_payload, signature, signing_key_id, created_by, approved_by
                ) VALUES
                  (?, ?, 'mnd-active', ?, ?, 'INVOICE_PAYMENT', 'ACTIVE',
                   5000.00, 5000.00, 'USD', CAST(? AS jsonb), CAST(? AS jsonb),
                   ?, ?, '{}'::jsonb, 'sig', 'test-mandate-key', ?, ?),
                  (?, ?, 'mnd-expired', ?, ?, 'INVOICE_PAYMENT', 'ACTIVE',
                   5000.00, 5000.00, 'USD', CAST(? AS jsonb), '{}'::jsonb,
                   ?, ?, '{}'::jsonb, 'sig', 'test-mandate-key', ?, ?)
                """,
                mandateId, tenantA, agentId, principalId, supplierScope, constraints,
                Timestamp.from(now.minusSeconds(3600)), Timestamp.from(now.plusSeconds(86400)),
                principalId, approverId,
                expiredMandateId, tenantA, agentId, principalId, supplierScope,
                Timestamp.from(now.minusSeconds(86400)), Timestamp.from(now.minusSeconds(60)),
                principalId, approverId);

        return new Fixture(
                tenantA, tenantB,
                new TenantActor(tenantA, principalId, "sub-principal", "FINANCE"),
                new TenantActor(tenantA, approverId, "sub-approver", "FINANCE"),
                new TenantActor(tenantA, auditorId, "sub-auditor", "AUDITOR"),
                new TenantActor(tenantB, tenantBAdminId, "sub-b-admin", "ADMIN"),
                new IntegrationActor(tenantA, integrationRowId, integrationClientId),
                agentId, supplierId, otherSupplierId,
                verifiedAccountId, unverifiedAccountId, otherSupplierAccountId,
                mandateId, expiredMandateId);
    }

    @Test
    void beneficiaryChangeAndRevocationBlockPreviouslyAuthorizedPaymentsAndAuditEveryTransition() {
        SupplierPassportService supplierService = new SupplierPassportService(
                new SupplierRepository(appJdbc), new SupplierAuditRepository(auditChainWriter),
                tenantContext, 86_400);

        // 1. Add and verify a fresh supplier bank account (maker-checker + cooling-off).
        com.trustrail.api.supplier.BankAccountResponse added = inTx(() -> supplierService.addBankAccount(
                fixture.principal, fixture.supplierId,
                new com.trustrail.api.supplier.BankAccountCreateRequest(
                        "fp-lifecycle-v1", "****1111", "US", "USD", "ev-life-1")));
        assertEquals("PENDING", added.verificationStatus());
        assertEquals(1, added.accountVersion());

        // Self-verification MUST fail.
        assertEquals(HttpStatus.FORBIDDEN, assertThrows(ResponseStatusException.class,
                () -> inTx(() -> supplierService.verifyBankAccount(fixture.principal, added.id()))).getStatusCode());

        // Second user verifies; clear cooling-off for decision issuance.
        com.trustrail.api.supplier.BankAccountResponse verified = inTx(
                () -> supplierService.verifyBankAccount(fixture.approver, added.id()));
        assertEquals("VERIFIED", verified.verificationStatus());
        adminJdbc.update("UPDATE supplier_bank_accounts SET activates_at = now() - interval '1 minute' WHERE id = ?",
                added.id());

        // 2. Authorize payment against v1, then CHANGE bank account BEFORE consume.
        AuthorizationDecisionResponse authBeforeChange = inTx(() -> decisionService.evaluate(
                fixture.principal, "idem-benef-change-1",
                paymentRequest(fixture.agentId, fixture.mandateId, fixture.supplierId,
                        added.id(), new BigDecimal("100.00"), "INV-BEN-CHANGE-1")));
        assertEquals("ALLOW", authBeforeChange.decision());

        com.trustrail.api.supplier.BankAccountResponse changed = inTx(() -> supplierService.changeBankAccount(
                fixture.principal, added.id(),
                new com.trustrail.api.supplier.BankAccountChangeRequest(
                        "fp-lifecycle-v2", "****2222", "US", "USD", "ev-life-2")));
        assertEquals("PENDING", changed.verificationStatus());
        assertEquals(2, changed.accountVersion());
        assertNull(changed.verifiedBy());
        assertNull(changed.activatesAt());

        // Previously authorized token MUST be rejected at consume time (409).
        assertEquals(HttpStatus.CONFLICT, assertThrows(ResponseStatusException.class,
                () -> inTx(() -> consumeService.consume(
                        fixture.integration, "idem-ben-consume-changed",
                        new ConsumeRequest(authBeforeChange.authorizationToken(),
                                authBeforeChange.transactionHash(), fixture.integration.clientId())))).getStatusCode());

        // Self-verify by changer MUST fail (403); approver re-verifies; cooling-off blocks immediate use.
        assertEquals(HttpStatus.FORBIDDEN, assertThrows(ResponseStatusException.class,
                () -> inTx(() -> supplierService.verifyBankAccount(fixture.principal, added.id()))).getStatusCode());
        com.trustrail.api.supplier.BankAccountResponse reVerified = inTx(
                () -> supplierService.verifyBankAccount(fixture.approver, added.id()));
        assertEquals("VERIFIED", reVerified.verificationStatus());
        assertTrue(reVerified.activatesAt().isAfter(Instant.now()));
        adminJdbc.update("UPDATE supplier_bank_accounts SET activates_at = now() - interval '1 minute' WHERE id = ?",
                added.id());

        // 3. Authorize payment against v2, then REVOKE bank account BEFORE consume.
        AuthorizationDecisionResponse authBeforeRevoke = inTx(() -> decisionService.evaluate(
                fixture.principal, "idem-benef-revoke-1",
                paymentRequest(fixture.agentId, fixture.mandateId, fixture.supplierId,
                        added.id(), new BigDecimal("100.00"), "INV-BEN-REVOKE-1")));
        assertEquals("ALLOW", authBeforeRevoke.decision());

        com.trustrail.api.supplier.BankAccountResponse revoked = inTx(() -> supplierService.revokeBankAccount(
                fixture.approver, added.id(),
                new com.trustrail.api.supplier.BankAccountRevokeRequest("Suspected account takeover")));
        assertEquals("REVOKED", revoked.status());
        assertEquals(3, revoked.accountVersion());

        // Previously authorized token MUST be rejected at consume time (409).
        assertEquals(HttpStatus.CONFLICT, assertThrows(ResponseStatusException.class,
                () -> inTx(() -> consumeService.consume(
                        fixture.integration, "idem-ben-consume-revoked",
                        new ConsumeRequest(authBeforeRevoke.authorizationToken(),
                                authBeforeRevoke.transactionHash(), fixture.integration.clientId())))).getStatusCode());

        // Modifying or re-verifying a revoked account MUST fail (409).
        assertEquals(HttpStatus.CONFLICT, assertThrows(ResponseStatusException.class,
                () -> inTx(() -> supplierService.verifyBankAccount(fixture.approver, added.id()))).getStatusCode());
        assertEquals(HttpStatus.CONFLICT, assertThrows(ResponseStatusException.class,
                () -> inTx(() -> supplierService.changeBankAccount(
                        fixture.principal, added.id(),
                        new com.trustrail.api.supplier.BankAccountChangeRequest(
                                "fp-lifecycle-v3", "****3333", "US", "USD", "ev-life-3")))).getStatusCode());

        // 4. Every mapping lifecycle change MUST be recorded in the audit chain.
        List<String> eventTypes = adminJdbc.queryForList("""
                SELECT event_type FROM audit_events
                WHERE tenant_id = ? AND resource_id = ?
                ORDER BY chain_seq ASC
                """, String.class, fixture.tenantA, added.id());
        assertTrue(eventTypes.contains("SUPPLIER_BANK_ACCOUNT_ADDED"));
        assertTrue(eventTypes.contains("SUPPLIER_BANK_ACCOUNT_VERIFIED"));
        assertTrue(eventTypes.contains("SUPPLIER_BANK_ACCOUNT_CHANGED"));
        assertTrue(eventTypes.contains("SUPPLIER_BANK_ACCOUNT_REVOKED"));
    }

    @Test
    void phase4BeneficiarySyncOutboxHandlesVerificationFailureRecoveryDeadLetterAndCoolingOff() {
        // Register an active gateway for tenant A so outbox enqueues sync events.
        String gwId = "gw-p4-" + UUID.randomUUID().toString().substring(0, 8);
        inTx(() -> {
            tenantContext.setTenant(fixture.tenantA);
            adminJdbc.update("""
                    INSERT INTO gateway_instances (tenant_id, gateway_id, name, endpoint_url, status, created_by)
                    VALUES (?, ?, 'Phase 4 Test Gateway', 'https://gw.example.com', 'ACTIVE', ?)
                    """, fixture.tenantA, gwId, fixture.principal.userId());
            return null;
        });

        java.util.concurrent.atomic.AtomicBoolean gatewayUp = new java.util.concurrent.atomic.AtomicBoolean(false);
        com.trustrail.api.security.GatewayRevocationPushService stubPush =
                new com.trustrail.api.security.GatewayRevocationPushService(null, objectMapper, "tok") {
                    @Override
                    public DeliveryResult deliverBeneficiaryUpdateDetailed(
                            String baseUrl, String targetGw, String tenantId, String supplierId,
                            String bankAccountId, String fp, int version, String status,
                            long activatesAt, long updatedAt, DecisionSigner signer) {
                        return gatewayUp.get()
                                ? new DeliveryResult(true, null)
                                : new DeliveryResult(false, "Simulated gateway outage");
                    }
                };
        com.trustrail.api.supplier.BeneficiarySyncOutboxService outbox =
                new com.trustrail.api.supplier.BeneficiarySyncOutboxService(
                        appJdbc, tenantContext, stubPush,
                        TenantDecisionSignerResolver.single(keyV1), objectMapper, 2);
        SupplierPassportService syncedSupplierService = new SupplierPassportService(
                new SupplierRepository(appJdbc), new SupplierAuditRepository(auditChainWriter),
                tenantContext, 86_400, outbox);

        // 1. Verification succeeds while ACTIVE sync FAILS -> syncStatus=PENDING, paymentReady=false.
        com.trustrail.api.supplier.BankAccountResponse added = inTx(() -> syncedSupplierService.addBankAccount(
                fixture.principal, fixture.supplierId,
                new com.trustrail.api.supplier.BankAccountCreateRequest(
                        "fp-p4-1", "****4444", "US", "USD", "ev-p4-1")));
        com.trustrail.api.supplier.BankAccountResponse verified = inTx(
                () -> syncedSupplierService.verifyBankAccount(fixture.approver, added.id()));
        assertEquals("VERIFIED", verified.verificationStatus());
        assertEquals("PENDING", verified.syncStatus());
        assertFalse(verified.paymentReady());
        assertTrue(verified.activatesAt().isAfter(Instant.now()));

        // 2. Second failed attempt reaches max_attempts=2 -> DEAD_LETTER + CRITICAL security incident/alert!
        Map<String, Integer> dlqRun = inTx(() -> outbox.processPendingForAccount(
                fixture.tenantA, added.id(), 10, Instant.now().plusSeconds(120)));
        assertEquals(1, dlqRun.get("deadLettered"));
        assertEquals(1L, inTx(() -> outbox.deadLetterCount(fixture.tenantA)));
        Integer critIncidents = adminJdbc.queryForObject("""
                SELECT COUNT(*) FROM security_incidents
                WHERE tenant_id = ? AND category = 'BENEFICIARY_SYNC_DEAD_LETTER' AND resource_id = ?
                """, Integer.class, fixture.tenantA, added.id());
        assertEquals(1, critIncidents);

        // 3. Requeue DEAD_LETTER, restore gateway -> SENT with acknowledged_at!
        UUID outboxId = inTx(() -> outbox.listByAccount(fixture.tenantA, added.id()).getFirst().id());
        assertTrue(inTx(() -> outbox.requeueDeadLetter(fixture.tenantA, outboxId)));
        gatewayUp.set(true);
        Map<String, Integer> recoveredRun = inTx(() -> outbox.processPendingForAccount(
                fixture.tenantA, added.id(), 10, Instant.now().plusSeconds(5)));
        assertEquals(1, recoveredRun.get("sent"));

        // 4. Even when SYNCED, paymentReady stays FALSE while cooling-off has not expired.
        com.trustrail.api.supplier.BankAccountResponse duringCooling = inTx(
                () -> syncedSupplierService.getBankAccountStatus(fixture.approver, added.id()));
        assertEquals("SYNCED", duringCooling.syncStatus());
        assertFalse(duringCooling.paymentReady());

        // 5. After cooling-off expires AND SYNCED, paymentReady becomes TRUE.
        adminJdbc.update("UPDATE supplier_bank_accounts SET activates_at = now() - interval '1 minute' WHERE id = ?",
                added.id());
        com.trustrail.api.supplier.BankAccountResponse ready = inTx(
                () -> syncedSupplierService.getBankAccountStatus(fixture.approver, added.id()));
        assertEquals("SYNCED", ready.syncStatus());
        assertTrue(ready.paymentReady());

        // 6. Gateway unavailable during bank-account change -> PENDING v2 outbox persisted atomically.
        gatewayUp.set(false);
        com.trustrail.api.supplier.BankAccountResponse changed = inTx(() -> syncedSupplierService.changeBankAccount(
                fixture.principal, added.id(),
                new com.trustrail.api.supplier.BankAccountChangeRequest(
                        "fp-p4-2", "****5555", "US", "USD", "ev-p4-2")));
        assertEquals(2, changed.accountVersion());
        assertEquals("PENDING", changed.syncStatus());
        assertFalse(changed.paymentReady());

        // Recovery delivers the v2 PENDING change cleanly.
        gatewayUp.set(true);
        Map<String, Integer> changeRecovered = inTx(() -> outbox.processPendingForAccount(
                fixture.tenantA, added.id(), 10, Instant.now().plusSeconds(120)));
        assertEquals(1, changeRecovered.get("sent"));
        assertEquals("SYNCED", inTx(() -> outbox.syncStatusForAccount(fixture.tenantA, added.id(), 2, "PENDING")));
    }

    private static DecisionSigningService generateSigner(String keyId) {
        try {
            KeyPair pair = KeyPairGenerator.getInstance("Ed25519").generateKeyPair();
            return new DecisionSigningService(
                    Base64.getEncoder().encodeToString(pair.getPrivate().getEncoded()),
                    Base64.getEncoder().encodeToString(pair.getPublic().getEncoded()),
                    keyId);
        } catch (Exception exception) {
            throw new IllegalStateException("Ed25519 unavailable", exception);
        }
    }

    private record Fixture(
            UUID tenantA,
            UUID tenantB,
            TenantActor principal,
            TenantActor approver,
            TenantActor auditor,
            TenantActor tenantBAdmin,
            IntegrationActor integration,
            UUID agentId,
            UUID supplierId,
            UUID otherSupplierId,
            UUID verifiedAccountId,
            UUID unverifiedAccountId,
            UUID otherSupplierAccountId,
            UUID mandateId,
            UUID expiredMandateId) { }

    private static final class StubWebAuthnService extends WebAuthnService {

        private final Map<UUID, String> challenges = new HashMap<>();

        StubWebAuthnService(
                JdbcTemplate jdbcTemplate, ObjectMapper objectMapper,
                AuditChainWriter auditChainWriter, TenantContext tenantContext) {
            super(jdbcTemplate, objectMapper, null, auditChainWriter, tenantContext,
                    "localhost", "TrustRail", "http://localhost:8081", false);
        }

        @Override
        public WebAuthnChallengeResponse startActionApproval(TenantActor actor, String payloadHash) {
            UUID id = UUID.randomUUID();
            challenges.put(id, actor.userId() + ":" + payloadHash);
            return new WebAuthnChallengeResponse(id, new ObjectMapper().createObjectNode());
        }

        @Override
        public VerifiedWebAuthnAssertion verifyActionApproval(
                TenantActor actor, UUID challengeId, String expectedPayloadHash,
                com.fasterxml.jackson.databind.JsonNode assertion) {
            String stored = challenges.get(challengeId);
            if (stored == null || !stored.equals(actor.userId() + ":" + expectedPayloadHash)) {
                throw new ResponseStatusException(HttpStatus.CONFLICT, "Challenge hash mismatch");
            }
            challenges.remove(challengeId);
            return new VerifiedWebAuthnAssertion(challengeId, "stub-cred-001", "stub-assertion");
        }
    }
}
