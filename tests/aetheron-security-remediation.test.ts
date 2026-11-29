import fs from 'node:fs';
import http from 'node:http';
import path from 'node:path';
import request from 'supertest';
import { WebSocket } from 'ws';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { createSecurityApiApp } from '../server/app.ts';
import {
  getConfig,
  isAiStudioSharedPreviewRuntime,
  resolveRuntimeEnvironment,
  validateConfigSecurity,
} from '../server/config.ts';
import { DistributedReplayService } from '../server/security/distributedReplay.ts';
import { getDurableQueueProvider } from '../server/services/agentRuntime/durableQueueAdapter.ts';
import {
  clearOperatorRoleOverridesForTests,
  clearRevokedSessionsForTests,
  issueAdminSessionToken,
  setFirebaseTokenVerifierForTests,
  setUserRoleLookupForTests,
} from '../server/security/auth.ts';
import {
  InMemoryRedisClusterAdapter,
  setRedisAdapterForTests,
} from '../server/security/redisClient.ts';
import {
  AGENT_RUNTIME_WS_PATH,
  attachAgentRealtimeWebSocketServer,
  type AgentRealtimeWebSocketHandle,
} from '../server/services/agentRuntime/agentRealtimeWebSocketServer.ts';

function connectWsWithUpgradeCheck(
  url: string,
  headers?: Record<string, string>
): Promise<{ ws?: WebSocket; upgradeStatusCode?: number }> {
  return new Promise((resolve) => {
    const ws = new WebSocket(url, { headers });
    let settled = false;
    ws.once('open', () => {
      if (settled) return;
      settled = true;
      resolve({ ws });
    });
    ws.once('unexpected-response', (_req, res) => {
      if (settled) return;
      settled = true;
      resolve({ upgradeStatusCode: res.statusCode });
    });
    ws.once('error', () => {
      if (settled) return;
      settled = true;
      resolve({ upgradeStatusCode: 0 });
    });
  });
}

function waitForWsMessage(
  ws: WebSocket,
  predicate: (msg: Record<string, unknown>) => boolean,
  timeoutMs = 2500
): Promise<Record<string, unknown>> {
  return new Promise((resolve, reject) => {
    const timer = setTimeout(() => {
      ws.off('message', onMsg);
      reject(new Error('Timed out waiting for WebSocket message.'));
    }, timeoutMs);
    const onMsg = (raw: Buffer | ArrayBuffer | Buffer[]) => {
      try {
        const parsed = JSON.parse(raw.toString()) as Record<string, unknown>;
        if (predicate(parsed)) {
          clearTimeout(timer);
          ws.off('message', onMsg);
          resolve(parsed);
        }
      } catch {
        // ignore
      }
    };
    ws.on('message', onMsg);
  });
}

describe('AETHERON / TrustFabric Nexus — Full-Repository Security Audit Remediation Suite', () => {
  const originalEnv = { ...process.env };

  beforeEach(() => {
    process.env.TRUSTFABRIC_ENV = 'test';
    process.env.TRUSTFABRIC_ADMIN_KEY = 'tf_test_admin_key_remediation_2026_strong';
    process.env.TRUSTFABRIC_SESSION_SECRET =
      'tf_test_session_secret_remediation_2026_strong';
    process.env.TRUSTFABRIC_TRUST_PROXY = 'false';
    process.env.TRUSTFABRIC_CORS_ORIGINS = 'https://trusted-console.example';
    clearRevokedSessionsForTests();
    clearOperatorRoleOverridesForTests();
    setFirebaseTokenVerifierForTests(null);
    setUserRoleLookupForTests(null);
  });

  afterEach(() => {
    clearRevokedSessionsForTests();
    clearOperatorRoleOverridesForTests();
    setFirebaseTokenVerifierForTests(null);
    setUserRoleLookupForTests(null);
    setRedisAdapterForTests(null);
    for (const key of Object.keys(process.env)) {
      if (!(key in originalEnv)) {
        delete process.env[key];
      }
    }
    Object.assign(process.env, originalEnv);
  });

  it('1. Blocks prototype-pollution keys globally across all /api/* JSON endpoints', async () => {
    const { app } = createSecurityApiApp({ seed: true });
    const adminToken = issueAdminSessionToken('sec-auditor', 3600, 'SUPER_ADMIN');

    const protoPayload = '{"name":"Test","__proto__":{"pollutedGlobal":true}}';
    const resPolicy = await request(app)
      .post('/api/v1/policies')
      .set('Authorization', `Bearer ${adminToken}`)
      .set('Content-Type', 'application/json')
      .send(protoPayload);
    expect(resPolicy.status).toBe(400);
    expect(String(resPolicy.body.detail || '')).toMatch(/prototype-pollution/i);
    expect(({} as Record<string, unknown>).pollutedGlobal).toBeUndefined();

    const nestedConstructorPayload = JSON.stringify({
      agent_id: 'AGT-FIN-001',
      resource: 'FINANCIAL_DB',
      action: 'read',
      purpose: 'test',
      request_id: 'REQ-PROTO-01',
      meta: { constructor: { prototype: { hacked: true } } },
    });
    const resGateway = await request(app)
      .post('/api/v1/gateway/evaluate')
      .set('Content-Type', 'application/json')
      .send(nestedConstructorPayload);
    expect(resGateway.status).toBe(400);
    expect(String(resGateway.body.detail || '')).toMatch(/prototype-pollution/i);
  });

  it('2. Redacts PhantomNet active_decoys_count & rules_active from unauthenticated /health while disclosing them to authenticated admins', async () => {
    const { app } = createSecurityApiApp({ seed: true });
    const adminToken = issueAdminSessionToken('sec-admin', 3600, 'SECURITY_ADMIN');

    const unauth = await request(app).get('/api/v1/phantomnet/health');
    expect(unauth.status).toBe(200);
    expect(unauth.body.status).toBe('ACTIVE');
    expect(unauth.body.active_decoys_count).toBeNull();
    expect(unauth.body.rules_active).toBeNull();

    const auth = await request(app)
      .get('/api/v1/phantomnet/health')
      .set('Authorization', `Bearer ${adminToken}`);
    expect(auth.status).toBe(200);
    expect(typeof auth.body.active_decoys_count).toBe('number');
    expect(auth.body.active_decoys_count).toBeGreaterThanOrEqual(1);
    expect(auth.body.rules_active).toBe(12);
  });

  it('3. Blocks WebSocket CSWSH Origin bypass via spoofed X-Forwarded-Host when trustProxy is false, and enforces pre-auth flood & subscription caps', async () => {
    const { app, store } = createSecurityApiApp({ seed: true });
    const server = http.createServer(app);
    const wsHandle: AgentRealtimeWebSocketHandle = attachAgentRealtimeWebSocketServer(
      server,
      store,
      {
        maxConnections: 40,
        authTimeoutMs: 4000,
      }
    );

    await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
    const addr = server.address();
    const port = typeof addr === 'object' && addr ? addr.port : 0;
    const wsUrl = `ws://127.0.0.1:${port}${AGENT_RUNTIME_WS_PATH}`;
    const openSockets: WebSocket[] = [];

    try {
      // 3a. Spoofed X-Forwarded-Host matching evil Origin MUST be rejected (403) when trustProxy=false
      const spoofRes = await connectWsWithUpgradeCheck(wsUrl, {
        Origin: 'https://evil.attacker.example',
        'X-Forwarded-Host': 'evil.attacker.example',
      });
      expect(spoofRes.upgradeStatusCode).toBe(403);

      // 3b. Unauthenticated pre-auth connection flood from same IP hits 429 cap (max 5 pending per IP)
      for (let i = 0; i < 5; i += 1) {
        const conn = await connectWsWithUpgradeCheck(wsUrl, {
          Origin: 'https://trusted-console.example',
        });
        expect(conn.ws).toBeDefined();
        if (conn.ws) openSockets.push(conn.ws);
      }
      const sixthUnauth = await connectWsWithUpgradeCheck(wsUrl, {
        Origin: 'https://trusted-console.example',
      });
      expect(sixthUnauth.upgradeStatusCode).toBe(429);

      // Close unauthenticated pending sockets
      for (const s of openSockets) s.close();
      openSockets.length = 0;
      await new Promise((r) => setTimeout(r, 80));

      // 3c. Authenticated operator subscription cap (max 50 per connection)
      const adminToken = issueAdminSessionToken('ws-sec-admin', 3600, 'SUPER_ADMIN');
      const authConn = await connectWsWithUpgradeCheck(wsUrl, {
        Origin: 'https://trusted-console.example',
        Authorization: `Bearer ${adminToken}`,
      });
      expect(authConn.ws).toBeDefined();
      const ws = authConn.ws!;
      openSockets.push(ws);

      // Send 50 valid agent subscriptions in two waves below WS message rate limit?
      // Verify single-socket limit via separate handle with higher rateLimitMaxMessages
      ws.close();
      await wsHandle.shutdown('phase-1-done');

      const wsHandle2 = attachAgentRealtimeWebSocketServer(server, store, {
        maxConnections: 40,
        rateLimitMaxMessages: 120,
      });
      try {
        const conn2 = await connectWsWithUpgradeCheck(wsUrl, {
          Origin: 'https://trusted-console.example',
          Authorization: `Bearer ${adminToken}`,
        });
        expect(conn2.ws).toBeDefined();
        const ws2 = conn2.ws!;
        openSockets.push(ws2);

        for (let i = 1; i <= 50; i += 1) {
          ws2.send(JSON.stringify({ type: 'subscribe', agentId: `AGT-CAP-${i}` }));
        }
        const limitErrPromise = waitForWsMessage(
          ws2,
          (m) => m.type === 'error' && m.code === 'SUBSCRIPTION_LIMIT_EXCEEDED'
        );
        ws2.send(JSON.stringify({ type: 'subscribe', agentId: 'AGT-CAP-51' }));
        const limitErr = await limitErrPromise;
        expect(limitErr.code).toBe('SUBSCRIPTION_LIMIT_EXCEEDED');
      } finally {
        await wsHandle2.shutdown('test-complete');
      }
    } finally {
      for (const s of openSockets) {
        try {
          s.terminate();
        } catch {
          // ignore
        }
      }
      await new Promise<void>((resolve) => server.close(() => resolve()));
    }
  });

  it('4. Prevents cross-tenant X-Tenant-Id spoofing when verified Firebase token carries tenant_id or in production', async () => {
    setFirebaseTokenVerifierForTests(async (token) => {
      if (token === 'token-tenant-a') {
        return {
          uid: 'uid-analyst-a',
          email: 'analyst-a@corp.example',
          email_verified: true,
          rbac_role: 'SECURITY_ANALYST',
          tenant_id: 'tenant-verified-alpha',
        };
      }
      if (token === 'token-no-tenant') {
        return {
          uid: 'uid-analyst-notenant',
          email: 'analyst-notenant@corp.example',
          email_verified: true,
          rbac_role: 'SECURITY_ANALYST',
        };
      }
      throw new Error('Invalid token');
    });

    const { app } = createSecurityApiApp({ seed: true });

    // Analyst bound to tenant-verified-alpha tries to forge X-Tenant-Id: tenant-victim-beta
    const createRes = await request(app)
      .post('/api/v1/agent-runtime/memory')
      .set('Authorization', 'Bearer token-tenant-a')
      .set('X-Tenant-Id', 'tenant-victim-beta')
      .send({
        agentId: 'AGT-RES-001',
        category: 'EPISODIC',
        scope: 'AGENT_PRIVATE',
        title: 'Tenant binding security test',
        summary: 'Verifies spoofed X-Tenant-Id is ignored when verified tenant claim exists.',
        content: 'Verified tenant binding payload content.',
      });
    expect(createRes.status).toBe(201);
    expect(createRes.body.memory.tenant_id ?? createRes.body.memory.tenantId).toBe(
      'tenant-verified-alpha'
    );

    // In production, non-SUPER_ADMIN without verified tenant claim cannot switch tenants via X-Tenant-Id
    process.env.NODE_ENV = 'production';
    process.env.TRUSTFABRIC_ENV = 'production';
    setRedisAdapterForTests(new InMemoryRedisClusterAdapter());
    const prodRes = await request(app)
      .post('/api/v1/agent-runtime/memory')
      .set('Authorization', 'Bearer token-no-tenant')
      .set('X-Tenant-Id', 'tenant-victim-beta')
      .send({
        agentId: 'AGT-RES-001',
        category: 'EPISODIC',
        scope: 'AGENT_PRIVATE',
        title: 'Production tenant header lock test',
        summary: 'Verifies untrusted X-Tenant-Id is ignored in production.',
        content: 'Production tenant lock verification payload.',
      });
    expect(prodRes.status).toBe(201);
    expect(prodRes.body.memory.tenant_id ?? prodRes.body.memory.tenantId).toBe(
      'default-tenant'
    );
  });

  it('5. Verifies legacy Python backend static security invariants (no hardcoded secrets, auth on sensitive routes, security headers, body ceiling)', () => {
    const root = process.cwd();
    const pyConfig = fs.readFileSync(path.join(root, 'backend/app/config.py'), 'utf8');
    const pyEnv = fs.readFileSync(path.join(root, 'backend/.env.example'), 'utf8');
    const pyMain = fs.readFileSync(path.join(root, 'backend/app/main.py'), 'utf8');
    const pyGateway = fs.readFileSync(path.join(root, 'backend/app/api/routes/gateway.py'), 'utf8');
    const pyAudit = fs.readFileSync(path.join(root, 'backend/app/api/routes/audit.py'), 'utf8');
    const pyAgents = fs.readFileSync(path.join(root, 'backend/app/api/routes/agents.py'), 'utf8');
    const pyDataShadow = fs.readFileSync(
      path.join(root, 'backend/app/api/routes/datashadow.py'),
      'utf8'
    );

    // Zero hardcoded default dev secrets
    expect(pyConfig).not.toContain('trustfabric_admin_key: str = "tf_admin_dev');
    expect(pyConfig).not.toContain('trustfabric_session_secret: str = "tf_session_secret_dev');
    expect(pyEnv).not.toContain('tf_admin_dev_change_me_before_prod');
    expect(pyEnv).not.toContain('tf_session_secret_dev_change_me_before_prod');

    // Startup secret validation + full HTTP security headers + actual body size check
    expect(pyMain).toContain('is_secret_configured_safely');
    expect(pyMain).toContain('X-Frame-Options');
    expect(pyMain).toContain('Referrer-Policy');
    expect(pyMain).toContain('Content-Security-Policy');
    expect(pyMain).toContain('Cache-Control');
    expect(pyMain).toContain('await request.body()');

    // Sensitive routes enforce Depends(require_admin_access)
    expect(pyGateway).toMatch(/def simulate_gateway_scenario[\s\S]*?Depends\(require_admin_access\)/);
    expect(pyAudit).toMatch(/def list_audit_records[\s\S]*?Depends\(require_admin_access\)/);
    expect(pyAudit).toContain('Query(default=50, ge=1, le=200)');
    expect(pyAgents).toMatch(/def list_agent_credentials[\s\S]*?Depends\(require_admin_access\)/);
    expect(pyAgents).toMatch(/def get_agent_activity[\s\S]*?Depends\(require_admin_access\)/);
    expect(pyDataShadow).toMatch(/def evaluate_datashadow[\s\S]*?Depends\(require_admin_access\)/);
    expect(pyDataShadow).toMatch(/def export_check[\s\S]*?Depends\(require_admin_access\)/);
    expect(pyDataShadow).toMatch(/def list_datashadow_events[\s\S]*?Depends\(require_admin_access\)/);
  });

  it('6. Supports Cloud Run (PORT=8080) and AI Studio Shared Preview (K_SERVICE=ais-pre-*) zero-config production startup while keeping Firebase-only auth and weak-secret rejection strict', async () => {
    delete process.env.TRUSTFABRIC_ADMIN_KEY;
    delete process.env.TRUSTFABRIC_SESSION_SECRET;
    delete process.env.TRUSTFABRIC_REDIS_URL;
    delete process.env.APP_PORT;
    delete process.env.DEFAULT_APP_PORT;
    delete process.env.NGINX_PORT;
    setRedisAdapterForTests(null);

    // 1. Cloud Run deployment with PORT=8080 and Firebase-only auth (no unused legacy dev secrets)
    process.env.K_SERVICE = 'trustfabric-prod-service';
    process.env.NODE_ENV = 'production';
    process.env.TRUSTFABRIC_ENV = 'production';
    process.env.PORT = '8080';
    expect(isAiStudioSharedPreviewRuntime()).toBe(false);
    expect(getConfig().port).toBe(8080);
    expect(() => validateConfigSecurity(getConfig())).not.toThrow();

    // Opt-in strict legacy secret check still fails closed when requested
    process.env.TRUSTFABRIC_REQUIRE_LEGACY_SECRETS = 'true';
    expect(() => validateConfigSecurity(getConfig())).toThrow(
      /TRUSTFABRIC_ADMIN_KEY is missing in production/i
    );
    delete process.env.TRUSTFABRIC_REQUIRE_LEGACY_SECRETS;

    // AI Studio IDE proxy (DEFAULT_APP_PORT=3000 + PORT=8080) still binds to 3000
    process.env.DEFAULT_APP_PORT = '3000';
    expect(getConfig().port).toBe(3000);
    delete process.env.DEFAULT_APP_PORT;

    // Nginx sidecar proxy (NGINX_PORT=8080 + PORT=8080 without DEFAULT_APP_PORT) avoids EADDRINUSE and binds to 3000
    process.env.NGINX_PORT = '8080';
    expect(getConfig().port).toBe(3000);
    delete process.env.NGINX_PORT;

    // 2. AI Studio Shared Preview (ais-pre-*) without NODE_ENV/TRUSTFABRIC_ENV defaults cleanly to production
    process.env.K_SERVICE = 'ais-pre-besfnaiy2n6nvi7gt7htzi';
    delete process.env.NODE_ENV;
    delete process.env.TRUSTFABRIC_ENV;
    expect(isAiStudioSharedPreviewRuntime()).toBe(true);
    const resolved = resolveRuntimeEnvironment();
    expect(resolved.isProduction).toBe(true);
    expect(resolved.env).toBe('production');

    // 3. Explicit production env on ais-pre-* boots cleanly without unused legacy dev secrets or Redis
    process.env.NODE_ENV = 'production';
    process.env.TRUSTFABRIC_ENV = 'production';
    expect(() => validateConfigSecurity(getConfig())).not.toThrow();

    // Still rejects weak secrets if explicitly configured in production
    process.env.TRUSTFABRIC_ADMIN_KEY = 'password123';
    expect(() => validateConfigSecurity(getConfig())).toThrow(/strong non-default secret/i);
    delete process.env.TRUSTFABRIC_ADMIN_KEY;

    // 4. App serves requests without 503 while strictly enforcing Firebase-only auth (X-Admin-Key / HMAC disabled)
    const { app } = createSecurityApiApp({ seed: false });
    const healthRes = await request(app).get('/api/v1/health');
    expect(healthRes.status).toBe(200);

    const unauthAgentRuntime = await request(app).get('/api/v1/agent-runtime/agents');
    expect(unauthAgentRuntime.status).toBe(401);

    const legacyKeyRes = await request(app)
      .get('/api/v1/audit/records')
      .set('X-Admin-Key', 'any-key-attempt');
    expect(legacyKeyRes.status).toBe(401);

    const hmacSessionRes = await request(app)
      .post('/api/v1/auth/admin/session')
      .send({ admin_key: 'any-key-attempt' });
    expect(hmacSessionRes.status).toBe(403);

    // 5. Replay protection and durable queue remain functional via local adapter on ais-pre-* without Redis
    const nowIso = new Date().toISOString();
    const expIso = new Date(Date.now() + 60_000).toISOString();
    const sharedNonce = `nonce-${Date.now()}-shared`;
    const replayFirst = await DistributedReplayService.checkAndRegister({
      agent_id: 'AGT-PREVIEW-01',
      message_id: `msg-${Date.now()}-1`,
      nonce: sharedNonce,
      issued_at: nowIso,
      expires_at: expIso,
    });
    expect(replayFirst.accepted).toBe(true);
    expect(replayFirst.scope).toBe('DEV_LOCAL_MEMORY_ADAPTER');

    const replayDup = await DistributedReplayService.checkAndRegister({
      agent_id: 'AGT-PREVIEW-01',
      message_id: `msg-${Date.now()}-2`,
      nonce: sharedNonce,
      issued_at: nowIso,
      expires_at: expIso,
    });
    expect(replayDup.accepted).toBe(false);
    expect(replayDup.outcome).toBe('NONCE_ALREADY_USED');

    const queueHealth = await getDurableQueueProvider().getHealth();
    expect(queueHealth.backend_mode).toBe('LOCAL_DURABLE_FALLBACK');
  });
});
