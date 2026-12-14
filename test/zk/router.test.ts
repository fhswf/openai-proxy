import assert from 'node:assert/strict';
import { after, before, describe, it } from 'node:test';
import http from 'node:http';
import { randomBytes } from 'node:crypto';
import express from 'express';
import { createZkRouter } from '../../src/zk/router.ts';
import type { ZkRouterOptions } from '../../src/zk/router.ts';
import { MemoryZkStore } from '../../src/zk/memoryStore.ts';
import { sha256 } from '../../src/zk/base64.ts';
import { createAssertion, createCredential, fakeCiphertext } from './helpers.ts';

const RP_ID = 'vault.example.org';
const ORIGIN = 'https://app.vault.example.org';
const SECOND_RP_ID = 'second.example.net';
const SECOND_ORIGIN = `https://${SECOND_RP_ID}`;

// Credential ids must be canonical base64url, matching what a browser produces.
const credId = (value: string) => Buffer.from(value, 'utf8').toString('base64url');

interface TestServer {
    url: string;
    close: () => Promise<void>;
}

// Shared with the server so tests can set up states the API cannot create,
// such as an expired share link.
const store = new MemoryZkStore();

// High enough that no test hits a limit by accident; the rate-limit tests
// start their own server with small limits.
const RELAXED_RATE_LIMIT = { windowMs: 60_000, max: 10_000 };

function startServer(
    asUser: (req: express.Request) => string | null,
    routerOptions: Partial<ZkRouterOptions> = {},
): Promise<TestServer> {
    const app = express();
    app.use(express.json({ limit: '10mb' }));
    app.use((req, _res, next) => {
        const user = asUser(req);
        if (user) {
            req['user'] = { sub: user };
        }
        next();
    });
    app.use('/api/zk', createZkRouter({
        store,
        webauthn: { rpId: RP_ID, origins: [ORIGIN, SECOND_ORIGIN] },
        writeRateLimit: RELAXED_RATE_LIMIT,
        gptShareCreateRateLimit: RELAXED_RATE_LIMIT,
        gptShareRedeemRateLimit: RELAXED_RATE_LIMIT,
        ...routerOptions,
    }));
    app.use((err, _req, res, _next) => {
        res.status(500).json({ error: { code: 'internal', message: String(err) } });
    });

    // Route the authenticated user from a header so tests can switch identity.
    const server = http.createServer(app);
    return new Promise((resolve) => {
        server.listen(0, () => {
            const address = server.address();
            const port = typeof address === 'object' && address ? address.port : 0;
            resolve({
                url: `http://127.0.0.1:${port}`,
                close: () => new Promise<void>((done) => server.close(() => done())),
            });
        });
    });
}

let server: TestServer;

before(async () => {
    server = await startServer((req) => (req.headers['x-test-user'] as string) || null);
});

after(async () => {
    await server.close();
});

async function call(
    method: string,
    path: string,
    options: { user?: string; body?: unknown; server?: TestServer } = {},
): Promise<{ status: number; body: any }> {
    const headers: Record<string, string> = {};
    if (options.user) {
        headers['x-test-user'] = options.user;
    }
    if (options.body !== undefined) {
        headers['content-type'] = 'application/json';
    }

    const response = await fetch(`${(options.server ?? server).url}${path}`, {
        method,
        headers,
        body: options.body === undefined ? undefined : JSON.stringify(options.body),
    });

    const text = await response.text();
    return { status: response.status, body: text ? JSON.parse(text) : null };
}

async function registerUser(user: string, credentialId: string) {
    const credential = createCredential();
    const challengeResponse = await call('POST', '/api/zk/keys/registration-challenge', { user });
    assert.equal(challengeResponse.status, 200);

    const registration = await call('POST', '/api/zk/keys', {
        user,
        body: {
            credentialId,
            credentialPublicKey: credential.publicKey,
            publicKey: fakeCiphertext(128),
            encryptedSk: fakeCiphertext(128),
            encryptedSkIv: fakeCiphertext(12),
            challenge: challengeResponse.body.challenge,
        },
    });
    assert.equal(registration.status, 201);
    return credential;
}

async function assertUser(user: string, credentialId: string, credential: ReturnType<typeof createCredential>) {
    const challengeResponse = await call('POST', '/api/zk/keys/assertion-challenge', {
        user,
        body: { credentialId },
    });
    assert.equal(challengeResponse.status, 200);

    const assertion = createAssertion({
        credentialId,
        challenge: challengeResponse.body.challenge,
        rpId: RP_ID,
        origin: ORIGIN,
        privateKey: credential.privateKey,
    });

    return call('POST', '/api/zk/keys/assertion', {
        user,
        body: { ...assertion, challenge: challengeResponse.body.challenge },
    });
}

const chatBody = () => ({
    ciphertext: fakeCiphertext(256),
    iv: fakeCiphertext(12),
    metadataCt: fakeCiphertext(48),
    metadataIv: fakeCiphertext(12),
    selfEnvelope: { wrappedKey: fakeCiphertext(256), wrappedKeyIv: fakeCiphertext(12) },
});

describe('zk router', () => {
    it('requires authentication', async () => {
        const response = await call('GET', '/api/zk/chats');
        assert.equal(response.status, 401);
        assert.equal(response.body.error.code, 'unauthenticated');
    });

    it('registers keys and releases the wrapped SK only after an assertion', async () => {
        const credential = await registerUser('alice', credId('cred-alice'));

        const before = await call('GET', '/api/zk/keys/me', { user: 'alice' });
        assert.equal(before.status, 200, 'metadata is available to bootstrap a new device');
        assert.equal(before.body.credentialId, credId('cred-alice'));
        assert.equal(before.body.encryptedSk, undefined, 'wrapped SK is locked before an assertion');

        const assertion = await assertUser('alice', credId('cred-alice'), credential);
        assert.equal(assertion.status, 204);

        const after = await call('GET', '/api/zk/keys/me', { user: 'alice' });
        assert.equal(after.status, 200);
        assert.equal(after.body.encryptedSk, fakeCiphertext(128));
        assert.equal(after.body.encryptedSkIv, fakeCiphertext(12));

        const publicKey = await call('GET', '/api/zk/keys/alice/public-key', { user: 'bob' });
        assert.equal(publicKey.status, 200);
        assert.equal(publicKey.body.publicKey, fakeCiphertext(128));
        assert.equal(publicKey.body.encryptedSk, undefined);
    });

    it('returns only credentials belonging to the requested RP ID', async () => {
        const firstCredentialId = credId('cred-domain-one');
        await registerUser('domain-user', firstCredentialId);

        const secondCredential = createCredential();
        const challenge = await call('POST', '/api/zk/keys/registration-challenge', {
            user: 'domain-user',
            body: { rpId: SECOND_RP_ID },
        });
        assert.equal(challenge.status, 200);

        const secondCredentialId = credId('cred-domain-two');
        const registration = await call('POST', '/api/zk/keys', {
            user: 'domain-user',
            body: {
                credentialId: secondCredentialId,
                rpId: SECOND_RP_ID,
                credentialPublicKey: secondCredential.publicKey,
                publicKey: fakeCiphertext(128),
                publicKeyAlgorithm: 'RSA-OAEP-SHA256',
                encryptedSk: fakeCiphertext(128),
                encryptedSkIv: fakeCiphertext(12),
                challenge: challenge.body.challenge,
            },
        });
        assert.equal(registration.status, 201);

        const firstSite = await call('GET', `/api/zk/keys/me?rpId=${RP_ID}`, {
            user: 'domain-user',
        });
        assert.equal(firstSite.status, 200);
        assert.deepEqual(
            firstSite.body.credentials.map((item: { credentialId: string }) => item.credentialId),
            [firstCredentialId],
        );

        const secondSite = await call('GET', `/api/zk/keys/me?rpId=${SECOND_RP_ID}`, {
            user: 'domain-user',
        });
        assert.equal(secondSite.status, 200);
        assert.deepEqual(
            secondSite.body.credentials.map((item: { credentialId: string }) => item.credentialId),
            [secondCredentialId],
        );
        assert.equal(secondSite.body.publicKey, firstSite.body.publicKey);
    });

    it('rejects a replayed or mismatched assertion challenge', async () => {
        const credential = await registerUser('replay-user', credId('cred-replay'));

        const challengeResponse = await call('POST', '/api/zk/keys/assertion-challenge', {
            user: 'replay-user',
            body: { credentialId: credId('cred-replay') },
        });
        const assertion = createAssertion({
            credentialId: credId('cred-replay'),
            challenge: challengeResponse.body.challenge,
            rpId: RP_ID,
            origin: ORIGIN,
            privateKey: credential.privateKey,
        });

        const body = { ...assertion, challenge: challengeResponse.body.challenge };
        const first = await call('POST', '/api/zk/keys/assertion', { user: 'replay-user', body });
        assert.equal(first.status, 204);

        const second = await call('POST', '/api/zk/keys/assertion', { user: 'replay-user', body });
        assert.equal(second.status, 400, 'challenges are single-use');
    });

    it('rejects an assertion signed for a wrong origin or rp id', async () => {
        const credential = await registerUser('tamper-user', credId('cred-tamper'));

        const badOriginChallenge = await call('POST', '/api/zk/keys/assertion-challenge', {
            user: 'tamper-user',
            body: { credentialId: credId('cred-tamper') },
        });
        const badOrigin = createAssertion({
            credentialId: credId('cred-tamper'),
            challenge: badOriginChallenge.body.challenge,
            rpId: RP_ID,
            origin: 'https://evil.example.org',
            privateKey: credential.privateKey,
        });
        const originResult = await call('POST', '/api/zk/keys/assertion', {
            user: 'tamper-user',
            body: { ...badOrigin, challenge: badOriginChallenge.body.challenge },
        });
        assert.equal(originResult.status, 401);

        const badRpChallenge = await call('POST', '/api/zk/keys/assertion-challenge', {
            user: 'tamper-user',
            body: { credentialId: credId('cred-tamper') },
        });
        // Sign over a different rpIdHash than the server expects.
        const wrongRp = createAssertion({
            credentialId: credId('cred-tamper'),
            challenge: badRpChallenge.body.challenge,
            rpId: 'other.example.org',
            origin: ORIGIN,
            privateKey: credential.privateKey,
        });
        const rpResult = await call('POST', '/api/zk/keys/assertion', {
            user: 'tamper-user',
            body: { ...wrongRp, challenge: badRpChallenge.body.challenge },
        });
        assert.equal(rpResult.status, 401);
    });

    it('stores, lists, restores and versions a chat', async () => {
        await registerUser('owner', credId('cred-owner'));

        const create = await call('PUT', '/api/zk/chats/chat-1', {
            user: 'owner',
            body: chatBody(),
        });
        assert.equal(create.status, 201);
        assert.equal(create.body.rev, 1);

        const list = await call('GET', '/api/zk/chats', { user: 'owner' });
        assert.equal(list.body.length, 1);
        assert.equal(list.body[0].id, 'chat-1');
        assert.equal(list.body[0].ciphertext, undefined, 'list omits ciphertext');

        const get = await call('GET', '/api/zk/chats/chat-1', { user: 'owner' });
        assert.equal(get.status, 200);
        assert.equal(get.body.ciphertext, chatBody().ciphertext);
        assert.equal(get.body.envelopes.length, 1);
        assert.equal(get.body.envelopes[0].recipientId, 'owner');

        const update = await call('PUT', '/api/zk/chats/chat-1', {
            user: 'owner',
            body: { ...chatBody(), baseRev: 1 },
        });
        assert.equal(update.status, 200);
        assert.equal(update.body.rev, 2);

        const conflict = await call('PUT', '/api/zk/chats/chat-1', {
            user: 'owner',
            body: { ...chatBody(), baseRev: 1 },
        });
        assert.equal(conflict.status, 409);
        assert.equal(conflict.body.currentRev, 2);
    });

    it('shares a chat and enforces access control', async () => {
        const ownerCred = await registerUser('owner2', credId('cred-owner2'));
        await registerUser('bob', credId('cred-bob'));

        await call('PUT', '/api/zk/chats/chat-share', { user: 'owner2', body: chatBody() });

        // Bob cannot read before sharing.
        const denied = await call('GET', '/api/zk/chats/chat-share', { user: 'bob' });
        assert.equal(denied.status, 403);

        const share = await call('POST', '/api/zk/chats/chat-share/share', {
            user: 'owner2',
            body: {
                recipientId: 'bob',
                wrappedKey: fakeCiphertext(256),
                wrappedKeyIv: fakeCiphertext(12),
            },
        });
        assert.equal(share.status, 201);

        const bobGet = await call('GET', '/api/zk/chats/chat-share', { user: 'bob' });
        assert.equal(bobGet.status, 200);
        assert.equal(bobGet.body.envelopes.length, 2);

        // A user without an envelope cannot share.
        await registerUser('mallory', credId('cred-mallory'));
        const malloryShare = await call('POST', '/api/zk/chats/chat-share/share', {
            user: 'mallory',
            body: {
                recipientId: 'bob',
                wrappedKey: fakeCiphertext(256),
                wrappedKeyIv: fakeCiphertext(12),
            },
        });
        assert.equal(malloryShare.status, 403);

        // Revoke removes Bob's access.
        const revoke = await call('POST', '/api/zk/chats/chat-share/revoke', {
            user: 'owner2',
            body: { recipientId: 'bob' },
        });
        assert.equal(revoke.status, 204);
        const afterRevoke = await call('GET', '/api/zk/chats/chat-share', { user: 'bob' });
        assert.equal(afterRevoke.status, 403);

        // Only the owner may delete.
        const bobDelete = await call('DELETE', '/api/zk/chats/chat-share', { user: 'bob' });
        assert.equal(bobDelete.status, 403);
        const ownerDelete = await call('DELETE', '/api/zk/chats/chat-share', { user: 'owner2' });
        assert.equal(ownerDelete.status, 204);
        assert.ok(ownerCred.publicKey);
    });

    it('returns 413 for oversized ciphertext and 400 for malformed payloads', async () => {
        await registerUser('sizelord', credId('cred-size'));

        const tooLarge = await call('PUT', '/api/zk/chats/chat-big', {
            user: 'sizelord',
            body: { ...chatBody(), ciphertext: Buffer.alloc(6 * 1024 * 1024).toString('base64url') },
        });
        assert.equal(tooLarge.status, 413);
        assert.equal(tooLarge.body.error.code, 'payload_too_large');

        const malformed = await call('PUT', '/api/zk/chats/chat-bad', {
            user: 'sizelord',
            body: { ...chatBody(), iv: 'not base64!' },
        });
        assert.equal(malformed.status, 400);
        assert.equal(malformed.body.error.code, 'invalid_payload');
    });

    it('rotates keys without invalidating existing chats', async () => {
        const credential = await registerUser('rotator', credId('cred-rotate'));
        await call('PUT', '/api/zk/chats/chat-rotate', { user: 'rotator', body: chatBody() });

        const newCredential = createCredential();
        const challengeResponse = await call('POST', '/api/zk/keys/registration-challenge', { user: 'rotator' });
        const rotation = await call('POST', '/api/zk/keys/rotate', {
            user: 'rotator',
            body: {
                credentialId: credId('cred-rotate-2'),
                credentialPublicKey: newCredential.publicKey,
                publicKey: fakeCiphertext(128),
                encryptedSk: fakeCiphertext(128),
                encryptedSkIv: fakeCiphertext(12),
                challenge: challengeResponse.body.challenge,
            },
        });
        assert.equal(rotation.status, 204);

        const me = await call('GET', '/api/zk/keys/me', { user: 'rotator' });
        // Rotation installs a new credential; the wrapped SK is locked until the
        // new credential asserts.
        assert.equal(me.status, 200);
        assert.equal(me.body.credentialId, credId('cred-rotate-2'));
        assert.equal(me.body.encryptedSk, undefined);

        const challengeResponse2 = await call('POST', '/api/zk/keys/assertion-challenge', {
            user: 'rotator',
            body: { credentialId: credId('cred-rotate-2') },
        });
        const assertion = createAssertion({
            credentialId: credId('cred-rotate-2'),
            challenge: challengeResponse2.body.challenge,
            rpId: RP_ID,
            origin: ORIGIN,
            privateKey: newCredential.privateKey,
        });
        await call('POST', '/api/zk/keys/assertion', {
            user: 'rotator',
            body: { ...assertion, challenge: challengeResponse2.body.challenge },
        });

        const get = await call('GET', '/api/zk/chats/chat-rotate', { user: 'rotator' });
        assert.equal(get.status, 200);
        assert.ok(credential.publicKey);
    });
});

describe('gpt share links', () => {
    const gptShareBody = (overrides = {}) => ({
        ciphertext: fakeCiphertext(256),
        iv: fakeCiphertext(12),
        expiresInDays: 7,
        ...overrides,
    });

    const DAY_MS = 24 * 60 * 60 * 1000;

    const createGptShare = async (user: string) => {
        const response = await call('POST', '/api/zk/gpt-shares', { user, body: gptShareBody() });
        assert.equal(response.status, 201);
        return response.body.token as string;
    };

    const revokeGptShare = (user: string | undefined, token: unknown) =>
        call('POST', '/api/zk/gpt-shares/revoke', { user, body: { token } });

    const redeemGptShare = (user: string | undefined, token: unknown) =>
        call('POST', '/api/zk/public-shares/redeem-gpt', { user, body: { token } });

    /** Writes a link that expired a second ago straight into the store. */
    const saveExpiredGptShare = async (ownerId: string) => {
        // A random token, so no other test can use the same one by accident.
        const token = randomBytes(32).toString('base64url');
        const createdAt = new Date(Date.now() - 2 * DAY_MS);
        await store.saveGptShare({
            tokenHash: sha256(Buffer.from(token, 'base64url')).toString('hex'),
            ownerId,
            ciphertext: fakeCiphertext(256),
            iv: fakeCiphertext(12),
            createdAt,
            expiresAt: new Date(Date.now() - 1000),
        });
        return token;
    };

    it('creates a link for a signed-in user without a vault', async () => {
        const before = Date.now();
        const response = await call('POST', '/api/zk/gpt-shares', {
            user: 'gpt-sharer',
            body: gptShareBody(),
        });
        const after = Date.now();

        assert.equal(response.status, 201);
        assert.equal(Buffer.from(response.body.token, 'base64url').length, 32);

        const expiresAt = Date.parse(response.body.expiresAt);
        assert.ok(expiresAt >= before + 7 * DAY_MS, 'expiresAt is too early');
        assert.ok(expiresAt <= after + 7 * DAY_MS, 'expiresAt is too late');
    });

    it('accepts every offered expiry', async () => {
        for (const expiresInDays of [1, 7, 30]) {
            const response = await call('POST', '/api/zk/gpt-shares', {
                user: 'gpt-sharer',
                body: gptShareBody({ expiresInDays }),
            });
            assert.equal(response.status, 201, `expiresInDays ${expiresInDays}`);
        }
    });

    it('rejects an expiry that is not offered', async () => {
        // undefined is dropped by JSON.stringify, so the field is missing.
        for (const expiresInDays of [2, '7', undefined]) {
            const response = await call('POST', '/api/zk/gpt-shares', {
                user: 'gpt-sharer',
                body: gptShareBody({ expiresInDays }),
            });
            assert.equal(response.status, 400, `expiresInDays ${expiresInDays}`);
            assert.equal(response.body.error.code, 'invalid_payload');
        }
    });

    it('rejects a missing ciphertext and an IV that is not 12 bytes', async () => {
        const invalidBodies = {
            'missing ciphertext': gptShareBody({ ciphertext: undefined }),
            '11-byte IV': gptShareBody({ iv: fakeCiphertext(11) }),
            '13-byte IV': gptShareBody({ iv: fakeCiphertext(13) }),
            'IV not base64url': gptShareBody({ iv: 'not base64!' }),
        };

        for (const [label, body] of Object.entries(invalidBodies)) {
            const response = await call('POST', '/api/zk/gpt-shares', { user: 'gpt-sharer', body });
            assert.equal(response.status, 400, label);
            assert.equal(response.body.error.code, 'invalid_payload', label);
        }
    });

    it('accepts 48 KiB of ciphertext and rejects one byte more', async () => {
        const atLimit = await call('POST', '/api/zk/gpt-shares', {
            user: 'gpt-sharer',
            body: gptShareBody({ ciphertext: fakeCiphertext(48 * 1024) }),
        });
        assert.equal(atLimit.status, 201);

        const overLimit = await call('POST', '/api/zk/gpt-shares', {
            user: 'gpt-sharer',
            body: gptShareBody({ ciphertext: fakeCiphertext(48 * 1024 + 1) }),
        });
        assert.equal(overLimit.status, 413);
        assert.equal(overLimit.body.error.code, 'payload_too_large');
    });

    it('requires a signed-in user', async () => {
        const response = await call('POST', '/api/zk/gpt-shares', { body: gptShareBody() });
        assert.equal(response.status, 401);
        assert.equal(response.body.error.code, 'unauthenticated');
    });

    describe('revoke', () => {
        it('lets the owner revoke a link exactly once', async () => {
            const token = await createGptShare('gpt-owner');

            const revoked = await revokeGptShare('gpt-owner', token);
            assert.equal(revoked.status, 204);

            // The entry is gone, so a second revoke finds nothing.
            const again = await revokeGptShare('gpt-owner', token);
            assert.equal(again.status, 404);
            assert.equal(again.body.error.code, 'not_found');
        });

        it('forbids other users and leaves the link intact', async () => {
            const token = await createGptShare('gpt-owner');

            const stranger = await revokeGptShare('gpt-stranger', token);
            assert.equal(stranger.status, 403);
            assert.equal(stranger.body.error.code, 'forbidden');

            const owner = await revokeGptShare('gpt-owner', token);
            assert.equal(owner.status, 204);
        });

        it('returns 404 for a well-formed but unknown token', async () => {
            const response = await revokeGptShare('gpt-owner', fakeCiphertext(32));
            assert.equal(response.status, 404);
            assert.equal(response.body.error.code, 'not_found');
        });

        it('rejects a malformed token', async () => {
            const malformedTokens = {
                'not base64url': 'not a token!',
                '16 bytes': fakeCiphertext(16),
                '33 bytes': fakeCiphertext(33),
                missing: undefined,
            };

            for (const [label, token] of Object.entries(malformedTokens)) {
                const response = await revokeGptShare('gpt-owner', token);
                assert.equal(response.status, 400, label);
                assert.equal(response.body.error.code, 'invalid_payload', label);
            }
        });

        it('requires a signed-in user', async () => {
            const token = await createGptShare('gpt-owner');
            const response = await revokeGptShare(undefined, token);
            assert.equal(response.status, 401);
            assert.equal(response.body.error.code, 'unauthenticated');
        });

        it('lets the owner revoke an expired link', async () => {
            const token = await saveExpiredGptShare('gpt-owner');
            const response = await revokeGptShare('gpt-owner', token);
            assert.equal(response.status, 204);
        });
    });

    describe('redeem', () => {
        it('returns the uploaded ciphertext to another signed-in user', async () => {
            const body = gptShareBody({
                ciphertext: randomBytes(300).toString('base64url'),
                iv: randomBytes(12).toString('base64url'),
            });
            const created = await call('POST', '/api/zk/gpt-shares', { user: 'gpt-owner', body });
            assert.equal(created.status, 201);

            const redeemed = await redeemGptShare('gpt-recipient', created.body.token);
            assert.equal(redeemed.status, 200);
            assert.deepEqual(redeemed.body, {
                ciphertext: body.ciphertext,
                iv: body.iv,
                expiresAt: created.body.expiresAt,
            });
        });

        it('can be redeemed more than once', async () => {
            const token = await createGptShare('gpt-owner');
            for (const user of ['gpt-recipient', 'gpt-recipient', 'gpt-second-recipient']) {
                const response = await redeemGptShare(user, token);
                assert.equal(response.status, 200, user);
            }
        });

        it('returns 404 for revoked, expired and unknown links alike', async () => {
            const revokedToken = await createGptShare('gpt-owner');
            assert.equal((await revokeGptShare('gpt-owner', revokedToken)).status, 204);

            const tokens = {
                revoked: revokedToken,
                expired: await saveExpiredGptShare('gpt-owner'),
                unknown: randomBytes(32).toString('base64url'),
            };

            // Same status, code and message, so a caller cannot tell the cases apart.
            const responses = [];
            for (const [label, token] of Object.entries(tokens)) {
                const response = await redeemGptShare('gpt-recipient', token);
                assert.equal(response.status, 404, label);
                responses.push(response.body);
            }
            assert.deepEqual(responses[1], responses[0]);
            assert.deepEqual(responses[2], responses[0]);
            assert.equal(responses[0].error.code, 'not_found');
        });

        it('rejects a malformed token', async () => {
            for (const token of ['not a token!', fakeCiphertext(16), undefined]) {
                const response = await redeemGptShare('gpt-recipient', token);
                assert.equal(response.status, 400, String(token));
                assert.equal(response.body.error.code, 'invalid_payload');
            }
        });

        it('requires a signed-in user', async () => {
            const token = await createGptShare('gpt-owner');
            const response = await redeemGptShare(undefined, token);
            assert.equal(response.status, 401);
            assert.equal(response.body.error.code, 'unauthenticated');
        });
    });

    describe('rate limits', () => {
        // A server of its own, so the small limits do not affect other tests.
        let limited: TestServer;

        before(async () => {
            const smallLimit = { windowMs: 60_000, max: 2 };
            limited = await startServer(
                (req) => (req.headers['x-test-user'] as string) || null,
                { gptShareCreateRateLimit: smallLimit, gptShareRedeemRateLimit: smallLimit },
            );
        });

        after(async () => {
            await limited.close();
        });

        const createOn = (user: string) =>
            call('POST', '/api/zk/gpt-shares', { user, body: gptShareBody(), server: limited });

        const redeemOn = (user: string, token: string) =>
            call('POST', '/api/zk/public-shares/redeem-gpt', { user, body: { token }, server: limited });

        it('limits creating links per user', async () => {
            assert.equal((await createOn('limit-creator')).status, 201);
            assert.equal((await createOn('limit-creator')).status, 201);

            const third = await createOn('limit-creator');
            assert.equal(third.status, 429);
            assert.equal(third.body.error.code, 'rate_limited');

            // Another user has a budget of their own.
            assert.equal((await createOn('limit-other-creator')).status, 201);
        });

        it('limits redeeming links per user', async () => {
            const created = await createOn('limit-owner');
            assert.equal(created.status, 201);
            const token = created.body.token;

            assert.equal((await redeemOn('limit-redeemer', token)).status, 200);
            assert.equal((await redeemOn('limit-redeemer', token)).status, 200);

            const third = await redeemOn('limit-redeemer', token);
            assert.equal(third.status, 429);
            assert.equal(third.body.error.code, 'rate_limited');

            assert.equal((await redeemOn('limit-other-redeemer', token)).status, 200);
        });
    });
});
