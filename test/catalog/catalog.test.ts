import { createHash, generateKeyPairSync, randomUUID, sign } from 'node:crypto';
import { Pool } from 'pg';
import { importRelease, parseKeys } from '../../src/catalog/import';
import {
  CatalogDocument,
  ReleaseError,
  verifyRelease,
} from '../../src/catalog/release';
import { canonicalJson } from '../../src/common/canonical';
import { createTestApp, TestApp } from '../support/harness';

const kp = generateKeyPairSync('ed25519');
const other = generateKeyPairSync('ed25519');
const spki = (k: typeof kp) =>
  k.publicKey.export({ format: 'der', type: 'spki' }).toString('base64');
const KEYS = { 'k-1': spki(kp) };

const H = (c: string) => c.repeat(64);
const day = 86400_000;

function doc(
  sequence: number,
  over: Partial<CatalogDocument> = {},
): CatalogDocument {
  const now = Date.now();
  return {
    format: 'mindfriend.catalog/1',
    sequence,
    issuedAt: new Date(now).toISOString(),
    expiresAt: new Date(now + 30 * day).toISOString(),
    keyId: 'k-1',
    packages: [
      {
        programId: 'P01',
        locale: 'ru',
        version: 1,
        draftId: randomUUID(),
        contentHash: H('a'),
        manifestHash: H('b'),
        title: 'Синтетическая программа',
        cardIds: ['C01', 'C02'],
        publishedAt: new Date(now).toISOString(),
        approvalExpiresAt: new Date(now + 180 * day).toISOString(),
      },
    ],
    revocations: [],
    ...over,
  };
}

function signed(d: CatalogDocument, key = kp, keyId = 'k-1') {
  const body = canonicalJson(d);
  return {
    body,
    keyId,
    signature: sign(null, Buffer.from(body), key.privateKey).toString(
      'base64url',
    ),
  };
}

let t: TestApp;
let pool: Pool;
beforeAll(async () => {
  t = await createTestApp();
  pool = new Pool({ connectionString: t.db.catalogImportUrl, max: 2 });
});
afterAll(async () => {
  await pool.end();
  await t.close();
});

describe('release verification (SEC07)', () => {
  test('accepts a correctly signed canonical release', () => {
    expect(verifyRelease(KEYS, signed(doc(1))).sequence).toBe(1);
  });

  test.each([
    ['unknown key', () => signed(doc(1), kp, 'k-9'), 'unknown_key'],
    ['wrong key', () => signed(doc(1), other), 'bad_signature'],
    [
      'tampered body',
      () => ({
        ...signed(doc(1)),
        body: signed(doc(1)).body.replace('P01', 'P09'),
      }),
      'bad_signature',
    ],
    [
      'non-canonical body',
      () => {
        const body = JSON.stringify(doc(1));
        return {
          body,
          keyId: 'k-1',
          signature: sign(null, Buffer.from(body), kp.privateKey).toString(
            'base64url',
          ),
        };
      },
      'not_canonical',
    ],
    ['key id mismatch', () => signed(doc(1, { keyId: 'k-2' })), 'key_mismatch'],
    [
      'unknown field',
      () => signed({ ...doc(1), extra: 1 } as never),
      'malformed_body',
    ],
  ])('%s is refused', (_name, make, code) => {
    expect(() => verifyRelease(KEYS, make())).toThrow(new ReleaseError(code));
  });
});

/** C56/C60: synthetic card body as the admin service signs it. */
const card = (id: string, number: number, over: object = {}) => ({
  id,
  number,
  stage: 'selection' as const,
  methodId: 'M01',
  title: `Синтетическая карточка ${id}`,
  instruction: 'Тестовая инструкция.\nВторая строка.',
  completionArtifact: 'Одна запись',
  durationMin: 2,
  durationMax: 10,
  sourceIds: ['E01'],
  ...over,
});
const withCards = (cards: unknown[]) =>
  doc(1, {
    packages: [{ ...doc(1).packages[0]!, cards } as never],
  });

describe('C60 card bodies in the signed package', () => {
  test('a package with matching card bodies verifies', () => {
    const d = verifyRelease(
      KEYS,
      signed(withCards([card('C01', 1), card('C02', 2)])),
    );
    expect(d.packages[0]!.cards).toHaveLength(2);
  });

  test.each([
    ['ids differ from cardIds', [card('C01', 1), card('C03', 2)]],
    ['order differs', [card('C02', 1), card('C01', 2)]],
    ['missing body', [card('C01', 1)]],
    ['duplicate number', [card('C01', 1), card('C02', 1)]],
    ['markup', [card('C01', 1, { title: '<b>x</b>' }), card('C02', 2)]],
    ['outer whitespace', [card('C01', 1, { title: ' x' }), card('C02', 2)]],
    [
      'bad range',
      [card('C01', 1, { durationMin: 9, durationMax: 3 }), card('C02', 2)],
    ],
    ['unknown field', [card('C01', 1, { extra: 1 }), card('C02', 2)]],
  ])('%s is refused', (_name, cards) => {
    expect(() => verifyRelease(KEYS, signed(withCards(cards)))).toThrow(
      new ReleaseError('malformed_body'),
    );
  });
});

describe('import and distribution', () => {
  test('imports with the content publisher login and serves the exact bytes', async () => {
    const rel = signed(doc(1));
    expect(await importRelease(pool, KEYS, rel)).toEqual({
      sequence: 1,
      approved: 1,
      revoked: 0,
    });
    const r = await t.http().get('/v1/catalog');
    expect(r.status).toBe(200);
    expect(r.body.data).toEqual(rel);
    expect(r.headers.etag).toBe('"catalog-1"');
    expect(
      (await t.http().get('/v1/catalog').set('If-None-Match', '"catalog-1"'))
        .status,
    ).toBe(304);
    const programs = await t.http().get('/v1/programs?locale=ru');
    expect(programs.body.data).toEqual([
      {
        id: 'P01',
        version: '1',
        locale: 'ru',
        title: 'Синтетическая программа',
      },
    ]);
    expect((await t.http().get('/v1/programs?locale=de')).status).toBe(422);
  });

  test('rollback protection: same or lower sequence is refused', async () => {
    await expect(importRelease(pool, KEYS, signed(doc(1)))).rejects.toThrow(
      'stale_sequence',
    );
  });

  test('expired release is refused', async () => {
    const d = doc(5, {
      issuedAt: new Date(Date.now() - 40 * day).toISOString(),
      expiresAt: new Date(Date.now() - day).toISOString(),
    });
    await expect(importRelease(pool, KEYS, signed(d))).rejects.toThrow(
      'expired_release',
    );
  });

  test('ADM12 revocation marks the version revoked; it never returns', async () => {
    const d = doc(2, {
      packages: [],
      revocations: [
        {
          programId: 'P01',
          locale: 'ru',
          version: 1,
          contentHash: H('a'),
          revokedAt: new Date().toISOString(),
        },
      ],
    });
    await importRelease(pool, KEYS, signed(d));
    const v = await t.db.admin.query(
      "SELECT status FROM program_version WHERE program_id = 'P01'",
    );
    expect(v.rows[0].status).toBe('revoked');
    expect((await t.http().get('/v1/programs?locale=ru')).body.data).toEqual(
      [],
    );
    // A later release listing the revoked version again is refused as a whole.
    await expect(importRelease(pool, KEYS, signed(doc(3)))).rejects.toThrow(
      'conflicting_package',
    );
    const still = await t.db.admin.query(
      "SELECT status FROM program_version WHERE program_id = 'P01'",
    );
    expect(still.rows[0].status).toBe('revoked');
  });

  test('a package dropped from the catalog is retired, not revoked', async () => {
    const d4 = doc(4);
    d4.packages[0]!.programId = 'P02';
    await importRelease(pool, KEYS, signed(d4));
    await importRelease(pool, KEYS, signed(doc(6, { packages: [] })));
    const v = await t.db.admin.query(
      "SELECT status FROM program_version WHERE program_id = 'P02'",
    );
    expect(v.rows[0].status).toBe('retired');
  });

  test('the importer login can only touch catalog tables; the API login cannot import', async () => {
    await expect(pool.query('SELECT * FROM public.account')).rejects.toThrow(
      /permission denied/,
    );
    await expect(
      pool.query('DELETE FROM public.catalog_release'),
    ).rejects.toThrow(/permission denied/);
    const user = new Pool({ connectionString: t.db.userUrl, max: 1 });
    try {
      await expect(
        user.query(
          "INSERT INTO public.catalog_release VALUES (99, '{}', $1, 'x', now(), now() + interval '1 day')",
          ['A'.repeat(86)],
        ),
      ).rejects.toThrow(/permission denied/);
    } finally {
      await user.end();
    }
  });
});

describe('INF07 content key revocation', () => {
  const BOTH = { 'k-1': spki(kp), 'k-2': spki(other) };

  test('a release may not revoke its own signing key; an empty list is malformed', () => {
    expect(() =>
      verifyRelease(KEYS, signed(doc(1, { revokedKeyIds: ['k-1'] }))),
    ).toThrow(new ReleaseError('revoked_key'));
    expect(() =>
      verifyRelease(KEYS, signed(doc(1, { revokedKeyIds: [] }))),
    ).toThrow(new ReleaseError('malformed_body'));
  });

  test('once a release revokes a key, releases signed with it are refused for good', async () => {
    const r = await importRelease(
      pool,
      BOTH,
      signed(
        doc(7, { keyId: 'k-2', revokedKeyIds: ['k-1'], packages: [] }),
        other,
        'k-2',
      ),
    );
    expect(r.sequence).toBe(7);
    await expect(
      importRelease(pool, BOTH, signed(doc(8, { packages: [] }))),
    ).rejects.toEqual(new ReleaseError('revoked_key'));
    const ok = await importRelease(
      pool,
      BOTH,
      signed(
        doc(9, { keyId: 'k-2', revokedKeyIds: ['k-1'], packages: [] }),
        other,
        'k-2',
      ),
    );
    expect(ok.sequence).toBe(9);
  });

  test('CONTENT_PUBLIC_KEYS accepts the admin keyring form and drops revoked keys', () => {
    expect(
      parseKeys(
        JSON.stringify({
          'k-1': { spki: 'A', status: 'revoked' },
          'k-2': { spki: 'B', status: 'active' },
          'k-3': 'C',
        }),
      ),
    ).toEqual({ 'k-2': 'B', 'k-3': 'C' });
    expect(() =>
      parseKeys(JSON.stringify({ 'k-1': { spki: 'A', status: 'x' } })),
    ).toThrow();
  });
});

describe('A10 safety directory in the signed release', () => {
  const entry = (over: Record<string, unknown> = {}) => ({
    country: 'KZ',
    id: 'test-1',
    kind: 'emergency' as const,
    locale: 'ru' as const,
    label: 'Тестовая запись',
    contact: '000',
    hours: null,
    sourceUrl: 'https://example.test',
    verifiedAt: null,
    expiresAt: null,
    reviewStatus: 'pending' as const,
    ...over,
  });
  const dir = (entries: object[], hash?: string) => ({
    revision: 1,
    contentHash:
      hash ?? createHash('sha256').update(canonicalJson(entries)).digest('hex'),
    publishedAt: new Date().toISOString(),
    entries,
  });
  const withDir = (d: object) =>
    signed(doc(1, { safetyDirectory: d } as Partial<CatalogDocument>));

  test('a directory whose hash matches its entries verifies', () => {
    const r = verifyRelease(KEYS, withDir(dir([entry()])));
    expect(r.safetyDirectory?.entries).toHaveLength(1);
  });

  test.each([
    ['hash mismatch', dir([entry()], 'f'.repeat(64))],
    ['guidance with a contact', dir([entry({ kind: 'guidance' })])],
    ['approved without dates', dir([entry({ reviewStatus: 'approved' })])],
    ['http source', dir([entry({ sourceUrl: 'http://example.test' })])],
    ['duplicate row', dir([entry(), entry()])],
    ['unknown field', dir([entry({ extra: 1 })])],
  ])('%s is refused', (_n, d) => {
    expect(() => verifyRelease(KEYS, withDir(d))).toThrow(
      new ReleaseError('malformed_body'),
    );
  });
});
