# S5-02b Signed catalog distribution

Docs: ADR-14, 17, 29, 33 (SEC07), 37. Migration `0009_catalog_distribution.sql`.
The admin service (mindfriend-admin S5-02a) writes Ed25519-signed catalog
releases; this service imports and serves them.

## Import

`DATABASE_URL_CATALOG=... CONTENT_PUBLIC_KEYS='{"<key id>":"<SPKI base64>"}'
npm run import-catalog -- release.json`

- Login `mf_catalog_import` (group `mf_content_publisher`, doc 37 content
  publisher identity): INSERT/SELECT on `catalog_release`, INSERT/UPDATE on
  `program_version` and `program_card`, nothing else.
- Verification before anything is parsed: pinned key by id, signature over
  the exact bytes, then strict schema, canonical form and matching key id.
- Refused: unknown key, bad signature, non-canonical body, expired release,
  sequence not above the last imported one (rollback), a listed package that
  is revoked or whose hash differs from an existing version.
- Live packages become `approved` with their approval expiry; previously
  offered packages that drop out become `retired`; revocations become
  `revoked` and stay so.

## Serving

- `GET /v1/catalog` (public): the latest release byte-exact as
  `{body, signature, keyId}`, `ETag: "catalog-<sequence>"`, 304 on match.
  Clients verify the signature themselves and never trust this server for
  integrity.
- `GET /v1/programs?locale=` (OpenAPI): live, unexpired programs.
- The app does not call either until cloud release (S4/S5 acceptance).

## Contract gaps

- C60 The catalog carries card ids but no card bodies; `program_card`
  rows pin the package hash. `GET /programs/{id}/versions/{version}` (card
  instructions) needs a card body format in the admin contract (C56).
- C61 `program_version` needs `title` and the catalog sequence that last
  set it; `version` is the admin revision as text.
