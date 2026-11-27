# UI integration plan

## Cierre de seguridad N1 + H2-R (2026-11-27)

- Se verificaron/fetcharon los refs: origin/main con N1 aa0171e0fd7d5eea499d84c9f436d649424da5bb, integración en 1f9e3bd295b5f7c2b4f139d66a6580cb4c3d3e72 antes del merge y origin/Frontend-Design 39b572f28dc6f60915d44bc8b6ad790f78d1c386.
- N1 se integró únicamente en el worktree G:\Hermes\Memoria\Rabanito-SecondBrain-Integration. Un conflicto, rabanito/knowledge_graph/query.py, se resolvió combinando el fast proof de H1 con la validación de visibilidad metadata-first de N1 en cada fuente activa. No hubo conflictos adicionales.
- H1–H6 y H2-R quedan preservados. Las pruebas N1 verifican cero aperturas/lecturas/bytes nativos para documentos revocados; las dos funciones de presentación H2-R aceptan el retiro aprobado y aplicado sin borrar avisos independientes.
- Suites completas: 1,123 Python (1,121 aprobadas, 2 omitidas), 100 JavaScript aprobadas. La comprobación enfocada N1/H1/H2-R tuvo 163 pruebas, 162 aprobadas, 1 omitida. Detalle y limitaciones en UI_TEST_RESULTS.md.
- renderTree() real se ejecutó contra nodos/aristas sintéticos y confirmó disclosures y acciones de selección. La regresión de las cuatro vistas y el Inspector pasa; esta fase no hizo QA visual de navegador ni Narrator.
- No se abrió/modificó la base afectada, respaldo, Obsidian o fuentes originales. Los checks de los worktrees principales y de Frontend-Design se documentan antes de publicar. Siguiente actividad: auditoría independiente de Astra; no hacer merge a main.

## H1–H6 backend/frontend synchronization (2026-10-22)

- Starting refs were verified after `git fetch origin`: `origin/main` at
  `0f5c12185fd4b4de07fe16ed3d008edce428f58e`, `origin/integration/rabanito-3.0`
  at `4f71ee3e5da98b3e28f3ace33a2aea710931b50f`, and `origin/Frontend-Design`
  at `39b572f28dc6f60915d44bc8b6ad790f78d1c386`. The integration worktree was
  clean. The Frontend-Design worktree already had three local documentation
  edits; those files and that worktree were left untouched.
- Merged `origin/main` into the isolated integration branch. Two conflicts were
  resolved file-by-file:

| File | Sol/backend behavior retained | Integration/frontend behavior retained |
|---|---|---|
| `rabanito/knowledge_graph/query.py` | Live filesystem and authorization checks on every indexed source before a clean proof is used | The persisted projection proof remains a fast path only when the live source checks all pass; normal fingerprint fallback remains |
| `rabanito/server.py` | Absolute HTTP header/body deadlines, framing rejection, bounded JSON reads, safe writes and latest scan diagnostics | Knowledge Graph URLs still reject query/params/fragments; the old duplicate body read was removed in favor of the bounded reader |

- H1 hard-link/file identity protections, H5 framing/timeouts, H6 atomic document
  migrations/recovery, and the additive H2 `scan_coverage`, `retirement_guard`
  and `last_complete_scan` contract come from the published backend commit and
  its focused tests. The integration frontend now consumes the real H2 fields;
  it does not treat HTTP 200 as success or infer state from removed/skipped
  counts. A full green state requires verified complete coverage and no pending
  retirement guard conditions. Retained withdrawals call for manual review;
  the UI cannot approve them.
- H3 and H4 remain intact: stale Inspector responses are generation-guarded;
  typed graph paging stops at its visual caps or without progress and retains
  the cursor semantics. No operational DB, backup, Obsidian file, original
  project or other worktree was opened for this phase.
- El incidente previo de `data/rabanito.db` sigue sin causa/recuperación atribuida
  y no forma parte de esta integración; no se abrió ni modificó esa base o su
  respaldo. La base afectada no queda certificada como recuperada.
- Automated validation and the remaining visual-tool limitation are recorded in
  `UI_TEST_RESULTS.md`. The integration branch is the sole publication target;
  the next activity is an independent Astra audit, not another implementation
  cycle.

## Coherencia de indexación, Inspector y paginación (2026-10-22)

> Historical checkpoint: its H2 contract blocker was resolved by the H1–H6
> synchronization section above.

- H3 corregido en el Inspector: contexto tardío ya no puede reemplazar fragmentos ni estados del documento actual; metadatos, fragmentos, relaciones, contexto y expansión tipada quedan vinculados a la selección vigente.
- H4 corregido en el Knowledge Graph: evita lecturas posteriores sin capacidad, cursor repetido/vacío o páginas sin progreso; distingue candidatos de entidades cargadas y mantiene el límite de representación de 1,000 nodos/4,000 relaciones.
- H2: el frontend cumple el subconjunto disponible (`status`, `errors`, `finished_at`, `source_summary`) y diferencia ejecuciones completas, parciales, fallidas, en curso y no confirmadas. Retiros retenidos/revisión manual no se pueden leer del HTTP compactado actual. Bloqueo explícito hasta que Sol publique esos campos sanitizados; no modificar rutas backend durante su trabajo.
- No se usaron datos operativos. QA visual por navegador queda pendiente debido a ausencia del runtime Jev requerido. La regresión automatizada sí está ejecutada; consultar `UI_TEST_RESULTS.md` para cifras y bloqueos.

## Data-integrity incident — investigation status (2026-10-21)

- The previous final-QA statement that the integration DB was unchanged was incorrect: its hash script inspected the main checkout DB, not `integration/rabanito-3.0/data/rabanito.db`. That claim is withdrawn in `UI_TEST_RESULTS.md`.
- Read-only file metadata and the existing backup establish two successful scans: 338 records added at 12:45:14 UTC, then zero files seen and 338 records removed at 12:46:39 UTC. The backup's integrity check is `ok`, but it was created after the removal scan and contains those 338 deleted rows.
- The browser QA server used a separate SQLite copy under `tests/.test-temp/.../integration-snapshot.db` and a separate temp data directory. Dashboard startup is read-only; `index_all` is reached only through explicit index or project-exclusion routes, which were not used in QA.
- The Python suite calls `index_all` for tests, but static inspection shows per-test temporary settings; its explicit API-index regression also uses a temporary DB. This does not explain the integration DB write. The event timestamps overlap the QA period, so concurrent activity cannot be excluded. Scan metadata contains no process identity; Sysmon/Security process auditing was unavailable.
- Root-cause attribution is **unresolved**. No product fix or database action is proposed or performed. Keep this branch **NO LISTO** for main review until the trigger and an authorized healthy recovery source are independently established. Any further QA must use synthetic data or isolated copies.

## Desktop validation status (historical; superseded by incident)

- The integration remains on the isolated `integration/rabanito-3.0` branch. This QA pass changed only the desktop panel sizing/scroll behavior in `web/index.html` and its validation/continuity records. Source branches, the main checkout and Sol's worktree were not modified.
- A real layout defect was corrected after comparing live screenshots at 1920×1080 and 2560×1440: long side panels no longer stretch the graph stage; the command center is viewport-bounded and the explorer/inspector scroll independently. Both sizes had zero horizontal overflow and the console had no warnings/errors.
- Python regression: **1,029 passed, 1 skipped**. Node regression: **84 passed**. Source-authorization tests, Markdown reader, graph filtering/paging, keyboard navigation and integrated backend tests are covered by these suites. The earlier DB hash comparison was against the main checkout, not the integration database; see the incident investigation above.
- The real authorized Markdown reader, four graph views, search/filtering, selection, typed and document pagination, Orbit zoom/drag and accessible keyboard paths were exercised against the isolated copy. Detailed evidence and exact viewport geometry are in `UI_TEST_RESULTS.md`.
- The earlier **LISTO CON LIMITACIONES** classification is superseded by this data-integrity incident. Current status is **NO LISTO**; resolve the incident before any main-integration recommendation. Reader, browser performance and screen-reader limitations remain separately documented.
- This checkpoint does not merge or create a PR. The previously recorded GitHub 403 remains the reason no PR was opened. Re-check refs before future review; publish only to `origin/integration/rabanito-3.0`.

## Initial combined integration checkpoint (2026-10-21; historical merge record)

- Integration worktree: dedicated branch `integration/rabanito-3.0`; `origin/main` backend base `c1f11ce12240caf2a085cc299ddf243676095da6`; `origin/Frontend-Design` source `39b572f28dc6f60915d44bc8b6ad790f78d1c386`. This is the historical merge record; the data-integrity incident section above is authoritative for current status.
- `integration/rabanito-3.0` was fast-forwarded from its prior remote commit `5109981a794a41bb7b646beca61ad11045f18ea5` to `origin/main`, then merged with `origin/Frontend-Design`. Merge commit `e14f9477e3294776d88126940933a382548b44de` was pushed normally to `origin/integration/rabanito-3.0`; neither source branch was modified. The GitHub connector rejected PR creation with HTTP 403 (`Resource not accessible by integration`) and `gh` is unavailable. The comparison is [ready for opening as a PR](https://github.com/Snowwiy/RabanitoSecondBrain/compare/main...integration/rabanito-3.0?expand=1); no PR exists and nothing was merged.
- Seven textual conflicts were resolved individually:

| File | Resolution retained from Sol/backend | Resolution retained from Luna/frontend | Validation or reason |
|---|---|---|---|
| `FRONTEND_BACKEND_CONTRACT.md` | Reader endpoint authorization, freshness, byte limits, errors and safe-path details | UI adapter, graph views, bounded typed graph behavior and error states | Combined contract; reader and graph suites plus live loopback QA |
| `docs/API_CONTRACT.md` | Current routes, security controls, CLI/backend feature contracts | Neural Command Center consumers and UI limits | Backend API inventory retained; additive consumer section |
| `rabanito/cli.py` | Entire current `main` CLI including Cyber, ATT&CK, Zero Trust, Coding Memory and dependency-analysis commands | No frontend CLI implementation required | Backend file retained whole; frontend is served through existing dashboard |
| `rabanito/knowledge_graph/query.py` | Current authorization, source eligibility, budgets, stale-input checks and typed query implementation | Persisted proof fast path and fallback when the proof is absent/invalid | 43 focused KG/query tests; full Python suite |
| `rabanito/knowledge_graph/store.py` | Current input eligibility, project/source authorization and path exclusions | Compatible graph projection inputs required by the UI | Backend implementation retained; graph and API regressions passed |
| `rabanito/server.py` | Current backend routes, request validation, duplicate-key rejection and safe reader/API behavior | Typed graph routes plus strict Knowledge Graph URL guard | Full Python suite; same-origin route/API tests |
| `tests/test_knowledge_graph.py` | Backend authorization, staleness, and graph behavior tests | Persisted-proof reuse and fallback coverage | Combined tests retained; 43 focused graph tests passed |

- `rabanito/cli.py` and `server.py` resolve to `main` as the implementation base; the frontend adds no CLI behavior and contributes only bounded UI consumers and the explicit typed graph route guard. No user source, SQLite database, key, or note was staged.
- A live typed-graph walkthrough found two pagination defects and both are fixed: neighbor expansion no longer replaces the main page cursor, and page continuation reuses the page size because the backend cursor binds it to query scope. The 180-node first page plus six one-hop neighbors continued successfully to 365 visible nodes from 51,988 candidates.
- Test and visual evidence, including viewport and tooling limitations, is recorded in `UI_TEST_RESULTS.md`. This checkpoint does not authorize merging the future PR to `main`.

## Isolation facts

- Branch: `Frontend-Design`, dedicated linked worktree (local path intentionally omitted from published docs).
- Worktree base: `4474bfc91bcc8145b1573dfa36831c5626c5fd76` on the initial audit. Verify `origin/Frontend-Design` before publishing each phase.
- Main checkout remains on its original branch and contains concurrent backend work. Do not change it or cherry-pick its uncommitted files.
- UI work is confined to this linked worktree. Do not use the shared SQLite or execute `index`, `sync`, audit-write, project exclusion, or source mutation operations during UI verification.

## Reader and typed Knowledge Graph integration status (2026-10-20)

The authorized Markdown reader and typed Knowledge Graph are integrated in this isolated branch. The reader's add/add contract requirements were reconciled in the frontend branch by retaining both the UI/API requirements and backend security contract. Backend code was selectively copied from published `origin/main` with its focused dependency closures; no backend-wide merge or schema migration was performed. The typed graph phase is published as `6a6cd05e1a310a9d609a0015309705f01c37bc50` on `origin/Frontend-Design`.

1. The reader integration remains published as `a5ea26b9f1156fb3fd879283c77f530b5f61949b`; the previous checkpoint is `515cc257906dbd9bc67bfbab81541b6e966542a0`; the typed graph phase is `6a6cd05e1a310a9d609a0015309705f01c37bc50`. `origin/main` remains `5109981a794a41bb7b646beca61ad11045f18ea5`.
2. Typed routes now use the backend's strict contract. Page and one-hop reads are read-only, and refresh is separately confirmed and bounded. The document graph remains available as fallback.
3. Current phase QA is recorded in `UI_TEST_RESULTS.md`: 82 Node tests, 359 Python tests (1 skipped), real indexed graph checks, read-only Obsidian reader recheck, and 1920×1080 / 2560×1440 visual geometry.
4. Remaining critical work is browser-side frame-time/heap profiling, screen-reader/browser-zoom verification, and broader non-ATT&CK and stale/error real-index coverage.
5. Any future `Frontend-Design` → `main` integration remains a separately reviewed PR operation. Do not merge it automatically.

## Future PR compatibility assessment (read-only, 2026-10-20)

- Audited refs: merge base `4474bfc91bcc8145b1573dfa36831c5626c5fd76`, `origin/main` `5109981a794a41bb7b646beca61ad11045f18ea5`, functional `Frontend-Design` phase `6a6cd05e1a310a9d609a0015309705f01c37bc50`; the same simulation was repeated after docs checkpoint `6c5972b6b63cbcee449a076fb9fce12a591f4485`.
- `git merge-tree --write-tree origin/main origin/Frontend-Design` reported six conflict paths without modifying the worktree: `FRONTEND_BACKEND_CONTRACT.md` (add/add), `docs/API_CONTRACT.md` (content), `rabanito/cli.py` (content), `rabanito/knowledge_graph/query.py` (add/add), `rabanito/server.py` (content), and `tests/test_knowledge_graph.py` (add/add). Other paths auto-merged in the simulation.
- The CLI overlap is substantial: the main-side file contains many backend commands/features absent from this branch, so retaining the entire frontend side risks deleting them. The server must preserve the main backend routes/security changes and the reader plus typed graph routes. The query and graph-test conflicts are narrower, reflecting the frontend proof optimization and its test updates. Reconcile both contracts and each file deliberately; do not resolve by choosing an entire side.
- This is a compatibility assessment only. Re-run against current refs before future PR preparation. It does not authorize opening a PR or performing a merge.

## Frontend/backend integration matrix

| Endpoint / data contract | Availability on tested branch | Frontend consumer | Verified format and tests | Integration state / blocker |
|---|---|---|---|---|
| `GET /api/health`, `/api/stats`, `/api/projects`, `/api/categories`, `/api/tags`, `/api/sources` | Present in the committed dashboard API; synthetic fixture covers these shapes. | Header, Dashboard, filter options, project list. | Counts, latest scan, inventory and synthetic sources; fixture API tests. | Integrated on the documented base; repeat read-only verification after backend merge. |
| `POST /api/search`, `POST /api/context` | Present. | Global and legacy search, Inspector fragments, retrieved context. | Query/filter results and cited fragment shape; isolated API test plus browser smoke. | Integrated; fixture content must never be treated as production. |
| `POST /api/graph` | Present. The typed graph is exposed separately. | Document-graph fallback for Neural Orbit, Hex, Tree and Galaxy. | Nodes/edges, filtering, relation kinds and truncation; fixture API + browser smoke through 1,000 synthetic records. | Integrated fallback; deterministic layout/topological groups are not semantic claims. |
| `POST /api/knowledge-graph`, `/neighbors`, `/sync` | Selectively integrated from published backend dependency closure on `Frontend-Design`; `/sync` remains explicitly confirmed. | Typed Neural Orbit, Hex Knowledge and Knowledge Tree; Inspector uses authorized Markdown only for document nodes. | 34 focused Python tests; 82 Node tests; full suite 359 Python tests (1 skipped); real indexed 180/51,992 page, ATT&CK filter and cited neighbor; visual checks at 1920×1080 and 2560×1440. | Read/page/neighbor requests are read-only; 1,000-node/4,000-edge UI accumulation cap. Screen-reader/zoom and browser heap/frame profiling remain open. |
| `GET /api/doc/{id}`, `GET /api/related/{id}`, `POST /api/open/{id}` | Present in the documented base. | Inspector metadata/neighbors and authorized source opening. | Metadata, related records and open confirmation (`opened: true`); safe-open response behavior tested. | Integrated; do not pass caller-supplied paths. |
| `POST /api/doc/content` `{document_id,max_bytes}` | Integrated into `Frontend-Design` from published `origin/main` commit `5109981a794a41bb7b646beca61ad11045f18ea5`; exact ID-only, read-only contract documented. | User-triggered safe Markdown reader, authorized inline references and in-document search. | 35 focused Python endpoint tests; full 325-test Python suite (1 skipped); 76 Node tests; real loopback reads from authorized Obsidian, projects and internal memory; browser-rendered real Obsidian Markdown with metadata, references and explicit neighbors. Negative HTTP checks include 405/400/403/404 and bounded reads. Recheck this phase confirmed Obsidian source identity metadata stayed equal to the indexed values. | Integrated and already published at `a5ea26b9` on `origin/Frontend-Design`; no full main merge, reindex or source write. |
| `POST /api/cyber/status`, `/api/cyber/search`, `/api/cyber/get`, `/api/cyber/sync` | Existing dashboard connector routes are consumed by the Cyber panel. Fixture exposes status/navigation only and has no vulnerability results. | CVE/CISA KEV/CVSS/EPSS panel and explicitly user-triggered public-data refresh. | UI adapter and response normalization in `web/cyber.js`; synthetic browser verified navigation only. | UI is wired; production coverage/provenance freshness must be verified against reviewed backend responses after integration. Never treat fixture counts as real. |
| `POST /api/security/search`, `/api/security/get` | Existing dashboard routes consumed by the local standards/Zero Trust panel. | Standards and controls library. | Safe reference linking and selected-record rendering in `web/knowledge.js`; fixture has no real catalog records. | UI is wired; verify real edition/source metadata and bounded relations after integration. |
| `POST /api/coding/patterns`, `/api/coding/similar`, `POST /api/decisions` | Existing dashboard routes. | Coding Memory and architecture decisions. | Existing legacy consumers retained; fixture verifies decisions empty state and panel navigation. | UI is preserved; verify real reviewed-record and source-citation semantics after integration. |
| Preferences/local graph controls | Browser-only; no backend route. | Theme, typography, transparency, movement, graph labels/density, layout and resizable panels. | Five themes, reduced-motion synchronization, local persistence and reload smoke. | Integrated; queries and Markdown body are not written to local storage. |

## Safe preview

For visual QA only, run `node tests/neural_command_center_fixture_server.mjs 8877` from this worktree and browse `http://127.0.0.1:8877/`. It serves only the three local web assets and synthetic API payloads, binds to loopback, disables source opening, and visibly labels all displayed values as fixtures. Stop the process after verification. Do not point it at the live Second Brain API or the fixture data at production.

## Scope boundaries

- No database migration or unrelated backend subsystem import. This UI branch selectively contains endpoint-specific reader and typed graph code with their dependency closures; the fixture route remains synthetic and test-only.
- No Obsidian, Hermes, Jev, project repository, or profile modification.
- No integration of uncommitted concurrent files.
- No deployment to a public host or third-party service.
