# API Reference - Network Engineer Agent (NEA)

Toan bo REST API va WebSocket cua NEA nam tai Layer 2 (`apps/api/main.py`) va uy quyen duy nhat xuong Layer 3 `Application Services` thong qua `AppContainer`. Schema OpenAPI dong duoc FastAPI phuc vu tai `/openapi.json` va `/docs`.

## 1. Xac thuc, Correlation ID va Rate Limiting

- **Base URL mac dinh**: `http://127.0.0.1:8765`
- **Authentication**: Khi bien moi truong `NEA_INTERNAL_API_TOKEN` duoc cau hinh, tat ca endpoint `/api/v1/*` (ngoai tru `/api/v1/health`) yeu cau header `Authorization: Bearer <token>`, doi chieu theo constant-time (`hmac.compare_digest`). Thieu hoac sai token tra ve HTTP `401` va ghi Audit Log.
- **Correlation ID**: Moi response gan header `X-Correlation-Id` (giu lai gia tri hop le tu client gui len hoac tu sinh UUID4 hex) va gan vao structured JSON logs.
- **Rate Limiting**: Gioi han theo cua so truot 60 giay (`NEA_API_RATE_LIMIT_PER_MINUTE`, mac dinh `600`). Vuot nguong tra ve HTTP `429` kem header `Retry-After`.
- **Pagination**: Cac endpoint danh sach chinh (`/projects`, `/projects/{id}/devices`, `/projects/{id}/workflows`, `/projects/{id}/audit`) ho tro query `limit` va `offset`.

## 2. 11 Nhom Tai nguyen `/api/v1/*`

| Nhom | Endpoints chinh | Mo ta |
| :--- | :--- | :--- |
| 1. Health & Runtime | `GET /api/v1/health` | Trang thai FastAPI, SQLite, so luong Skills va workflow khoi phuc |
| 2. Projects | `GET/POST /api/v1/projects`, `GET /api/v1/projects/{id}`, `POST .../archive`, `unarchive`, `GET .../export`, `POST /api/v1/projects/import` | Quan ly Project doc lap, Archive, Export/Import JSON |
| 3. Workflows | `GET/POST /api/v1/projects/{id}/workflows`, `GET /api/v1/workflows/{id}`, `POST .../transition`, `GET .../events`, `GET .../tasks` | May trang thai 8 trang thai ben vung, DAG task va checkpoint |
| 4. Devices & Discovery | `GET /api/v1/discovery/serial-ports`, `GET /api/v1/drivers/capabilities`, `GET/POST /api/v1/projects/{id}/devices`, `GET .../sessions`, `GET .../hypotheses` | Windows COM port, Capability Registry, Inventory 3 trang thai, Investigation |
| 5. Requirements | `POST /api/v1/projects/{id}/requirements/import`, `GET .../requirements`, `.../analyze`, `.../files`, `PATCH .../requirements/{req_id}` | Import DOCX/PDF/XLSX/CSV/TXT/Image sach secret va Human Confirmation |
| 6. Planning & Topology | `POST /api/v1/projects/{id}/planning/blueprint`, `GET .../topology`, `PATCH .../topology/nodes/{node_id}`, `POST .../topology/links/{edge_id}/verify` | IPAM, VLAN, Camera/NVR, WAN/PPPoE Vault ref, 3 lop Topology |
| 7. Reconciliation & Config | `GET /api/v1/projects/{id}/reconciliation`, `PATCH .../drifts/{drift_id}`, `POST .../configurations/render`, `GET .../configurations`, `GET .../backups` | Expected-vs-Discovered drift, Config template theo vendor, SHA-256 diff, preflight |
| 8. Approvals & Deployment | `GET/POST /api/v1/projects/{id}/approvals`, `POST .../approvals/{id}/decide`, `GET/POST .../deployments` | Kiem duyet L0-L3, vo hieu token khi doi config, Deployment Engine có idempotency |
| 9. Validation & Recovery | `GET .../validations`, `POST .../validations/run`, `GET .../recovery/history`, `POST .../recovery/eligibility`, `.../rollback`, `.../snapshots` | Kiem thu 6 nhom/5 trang thai, danh gia rollback va Manual Recovery Guide |
| 10. Documentation & AI | `GET .../documentation/preview`, `POST .../documentation/export`, `GET .../exports`, `.../download`, `GET/POST /api/v1/ai/providers`, `GET .../context`, `GET/POST .../chat/messages`, `GET /api/v1/skills`, `GET /api/v1/skills/{id}`, `POST/GET .../skill-runs` | Bao cao 14 hang muc, 7 dinh dang xuat, Native AI Chat, Model Adapter va Core Skills |
| 11. Knowledge & Audit | `GET/POST /api/v1/knowledge`, `GET /api/v1/knowledge/retrieve`, `POST .../evidence`, `.../promote`, `.../detect-stale`, `GET /api/v1/vendor-docs`, `GET /api/v1/vendor-docs/search`, `GET /api/v1/vendor-docs/{vendor}`, `POST /api/v1/vendor-docs/ingest`, `GET /api/v1/projects/{id}/audit` | Tri thuc 4 trang thai theo Skill/vendor/model/firmware, bo tai lieu CLI 8 hang (`OBSERVED`) va Audit Trail |

## 3. WebSocket Live Events

- **Endpoint**: `ws://127.0.0.1:8765/api/v1/ws/events`
- **Query filters**: `project_id`, `workflow_id`, `severity` (`INFO` | `WARNING` | `ERROR`), `replay` (`true` | `false`), `token` (khi bat `NEA_INTERNAL_API_TOKEN` va client khong truyen duoc header `Authorization: Bearer`). Token sai bi dong ket noi voi ma `1008`.
- **Payload**: Moi event duoc loc qua `SecretRedactor` truoc khi gui, bao gom `event_id`, `project_id`, `workflow_id`, `task_id`, `device_id`, `event_type`, `severity`, `payload`, `timestamp`.

## 4. Python SDK (`sdk/python`)

Xem `sdk/python/client.py` va vi du `sdk/python/examples/quickstart.py` cho lop `NEAClient`.
