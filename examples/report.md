# Prowler offline recon

Import status **complete** · schema 1 · `report_61994598181271a11e07813d`

## Services and technology versions

| Service or document | Product | Version | Evidence role | Confidence | Source |
| --- | --- | --- | --- | --- | --- |
| https://app.example.test | nginx | 1.24.0 | http&#95;server&#95;banner | low | observations.jsonl (line 1/observation) |
| https://app.example.test | nginx | 1.26.2 | http&#95;server&#95;banner | low | observations.jsonl (line 2/observation) |

## API documents

| Document | Format | Format version | API version |
| --- | --- | --- | --- |
| openapi.json | openapi | 3.1.0 | 2026.1 |

## Documented operations

### https://app.example.test

| Method | Declared path | Operation ID | Server | Source |
| --- | --- | --- | --- | --- |
| GET | /api/orders/{id} | getOrder | https://app.example.test/ | openapi.json (#/paths/&#126;1api&#126;1orders&#126;1{id}/get) |

## Recorded HTTP evidence

| URL | Method | HTTP status | Detector | Source |
| --- | --- | --- | --- | --- |
| https://app.example.test/ | — | 200 | — | observations.jsonl (line 2/observation) |
| https://app.example.test/ | — | 200 | — | observations.jsonl (line 1/observation) |

## Static references

| URL | Method | Referencing resource | Technique | Source |
| --- | --- | --- | --- | --- |
| https://app.example.test/api/orders/7 | — | https://app.example.test/static/orders.js | fetch&#95;call | observations.jsonl (line 3) |

## Historical URLs

| URL | Method | Archive | Captured at | Source |
| --- | --- | --- | --- | --- |
| https://app.example.test/api/orders/7 | — | Sample archive | 2025-12-01T00:00:00Z | archive.jsonl (line 1) |

## Relationships

Showing up to 25 of 5 relationships. The full graph is in `graph.json`.

| From | Relationship | To | Source |
| --- | --- | --- | --- |
| openapi.json | document&#95;defines&#95;operation | GET /api/orders/{id} | openapi.json (#/paths/&#126;1api&#126;1orders&#126;1{id}/get) |
| Sample archive | historical&#95;evidence&#95;records&#95;url | https://app.example.test/api/orders/7 | archive.jsonl (line 1) |
| https://app.example.test/static/orders.js | resource&#95;references&#95;url | https://app.example.test/api/orders/7 | observations.jsonl (line 3) |
| https://app.example.test | service&#95;has&#95;technology&#95;observation | nginx 1.24.0 | observations.jsonl (line 1/observation) |
| https://app.example.test | service&#95;has&#95;technology&#95;observation | nginx 1.26.2 | observations.jsonl (line 2/observation) |

## Inputs

| Input | Kind | Status | Evidence records |
| --- | --- | --- | --- |
| archive.jsonl | historical | complete | 1 |
| openapi.json | openapi | complete | 2 |
| observations.jsonl | prowler | complete | 5 |
