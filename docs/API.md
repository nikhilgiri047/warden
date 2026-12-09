# API

## HTTP

### GET /health
Returns `{ status, version, detectors }`.

### POST /api/scan
Body JSON:
```json
{ "source": "text", "text": "...", "file": "name.js" }
{ "source": "file", "name": "x.js", "contentBase64": "..." }
{ "source": "path", "path": "/path/to/repo" }
{ "source": "git", "path": "/path/to/repo" }
```
Optional: `baseline` (object with `hashes`), `includeKnown` (bool).

Response:
```json
{ "version","tool","file","stats","findings":[...],"graph":{...},"markdown","sarif","baseline","newBaseline" }
```

## CLI

```
warden serve [--port 8040] [--static dir]
warden scan --path <p> | --text <s> [--format md|json|sarif] [--out file]
warden benchmark
warden version
```
Exit code 1 if findings present (for CI gating).
