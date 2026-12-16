# Deployment & MCP Integration Guide

## 1. Environment Variables

All CLI and server commands accept environment variables so secrets never leak in process arguments:

| Variable | Description | Example |
| :--- | :--- | :--- |
| `CTRLZ_DIALECT` | Target dialect (`sqlite` or `postgres`) | `postgres` |
| `CTRLZ_DSN` | SQLite path or PostgreSQL connection string | `postgresql://app:secret@db.internal:5432/prod` |
| `CTRLZ_JOURNAL` | Path to isolated SQLite WAL audit journal | `/data/.ctrlz/journal.db` |
| `CTRLZ_POLICY` | Optional path to `ctrlz.toml` | `/etc/ctrlz/ctrlz.toml` |

---

## 2. Docker (Control Plane UI or MCP Sidecar)

Build and run the Control Plane Web UI against PostgreSQL:

```bash
docker build -t ctrlz-mcp:0.1.0 .

docker run --rm -p 8787:8787 \
  -v ctrlz_journal:/data/.ctrlz \
  -e CTRLZ_DIALECT=postgres \
  -e CTRLZ_DSN="postgresql://ctrlz:secret@host.docker.internal:5432/app" \
  ctrlz-mcp:0.1.0 ui --host 0.0.0.0 --port 8787
```

Run as an interactive MCP stdio server inside Docker:

```bash
docker run --rm -i \
  -v ctrlz_journal:/data/.ctrlz \
  -e CTRLZ_DIALECT=postgres \
  -e CTRLZ_DSN="postgresql://ctrlz:secret@host.docker.internal:5432/app" \
  ctrlz-mcp:0.1.0 mcp
```

---

## 3. Kubernetes / VPC Deployment Template

Mount `CTRLZ_DSN` from a Kubernetes Secret and persist the isolated audit journal on a dedicated `PersistentVolumeClaim`:

```yaml
apiVersion: apps/v1
kind: Deployment
metadata:
  name: ctrlz-control-plane
spec:
  replicas: 1
  selector:
    matchLabels:
      app: ctrlz-control-plane
  template:
    metadata:
      labels:
        app: ctrlz-control-plane
    spec:
      containers:
        - name: ctrlz
          image: ghcr.io/abhinav-2002/ctrlz-mcp:0.1.0
          args: ["ui", "--host", "0.0.0.0", "--port", "8787", "--policy", "/etc/ctrlz/ctrlz.toml"]
          ports:
            - containerPort: 8787
          env:
            - name: CTRLZ_DIALECT
              value: "postgres"
            - name: CTRLZ_DSN
              valueFrom:
                secretKeyRef:
                  name: ctrlz-db-secret
                  key: dsn
            - name: CTRLZ_JOURNAL
              value: "/var/lib/ctrlz/journal.db"
          readinessProbe:
            httpGet:
              path: /api/health
              port: 8787
          volumeMounts:
            - name: journal-vol
              mountPath: /var/lib/ctrlz
            - name: policy-cfg
              mountPath: /etc/ctrlz
              readOnly: true
      volumes:
        - name: journal-vol
          persistentVolumeClaim:
            claimName: ctrlz-journal-pvc
        - name: policy-cfg
          configMap:
            name: ctrlz-policy
```

---

## 4. IDE / Agent Client Configurations

Run `ctrlz init --dialect postgres --dsn "$CTRLZ_DSN"` to print ready-to-paste client blocks, or configure directly:

### Claude Desktop / Antigravity (`mcp_config.json`)

```json
{
  "mcpServers": {
    "ctrlz-db": {
      "command": "ctrlz",
      "args": ["mcp"],
      "env": {
        "CTRLZ_DIALECT": "postgres",
        "CTRLZ_DSN": "postgresql://user:pass@localhost:5432/mydb",
        "CTRLZ_JOURNAL": "./.ctrlz/journal.db",
        "CTRLZ_POLICY": "./ctrlz.toml"
      }
    }
  }
}
```

### Claude Code

```bash
claude mcp add ctrlz-db \
  -e CTRLZ_DIALECT=postgres \
  -e CTRLZ_DSN="postgresql://user:pass@localhost:5432/mydb" \
  -e CTRLZ_JOURNAL="./.ctrlz/journal.db" \
  -- ctrlz mcp
```
