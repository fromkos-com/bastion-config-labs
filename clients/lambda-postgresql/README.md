# Lambda clients for PostgreSQL

Two complete Lambda handlers that connect to PostgreSQL over mutual TLS with a
certificate and no password. They contain no Bastion Config code.

| Directory | Runtime |
|---|---|
| `typescript` | `nodejs22.x`, with `pg` |
| `rust` | `provided.al2023`, with `tokio-postgres` and `rustls` |

`rp-sidecar`, from the public Bastion Config agent image that `agent.env` pins, starts
before the language runtime. It writes `ca.crt`, `client.crt` and `client.key`
to `PG_CERT_DIR` and keeps them current. Read the files on every connection, as
both handlers do, and a rotated certificate is used without a redeploy.

```bash
./build.sh typescript    # or rust; writes .build/app.zip, needs Docker
```

Each handler reports PostgreSQL's own account of the connection (`pg_stat_ssl`)
and counts the rows of the tables in `PGSCHEMA`.
